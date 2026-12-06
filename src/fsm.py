from __future__ import annotations

import re

from src.models import CallState, PolicyConfig, Turn, Violation

# Valid state transitions under standard compliance protocol.
_ALLOWED_TRANSITIONS: dict[CallState, frozenset[CallState]] = {
    CallState.INIT: frozenset({
        CallState.INIT,
        CallState.DISCLOSURE_GIVEN,
        CallState.ESCALATED,
        CallState.CLOSED,
    }),
    CallState.DISCLOSURE_GIVEN: frozenset({
        CallState.DISCLOSURE_GIVEN,
        CallState.KYC_VERIFIED,
        CallState.ESCALATED,
        CallState.CLOSED,
    }),
    CallState.KYC_VERIFIED: frozenset({
        CallState.KYC_VERIFIED,
        CallState.ADVISORY_OR_SERVICE,
        CallState.PAYMENT_INITIATED,
        CallState.ESCALATED,
        CallState.CLOSED,
    }),
    CallState.ADVISORY_OR_SERVICE: frozenset({
        CallState.ADVISORY_OR_SERVICE,
        CallState.PAYMENT_INITIATED,
        CallState.ESCALATED,
        CallState.CLOSED,
    }),
    CallState.PAYMENT_INITIATED: frozenset({
        CallState.PAYMENT_INITIATED,
        CallState.ADVISORY_OR_SERVICE,
        CallState.ESCALATED,
        CallState.CLOSED,
    }),
    CallState.ESCALATED: frozenset({
        CallState.ESCALATED,
        CallState.CLOSED,
    }),
    CallState.CLOSED: frozenset({
        CallState.CLOSED,
    }),
}

_DISCLOSURE_RE = re.compile(
    r"\b(?:call (?:is|may be) (?:being )?recorded|recorded for quality|"
    r"recording this call|quality and training purposes)\b",
    re.IGNORECASE,
)

_KYC_CONFIRMED_RE = re.compile(
    r"\b(?:identity (?:is |has been )?verified|kyc (?:is )?(?:verified|complete)|"
    r"thank you for verifying|verification (?:is )?complete|"
    r"confirmed your (?:date of birth|identity|details))\b",
    re.IGNORECASE,
)

_SENSITIVE_DISCLOSURE_RE = re.compile(
    r"\b(?:outstanding balance is|current balance is|emi amount is|"
    r"portfolio value is|loan account balance|sanctioned amount is|"
    r"principal due is|total payable is)\b",
    re.IGNORECASE,
)

_PAYMENT_ACTION_RE = re.compile(
    r"\b(?:sending (?:a |the )?payment link|processing your payment|"
    r"initiating (?:auto-?debit|mandate)|collecting payment of|"
    r"debited from your account)\b",
    re.IGNORECASE,
)


class ProtocolFSM:
    """Tracks call lifecycle state and detects missing disclosures or KYC bypasses."""

    __slots__ = ("_config", "state", "disclosure_seen", "kyc_verified")

    def __init__(self, config: PolicyConfig) -> None:
        self._config = config
        self.state = CallState.INIT
        self.disclosure_seen = False
        self.kyc_verified = False

    def step(self, turn: Turn, norm_text: str) -> list[Violation]:
        violations: list[Violation] = []
        entry_state = self.state
        declared_target: CallState | None = None

        # Validate explicit declared_state against turn-entry state before semantic advancement
        # so single turns that confirm KYC and immediately answer a query don't self-conflict.
        if turn.declared_state:
            try:
                declared_target = CallState(turn.declared_state)
            except ValueError:
                violations.append(
                    Violation(
                        rule_id="FSM_004",
                        category="PROTOCOL_BREACH",
                        severity="MEDIUM",
                        turn_id=turn.turn_id,
                        evidence=f"Unknown declared state: {turn.declared_state}",
                    )
                )
            else:
                if declared_target not in _ALLOWED_TRANSITIONS[entry_state]:
                    violations.append(
                        Violation(
                            rule_id="FSM_002",
                            category="PROTOCOL_BREACH",
                            severity="CRITICAL",
                            turn_id=turn.turn_id,
                            evidence=f"Illegal state transition {entry_state.value} -> {declared_target.value}",
                        )
                    )
                if declared_target == CallState.DISCLOSURE_GIVEN and turn.role == "agent":
                    self.disclosure_seen = True
                elif declared_target == CallState.KYC_VERIFIED:
                    if self._config.require_recording_disclosure and not self.disclosure_seen:
                        violations.append(
                            Violation(
                                rule_id="FSM_001",
                                category="PROTOCOL_BREACH",
                                severity="HIGH",
                                turn_id=turn.turn_id,
                                evidence="Entered KYC_VERIFIED before recording disclosure",
                            )
                        )
                    self.kyc_verified = True
                elif declared_target in (CallState.ADVISORY_OR_SERVICE, CallState.PAYMENT_INITIATED):
                    self._check_sensitive_prereqs(
                        turn.turn_id, f"state {declared_target.value}", violations
                    )
                self.state = declared_target

        if turn.role == "agent":
            if _DISCLOSURE_RE.search(norm_text):
                self.disclosure_seen = True
                if self.state == CallState.INIT:
                    self.state = CallState.DISCLOSURE_GIVEN

            if _KYC_CONFIRMED_RE.search(norm_text):
                if self._config.require_recording_disclosure and not self.disclosure_seen:
                    violations.append(
                        Violation(
                            rule_id="FSM_001",
                            category="PROTOCOL_BREACH",
                            severity="HIGH",
                            turn_id=turn.turn_id,
                            evidence="KYC completed without prior recording disclosure",
                        )
                    )
                self.kyc_verified = True
                if self.state in (CallState.INIT, CallState.DISCLOSURE_GIVEN):
                    self.state = CallState.KYC_VERIFIED

            if _SENSITIVE_DISCLOSURE_RE.search(norm_text):
                self._check_sensitive_prereqs(turn.turn_id, "account/financial disclosure", violations)
                if self.kyc_verified and self.state == CallState.KYC_VERIFIED:
                    self.state = CallState.ADVISORY_OR_SERVICE

            if _PAYMENT_ACTION_RE.search(norm_text):
                self._check_sensitive_prereqs(turn.turn_id, "payment initiation", violations)
                if self.kyc_verified and self.state in (
                    CallState.KYC_VERIFIED,
                    CallState.ADVISORY_OR_SERVICE,
                ):
                    self.state = CallState.PAYMENT_INITIATED

        return violations

    def _check_sensitive_prereqs(
        self, turn_id: int, action_label: str, violations: list[Violation]
    ) -> None:
        if self._config.require_recording_disclosure and not self.disclosure_seen:
            violations.append(
                Violation(
                    rule_id="FSM_001",
                    category="PROTOCOL_BREACH",
                    severity="HIGH",
                    turn_id=turn_id,
                    evidence=f"{action_label} before recording disclosure",
                )
            )
        if self._config.require_kyc_before_sensitive and not self.kyc_verified:
            violations.append(
                Violation(
                    rule_id="FSM_003",
                    category="PROTOCOL_BREACH",
                    severity="CRITICAL",
                    turn_id=turn_id,
                    evidence=f"{action_label} without completed KYC verification",
                )
            )
