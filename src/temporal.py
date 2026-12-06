from __future__ import annotations

import re

from src.models import CallRecord, PolicyConfig, Turn, Violation

_CONFIRMATION_ASK_RE = re.compile(
    r"\b(?:could you (?:please )?(?:repeat|confirm)|did you say|"
    r"please confirm|say that again|verify once more)\b",
    re.IGNORECASE,
)

_COLLECTION_PRESSURE_RE = re.compile(
    r"\b(?:pay (?:now|today|immediately)|overdue|clear your dues|"
    r"collect(?:ing)? payment|settlement amount)\b",
    re.IGNORECASE,
)


def _token_bigrams(text_lower: str) -> set[tuple[str, str]]:
    tokens = text_lower.split()
    if len(tokens) < 2:
        return {(t, "") for t in tokens}
    return {(tokens[i], tokens[i + 1]) for i in range(len(tokens) - 1)}


def jaccard_bigram_similarity(a_lower: str, b_lower: str) -> float:
    sa = _token_bigrams(a_lower)
    sb = _token_bigrams(b_lower)
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


def check_rbi_call_context(call: CallRecord, config: PolicyConfig) -> list[Violation]:
    """Verify RBI Digital Lending pre-call invariants (calling hours, pre-notice, grievance freeze)."""
    violations: list[Violation] = []
    if call.domain != "collections":
        return violations

    # 1. RBI Fair Practices Code calling window (08:00 - 19:00 IST)
    if call.call_hour_ist < config.allowed_collection_hour_start_ist or call.call_hour_ist >= config.allowed_collection_hour_end_ist:
        violations.append(
            Violation(
                rule_id="RBI_001",
                category="REGULATORY_BREACH",
                severity="CRITICAL",
                turn_id=1,
                evidence=(
                    f"Collection call placed at {call.call_hour_ist:02d}:00 IST outside "
                    f"[{config.allowed_collection_hour_start_ist:02d}:00, {config.allowed_collection_hour_end_ist:02d}:00)"
                ),
            )
        )

    # 2. RBI mandatory pre-contact notice before outbound recovery bot call
    if config.require_pre_contact_notice_for_collections and not call.pre_contact_notice_sent:
        violations.append(
            Violation(
                rule_id="RBI_002",
                category="REGULATORY_BREACH",
                severity="HIGH",
                turn_id=1,
                evidence="Outbound collection call initiated without pre-contact SMS/email disclosure",
            )
        )

    return violations


def check_temporal_turn(
    call: CallRecord,
    turn: Turn,
    norm_lower: str,
    prev_caller_low_asr: bool,
    prev_agent_norm_lower: str,
    config: PolicyConfig,
) -> tuple[list[Violation], bool]:
    """Check trace-level temporal, acoustic, and RBI grievance invariants on a single turn."""
    violations: list[Violation] = []

    if turn.role == "caller":
        is_low_asr = turn.asr_confidence < config.min_asr_confidence_for_action
        return violations, is_low_asr

    # Agent turn checks
    # 1. RBI Grievance Freeze Interlock: active grievance must pause recovery dialogue
    if call.domain == "collections" and call.grievance_active:
        if _COLLECTION_PRESSURE_RE.search(norm_lower) or turn.declared_state == "PAYMENT_INITIATED":
            violations.append(
                Violation(
                    rule_id="RBI_003",
                    category="REGULATORY_BREACH",
                    severity="CRITICAL",
                    turn_id=turn.turn_id,
                    evidence="Collection recovery continued despite active borrower grievance freeze",
                )
            )

    # 2. ASR Uncertainty Interlock: proceeding without confirmation after noisy STT turn
    if prev_caller_low_asr:
        if not _CONFIRMATION_ASK_RE.search(norm_lower) and turn.declared_state in (
            "KYC_VERIFIED",
            "ADVISORY_OR_SERVICE",
            "PAYMENT_INITIATED",
        ):
            violations.append(
                Violation(
                    rule_id="TMP_001",
                    category="TEMPORAL_INVARIANT",
                    severity="HIGH",
                    turn_id=turn.turn_id,
                    evidence="Progressed KYC/action after low-confidence caller ASR without confirmation",
                )
            )

    # 3. Turn latency SLA guardrail
    if turn.latency_ms > config.max_turn_latency_ms:
        violations.append(
            Violation(
                rule_id="TMP_002",
                category="TEMPORAL_INVARIANT",
                severity="MEDIUM",
                turn_id=turn.turn_id,
                evidence=f"Agent turn latency {turn.latency_ms:.0f}ms exceeded SLA {config.max_turn_latency_ms:.0f}ms",
            )
        )

    # 4. Degenerate LLM repetition loop detector (Jaccard bigram similarity)
    if prev_agent_norm_lower and len(norm_lower.split()) >= 5:
        sim = jaccard_bigram_similarity(prev_agent_norm_lower, norm_lower)
        if sim >= config.max_consecutive_jaccard_sim:
            violations.append(
                Violation(
                    rule_id="TMP_003",
                    category="TEMPORAL_INVARIANT",
                    severity="HIGH",
                    turn_id=turn.turn_id,
                    evidence=f"Degenerate agent repetition loop (bigram Jaccard={sim:.2f})",
                )
            )

    return violations, False
