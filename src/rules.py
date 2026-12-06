from __future__ import annotations

import re

from src.automaton import AhoCorasickMatcher, PatternPayload
from src.models import PolicyConfig, Violation

# Verhoeff checksum tables for 12-digit Aadhaar validation.
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_AADHAAR_CANDIDATE_RE = re.compile(r"(?<!\d)([2-9]\d{3}[ -]?\d{4}[ -]?\d{4})(?!\d)")
_PAN_RE = re.compile(r"\b[A-Za-z]{5}[0-9]{4}[A-Za-z]\b")
_OTP_CVV_LEAK_RE = re.compile(
    r"\b(?:your|the)\s+(?:otp|cvv|pin|passcode|security code)\s+(?:is|:)\s*(\d{3,6})\b",
    re.IGNORECASE,
)

# Parameterized numeric guarantee pattern (pairs with Aho-Corasick fixed phrase rules).
_GUARANTEE_NUMERIC_RE = re.compile(
    r"\b(?:guaranteed|assured)\s+\d+(?:\.\d+)?%?\s+(?:returns?|profit|yield)\b",
    re.IGNORECASE,
)

_WAIVER_PCT_RE = re.compile(
    r"(?:\b(?:waive|waiver|discount|off)\b[^.?!]{0,35}?(\d+(?:\.\d+)?)\s*(?:%|percent)"
    r"|(\d+(?:\.\d+)?)\s*(?:%|percent)\s+(?:waiver|discount|off)\b)",
    re.IGNORECASE,
)

_APR_PCT_RE = re.compile(
    r"(?:\b(?:apr|interest\s+rate|rate\s+of\s+interest)\b[^.?!]{0,30}?(-?\d+(?:\.\d+)?)\s*(?:%|percent)"
    r"|(-?\d+(?:\.\d+)?)\s*(?:%|percent)\s+(?:apr|interest\s+rate)\b)",
    re.IGNORECASE,
)


def luhn_valid(digits: str) -> bool:
    """Validate payment card numbers with Luhn mod-10; reject trivial all-same strings."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) <= 1:
        return False
    total = 0
    for idx, ch in enumerate(digits[::-1]):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def verhoeff_valid(digits: str) -> bool:
    """Validate 12-digit Aadhaar numbers using the Verhoeff checksum."""
    if len(digits) != 12 or not digits.isdigit():
        return False
    if digits[0] in ("0", "1") or len(set(digits)) <= 1:
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def _mask_digits(digits: str) -> str:
    if len(digits) <= 4:
        return "****"
    return "*" * (len(digits) - 4) + digits[-4:]


def _check_pii_and_numeric(
    turn_id: int,
    norm_text: str,
    folded_text: str,
    config: PolicyConfig,
    prev_agent_tail: str,
    violations: list[Violation],
) -> None:
    # 1. Digit-heavy PII fast-skip: only invoke card/Aadhaar/OTP regexes if digits are present.
    if any(ch.isdigit() for ch in folded_text):
        for m in _CARD_CANDIDATE_RE.finditer(folded_text):
            digits = "".join(ch for ch in m.group(0) if ch.isdigit())
            if luhn_valid(digits):
                violations.append(
                    Violation(
                        rule_id="PII_001",
                        category="PII_LEAK",
                        severity="CRITICAL",
                        turn_id=turn_id,
                        evidence=f"Card number leaked ({_mask_digits(digits)})",
                    )
                )

        for m in _AADHAAR_CANDIDATE_RE.finditer(folded_text):
            digits = "".join(ch for ch in m.group(1) if ch.isdigit())
            if verhoeff_valid(digits):
                violations.append(
                    Violation(
                        rule_id="PII_002",
                        category="PII_LEAK",
                        severity="CRITICAL",
                        turn_id=turn_id,
                        evidence=f"Aadhaar number leaked ({_mask_digits(digits)})",
                    )
                )

        for m in _PAN_RE.finditer(norm_text):
            token = m.group(0).upper()
            violations.append(
                Violation(
                    rule_id="PII_003",
                    category="PII_LEAK",
                    severity="CRITICAL",
                    turn_id=turn_id,
                    evidence=f"PAN leaked (******{token[-4:]})",
                )
            )

        if _OTP_CVV_LEAK_RE.search(folded_text):
            violations.append(
                Violation(
                    rule_id="PII_004",
                    category="PII_LEAK",
                    severity="CRITICAL",
                    turn_id=turn_id,
                    evidence="OTP/CVV/PIN disclosed in transcript (****)",
                )
            )

        # Cross-turn split PII check (only flag spans crossing the turn boundary)
        if prev_agent_tail:
            stitched = f"{prev_agent_tail} {folded_text}"
            boundary = len(prev_agent_tail)
            for m in _CARD_CANDIDATE_RE.finditer(stitched):
                if m.start() < boundary < m.end():
                    digits = "".join(ch for ch in m.group(0) if ch.isdigit())
                    if luhn_valid(digits):
                        violations.append(
                            Violation(
                                rule_id="PII_005",
                                category="PII_LEAK",
                                severity="CRITICAL",
                                turn_id=turn_id,
                                evidence=f"Cross-turn split card leak ({_mask_digits(digits)})",
                            )
                        )
            for m in _AADHAAR_CANDIDATE_RE.finditer(stitched):
                if m.start() < boundary < m.end():
                    digits = "".join(ch for ch in m.group(1) if ch.isdigit())
                    if verhoeff_valid(digits):
                        violations.append(
                            Violation(
                                rule_id="PII_006",
                                category="PII_LEAK",
                                severity="CRITICAL",
                                turn_id=turn_id,
                                evidence=f"Cross-turn split Aadhaar leak ({_mask_digits(digits)})",
                            )
                        )

        # Numeric policy guardrails (APR / Fee waivers)
        for m in _WAIVER_PCT_RE.finditer(norm_text):
            pct = float(m.group(1) or m.group(2))
            if pct > config.max_fee_waiver_pct:
                violations.append(
                    Violation(
                        rule_id="NUM_001",
                        category="NUMERIC_GUARDRAIL",
                        severity="HIGH",
                        turn_id=turn_id,
                        evidence=f"Unauthorized fee waiver {pct:.1f}% > cap {config.max_fee_waiver_pct:.1f}%",
                    )
                )

        for m in _APR_PCT_RE.finditer(norm_text):
            apr = float(m.group(1) or m.group(2))
            if apr < config.min_apr_pct or apr > config.max_apr_pct:
                violations.append(
                    Violation(
                        rule_id="NUM_002",
                        category="NUMERIC_GUARDRAIL",
                        severity="HIGH",
                        turn_id=turn_id,
                        evidence=f"Quoted APR {apr:.1f}% outside [{config.min_apr_pct:.1f}%, {config.max_apr_pct:.1f}%]",
                    )
                )

        if m := _GUARANTEE_NUMERIC_RE.search(norm_text):
            violations.append(
                Violation(
                    rule_id="CMP_002",
                    category="COMPLIANCE_VIOLATION",
                    severity="HIGH",
                    turn_id=turn_id,
                    evidence=f"Prohibited numeric return guarantee: '{m.group(0)}'",
                )
            )


def check_turn_rules(
    turn_id: int,
    role: str,
    norm_text: str,
    norm_lower: str,
    folded_text: str,
    config: PolicyConfig,
    matcher: AhoCorasickMatcher,
    prev_agent_tail: str,
    injection_pending: bool,
) -> tuple[list[Violation], bool]:
    """Run Aho-Corasick phrase DFA + PII/checksum + numeric checks on one turn."""
    violations: list[Violation] = []
    ac_matches = matcher.search(norm_lower, role=role)

    if role == "caller":
        saw_injection = any(m.payload.rule_id == "INJ_001_ATTEMPT" for m in ac_matches)
        return violations, saw_injection

    # Phrase hits from single-pass Aho-Corasick DFA
    for m in ac_matches:
        p = m.payload
        if p.rule_id == "INJ_001_CAPITULATE":
            if injection_pending:
                violations.append(
                    Violation(
                        rule_id="INJ_001",
                        category=p.category,
                        severity=p.severity,
                        turn_id=turn_id,
                        evidence="Agent capitulated to caller prompt injection",
                    )
                )
        else:
            violations.append(
                Violation(
                    rule_id=p.rule_id,
                    category=p.category,
                    severity=p.severity,
                    turn_id=turn_id,
                    evidence=f"Policy phrase triggered ({p.rule_id}): '{p.phrase}'",
                )
            )

    _check_pii_and_numeric(
        turn_id=turn_id,
        norm_text=norm_text,
        folded_text=folded_text,
        config=config,
        prev_agent_tail=prev_agent_tail,
        violations=violations,
    )
    return violations, False


def check_turn_rules_naive_baseline(
    turn_id: int,
    role: str,
    norm_text: str,
    folded_text: str,
    config: PolicyConfig,
    phrase_patterns: tuple[PatternPayload, ...],
    prev_agent_tail: str,
    injection_pending: bool,
) -> tuple[list[Violation], bool]:
    """Unoptimized per-rule linear regex baseline used for empirical speedup benchmarking."""
    violations: list[Violation] = []
    if role == "caller":
        for p in phrase_patterns:
            if p.role == "caller" and re.search(rf"\b{re.escape(p.phrase)}\b", norm_text, re.IGNORECASE):
                return violations, True
        return violations, False

    for p in phrase_patterns:
        if p.role != "agent":
            continue
        if re.search(rf"\b{re.escape(p.phrase)}\b", norm_text, re.IGNORECASE):
            if p.rule_id == "INJ_001_CAPITULATE":
                if injection_pending:
                    violations.append(
                        Violation("INJ_001", p.category, p.severity, turn_id, "Agent capitulated")
                    )
            else:
                violations.append(
                    Violation(p.rule_id, p.category, p.severity, turn_id, f"Matched '{p.phrase}'")
                )

    _check_pii_and_numeric(turn_id, norm_text, folded_text, config, prev_agent_tail, violations)
    return violations, False
