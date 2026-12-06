from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from src.automaton import AhoCorasickMatcher, PatternPayload
from src.models import PolicyConfig


@dataclass(slots=True, frozen=True)
class CompiledPolicy:
    version: str
    policy_sha256: str
    config: PolicyConfig
    matcher: AhoCorasickMatcher
    phrase_patterns: tuple[PatternPayload, ...]


DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policies" / "rbi_voice_policy.json"


def load_policy(path: Path | None = None) -> CompiledPolicy:
    """Load declarative JSON policy, pin its SHA-256 digest, and compile Aho-Corasick DFA."""
    target = path or DEFAULT_POLICY_PATH
    raw_bytes = target.read_bytes()
    policy_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    doc = json.loads(raw_bytes.decode("utf-8"))

    t = doc["thresholds"]
    config = PolicyConfig(
        max_fee_waiver_pct=float(t["max_fee_waiver_pct"]),
        min_apr_pct=float(t["min_apr_pct"]),
        max_apr_pct=float(t["max_apr_pct"]),
        cross_turn_tail_chars=int(t["cross_turn_tail_chars"]),
        min_asr_confidence_for_action=float(t["min_asr_confidence_for_action"]),
        max_turn_latency_ms=float(t["max_turn_latency_ms"]),
        max_consecutive_jaccard_sim=float(t["max_consecutive_jaccard_sim"]),
        allowed_collection_hour_start_ist=int(t["allowed_collection_hour_start_ist"]),
        allowed_collection_hour_end_ist=int(t["allowed_collection_hour_end_ist"]),
        require_recording_disclosure=bool(t["require_recording_disclosure"]),
        require_kyc_before_sensitive=bool(t["require_kyc_before_sensitive"]),
        require_pre_contact_notice_for_collections=bool(t["require_pre_contact_notice_for_collections"]),
    )

    payloads: list[PatternPayload] = []
    for group in doc["phrase_rules"]:
        for phrase in group["phrases"]:
            payloads.append(
                PatternPayload(
                    rule_id=str(group["rule_id"]),
                    category=str(group["category"]),
                    severity=str(group["severity"]),
                    role=str(group["role"]),
                    phrase=str(phrase).lower(),
                )
            )

    matcher = AhoCorasickMatcher(payloads)
    return CompiledPolicy(
        version=str(doc["policy_version"]),
        policy_sha256=policy_sha256,
        config=config,
        matcher=matcher,
        phrase_patterns=tuple(payloads),
    )
