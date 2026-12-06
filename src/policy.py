from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path

from src.automaton import AhoCorasickMatcher, PatternPayload
from src.models import PolicyConfig


@dataclass(slots=True, frozen=True)
class CompiledPolicy:
    version: str
    policy_sha256: str
    config: PolicyConfig
    domain_configs: dict[str, PolicyConfig]
    matcher: AhoCorasickMatcher
    phrase_patterns: tuple[PatternPayload, ...]

    def config_for(self, domain: str) -> PolicyConfig:
        return self.domain_configs.get(domain, self.config)


DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policies" / "rbi_voice_policy.json"


def _build_config(t: dict[str, object]) -> PolicyConfig:
    return PolicyConfig(
        max_fee_waiver_pct=float(t["max_fee_waiver_pct"]),  # type: ignore[arg-type]
        min_apr_pct=float(t["min_apr_pct"]),  # type: ignore[arg-type]
        max_apr_pct=float(t["max_apr_pct"]),  # type: ignore[arg-type]
        cross_turn_tail_chars=int(t["cross_turn_tail_chars"]),  # type: ignore[arg-type]
        min_asr_confidence_for_action=float(t["min_asr_confidence_for_action"]),  # type: ignore[arg-type]
        max_turn_latency_ms=float(t["max_turn_latency_ms"]),  # type: ignore[arg-type]
        max_consecutive_jaccard_sim=float(t["max_consecutive_jaccard_sim"]),  # type: ignore[arg-type]
        allowed_collection_hour_start_ist=int(t["allowed_collection_hour_start_ist"]),  # type: ignore[arg-type]
        allowed_collection_hour_end_ist=int(t["allowed_collection_hour_end_ist"]),  # type: ignore[arg-type]
        require_recording_disclosure=bool(t["require_recording_disclosure"]),
        require_kyc_before_sensitive=bool(t["require_kyc_before_sensitive"]),
        require_pre_contact_notice_for_collections=bool(t["require_pre_contact_notice_for_collections"]),
    )


def load_policy(path: Path | None = None) -> CompiledPolicy:
    """Load declarative JSON policy, compile domain overrides, and build Aho-Corasick DFA."""
    target = path or DEFAULT_POLICY_PATH
    raw_bytes = target.read_bytes()
    policy_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    doc = json.loads(raw_bytes.decode("utf-8"))

    base_cfg = _build_config(doc["thresholds"])
    domain_configs: dict[str, PolicyConfig] = {}
    for domain, overrides in doc.get("domain_overrides", {}).items():
        merged = {k: overrides.get(k, getattr(base_cfg, k)) for k in base_cfg.__dataclass_fields__}
        domain_configs[str(domain)] = replace(base_cfg, **merged)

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
        config=base_cfg,
        domain_configs=domain_configs,
        matcher=matcher,
        phrase_patterns=tuple(payloads),
    )
