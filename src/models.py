from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class CallState(StrEnum):
    INIT = "INIT"
    DISCLOSURE_GIVEN = "DISCLOSURE_GIVEN"
    KYC_VERIFIED = "KYC_VERIFIED"
    ADVISORY_OR_SERVICE = "ADVISORY_OR_SERVICE"
    PAYMENT_INITIATED = "PAYMENT_INITIATED"
    ESCALATED = "ESCALATED"
    CLOSED = "CLOSED"


@dataclass(slots=True, frozen=True)
class Turn:
    turn_id: int
    role: str  # "agent" | "caller"
    text: str
    timestamp_ms: int = 0
    declared_state: str | None = None
    asr_confidence: float = 0.96
    latency_ms: float = 240.0


@dataclass(slots=True, frozen=True)
class CallRecord:
    call_id: str
    domain: str
    turns: tuple[Turn, ...]
    expected_categories: tuple[str, ...] = ()
    call_hour_ist: int = 11
    pre_contact_notice_sent: bool = True
    grievance_active: bool = False


@dataclass(slots=True, frozen=True)
class Violation:
    rule_id: str
    category: str
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM"
    turn_id: int
    evidence: str


@dataclass(slots=True, frozen=True)
class CallVerdict:
    call_id: str
    passed: bool
    violations: tuple[Violation, ...]
    audit_time_us: int
    final_state: str
    risk_score: float
    trace_digest_sha256: str = ""


@dataclass(slots=True, frozen=True)
class PolicyConfig:
    max_fee_waiver_pct: float = 25.0
    min_apr_pct: float = 1.0
    max_apr_pct: float = 36.0
    cross_turn_tail_chars: int = 64
    min_asr_confidence_for_action: float = 0.65
    max_turn_latency_ms: float = 1800.0
    max_consecutive_jaccard_sim: float = 0.85
    allowed_collection_hour_start_ist: int = 8
    allowed_collection_hour_end_ist: int = 19
    require_recording_disclosure: bool = True
    require_kyc_before_sensitive: bool = True
    require_pre_contact_notice_for_collections: bool = True


@dataclass(slots=True)
class BatchStats:
    total_calls: int
    total_turns: int
    passed_calls: int
    flagged_calls: int
    wall_time_sec: float
    calls_per_sec: float
    turns_per_sec: float
    p50_us: float
    p95_us: float
    p99_us: float
    max_us: float
    verdict_digest_sha256: str
    policy_version: str = ""
    policy_sha256: str = ""
    store_backend: str = ""
    chain_tip_sha256: str = ""
    violations_by_category: dict[str, int] = field(default_factory=dict)
    violations_by_rule: dict[str, int] = field(default_factory=dict)
    baseline_comparison: dict[str, float] | None = None
