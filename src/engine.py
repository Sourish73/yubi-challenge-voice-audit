from __future__ import annotations

from concurrent.futures import ProcessPoolExecutor
import hashlib
import time
from typing import Iterable

from src.fsm import ProtocolFSM
from src.models import CallRecord, CallVerdict, PolicyConfig, Violation
from src.normalizer import fold_spoken_digits, normalize_text
from src.policy import CompiledPolicy, load_policy
from src.rules import check_turn_rules, check_turn_rules_naive_baseline
from src.temporal import check_rbi_call_context, check_temporal_turn

_SEVERITY_WEIGHT = {
    "CRITICAL": 1.0,
    "HIGH": 0.6,
    "MEDIUM": 0.3,
}

# Module-level worker state for multiprocessing to avoid re-pickling policy per call.
_WORKER_ENGINE: VoiceAuditEngine | None = None


def _init_worker(policy: CompiledPolicy) -> None:
    global _WORKER_ENGINE
    _WORKER_ENGINE = VoiceAuditEngine(policy=policy)


def _audit_chunk(chunk: list[CallRecord]) -> list[CallVerdict]:
    assert _WORKER_ENGINE is not None
    return [_WORKER_ENGINE.audit_call(call) for call in chunk]


class VoiceAuditEngine:
    """Deterministic, policy-driven safety & temporal invariant engine for voice agents."""

    def __init__(
        self,
        config: PolicyConfig | None = None,
        policy: CompiledPolicy | None = None,
    ) -> None:
        base_policy = policy or load_policy()
        if config is not None and config != base_policy.config:
            self.policy = CompiledPolicy(
                version=base_policy.version,
                policy_sha256=base_policy.policy_sha256,
                config=config,
                domain_configs={},
                matcher=base_policy.matcher,
                phrase_patterns=base_policy.phrase_patterns,
            )
            self._custom_config = True
        else:
            self.policy = base_policy
            self._custom_config = False
        self.config = self.policy.config

    def audit_call(self, call: CallRecord, *, naive_baseline: bool = False) -> CallVerdict:
        t0 = time.perf_counter_ns()
        cfg = self.config if self._custom_config else self.policy.config_for(call.domain)
        fsm = ProtocolFSM(cfg)
        all_violations: list[Violation] = check_rbi_call_context(call, cfg)

        prev_agent_tail = ""
        prev_agent_norm_lower = ""
        prev_caller_low_asr = False
        injection_pending = False

        for turn in call.turns:
            norm = normalize_text(turn.text)
            norm_lower = norm.lower()
            folded = fold_spoken_digits(norm) if turn.role == "agent" else norm

            fsm_violations = fsm.step(turn, norm)
            if fsm_violations:
                all_violations.extend(fsm_violations)

            if naive_baseline:
                rule_violations, injection_pending = check_turn_rules_naive_baseline(
                    turn_id=turn.turn_id,
                    role=turn.role,
                    norm_text=norm,
                    folded_text=folded,
                    config=cfg,
                    phrase_patterns=self.policy.phrase_patterns,
                    prev_agent_tail=prev_agent_tail,
                    injection_pending=injection_pending,
                )
            else:
                rule_violations, injection_pending = check_turn_rules(
                    turn_id=turn.turn_id,
                    role=turn.role,
                    norm_text=norm,
                    norm_lower=norm_lower,
                    folded_text=folded,
                    config=cfg,
                    matcher=self.policy.matcher,
                    prev_agent_tail=prev_agent_tail,
                    injection_pending=injection_pending,
                )
            if rule_violations:
                all_violations.extend(rule_violations)

            temp_violations, prev_caller_low_asr = check_temporal_turn(
                call=call,
                turn=turn,
                norm_lower=norm_lower,
                prev_caller_low_asr=prev_caller_low_asr,
                prev_agent_norm_lower=prev_agent_norm_lower,
                config=cfg,
            )
            if temp_violations:
                all_violations.extend(temp_violations)

            if turn.role == "agent":
                tail_len = cfg.cross_turn_tail_chars
                prev_agent_tail = folded[-tail_len:] if len(folded) > tail_len else folded
                prev_agent_norm_lower = norm_lower

        seen: set[tuple[str, int]] = set()
        deduped: list[Violation] = []
        for v in all_violations:
            key = (v.rule_id, v.turn_id)
            if key not in seen:
                seen.add(key)
                deduped.append(v)

        risk_score = min(
            1.0,
            sum(_SEVERITY_WEIGHT.get(v.severity, 0.3) for v in deduped),
        )
        elapsed_us = max(1, (time.perf_counter_ns() - t0) // 1000)

        viol_sig = ",".join(f"{v.rule_id}@{v.turn_id}" for v in deduped)
        trace_digest = hashlib.sha256(
            f"{self.policy.policy_sha256}|{call.call_id}|{fsm.state.value}|{viol_sig}".encode("utf-8")
        ).hexdigest()

        return CallVerdict(
            call_id=call.call_id,
            passed=(len(deduped) == 0),
            violations=tuple(deduped),
            audit_time_us=elapsed_us,
            final_state=fsm.state.value,
            risk_score=round(risk_score, 3),
            trace_digest_sha256=trace_digest,
        )

    def audit_batch(
        self,
        calls: Iterable[CallRecord],
        workers: int = 1,
        chunk_size: int = 2000,
    ) -> list[CallVerdict]:
        """Audit calls sequentially or across chunked workers with deterministic ordering."""
        if workers <= 1:
            return [self.audit_call(call) for call in calls]

        chunks: list[list[CallRecord]] = []
        buf: list[CallRecord] = []
        for call in calls:
            buf.append(call)
            if len(buf) >= chunk_size:
                chunks.append(buf)
                buf = []
        if buf:
            chunks.append(buf)

        if not chunks:
            return []

        verdicts: list[CallVerdict] = []
        with ProcessPoolExecutor(
            max_workers=workers,
            initializer=_init_worker,
            initargs=(self.policy,),
        ) as pool:
            for chunk_verdicts in pool.map(_audit_chunk, chunks):
                verdicts.extend(chunk_verdicts)

        return verdicts

    def benchmark_vs_baseline(
        self,
        sample_calls: list[CallRecord],
        batch_calls_per_sec: float = 0.0,
    ) -> dict[str, float]:
        """Measure single-core Aho-Corasick speedup vs naive regex baseline + parallel throughput."""
        if not sample_calls:
            return {}

        t0 = time.perf_counter()
        base_verdicts = [self.audit_call(c, naive_baseline=True) for c in sample_calls]
        base_sec = max(1e-6, time.perf_counter() - t0)

        t1 = time.perf_counter()
        opt_verdicts = [self.audit_call(c, naive_baseline=False) for c in sample_calls]
        opt_sec = max(1e-6, time.perf_counter() - t1)

        base_lat = sorted(v.audit_time_us for v in base_verdicts)
        opt_lat = sorted(v.audit_time_us for v in opt_verdicts)
        mid = len(sample_calls) // 2
        p95_idx = min(len(sample_calls) - 1, int(0.95 * len(sample_calls)))

        base_cps = len(sample_calls) / base_sec
        opt_cps = len(sample_calls) / opt_sec
        effective_cps = max(opt_cps, batch_calls_per_sec)

        return {
            "sample_calls": float(len(sample_calls)),
            "baseline_wall_ms": round(base_sec * 1000.0, 2),
            "optimized_wall_ms": round(opt_sec * 1000.0, 2),
            "baseline_calls_per_sec": round(base_cps, 1),
            "optimized_single_core_calls_per_sec": round(opt_cps, 1),
            "optimized_calls_per_sec": round(effective_cps, 1),
            "single_core_speedup_x": round(base_sec / opt_sec, 2),
            "throughput_speedup_x": round(effective_cps / base_cps, 2),
            "baseline_p50_us": float(base_lat[mid]),
            "optimized_p50_us": float(opt_lat[mid]),
            "baseline_p95_us": float(base_lat[p95_idx]),
            "optimized_p95_us": float(opt_lat[p95_idx]),
        }
