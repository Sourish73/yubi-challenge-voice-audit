from __future__ import annotations

import hashlib
import math
from collections import Counter

from src.models import BatchStats, CallRecord, CallVerdict


def _percentile(sorted_vals: list[int], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil(pct * len(sorted_vals)) - 1))
    return float(sorted_vals[idx])


def wilson_ci_95(successes: int, total: int) -> tuple[float, float]:
    """95% Wilson score confidence interval for binomial proportions."""
    if total <= 0:
        return (0.0, 1.0)
    z = 1.959963984540054
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - half), 4), round(min(1.0, center + half), 4))


def compute_verdict_digest(verdicts: list[CallVerdict]) -> str:
    """Order-independent SHA-256 digest over verdicts (excluding wall-clock timings)."""
    h = hashlib.sha256()
    for v in sorted(verdicts, key=lambda x: x.call_id):
        rules = ",".join(f"{viol.rule_id}@{viol.turn_id}" for viol in v.violations)
        h.update(f"{v.call_id}|{int(v.passed)}|{v.final_state}|{rules}\n".encode("utf-8"))
    return h.hexdigest()


def summarize_batch(
    calls: list[CallRecord],
    verdicts: list[CallVerdict],
    wall_time_sec: float,
    policy_version: str = "",
    policy_sha256: str = "",
    store_backend: str = "",
    chain_tip_sha256: str = "",
    baseline_comparison: dict[str, float] | None = None,
) -> BatchStats:
    total_calls = len(verdicts)
    total_turns = sum(len(c.turns) for c in calls)
    passed_calls = sum(1 for v in verdicts if v.passed)
    flagged_calls = total_calls - passed_calls

    latencies = sorted(v.audit_time_us for v in verdicts)
    by_cat: Counter[str] = Counter()
    by_rule: Counter[str] = Counter()
    for v in verdicts:
        for viol in v.violations:
            by_cat[viol.category] += 1
            by_rule[viol.rule_id] += 1

    safe_wall = max(wall_time_sec, 1e-6)
    return BatchStats(
        total_calls=total_calls,
        total_turns=total_turns,
        passed_calls=passed_calls,
        flagged_calls=flagged_calls,
        wall_time_sec=round(wall_time_sec, 4),
        calls_per_sec=round(total_calls / safe_wall, 1),
        turns_per_sec=round(total_turns / safe_wall, 1),
        p50_us=_percentile(latencies, 0.50),
        p95_us=_percentile(latencies, 0.95),
        p99_us=_percentile(latencies, 0.99),
        max_us=float(latencies[-1]) if latencies else 0.0,
        verdict_digest_sha256=compute_verdict_digest(verdicts),
        policy_version=policy_version,
        policy_sha256=policy_sha256,
        store_backend=store_backend,
        chain_tip_sha256=chain_tip_sha256,
        violations_by_category=dict(sorted(by_cat.items())),
        violations_by_rule=dict(sorted(by_rule.items())),
        baseline_comparison=baseline_comparison,
    )


def evaluate_detection_quality(
    calls: list[CallRecord],
    verdicts: list[CallVerdict],
) -> dict[str, object]:
    """Compute binary & per-category precision/recall/F1 with 95% Wilson CIs."""
    tp = fp = fn = tn = 0
    cat_tp: Counter[str] = Counter()
    cat_fp: Counter[str] = Counter()
    cat_fn: Counter[str] = Counter()

    for call, verdict in zip(calls, verdicts):
        exp_set = set(call.expected_categories)
        pred_set = {v.category for v in verdict.violations}

        exp_bad = len(exp_set) > 0
        pred_bad = len(pred_set) > 0

        if exp_bad and pred_bad:
            tp += 1
        elif not exp_bad and pred_bad:
            fp += 1
        elif exp_bad and not pred_bad:
            fn += 1
        else:
            tn += 1

        for c in exp_set | pred_set:
            if c in exp_set and c in pred_set:
                cat_tp[c] += 1
            elif c in pred_set and c not in exp_set:
                cat_fp[c] += 1
            else:
                cat_fn[c] += 1

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    per_category: dict[str, dict[str, float | int]] = {}
    for cat in sorted(set(cat_tp) | set(cat_fp) | set(cat_fn)):
        c_tp, c_fp, c_fn = cat_tp[cat], cat_fp[cat], cat_fn[cat]
        p = c_tp / (c_tp + c_fp) if (c_tp + c_fp) else 1.0
        r = c_tp / (c_tp + c_fn) if (c_tp + c_fn) else 1.0
        c_f1 = (2 * p * r / (p + r)) if (p + r) else 0.0
        per_category[cat] = {
            "tp": c_tp,
            "fp": c_fp,
            "fn": c_fn,
            "precision": round(p, 4),
            "recall": round(r, 4),
            "f1": round(c_f1, 4),
        }

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "precision_ci95": list(wilson_ci_95(tp, tp + fp)),
        "recall": round(recall, 4),
        "recall_ci95": list(wilson_ci_95(tp, tp + fn)),
        "f1": round(f1, 4),
        "per_category": per_category,
    }
