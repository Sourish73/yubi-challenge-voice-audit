from __future__ import annotations

import argparse
import os
from pathlib import Path
import time

from src.engine import VoiceAuditEngine
from src.generator import generate_calls, load_jsonl_calls
from src.metrics import evaluate_detection_quality, summarize_batch
from src.policy import load_policy
from src.report import serve_dashboard, write_outputs
from src.store import create_audit_store


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="voice-audit",
        description="Deterministic policy, RBI compliance & temporal invariant verifier for AI voice agents.",
    )
    p.add_argument("--calls", type=int, default=100_000, help="Number of synthetic calls to audit.")
    p.add_argument("--seed", type=int, default=42, help="RNG seed for synthetic workload.")
    p.add_argument("--adversarial-rate", type=float, default=0.08, help="Fraction of adversarial calls.")
    p.add_argument(
        "--workers",
        type=int,
        default=min(4, os.cpu_count() or 1),
        help="Worker processes for parallel auditing.",
    )
    p.add_argument("--policy", type=Path, default=None, help="Path to declarative JSON policy file.")
    p.add_argument("--input", type=Path, default=None, help="Optional JSONL transcript file to audit.")
    p.add_argument("--output-dir", type=Path, default=Path("output"), help="Directory for JSON/HTML reports.")
    p.add_argument(
        "--redis-url",
        type=str,
        default=os.environ.get("REDIS_URL"),
        help="Optional Redis URL (e.g. redis://localhost:6379/0) for real-time XADD stream sink.",
    )
    p.add_argument(
        "--verify-determinism",
        action="store_true",
        help="Cross-check single-process vs multi-process SHA-256 verdict parity on a 5,000-call slice.",
    )
    p.add_argument(
        "--benchmark-baseline",
        action="store_true",
        help="Compare Aho-Corasick + parallel engine against naive per-rule regex baseline.",
    )
    p.add_argument("--serve", action="store_true", help="Serve interactive console + live /api/audit & SSE stream.")
    p.add_argument("--port", type=int, default=8080, help="Port for --serve HTTP server.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    compiled_policy = load_policy(args.policy)
    engine = VoiceAuditEngine(policy=compiled_policy)
    store = create_audit_store(args.redis_url)

    try:
        if args.input is not None:
            calls = list(load_jsonl_calls(args.input))
            gen_time = 0.0
        else:
            t_gen0 = time.perf_counter()
            calls = generate_calls(
                count=args.calls,
                seed=args.seed,
                adversarial_rate=args.adversarial_rate,
            )
            gen_time = time.perf_counter() - t_gen0

        t0 = time.perf_counter()
        verdicts = engine.audit_batch(calls, workers=args.workers)
        wall_sec = time.perf_counter() - t0
        chain_tip = store.record_batch(calls, verdicts)

        calls_per_sec = len(calls) / max(wall_sec, 1e-6)
        baseline_cmp = None
        if args.benchmark_baseline and len(calls) > 0:
            sample_slice = calls[: min(2000, len(calls))]
            baseline_cmp = engine.benchmark_vs_baseline(sample_slice, batch_calls_per_sec=calls_per_sec)

        stats = summarize_batch(
            calls=calls,
            verdicts=verdicts,
            wall_time_sec=wall_sec,
            policy_version=compiled_policy.version,
            policy_sha256=compiled_policy.policy_sha256,
            store_backend=store.backend_name,
            chain_tip_sha256=chain_tip,
            baseline_comparison=baseline_cmp,
        )
        has_labels = any(c.expected_categories for c in calls)
        quality = evaluate_detection_quality(calls, verdicts) if has_labels else None

        if args.verify_determinism and len(calls) > 0:
            sample = calls[: min(5000, len(calls))]
            seq_verdicts = engine.audit_batch(sample, workers=1)
            par_verdicts = engine.audit_batch(sample, workers=max(2, args.workers))
            seq_digest = summarize_batch(sample, seq_verdicts, 1.0).verdict_digest_sha256
            par_digest = summarize_batch(sample, par_verdicts, 1.0).verdict_digest_sha256
            if seq_digest != par_digest:
                raise RuntimeError(f"Determinism mismatch: seq={seq_digest} vs par={par_digest}")

        summary_path, dashboard_path = write_outputs(
            output_dir=args.output_dir,
            stats=stats,
            quality=quality,
            calls=calls,
            verdicts=verdicts,
        )

        print("=== Voice Agent Safety & Invariant Audit ===")
        print(f"Policy loaded      : {compiled_policy.version} (sha256={compiled_policy.policy_sha256[:12]})")
        print(f"Audit store        : {store.backend_name} (chain_tip={chain_tip[:16]}...)")
        if gen_time > 0:
            print(f"Workload generated : {stats.total_calls:,} calls ({stats.total_turns:,} turns) in {gen_time:.2f}s")
        print(f"Audit workers      : {args.workers}")
        print(f"Audit wall time    : {stats.wall_time_sec:.3f}s ({stats.calls_per_sec:,.0f} calls/s, {stats.turns_per_sec:,.0f} turns/s)")
        print(f"Latency (us)       : p50={stats.p50_us:.0f} | p95={stats.p95_us:.0f} | p99={stats.p99_us:.0f} | max={stats.max_us:.0f}")
        print(f"Verdicts           : passed={stats.passed_calls:,} | flagged={stats.flagged_calls:,}")
        print(f"Determinism SHA256 : {stats.verdict_digest_sha256}")
        if baseline_cmp:
            print(
                f"Baseline speedup   : {baseline_cmp['throughput_speedup_x']:.2f}x batch "
                f"({baseline_cmp['single_core_speedup_x']:.2f}x 1-core; "
                f"{baseline_cmp['baseline_calls_per_sec']:,.0f} -> {baseline_cmp['optimized_calls_per_sec']:,.0f} calls/s)"
            )
        if quality:
            p_ci = quality["precision_ci95"]
            r_ci = quality["recall_ci95"]
            print(
                f"Detection quality  : precision={quality['precision']:.4f} {p_ci} | "
                f"recall={quality['recall']:.4f} {r_ci} | f1={quality['f1']:.4f} "
                f"(FP={quality['fp']}, FN={quality['fn']})"
            )
        print("Violations by category:")
        for cat, cnt in stats.violations_by_category.items():
            print(f"  - {cat:<24} {cnt:,}")
        print(f"Artifacts written  : {summary_path} , {dashboard_path}")

        if args.serve:
            serve_dashboard(args.output_dir, engine=engine, store=store, port=args.port)
    finally:
        store.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
