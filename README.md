# Yubi Challenge — Problem 4: AI Voice Agent Safety & Invariant Verification

Deterministic policy-as-code, RBI Digital Lending compliance, and real-time voice-call invariant verification engine built for 100,000+ daily calls. Designed around **NVIDIA NeMo Guardrails** (stateful dialogue rails), **Microsoft Presidio** (checksum-gated PII detection & masking), and **Redis Streams** (`XADD` + `SET NX EX` idempotency + SHA-256 hash-chained audit ledger).

## Real-Time Verification Pipeline

```
  Transcript / Audio STT Stream (or JSONL / Live POST /api/audit)
        │
        ▼
  [1] Adversarial Normalizer  ──► ASCII fast-path, NFKC, zero-width strip, homoglyph & spoken-digit folding
        │
        ▼
  [2] Protocol FSM & RBI      ──► INIT -> DISCLOSURE_GIVEN -> KYC_VERIFIED -> SERVICE/PAYMENT -> CLOSED
        │                         + RBI 08:00-19:00 IST window, pre-contact notice, grievance freeze
        ▼
  [3] Aho-Corasick + Rules    ──► Single-pass O(n+z) phrase DFA + Luhn cards, Verhoeff Aadhaar, PAN/OTP,
        │                         64-char cross-turn tail buffer, APR/waiver bounds, ASR/latency/loop checks
        ▼
  [4] Hash-Chained Ledger     ──► InMemoryHashChainStore (standalone) OR RedisStreamStore (RESP2 XADD)
        │
        ▼
  [5] Interactive Console     ──► output/dashboard.html + live --serve (/api/audit, SSE /api/stream, /api/stats)
```

## Debugging & Live Inspection Guide

- **Live Call Sandbox (`--serve`)**: Launch the threaded console (`python -m src.cli --calls 10000 --serve --port 8080`) and open `http://localhost:8080/dashboard.html` to test transcripts via `POST /api/audit` or watch real-time calls stream over `GET /api/stream` (Server-Sent Events).
- **Live Policy Constraint Adaptation (`--policy`)**: Pass a custom JSON policy (`--policy path/to/policy.json`) to adjust domain thresholds (`max_fee_waiver_pct`, `max_apr_pct`, `min_asr_confidence_for_action`) or phrase dictionaries without modifying code. Every verdict binds to `policy_sha256`.
- **Trace Forensics**: Every flagged row in `dashboard.html` expands turn-by-turn with `declared_state`, `asr_confidence`, `latency_ms`, masked evidence (`****1234`), and per-call `trace_digest_sha256`.
- **External Out-of-Sample Evaluation (`--input`)**: Stream unseen `.jsonl` transcripts directly without synthetic generation (`python -m src.cli --input calls.jsonl`).

## Repository Layout

```
.
├── README.md                    # Architecture pipeline, debugging guide, and run commands
├── SUBMISSION.md                # Technical write-up (<= 800 words)
├── Dockerfile                   # Pinned Python 3.12.7-slim image running pytest at build time
├── docker-compose.yml           # Redis 7.4.1-alpine stream sidecar + live console stack
├── Makefile                     # Local and Docker convenience targets
├── pyproject.toml             # Project metadata and pinned build/test dependencies
├── requirements.txt             # Pinned dependency manifest
├── policies/
│   └── rbi_voice_policy.json    # Policy-as-code thresholds, domain overrides, and phrase rules
├── src/
│   ├── models.py                # Immutable CallRecord, Turn, Violation, CallVerdict, PolicyConfig
│   ├── normalizer.py            # NFKC, zero-width stripping, homoglyph & spoken-digit folding
│   ├── automaton.py             # Word-boundary-safe O(n+z) Aho-Corasick DFA
│   ├── policy.py                # JSON policy loader, domain overrides & SHA-256 fingerprinting
│   ├── fsm.py                   # Protocol lifecycle state machine
│   ├── temporal.py              # RBI hours/pre-notice/grievance freeze, ASR, latency & loop invariants
│   ├── rules.py                 # Luhn/Verhoeff PII validators, cross-turn buffer & numeric guardrails
│   ├── engine.py                # Stateless per-call engine, worker pool & naive-regex benchmarker
│   ├── store.py                 # SHA-256 hash-chain ledger + pure-stdlib Redis RESP2 client
│   ├── generator.py             # Seeded synthetic/adversarial generator & streaming JSONL loader
│   ├── metrics.py               # Percentiles, 95% Wilson CIs & canonical SHA-256 determinism digest
│   ├── report.py                # Glassmorphic dashboard, SVG charts, /api/audit & SSE /api/stream
│   └── cli.py                   # CLI entrypoint
└── tests/
    ├── test_invariants.py       # FSM, PII redaction, obfuscation, RBI, temporal, overrides & determinism tests
    └── test_cli_and_io.py       # External JSONL, hash-chain dedup, RESP2 wire protocol & HTTP API tests
```

## One-Command Execution

### Standalone Docker (Automated Evaluation)

```bash
docker build -t yubi-voice-audit . && docker run --rm yubi-voice-audit
```

### Docker Compose (With Live Redis Streams + Real-Time Web Console)

```bash
docker compose up --build
```

Inspect Redis stream state while running:

```bash
docker compose exec redis redis-cli XLEN voice:audit:stream
docker compose exec redis redis-cli GET voice:audit:chain_tip
```

### Local Python 3.12

```bash
python -m unittest discover -s tests -v && python -m src.cli --calls 100000 --verify-determinism --benchmark-baseline
```
