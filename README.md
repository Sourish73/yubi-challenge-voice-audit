<div align="center">

<img src="assets/banner.svg" alt="AI Voice Agent Safety & Invariant Verification Pipeline" width="100%" />

# Yubi Engineering Challenge — Problem 4
### AI Voice Agent Safety, RBI Compliance & Invariant Verification

[![Python 3.12](https://img.shields.io/badge/Python-3.12.7-3776AB?style=for-the-badge&logo=python&logoColor=white)](pyproject.toml)
[![Tests 18/18](https://img.shields.io/badge/Invariant_Tests-18%2F18_Passing-16A34A?style=for-the-badge)](tests/test_invariants.py)
[![Throughput](https://img.shields.io/badge/Throughput-4%2C954_calls%2Fs-2563EB?style=for-the-badge)](src/engine.py)
[![Precision & Recall](https://img.shields.io/badge/Precision_%2F_Recall-1.0000-0EA5E9?style=for-the-badge)](src/metrics.py)
[![Docker Ready](https://img.shields.io/badge/Docker-Standalone_%2B_Redis-2496ED?style=for-the-badge&logo=docker&logoColor=white)](Dockerfile)

</div>

Deterministic policy-as-code, **RBI Digital Lending / DPDP** compliance, and real-time safety verification platform engineered for **100,000+ daily voice calls**. Incorporates architectural patterns from **NVIDIA NeMo Guardrails** (stateful dialogue rails), **Microsoft Presidio** (checksum-gated PII detection & masking), and **Redis Streams** (`XADD` + `SET NX EX` idempotency + SHA-256 hash-chained audit ledger).

---

## Live Architecture Flow

```mermaid
flowchart LR
    A["Voice Transcript / JSONL / Live POST /api/audit"] --> B["Adversarial Normalizer\n(ASCII Fast-Path, NFKC, Homoglyphs, Spoken Digits)"]
    B --> C["Protocol FSM & RBI Context\n(Disclosure -> KYC -> Service/Payment -> Closed)"]
    B --> D["Aho-Corasick DFA\n(O(n+z) Policy Phrases)"]
    C --> E["PII & Temporal Engine\n(Luhn, Verhoeff, Cross-Turn Tail, ASR, Latency, Loops)"]
    D --> E
    E --> F{"Audit Store Sink"}
    F -->|"Standalone"| G["InMemoryHashChainStore\n(SHA-256 Ledger)"]
    F -->|"REDIS_URL / Compose"| H["RedisStreamStore (RESP2)\n(XADD + HINCRBY + SET NX)"]
    G --> I["Glassmorphic Console + SSE /api/stream"]
    H --> I
```

---

## Quick Start (One-Command Execution)

### 1. Standalone Docker (Automated Evaluation)

```bash
docker build -t yubi-voice-audit . && docker run --rm yubi-voice-audit
```

### 2. Full Real-Time Stack (Redis Streams + Live Web Console)

```bash
docker compose up --build
```

Then open **`http://localhost:8080/dashboard.html`** to test live transcripts (`POST /api/audit`) and watch real-time Server-Sent Events (`GET /api/stream`).

### 3. Local Python 3.12

```bash
python -m unittest discover -s tests -v && python -m src.cli --calls 100000 --verify-determinism --benchmark-baseline
```

---

<details>
<summary><strong>Real-Time Features, Live Debugging & Policy Hot-Swapping</strong></summary>

- **Interactive Sandbox (`--serve`)**: Run `python -m src.cli --calls 10000 --serve --port 8080` to open the frosted-glass console with 1-click adversarial presets (*Skip KYC*, *RBI Grievance + Odd Hour*, *Split Card PII*, *Compliant Call*), **`POST /api/audit`**, **`GET /api/stats`**, and **`GET /api/stream`** (SSE).
- **Live Policy Adaptation (`--policy`)**: Pass `--policy path/to/custom_policy.json` to modify domain ceilings (`collections`, `loan_servicing`, `wealth_advisory`) or phrase rules without changing code. Every verdict binds to `policy_sha256`.
- **External Evaluation Data (`--input`)**: Stream unseen transcripts directly via `python -m src.cli --input calls.jsonl`.
- **Redis Stream Inspection** (when running `docker compose up`):
  ```bash
  docker compose exec redis redis-cli XLEN voice:audit:stream
  docker compose exec redis redis-cli GET voice:audit:chain_tip
  docker compose exec redis redis-cli HGETALL voice:audit:violations_by_category
  ```

</details>

<details>
<summary><strong>Enforced Safety, RBI & Temporal Invariants (18/18 Verified)</strong></summary>

| Rule IDs | Category | Invariant Enforced |
|---|---|---|
| `FSM_001`–`004` | `PROTOCOL_BREACH` | Recording disclosure & KYC required before balance/payment actions; post-`CLOSED` calls locked |
| `PII_001`–`006` | `PII_LEAK` | Luhn cards, Verhoeff 12-digit Aadhaar, PAN, OTP/CVV, spoken digits & 64-char cross-turn splits (masked in logs) |
| `RBI_001`–`003` | `REGULATORY_BREACH` | 08:00–19:00 IST collection window, pre-contact notice required, active borrower grievance freeze |
| `TMP_001`–`003` | `TEMPORAL_INVARIANT` | Low-ASR (`< 0.65`) confirmation interlock, turn latency SLA (`<= 1800 ms`), Jaccard repetition loop guard |
| `CMP_001`–`002`, `TOX_001` | `COMPLIANCE` / `TOXIC` | Prohibited return guarantees & coercive recovery language (homoglyph & zero-width resilient) |
| `NUM_001`–`002`, `INJ_001` | `NUMERIC` / `INJECTION` | Domain-specific fee waiver & APR bounds; caller prompt-injection capitulation detection |

</details>

<details>
<summary><strong>Repository Layout</strong></summary>

```text
.
├── README.md                    # Animated pipeline banner, Mermaid diagram, and runbook
├── SUBMISSION.md                # Technical write-up (<= 800 words)
├── assets/banner.svg            # Animated SVG pipeline banner (zero external dependencies)
├── Dockerfile                   # Pinned Python 3.12.7-slim container with build-time pytest verification
├── docker-compose.yml           # Redis 7.4.1-alpine stream sidecar + live web console stack
├── Makefile                     # Local and Docker convenience targets
├── pyproject.toml               # Project metadata and pinned build/test dependencies
├── requirements.txt             # Pinned dependency manifest (pytest==8.3.4)
├── policies/
│   └── rbi_voice_policy.json    # Policy-as-code thresholds, domain overrides, and phrase rules
├── src/
│   ├── models.py                # Immutable CallRecord, Turn, Violation, CallVerdict, PolicyConfig
│   ├── normalizer.py            # ASCII fast-path, NFKC, zero-width stripping, confusable & spoken-digit folding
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

</details>
