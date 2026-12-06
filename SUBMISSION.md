# Technical Engineering Submission — Yubi Campus Challenge

> **Problem 4: AI Voice Agent Safety & Invariant Verification**

| Submission Field | Candidate & Verification Details |
| :--- | :--- |
| **Submission Header** | `Problem 4 – AI Voice Agent Safety & Invariant Verification` |
| **Candidate Name** | **Sourish Sinha** |
| **Institution & Roll Identifier** | **Vellore Institute of Technology** \| `23BCE10127` |
| **GitHub Repository Link** | https://github.com/Sourish73/yubi-challenge-voice-audit |
| **Target Commit Hash** | `2932b24471e91212bdbf7ecc5ac60d54cca0f44d` *(Code & README SHA; `HEAD` after final docs commit submitted to coordinator)* |

---

## 1. Problem Definition
Autonomous voice agents handling collections, loan servicing, and wealth advisory at 100,000 daily calls (~420k turns) carry severe regulatory risk under RBI Digital Lending Directions and India's DPDP Act. A single unverified balance disclosure, odd-hour recovery call, breached grievance freeze, or PII leak creates compliance liability. Auditing 100% of calls requires deterministic protocol invariants, microsecond latency, and tamper-evident audit trails rather than stochastic LLM sampling.

## 2. Solution Approach with Use Case
**User Flow:**
1. Compliance teams configure thresholds, domain overrides, and phrase dictionaries in `policies/rbi_voice_policy.json` (SHA-256 pinned).
2. Operators run `docker run --rm yubi-voice-audit` for standalone batch verification, `docker compose up` with Redis Streams, or `--input calls.jsonl` for external transcripts.
3. Calls flow through adversarial text normalization, protocol FSM checks, an Aho-Corasick DFA, checksum-gated PII scanning, and RBI/temporal validators.
4. Verdicts chain into a SHA-256 ledger (`InMemoryHashChainStore` or `RedisStreamStore`) and render in a real-time web console.

**Decision Trade-Off & Rationale:**  
Inspired by NVIDIA NeMo Guardrails (stateful dialogue rails) and Microsoft Presidio (checksum-gated redaction), we chose deterministic finite automata plus a pure-stdlib RESP2 Redis client over external LLM judges or heavy SDKs. This eliminates build drift, ensures bit-exact reproducibility, and keeps per-call latency sub-millisecond.

## 3. User Interface Design
The auditor generates a frosted-glass web console (`output/dashboard.html`) with SVG latency percentile bars, category distribution, baseline speedup comparisons, 95% Wilson confidence intervals, domain/category filters, and expandable turn traces. With `--serve`, a threaded HTTP server powers `POST /api/audit` for live call testing and `GET /api/stream` (SSE) for real-time stream monitoring.

## 4. System Architecture & Technical Approach
- **Policy & Aho-Corasick DFA (`src/policy.py`, `src/automaton.py`)**: Compiles policy phrases and domain overrides (`collections`, `loan_servicing`, `wealth_advisory`) into an $O(n + z)$ word-boundary-safe trie.
- **Normalizer & FSM (`src/normalizer.py`, `src/fsm.py`)**: Combines an ASCII fast-path, NFKC/zero-width stripping, confusable folding, spoken-digit conversion, and `INIT -> DISCLOSURE_GIVEN -> KYC_VERIFIED -> SERVICE/PAYMENT -> CLOSED` enforcement.
- **PII & Temporal Checks (`src/rules.py`, `src/temporal.py`)**: Applies Luhn cards, Verhoeff 12-digit Aadhaar, PAN/OTP rules, a 64-char cross-turn tail buffer, RBI calling hours (`08:00–19:00 IST`), pre-contact notice, grievance freeze, ASR low-confidence confirmation, latency SLAs, and Jaccard loop checks.
- **Audit Store (`src/store.py`)**: Implements SHA-256 hash-chaining and a pure-stdlib Redis RESP2 client (`SET NX EX` dedup, pipelined `XADD`, `HINCRBY`) with automatic single-container fallback.

## 5. Invariants, Concurrency & Edge Conditions
- **Protocol & Regulatory Safety**: Sensitive disclosures before KYC, post-close activity, odd-hour collections, or active-grievance pressure always fail (`FSM_001`–`003`, `RBI_001`–`003`).
- **Zero-Leak Evidence & Determinism**: PII is masked (`****1234`) before logging; chunked `ProcessPoolExecutor` workers (`chunk_size=2000`) match single-process verdicts bit-for-bit on the canonical SHA-256 digest.

## 6. Empirical Benchmarks & Performance Metrics
Evaluated on Windows (Python 3.12.7, 4 workers, `seed=42`, 100,000 synthetic + 8% adversarial calls totaling 421,643 turns):
- **Wall Time & Throughput**: `20.188s` (`4,954 calls/s`, `20,886 turns/s`; **4.75x** batch and **2.76x** single-core speedup over the `1,043 calls/s` naive regex baseline).
- **Per-Call Latency**: `p50 = 588 us`, `p95 = 1,062 us`, `p99 = 1,301 us`.
- **Detection Quality**: `Precision = 1.0000` (95% Wilson CI `[0.9995, 1.0]`), `Recall = 1.0000` (`[0.9995, 1.0]`), `F1 = 1.0000` (`FP = 0`, `FN = 0` across 92,088 compliant and 7,912 adversarial calls).
- **Determinism Digest**: `9ced09b9a64ecfc9ebc66011c08e8155e1c1810f3c596f01d291976ab70a4141`.

## 7. Trade-Off Analysis & Scalability Limits
- **Trade-Offs**: Pure-stdlib RESP2 and runtime zero-deps maximize container portability at the cost of GIL-bound single-core speed (mitigated via chunked worker pools). Checksum-gated PII eliminates reference-ID false positives while assuming valid Luhn/Verhoeff digits.
- **10x Bottleneck (1M calls/day)**: Process-pool pickling and pure-Python character scans saturate at 10x scale. Remediation: shard Kafka/Arrow partitions by `call_id` hash across stateless workers and compile the Aho-Corasick DFA in Rust (`aho-corasick` + PyO3).

## 8. AI Assistance Audit Log (Mandatory)
- **Tools Used**: Gemini coding assistant for module scaffolding, test expansion, and refactoring.
- **Diagnosed Flaws & Fixes**: (1) `ProtocolFSM.step` initially mutated `self.state` via semantic rules *before* checking `turn.declared_state`, causing 82,847 false backward-transition alerts (`precision=0.0872`) on compliant turns that confirmed KYC and stated an EMI; fixed by validating `declared_state` against turn-entry state first. (2) `_APR_PCT_RE` missed value-first phrasing (`"0.2% APR"`), caught by unit tests and fixed via bidirectional pattern alternation.
