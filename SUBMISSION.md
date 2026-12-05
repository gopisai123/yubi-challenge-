# Yubi Safety Intelligence — Challenge Submission

**Candidate Name:** `[Janga Gopi Sai]`  
**Roll Number:** `[23BCE1286]`  
**GitHub Repository:** `[https://github.com/gopisai123/Yubi-Safety-Intelligence]`  
**Final Commit SHA:** `[FINAL_COMMIT_SHA]`  

## 1. Problem Definition
Autonomous voice agents handling 100,000 daily calls introduce regulatory, privacy, and financial risks: unmasked PII/OTP leaks, skipped disclosures, unauthorized APR or fee-waiver promises, opt-out violations, and prompt-injection compliance. Auditing at scale demands deterministic verification that never silently marks incomplete or broken evaluations as `SAFE`.

## 2. Solution Approach with Use Case
Yubi Safety Intelligence audits regulated fintech voice-agent conversations offline against declarative rules. Incoming calls are normalized, SHA-256 hashed, and evaluated across PII, sequence, numeric-claim, and adversarial-compliance rules. Every breach links to exact turn indices and character offsets for investigator triage (`OPEN`, `CONFIRMED`, `FALSE_POSITIVE`, `RESOLVED`), keeping automated verdicts immutable.

## 3. User Interface Design
A 7-view React, TypeScript, Tailwind CSS, and Recharts console served directly by FastAPI:
1. **Overview:** KPI cards (including explicit `EVALUATION_FAILED` counts), severity/risk charts, recent audits, invariant and benchmark summaries.
2. **Call Monitoring:** Paginated, filterable calls with speaker-differentiated transcripts, inline evidence highlights, hashes, and one-click replay verification.
3. **Safety Audit Engine:** Policy-versioned re-audits and non-persisted dry-run sandbox.
4. **Policy Management:** Immutable versioned rule creation and toggling.
5. **Violation Investigation:** Disposition workflow separated from automated verdicts.
6. **Invariant Verification:** Live database sweeps and sweep history.
7. **Performance Benchmarks:** Real-time progress, latency percentiles, environment telemetry, and run comparisons.

## 4. System Architecture and Technical Approach
A single-worker FastAPI service (`--workers 1`) uses SQLAlchemy and SQLite in WAL mode (`synchronous=NORMAL`, `busy_timeout=5000`, `foreign_keys=ON`) with an in-process `WriteCoordinator` (`threading.RLock`). Domain policies live in JSON (`sample_policies.json`), never hardcoded in engine code, and compile into immutable `CompiledPolicySet` snapshots (`regex_pii`, `sequence`, `numeric`, `adversarial`).

Every `AuditRun` persists `policy_snapshot_json`, `policy_hash`, `transcript_hash`, `engine_version`, `verdict`, `risk_score`, and per-rule results. Risk scoring is order-independent: `EVALUATION_FAILED=100`, `SAFE=0`, `REVIEW_REQUIRED=25`, `VIOLATION=min(100, W_max + 0.4 * sum(W_rest))` (`CRITICAL=60, HIGH=35, MEDIUM=18, LOW=8`). An optional contextual layer can escalate `SAFE` to `REVIEW_REQUIRED` but never downgrades violations or failures.

## 5. Invariants, Concurrency and Edge Conditions
Six formal invariants are verified in `pytest` and live DB sweeps: Fail-Closed Completeness, No Silent Error Masking, Evidence Grounding, Severity & Risk Consistency, Immutable Snapshot Replay Determinism, and Audit Accounting Conservation.

Idempotency uses `UNIQUE(external_call_id)` and `UNIQUE(idempotency_key)`: duplicate payloads return `200 OK`; conflicting `payload_hash` submissions return `409 Conflict`. Malformed payloads persist as `EVALUATION_FAILED`. User prompt-injection attempts do not trigger violations unless the agent complies or leaks restricted content. Adversarial tests verify spaced PANs, masked-card exclusions, delayed compliance, and negated waivers.

## 6. Empirical Benchmarks and Performance Metrics
Measured on Windows 11, Intel64 (12 logical cores), 16 GB RAM, Python 3.14.0, 1 worker, `batch_size=1000`, `seed=42`, baseline 8-rule policy, bounded batches with duplicates/conflicts/malformed injections:

| Metric | ENGINE_ONLY (100,000 calls) | END_TO_END SQLite WAL (10,000 calls) |
| :--- | :--- | :--- |
| Attempted / Succeeded | 100,000 / 93,824 | 10,000 / 9,387 |
| Replayed / 409 Conflicts / Errors | 3,547 / 2,629 / 0 | 353 / 260 / 0 |
| Elapsed / DB Persist Time | 94.25 s / N/A | 35.11 s / 28.76 s |
| **Measured Throughput** | **1,060.98 calls/sec** | **284.83 calls/sec** |
| Latency p50 / p95 / p99 / Max | 0.53 / 2.60 / 4.75 / 87.27 ms | 3.36 / 4.23 / 5.07 / 7.09 ms |
| Peak Traced Memory | 24.48 MB | 13.76 MB |

Theoretical steady-state extrapolations (`rate * 86,400`) far exceed the 100k/day (1.16 calls/sec average) target, while measured `END_TO_END` rate already processes 100k calls in ~5.8 minutes.

## 7. Trade-off Analysis and Scalability Limits
Single-worker SQLite WAL + `WriteCoordinator` eliminates external DB dependencies and `database is locked` errors, while explicitly disallowing multi-process SQLite writes. `END_TO_END` profiling shows 81.9% of runtime (`28.76s / 35.11s`) occurs in SQLAlchemy ORM row flushes and index updates. At 10x scale (1M+ daily calls), remediation requires PostgreSQL (row-level concurrency, partitioned `audit_runs`), bulk `INSERT` batching, and horizontal worker processes behind an ingestion queue.

## 8. AI Assistance Audit Log
- **Tools Used:** Antigravity agentic coding assistant (Gemini) for architecture, backend/frontend implementation, test authoring, and benchmark execution.
- **Flawed Assumptions & Fixes:**
  1. *Synthetic Duplicate Bug:* Initial `generator.py` drew duplicates from a separate `Random(100000)` seed that diverged from index `0`, turning all 4% duplicates into `409` conflicts (`replayed_count=0`, `conflict_count=6,171` in first 100k run). Diagnosed from empirical benchmark output and fixed via a bounded `replay_pool` (`3,547` replays, `2,629` conflicts).
  2. *Regex Backtracking & Injection Framing:* Replaced nested-quantifier PAN pattern `(?:\d[ -]*?){13,19}` with linear `\d(?:[ -]?\d){12,18}` (cutting 100k runtime from `116.77s` to `94.25s`), and paired user prompt-injection probes with agent compliance checks rather than penalizing user text alone.
