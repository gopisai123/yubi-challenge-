# Yubi Safety Intelligence — Challenge Submission

**Candidate Name:** `[Janga Gopi Sai]`  
**Roll Number:** `[23BCE1286]`  
**Institution:** `[Vellore Institute of Technology, Chennai]`  
**GitHub Repository:** `[https://github.com/gopisai123/Yubi-Safety-Intelligence]`  
**Final Commit SHA:** `[0202c15d499f1fbf87b465ced2eac8cca44d4de5]`  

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

Every `AuditRun` persists `policy_snapshot_json`, `policy_hash`, `transcript_hash`, `engine_version`, `verdict`, `risk_score`, and per-rule results. Risk scoring is order-independent: `EVALUATION_FAILED=100`, `SAFE=0`, `REVIEW_REQUIRED=25`, `VIOLATION=min(100, W_max + 0.4 * sum(W_rest))` (`CRITICAL=60, HIGH=35, MEDIUM=18, LOW=8`). The contextual layer is bounded deterministic heuristics, not an LLM or general semantic model; it can escalate a result to `REVIEW_REQUIRED` but never downgrades violations or failures. Sensitive API routes require a bearer token configured through `YUBI_API_TOKEN` (minimum 32 characters); requests have a configurable size limit.

## 5. Invariants, Concurrency and Edge Conditions
Eight persisted invariants are verified in `pytest` and live DB sweeps: Fail-Closed Completeness, No Silent Error Masking, Call Audit Completeness, Immutable Policy Snapshot Integrity, Evidence Grounding, Severity & Risk Consistency, Replay Determinism, and Audit Accounting Conservation.

Idempotency uses `UNIQUE(external_call_id)` and `UNIQUE(idempotency_key)`: duplicate payloads return `200 OK`; conflicting `payload_hash` submissions return `409 Conflict`. Malformed payloads persist as `EVALUATION_FAILED`. User prompt-injection attempts do not trigger violations unless the agent complies or leaks restricted content. Adversarial tests verify spaced PANs, masked-card exclusions, delayed compliance, and negated waivers.

The service is intentionally single-worker with SQLite; it is not configured for multi-process writes. Transcript and audit payload fields are plaintext at rest, and retention deletion is disabled unless `YUBI_RETENTION_DAYS` is set. Deployments handling real sensitive data need encrypted storage, access controls, and HTTPS termination.

## 6. Empirical Benchmarks and Performance Metrics
Benchmarks were run after the remediation changes on Windows 11, Intel64 (12 logical cores), 16 GB RAM, Python 3.14.0, 1 worker, `batch_size=1000`, `seed=42`, baseline 8-rule policy. `ENGINE_ONLY` processed 100,000 attempted calls; `END_TO_END` exercised SQLite WAL batch persistence for 10,000 attempted calls:

| Metric | ENGINE_ONLY (100,000 calls) | END_TO_END SQLite WAL (10,000 calls) |
| :--- | :--- | :--- |
| Attempted / Succeeded | 100,000 / 93,824 | 10,000 / 9,387 |
| Replayed / 409 Conflicts / Request Errors | 3,547 / 2,629 / 0 | 353 / 260 / 0 |
| Elapsed / DB Persist Time | 172.45 s / N/A | 43.06 s / 30.23 s |
| **Measured Throughput** | **579.89 calls/sec** | **232.25 calls/sec** |
| Latency p50 / p95 / p99 / Max | 1.01 / 4.99 / 8.50 / 45.73 ms | 4.03 / 5.66 / 7.32 / 19.52 ms |
| Peak Traced Memory | 24.51 MB | 16.98 MB |

The benchmark reported 4,006 `EVALUATION_FAILED` verdicts in the 100K run and 408 in the 10K run, corresponding to deliberately malformed synthetic inputs; these are distinct from request errors. These measurements do not establish production capacity. `ENGINE_ONLY` excludes persistence; `END_TO_END` exercises the SQLite batch persistence path, while neither includes FastAPI network/request overhead.

A separate real-HTTP smoke benchmark was run after remediation using 100 submitted calls, batch size 20, and seed 42 on the same machine. It completed 97 new calls, 2 idempotent replays, 1 conflict, and 0 failed requests in 3.84 seconds (26.03 submitted calls/sec; request p50 590.77 ms, p95 830.87 ms). This is a small correctness smoke test with tracing enabled, not a capacity benchmark and not a basis for extrapolation.

## 7. Trade-off Analysis and Scalability Limits
Single-worker SQLite WAL + `WriteCoordinator` avoids concurrent write contention within one process, while explicitly disallowing multi-process SQLite writes. The current `END_TO_END` run spent 30.23 of 43.06 seconds in persistence. At higher sustained volumes, load testing and a multi-writer database, bulk inserts, and a queue-backed worker architecture may be required.

## 8. AI Assistance Audit Log
- **Tools Used:** Antigravity agentic coding assistant (Gemini) for architecture, backend/frontend implementation, test authoring, and benchmark execution.
- **Flawed Assumptions & Fixes:**
  1. *Synthetic Duplicate Bug:* Initial `generator.py` drew duplicates from a separate `Random(100000)` seed that diverged from index `0`, turning all 4% duplicates into `409` conflicts (`replayed_count=0`, `conflict_count=6,171` in first 100k run). Diagnosed from empirical benchmark output and fixed via a bounded `replay_pool` (`3,547` replays, `2,629` conflicts).
  2. *Regex Backtracking & Injection Framing:* Replaced the nested-quantifier PAN pattern with a bounded form and paired user prompt-injection probes with agent compliance checks rather than penalizing user text alone. Performance claims for the final source are reported separately in Section 6.
