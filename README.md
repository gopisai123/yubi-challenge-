# Yubi Safety Intelligence

Deterministic safety auditing, formal invariant verification, and 100,000-call scalability framework for autonomous AI voice agents.

## Problem Statement

Autonomous voice agents operating at 100,000 daily calls pose high regulatory, privacy, and financial integrity risks: unmasked PII/OTP leaks, missing recording disclosures, unauthorized APR or fee-waiver promises, ignored user opt-outs, and prompt-injection compliance. Safety verification must be deterministic, reproducible, and fail-closed—never silently classifying incomplete or failed audits as `SAFE`.

## Features

- **Zero-LLM Deterministic Safety Engine:** Parameterized evaluators (`regex_pii`, `sequence`, `numeric`, `adversarial`) driven by configurable policy JSON rather than hardcoded assumptions.
- **Explicit Fail-Closed Verdicts:** `SAFE`, `VIOLATION`, `REVIEW_REQUIRED`, and `EVALUATION_FAILED` with transparent deterministic risk scoring (`0–100`).
- **Immutable Policy Versioning & Replay:** Every `AuditRun` stores its canonical `policy_snapshot_json`, `policy_hash`, `transcript_hash`, `engine_version`, and per-rule execution trace for deterministic replay (excluding timing fields).
- **Formal Invariant Verification:** Automated and live DB checks cover fail-closed completeness, audit accounting, evidence grounding, severity/risk consistency, snapshot hash integrity, and full replay determinism.
- **Idempotency & Conflict Safety:** Duplicate `(external_call_id, payload_hash)` submissions replay cleanly (`200 OK`); mismatched payload hashes return `409 Conflict`.
- **Bounded Evaluation:** Regex operations have per-operation time limits and bounded pattern counts/lengths. Request bodies, turns, and transcript lengths are also limited.
- **API Access Control:** Sensitive API operations require a configured bearer token; health checks remain public.
- **Synthetic Benchmark Suite:** Seeded, varied conversation generator with `ENGINE_ONLY`, SQLite `END_TO_END`, and real local HTTP API measurement modes.
- **Enterprise Engineering Dashboard:** 7-page React/TypeScript/Tailwind/Recharts console served directly by FastAPI.

## Architecture

```text
React + TypeScript SPA (Vite / Tailwind / Recharts)
        │  REST /api/v1/*
FastAPI Single-Worker Server (Uvicorn --workers 1)
 ├── Ingestion & SHA-256 Normalizer
 ├── Deterministic SafetyAuditEngine (CompiledPolicySet cache)
 ├── Formal InvariantVerifier
 ├── Synthetic Benchmark Harness (ENGINE_ONLY / END_TO_END)
 └── SQLite WAL + In-Process WriteCoordinator (RLock)
```

## Technology Stack

- **Frontend:** React 18.3.1, Vite 5.4.11, TypeScript 5.6.3, Tailwind CSS 3.4.15, Recharts 2.13.3, Lucide Icons
- **Backend:** Python 3.12+/3.14, FastAPI 0.121.0, SQLAlchemy 2.0.44, Pydantic 2.12.3, SQLite (WAL mode)
- **Testing & Packaging:** Pytest 8.3.5, Vitest 2.1.5, Testing Library, Multi-stage Docker

## Repository Structure

```text
Yubi-Safety-Intelligence/
├── Dockerfile
├── docker-compose.yml
├── README.md
├── SUBMISSION.md
├── data/
│   ├── sample_calls.json
│   └── sample_policies.json
├── src/
│   ├── backend/
│   │   ├── pyproject.toml
│   │   ├── requirements.txt
│   │   └── yubi_safety/
│   └── frontend/
│       ├── package.json
│       ├── package-lock.json
│       └── src/
└── tests/
    ├── adversarial/
    ├── edge_cases/
    ├── integration/
    ├── invariants/
    └── unit/
```

## Prerequisites

- **Docker path:** Docker Engine / Docker Desktop
- **Local dev path:** Python 3.12+, Node.js 20+, npm 10+

## Docker Execution

Yubi does not provide a bearer token. The backend requires a private token of at least 32 characters. Run the following single PowerShell command to generate a random 64-character token, copy it to your clipboard, build the image, and start the application:

```powershell
$env:YUBI_API_TOKEN = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N"); Set-Clipboard -Value $env:YUBI_API_TOKEN; docker compose up --build
```

Open `http://127.0.0.1:8000` and paste the clipboard value into the UI's **API bearer token** prompt. The application serves the React UI and FastAPI backend together, and seeds sample evaluation data on startup. Keep the token private. Press Ctrl+C in PowerShell to stop the application. Data persists in `/app/storage`.

Open `http://127.0.0.1:8000` for the dashboard and `http://127.0.0.1:8000/docs` for Swagger API documentation. The UI prompts for the bearer token; sensitive API requests require it. Keep the token secret and use HTTPS when exposing the service beyond a trusted local environment.

## Local Development Commands

### Backend + Integrated Production UI

```powershell
# 1. Build frontend bundle (served automatically by FastAPI from src/frontend/dist)
cd src/frontend
npm ci
npm run build
cd ../..

# 2. Start single-worker FastAPI server
$env:PYTHONPATH = "src/backend"
$env:YUBI_API_TOKEN = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
Set-Clipboard -Value $env:YUBI_API_TOKEN
python -m uvicorn yubi_safety.main:app --host 127.0.0.1 --port 8000 --workers 1
```

Open the app and paste the clipboard value into the **API bearer token** prompt. Keep the token private; it is only stored for the current browser session.

### Frontend Hot-Reload Dev Server (Optional)

```powershell
cd src/frontend
npm run dev
```

Vite proxies `/api/*` requests to `http://127.0.0.1:8000`.

## API Documentation

Interactive OpenAPI / Swagger UI is available at `/docs` and ReDoc at `/redoc` when the backend is running.

## Testing Instructions

```powershell
# Backend unit, edge-case, fail-closed, concurrency, invariant, adversarial, and API tests
$env:PYTHONPATH = "src/backend"
python -m pytest tests -v

# Frontend TypeScript check, Vite build, and Vitest suite
cd src/frontend
npm run build
npm test
```

## Benchmark Instructions

Run reproducible synthetic benchmarks via the **Performance Benchmarks** UI tab (`/benchmarks`) or via CLI:

```powershell
$env:PYTHONPATH = "src/backend"

# 100,000-call Engine-Only benchmark (normalization + deterministic rule evaluation)
python -m yubi_safety.benchmark.cli --mode ENGINE_ONLY --calls 100000 --batch-size 1000 --seed 42

# End-to-End SQLite WAL benchmark (ingestion + evaluation + batch persistence)
python -m yubi_safety.benchmark.cli --mode END_TO_END --calls 10000 --batch-size 1000 --seed 42

# HTTP_API benchmark (real local TCP requests through FastAPI auth, validation, evaluation, and SQLite)
python -m yubi_safety.benchmark.api_runner --calls 1000 --batch-size 100 --seed 42
```

`ENGINE_ONLY` measures normalization and rule evaluation; `END_TO_END` measures the repository's batch persistence path; `HTTP_API` measures ingestion through the actual local HTTP endpoint. These modes exercise different paths and their throughput figures are not directly interchangeable. Short local runs are smoke checks, not proof of sustained production capacity.

## Sample Data

On startup, if the database is empty, `seed_initial_data` loads:
- [data/sample_policies.json](data/sample_policies.json): 8 configurable baseline rules covering card PANs, OTP/ID leaks, recording disclosure sequence, opt-out respect, APR/waiver numeric bounds, adversarial prompt-injection compliance, and coercive language.
- [data/sample_calls.json](data/sample_calls.json): 11 evaluation transcripts spanning clean calls, masked PII, policy violations, refused vs. complied prompt injections, and malformed fail-closed input.

## Known Limitations

1. **Rule-Based Detection:** Evaluation is deterministic and policy/pattern driven; it does not use an LLM or general semantic model. Context heuristics can account for limited refusal, quotation, and sequence context but cannot reliably understand arbitrary paraphrases or unseen behavior.
2. **Single-Worker SQLite Write Model:** SQLite WAL + `WriteCoordinator` serializes writes within one Uvicorn worker (`--workers 1`). Multi-process SQLite write safety is intentionally not claimed.
3. **Timeout Scope:** Regex operations use bounded timeouts. `rule_timeout_ms` measures total evaluator elapsed time and reports overruns after evaluation; it does not preempt arbitrary Python evaluator work.
4. **Data Protection:** SQLite transcript and audit payload fields are plaintext at rest. Retention deletion is disabled unless `YUBI_RETENTION_DAYS` is configured. Use encrypted storage, appropriate access controls, and a TLS-terminating reverse proxy for sensitive deployments.
5. **Persistence Scaling:** End-to-end persistence throughput is bounded by the single-writer SQLAlchemy/SQLite path; higher sustained volume requires production load testing and likely a multi-writer database and ingestion architecture.
