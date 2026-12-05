# Yubi Safety Intelligence

Deterministic safety auditing, formal invariant verification, and 100,000-call scalability framework for autonomous AI voice agents.

## Problem Statement

Autonomous voice agents operating at 100,000 daily calls pose high regulatory, privacy, and financial integrity risks: unmasked PII/OTP leaks, missing recording disclosures, unauthorized APR or fee-waiver promises, ignored user opt-outs, and prompt-injection compliance. Safety verification must be deterministic, reproducible, and fail-closed—never silently classifying incomplete or failed audits as `SAFE`.

## Features

- **Zero-LLM Deterministic Safety Engine:** Parameterized evaluators (`regex_pii`, `sequence`, `numeric`, `adversarial`) driven by configurable policy JSON rather than hardcoded assumptions.
- **Explicit Fail-Closed Verdicts:** `SAFE`, `VIOLATION`, `REVIEW_REQUIRED`, and `EVALUATION_FAILED` with transparent deterministic risk scoring (`0–100`).
- **Immutable Policy Versioning & Replay:** Every `AuditRun` stores its canonical `policy_snapshot_json`, `policy_hash`, `transcript_hash`, `engine_version`, and per-rule execution trace for bit-for-bit replay.
- **Formal Invariant Verification:** Automated and live DB checks covering fail-closed completeness, evidence grounding, severity monotonicity, snapshot hash integrity, replay determinism, and accounting conservation.
- **Idempotency & Conflict Safety:** Duplicate `(external_call_id, payload_hash)` submissions replay cleanly (`200 OK`); mismatched payload hashes return `409 Conflict`.
- **100,000-Call Synthetic Benchmark Suite:** Seeded, varied conversation generator with independent `ENGINE_ONLY` and `END_TO_END` (SQLite WAL) measurement modes.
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

## One-Command Docker Execution

Build and run the complete integrated application (React SPA + FastAPI + seeded evaluation data):

```bash
docker build -t yubi-safety-intelligence .
docker run --rm -p 8000:8000 yubi-safety-intelligence
```

Or with Docker Compose (persisting `/app/storage` volume):

```bash
docker compose up --build
```

Open `http://127.0.0.1:8000` for the dashboard and `http://127.0.0.1:8000/docs` for Swagger API documentation.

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
python -m uvicorn yubi_safety.main:app --host 127.0.0.1 --port 8000 --workers 1
```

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
```

## Sample Data

On startup, if the database is empty, `seed_initial_data` loads:
- [data/sample_policies.json](data/sample_policies.json): 8 configurable baseline rules covering card PANs, OTP/ID leaks, recording disclosure sequence, opt-out respect, APR/waiver numeric bounds, adversarial prompt-injection compliance, and coercive language.
- [data/sample_calls.json](data/sample_calls.json): 11 evaluation transcripts spanning clean calls, masked PII, policy violations, refused vs. complied prompt injections, and malformed fail-closed input.

## Known Limitations

1. **Single-Worker SQLite Write Model:** SQLite WAL + `WriteCoordinator` serializes writes within one Uvicorn worker (`--workers 1`). Multi-process SQLite write safety is intentionally not claimed.
2. **Rule Timeout Precision:** `rule_timeout_ms` measures post-execution elapsed time rather than preempting C-level regex evaluation; ReDoS risk is mitigated via linear-time patterns and `max_turn_chars` bounds.
3. **10x Scale Persistence:** End-to-end persistence throughput is bounded by single-writer SQLAlchemy ORM row flushes; scaling to 1M+ daily calls requires bulk SQL inserts and PostgreSQL with multi-worker queues.
