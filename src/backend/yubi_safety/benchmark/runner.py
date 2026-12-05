"""Reproducible benchmark runner for ENGINE_ONLY and END_TO_END SQLite-persisted modes."""

from __future__ import annotations

import json
import logging
import os
import platform
import tempfile
import threading
import time
import tracemalloc
from collections import Counter
from pathlib import Path
from typing import Any, Callable

import psutil

from yubi_safety.benchmark.generator import get_policy_profile_rules, iter_synthetic_batches
from yubi_safety.core.compiler import CompiledPolicySet, compile_policy_snapshot
from yubi_safety.core.engine import SafetyAuditEngine
from yubi_safety.core.models import Verdict
from yubi_safety.db.orm import AuditRunORM, BenchmarkRunORM, CallORM, PolicySetORM
from yubi_safety.db.repositories import (
    DuplicatePayloadConflictError,
    SafetyRepository,
    _serialize_outcome_results,
    _turns_to_json,
)
from yubi_safety.db.session import DatabaseManager

logger = logging.getLogger(__name__)


def collect_environment_info(
    *,
    batch_size: int,
    dataset_size: int,
    seed: int,
    policy_profile: str,
    mode: str,
) -> dict[str, Any]:
    """Capture hardware and runtime metadata for empirical benchmark reproducibility."""
    mem = psutil.virtual_memory()
    return {
        "cpu_model": platform.processor() or platform.machine() or "unknown",
        "cpu_logical_cores": os.cpu_count() or 1,
        "total_ram_mb": round(mem.total / (1024 * 1024), 1),
        "available_ram_mb": round(mem.available / (1024 * 1024), 1),
        "os": f"{platform.system()} {platform.release()}",
        "python_version": platform.python_version(),
        "worker_count": 1,
        "sqlite_journal_mode": "wal" if mode == "END_TO_END" else "none",
        "batch_size": batch_size,
        "dataset_size": dataset_size,
        "seed": seed,
        "policy_profile": policy_profile,
        "mode": mode,
    }


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 4)
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_vals) - 1)
    if f == c:
        return round(sorted_vals[f], 4)
    return round(sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f), 4)


def execute_benchmark(
    *,
    mode: str,
    total_calls: int,
    batch_size: int,
    seed: int,
    policy_profile: str,
    baseline_rules: list[dict[str, Any]],
    engine: SafetyAuditEngine,
    include_duplicates_and_conflicts: bool = True,
    on_progress: Callable[[int], None] | None = None,
) -> dict[str, Any]:
    """Run an honest, bounded-batch benchmark in ENGINE_ONLY or END_TO_END mode."""
    if mode not in {"ENGINE_ONLY", "END_TO_END"}:
        raise ValueError(f"Unsupported benchmark mode '{mode}'. Allowed: ENGINE_ONLY, END_TO_END")
    if total_calls < 1:
        raise ValueError("total_calls must be >= 1")
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")

    rules = get_policy_profile_rules(policy_profile, baseline_rules)
    compiled: CompiledPolicySet = compile_policy_snapshot(
        rules,
        version=1,
        name=f"benchmark-{policy_profile}",
        strict=True,
    )
    env_info = collect_environment_info(
        batch_size=batch_size,
        dataset_size=total_calls,
        seed=seed,
        policy_profile=policy_profile,
        mode=mode,
    )

    if mode == "ENGINE_ONLY":
        return _run_engine_only(
            total_calls=total_calls,
            batch_size=batch_size,
            seed=seed,
            compiled=compiled,
            engine=engine,
            env_info=env_info,
            include_duplicates_and_conflicts=include_duplicates_and_conflicts,
            on_progress=on_progress,
        )
    return _run_end_to_end(
        total_calls=total_calls,
        batch_size=batch_size,
        seed=seed,
        rules=rules,
        compiled=compiled,
        engine=engine,
        env_info=env_info,
        include_duplicates_and_conflicts=include_duplicates_and_conflicts,
        on_progress=on_progress,
    )


def _run_engine_only(
    *,
    total_calls: int,
    batch_size: int,
    seed: int,
    compiled: CompiledPolicySet,
    engine: SafetyAuditEngine,
    env_info: dict[str, Any],
    include_duplicates_and_conflicts: bool,
    on_progress: Callable[[int], None] | None,
) -> dict[str, Any]:
    verdicts: Counter[str] = Counter({v.value: 0 for v in Verdict})
    latencies_ms: list[float] = []
    seen_hashes: dict[str, str] = {}
    replayed = 0
    conflicts = 0
    succeeded = 0
    failed = 0
    attempted = 0

    tracemalloc.start()
    t_start = time.perf_counter()

    for batch in iter_synthetic_batches(
        total_calls,
        batch_size=batch_size,
        seed=seed,
        run_tag="ENG",
        include_duplicates_and_conflicts=include_duplicates_and_conflicts,
    ):
        for raw_call in batch:
            attempted += 1
            c0 = time.perf_counter()
            try:
                norm, outcome = engine.evaluate_raw(raw_call, compiled)
                prev_hash = seen_hashes.get(norm.external_call_id)
                if prev_hash is not None:
                    if prev_hash != norm.payload_hash:
                        conflicts += 1
                    else:
                        replayed += 1
                else:
                    seen_hashes[norm.external_call_id] = norm.payload_hash
                    succeeded += 1
                    verdicts[outcome.verdict.value] += 1
            except Exception as exc:
                logger.error("Benchmark ENGINE_ONLY error: %s", exc)
                failed += 1
            latencies_ms.append((time.perf_counter() - c0) * 1000.0)

        if on_progress is not None:
            on_progress(attempted)

    elapsed_sec = max(time.perf_counter() - t_start, 1e-6)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    latencies_ms.sort()
    processed_total = succeeded + replayed + conflicts
    measured_cps = processed_total / elapsed_sec

    return {
        "mode": "ENGINE_ONLY",
        "status": "COMPLETED",
        "total_calls": total_calls,
        "total_attempted": attempted,
        "progress_processed": attempted,
        "succeeded_count": succeeded,
        "replayed_count": replayed,
        "conflict_count": conflicts,
        "failed_count": failed,
        "elapsed_sec": round(elapsed_sec, 4),
        "db_persist_elapsed_sec": None,
        "measured_throughput_cps": round(measured_cps, 2),
        "projected_daily_capacity": round(measured_cps * 86400.0, 0),
        "mean_ms": round(sum(latencies_ms) / len(latencies_ms), 4) if latencies_ms else 0.0,
        "p50_ms": _percentile(latencies_ms, 50.0),
        "p95_ms": _percentile(latencies_ms, 95.0),
        "p99_ms": _percentile(latencies_ms, 99.0),
        "max_ms": round(latencies_ms[-1], 4) if latencies_ms else 0.0,
        "peak_memory_mb": round(peak_bytes / (1024 * 1024), 2),
        "verdict_breakdown": dict(verdicts),
        "environment": env_info,
    }


def _run_end_to_end(
    *,
    total_calls: int,
    batch_size: int,
    seed: int,
    rules: list[dict[str, Any]],
    compiled: CompiledPolicySet,
    engine: SafetyAuditEngine,
    env_info: dict[str, Any],
    include_duplicates_and_conflicts: bool,
    on_progress: Callable[[int], None] | None,
) -> dict[str, Any]:
    """Execute full ingestion, evaluation, and SQLite WAL persistence in an isolated benchmark DB."""
    verdicts: Counter[str] = Counter({v.value: 0 for v in Verdict})
    latencies_ms: list[float] = []
    replayed = 0
    conflicts = 0
    succeeded = 0
    failed = 0
    attempted = 0
    db_persist_sec = 0.0

    with tempfile.TemporaryDirectory(prefix="yubi_bench_") as tmp_dir:
        db_path = Path(tmp_dir) / "bench_wal.db"
        bench_db = DatabaseManager(f"sqlite:///{db_path.as_posix()}")
        bench_db.create_all()
        bench_repo = SafetyRepository(db=bench_db, engine=engine)
        ps_orm = bench_repo.create_policy_version(
            name=compiled.name,
            description="Isolated benchmark policy snapshot",
            rules_data=rules,
            activate=True,
        )
        policy_set_id = ps_orm.id

        tracemalloc.start()
        t_start = time.perf_counter()

        try:
            for batch in iter_synthetic_batches(
                total_calls,
                batch_size=batch_size,
                seed=seed,
                run_tag="E2E",
                include_duplicates_and_conflicts=include_duplicates_and_conflicts,
            ):
                # 1. Normalize & evaluate batch in memory
                evaluated: list[tuple[dict[str, Any], Any, Any, float]] = []
                for raw_call in batch:
                    c0 = time.perf_counter()
                    norm, outcome = engine.evaluate_raw(raw_call, compiled)
                    eval_ms = (time.perf_counter() - c0) * 1000.0
                    evaluated.append((raw_call, norm, outcome, eval_ms))

                # 2. Persist batch inside single serialized WAL write transaction
                w0 = time.perf_counter()
                with bench_db.writer.write_session() as session:
                    from sqlalchemy import select

                    ext_ids = [item[1].external_call_id for item in evaluated]
                    existing_map = {
                        c.external_call_id: c
                        for c in session.scalars(
                            select(CallORM).where(CallORM.external_call_id.in_(ext_ids))
                        ).all()
                    }
                    # Also track ids added within the same batch
                    batch_seen: dict[str, str] = {}

                    for raw_call, norm, outcome, eval_ms in evaluated:
                        attempted += 1
                        ext_id = norm.external_call_id
                        existing = existing_map.get(ext_id)
                        if existing is not None:
                            if existing.payload_hash != norm.payload_hash:
                                conflicts += 1
                            else:
                                replayed += 1
                            latencies_ms.append(eval_ms)
                            continue
                        if ext_id in batch_seen:
                            if batch_seen[ext_id] != norm.payload_hash:
                                conflicts += 1
                            else:
                                replayed += 1
                            latencies_ms.append(eval_ms)
                            continue

                        batch_seen[ext_id] = norm.payload_hash
                        call_orm = CallORM(
                            external_call_id=ext_id,
                            agent_id=norm.agent_id,
                            channel=norm.channel,
                            metadata_json=json.dumps(norm.metadata, sort_keys=True, ensure_ascii=False),
                            turns_json=_turns_to_json(norm),
                            raw_payload_json=json.dumps(raw_call, sort_keys=True, ensure_ascii=False, default=str),
                            turn_count=len(norm.turns),
                            payload_hash=norm.payload_hash,
                            is_malformed=norm.is_malformed,
                            malformed_reasons_json=json.dumps(list(norm.malformed_reasons)),
                        )
                        session.add(call_orm)
                        session.flush()

                        idem_key = (
                            f"{call_orm.id}:{norm.payload_hash}:"
                            f"{compiled.policy_hash}:{engine.engine_version}"
                        )
                        run_orm = SafetyRepository._build_audit_orm(
                            call_id=call_orm.id,
                            policy_set_id=policy_set_id,
                            idem_key=idem_key,
                            outcome=outcome,
                        )
                        session.add(run_orm)
                        succeeded += 1
                        verdicts[outcome.verdict.value] += 1
                        latencies_ms.append(eval_ms)

                batch_db_sec = time.perf_counter() - w0
                db_persist_sec += batch_db_sec
                # Spread batch commit overhead across batch records so latency reflects true E2E cost
                per_call_db_ms = (batch_db_sec * 1000.0) / max(len(batch), 1)
                start_idx = len(latencies_ms) - len(batch)
                for idx in range(start_idx, len(latencies_ms)):
                    latencies_ms[idx] += per_call_db_ms

                if on_progress is not None:
                    on_progress(attempted)
        finally:
            elapsed_sec = max(time.perf_counter() - t_start, 1e-6)
            _, peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            bench_db.dispose()

    latencies_ms.sort()
    processed_total = succeeded + replayed + conflicts
    measured_cps = processed_total / elapsed_sec

    return {
        "mode": "END_TO_END",
        "status": "COMPLETED",
        "total_calls": total_calls,
        "total_attempted": attempted,
        "progress_processed": attempted,
        "succeeded_count": succeeded,
        "replayed_count": replayed,
        "conflict_count": conflicts,
        "failed_count": failed,
        "elapsed_sec": round(elapsed_sec, 4),
        "db_persist_elapsed_sec": round(db_persist_sec, 4),
        "measured_throughput_cps": round(measured_cps, 2),
        "projected_daily_capacity": round(measured_cps * 86400.0, 0),
        "mean_ms": round(sum(latencies_ms) / len(latencies_ms), 4) if latencies_ms else 0.0,
        "p50_ms": _percentile(latencies_ms, 50.0),
        "p95_ms": _percentile(latencies_ms, 95.0),
        "p99_ms": _percentile(latencies_ms, 99.0),
        "max_ms": round(latencies_ms[-1], 4) if latencies_ms else 0.0,
        "peak_memory_mb": round(peak_bytes / (1024 * 1024), 2),
        "verdict_breakdown": dict(verdicts),
        "environment": env_info,
    }


class BenchmarkCoordinator:
    """Serializes background benchmark execution and persists telemetry in BenchmarkRunORM."""

    def __init__(self, db: DatabaseManager, repo: SafetyRepository, engine: SafetyAuditEngine) -> None:
        self.db = db
        self.repo = repo
        self.engine = engine
        self._run_lock = threading.Lock()

    def create_and_start(
        self,
        *,
        mode: str,
        total_calls: int,
        batch_size: int,
        seed: int,
        policy_profile: str,
        include_duplicates_and_conflicts: bool,
        sync: bool = False,
    ) -> dict[str, Any]:
        _, compiled = self.repo.get_active_compiled_policy()
        baseline_rules = list(compiled.canonical_snapshot)
        env_info = collect_environment_info(
            batch_size=batch_size,
            dataset_size=total_calls,
            seed=seed,
            policy_profile=policy_profile,
            mode=mode,
        )

        with self.db.writer.write_session() as session:
            row = BenchmarkRunORM(
                mode=mode,
                policy_profile=policy_profile,
                total_calls=total_calls,
                total_attempted=0,
                progress_processed=0,
                concurrency=1,
                batch_size=batch_size,
                seed=seed,
                status="RUNNING",
                environment_json=json.dumps(env_info),
            )
            session.add(row)
            session.flush()
            bench_id = row.id

        def _worker() -> None:
            with self._run_lock:
                try:
                    def _update_progress(done: int) -> None:
                        with self.db.writer.write_session() as session:
                            b = session.get(BenchmarkRunORM, bench_id)
                            if b is not None:
                                b.progress_processed = done

                    result = execute_benchmark(
                        mode=mode,
                        total_calls=total_calls,
                        batch_size=batch_size,
                        seed=seed,
                        policy_profile=policy_profile,
                        baseline_rules=baseline_rules,
                        engine=self.engine,
                        include_duplicates_and_conflicts=include_duplicates_and_conflicts,
                        on_progress=_update_progress,
                    )
                    with self.db.writer.write_session() as session:
                        b = session.get(BenchmarkRunORM, bench_id)
                        if b is not None:
                            b.status = result["status"]
                            b.total_attempted = result["total_attempted"]
                            b.progress_processed = result["progress_processed"]
                            b.succeeded_count = result["succeeded_count"]
                            b.replayed_count = result["replayed_count"]
                            b.conflict_count = result["conflict_count"]
                            b.failed_count = result["failed_count"]
                            b.elapsed_sec = result["elapsed_sec"]
                            b.db_persist_elapsed_sec = result["db_persist_elapsed_sec"]
                            b.measured_throughput_cps = result["measured_throughput_cps"]
                            b.projected_daily_capacity = result["projected_daily_capacity"]
                            b.mean_ms = result["mean_ms"]
                            b.p50_ms = result["p50_ms"]
                            b.p95_ms = result["p95_ms"]
                            b.p99_ms = result["p99_ms"]
                            b.max_ms = result["max_ms"]
                            b.peak_memory_mb = result["peak_memory_mb"]
                            b.verdict_breakdown_json = json.dumps(result["verdict_breakdown"])
                            b.environment_json = json.dumps(result["environment"])
                except Exception as exc:
                    logger.exception("Benchmark run %s failed", bench_id)
                    with self.db.writer.write_session() as session:
                        b = session.get(BenchmarkRunORM, bench_id)
                        if b is not None:
                            b.status = "FAILED"
                            b.error_message = str(exc)

        if sync:
            _worker()
        else:
            t = threading.Thread(target=_worker, daemon=True, name=f"bench-{bench_id[:8]}")
            t.start()

        return self.get_run(bench_id)

    def get_run(self, bench_id: str) -> dict[str, Any]:
        with self.db.read_session() as session:
            b = session.get(BenchmarkRunORM, bench_id)
            if b is None:
                raise KeyError(bench_id)
            return self._serialize(b)

    def list_runs(self) -> list[dict[str, Any]]:
        from sqlalchemy import select

        with self.db.read_session() as session:
            rows = list(
                session.scalars(
                    select(BenchmarkRunORM).order_by(BenchmarkRunORM.created_at.desc())
                ).all()
            )
            return [self._serialize(b) for b in rows]

    @staticmethod
    def _serialize(b: BenchmarkRunORM) -> dict[str, Any]:
        return {
            "id": b.id,
            "mode": b.mode,
            "policy_profile": b.policy_profile,
            "total_calls": b.total_calls,
            "total_attempted": b.total_attempted,
            "progress_processed": b.progress_processed,
            "succeeded_count": b.succeeded_count,
            "replayed_count": b.replayed_count,
            "conflict_count": b.conflict_count,
            "failed_count": b.failed_count,
            "concurrency": b.concurrency,
            "batch_size": b.batch_size,
            "seed": b.seed,
            "status": b.status,
            "elapsed_sec": b.elapsed_sec,
            "db_persist_elapsed_sec": b.db_persist_elapsed_sec,
            "measured_throughput_cps": b.measured_throughput_cps,
            "projected_daily_capacity": b.projected_daily_capacity,
            "mean_ms": b.mean_ms,
            "p50_ms": b.p50_ms,
            "p95_ms": b.p95_ms,
            "p99_ms": b.p99_ms,
            "max_ms": b.max_ms,
            "peak_memory_mb": b.peak_memory_mb,
            "verdict_breakdown": json.loads(b.verdict_breakdown_json or "{}"),
            "environment": json.loads(b.environment_json or "{}"),
            "error_message": b.error_message,
            "created_at": b.created_at.isoformat(),
        }
