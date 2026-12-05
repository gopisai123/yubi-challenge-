"""Reproducible benchmark that sends batches over the real local HTTP API."""

from __future__ import annotations

import argparse
import asyncio
import json
import secrets
import socket
import threading
import time
import tracemalloc
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import httpx
import uvicorn

from yubi_safety.benchmark.generator import iter_synthetic_batches
from yubi_safety.benchmark.runner import collect_environment_info, _percentile
from yubi_safety.config import Settings
from yubi_safety.main import create_app


def execute_api_benchmark(
    *,
    total_calls: int,
    batch_size: int,
    seed: int,
    include_duplicates_and_conflicts: bool = True,
) -> dict[str, Any]:
    """Measure ingestion through HTTP, FastAPI validation, auth, engine, and SQLite."""
    if total_calls < 1:
        raise ValueError("total_calls must be >= 1")
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")

    with TemporaryDirectory(prefix="yubi-http-benchmark-") as temp_dir:
        token = secrets.token_urlsafe(32)
        settings = Settings(
            database_url=f"sqlite:///{(Path(temp_dir) / 'api-benchmark.db').as_posix()}",
            api_token=token,
            seed_on_startup=False,
            log_level="ERROR",
            frontend_dist_dir=str(Path(temp_dir) / "no-frontend"),
        )
        app = create_app(settings_override=settings)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        host, port = listener.getsockname()
        server = uvicorn.Server(
            uvicorn.Config(
                app,
                host=host,
                port=port,
                log_level="critical",
                access_log=False,
            )
        )

        def serve() -> None:
            asyncio.run(server.serve(sockets=[listener]))

        thread = threading.Thread(target=serve, name="yubi-api-benchmark", daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 30
            while not server.started:
                if not thread.is_alive():
                    raise RuntimeError("HTTP benchmark server stopped before startup completed")
                if time.monotonic() >= deadline:
                    raise TimeoutError("HTTP benchmark server did not start within 30 seconds")
                time.sleep(0.02)

            policy_path = settings.data_dir / "sample_policies.json"
            policy_payload = json.loads(policy_path.read_text(encoding="utf-8"))
            app.state.repo.create_policy_version(
                name=policy_payload["name"],
                description=policy_payload.get("description", ""),
                rules_data=policy_payload["rules"],
                activate=True,
            )

            created = replayed = conflicts = failed = attempted = requests = 0
            latencies_ms: list[float] = []
            base_url = f"http://{host}:{port}{settings.api_prefix}"
            tracemalloc.start()
            started_at = time.perf_counter()
            with httpx.Client(
                base_url=base_url,
                headers={"Authorization": f"Bearer {token}"},
                timeout=60.0,
            ) as client:
                for batch in iter_synthetic_batches(
                    total_calls,
                    batch_size=batch_size,
                    seed=seed,
                    run_tag="HTTP",
                    include_duplicates_and_conflicts=include_duplicates_and_conflicts,
                ):
                    request_started = time.perf_counter()
                    response = client.post(
                        "/calls/ingest-batch",
                        json={"calls": batch, "run_audit": True},
                    )
                    latencies_ms.append((time.perf_counter() - request_started) * 1000.0)
                    requests += 1
                    response.raise_for_status()
                    result = response.json()
                    attempted += int(result["total_submitted"])
                    created += int(result["created"])
                    replayed += int(result["idempotent_replays"])
                    conflicts += len(result["conflicts"])
                    accounted = int(result["created"]) + int(result["idempotent_replays"]) + len(result["conflicts"])
                    failed += int(result["total_submitted"]) - accounted

            elapsed_sec = max(time.perf_counter() - started_at, 1e-6)
            _, peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()

            latencies_ms.sort()
            throughput = attempted / elapsed_sec
            environment = collect_environment_info(
                batch_size=batch_size,
                dataset_size=total_calls,
                seed=seed,
                policy_profile="baseline",
                mode="HTTP_API",
            )
            environment["sqlite_journal_mode"] = "wal"
            environment["http_transport"] = "127.0.0.1 TCP + httpx"
            return {
                "mode": "HTTP_API",
                "status": "COMPLETED",
                "submitted_calls": total_calls,
                "total_attempted": attempted,
                "succeeded_count": created,
                "replayed_count": replayed,
                "conflict_count": conflicts,
                "failed_count": failed,
                "request_count": requests,
                "elapsed_sec": round(elapsed_sec, 4),
                "measured_throughput_cps": round(throughput, 2),
                "request_latency_p50_ms": _percentile(latencies_ms, 50.0),
                "request_latency_p95_ms": _percentile(latencies_ms, 95.0),
                "request_latency_p99_ms": _percentile(latencies_ms, 99.0),
                "request_latency_max_ms": round(latencies_ms[-1], 4) if latencies_ms else 0.0,
                "peak_traced_memory_mb": round(peak_bytes / (1024 * 1024), 2),
                "seed": seed,
                "batch_size": batch_size,
                "include_duplicates_and_conflicts": include_duplicates_and_conflicts,
                "environment": environment,
            }
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            if thread.is_alive():
                listener.close()
                thread.join(timeout=2)
            if thread.is_alive():
                raise RuntimeError("HTTP benchmark server did not shut down cleanly")


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark the actual Yubi Safety HTTP ingestion API")
    parser.add_argument("--calls", type=int, default=1000)
    parser.add_argument("--batch-size", type=int, default=100)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--no-duplicates", action="store_true")
    args = parser.parse_args()
    report = execute_api_benchmark(
        total_calls=args.calls,
        batch_size=args.batch_size,
        seed=args.seed,
        include_duplicates_and_conflicts=not args.no_duplicates,
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
