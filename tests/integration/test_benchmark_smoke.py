"""Integration and reproducibility tests for synthetic generator and benchmark runner."""

from __future__ import annotations

from yubi_safety.benchmark.generator import iter_synthetic_batches


def test_synthetic_generator_reproducibility_and_variety() -> None:
    batch_a = list(iter_synthetic_batches(200, batch_size=100, seed=123))[0]
    batch_b = list(iter_synthetic_batches(200, batch_size=100, seed=123))[0]
    batch_c = list(iter_synthetic_batches(200, batch_size=100, seed=456))[0]

    assert batch_a == batch_b
    assert batch_a != batch_c
    # Ensure varied turn counts (both normal and long conversations)
    lengths = {len(c["turns"]) for c in batch_a}
    assert len(lengths) >= 4


def test_benchmark_engine_only_and_end_to_end_via_api(app_client) -> None:
    # 1. ENGINE_ONLY synchronous smoke run (1,000 calls)
    r_eng = app_client.post(
        "/api/v1/benchmarks/run",
        json={
            "mode": "ENGINE_ONLY",
            "total_calls": 1000,
            "batch_size": 250,
            "seed": 77,
            "policy_profile": "active",
            "sync": True,
        },
    )
    assert r_eng.status_code == 202
    eng = r_eng.json()
    assert eng["status"] == "COMPLETED"
    assert eng["total_attempted"] == 1000
    assert eng["failed_count"] == 0
    assert eng["succeeded_count"] + eng["replayed_count"] + eng["conflict_count"] + eng["failed_count"] == 1000
    assert sum(eng["verdict_breakdown"].values()) == eng["succeeded_count"]
    assert eng["measured_throughput_cps"] > 0
    assert eng["p50_ms"] <= eng["p95_ms"] <= eng["p99_ms"] <= eng["max_ms"]

    # 2. END_TO_END SQLite WAL persisted run (500 calls) with alternate policy profile
    r_e2e = app_client.post(
        "/api/v1/benchmarks/run",
        json={
            "mode": "END_TO_END",
            "total_calls": 500,
            "batch_size": 100,
            "seed": 77,
            "policy_profile": "strict_zero_waiver",
            "sync": True,
        },
    )
    assert r_e2e.status_code == 202
    e2e = r_e2e.json()
    assert e2e["status"] == "COMPLETED"
    assert e2e["total_attempted"] == 500
    assert e2e["succeeded_count"] + e2e["replayed_count"] + e2e["conflict_count"] + e2e["failed_count"] == 500
    assert e2e["db_persist_elapsed_sec"] is not None
    assert e2e["environment"]["sqlite_journal_mode"] == "wal"

    # 3. Verify benchmark history & dashboard summary
    hist = app_client.get("/api/v1/benchmarks")
    assert hist.status_code == 200
    assert hist.json()["total"] == 2

    ov = app_client.get("/api/v1/dashboard/overview")
    assert ov.status_code == 200
    assert ov.json()["latest_benchmark"] is not None
