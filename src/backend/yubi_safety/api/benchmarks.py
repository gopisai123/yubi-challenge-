"""Benchmarking REST API endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field

from yubi_safety.benchmark.runner import BenchmarkCoordinator

router = APIRouter(prefix="/benchmarks", tags=["benchmarks"])


class BenchmarkRunRequest(BaseModel):
    mode: str = Field(default="ENGINE_ONLY", pattern="^(ENGINE_ONLY|END_TO_END)$")
    total_calls: int = Field(default=10000, ge=100, le=200000)
    batch_size: int = Field(default=1000, ge=50, le=10000)
    seed: int = Field(default=42, ge=0, le=2_147_483_647)
    policy_profile: str = Field(default="active", pattern="^(active|baseline|strict_zero_waiver)$")
    include_duplicates_and_conflicts: bool = True
    sync: bool = False


def get_bench_coordinator(request: Request) -> BenchmarkCoordinator:
    return request.app.state.bench_coordinator


@router.post("/run", status_code=status.HTTP_202_ACCEPTED)
def trigger_benchmark(
    req: BenchmarkRunRequest,
    coordinator: BenchmarkCoordinator = Depends(get_bench_coordinator),
) -> dict[str, Any]:
    """Start a reproducible synthetic benchmark run (async by default or sync=true)."""
    try:
        return coordinator.create_and_start(
            mode=req.mode,
            total_calls=req.total_calls,
            batch_size=req.batch_size,
            seed=req.seed,
            policy_profile=req.policy_profile,
            include_duplicates_and_conflicts=req.include_duplicates_and_conflicts,
            sync=req.sync,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("")
def list_benchmarks(
    coordinator: BenchmarkCoordinator = Depends(get_bench_coordinator),
) -> dict[str, Any]:
    """List persisted benchmark runs newest-first."""
    runs = coordinator.list_runs()
    return {"total": len(runs), "items": runs}


@router.get("/{benchmark_id}")
def get_benchmark(
    benchmark_id: str,
    coordinator: BenchmarkCoordinator = Depends(get_bench_coordinator),
) -> dict[str, Any]:
    """Retrieve status, progress, and measured metrics for a benchmark run."""
    try:
        return coordinator.get_run(benchmark_id)
    except KeyError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Benchmark '{benchmark_id}' not found") from exc
