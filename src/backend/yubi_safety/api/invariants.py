"""Live invariant verification endpoints."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status

from yubi_safety.api.deps import get_repo
from yubi_safety.db.orm import InvariantRunORM
from yubi_safety.db.repositories import SafetyRepository

router = APIRouter(prefix="/invariants", tags=["invariants"])


def _serialize_inv_run(run: InvariantRunORM) -> dict[str, Any]:
    return {
        "id": run.id,
        "scope": run.scope,
        "total_checked": run.total_checked,
        "passed_count": run.passed_count,
        "failed_count": run.failed_count,
        "all_passed": run.all_passed,
        "executed_at": run.executed_at.isoformat(),
        "results": json.loads(run.results_json),
    }


@router.post("/verify")
def verify_invariants(repo: SafetyRepository = Depends(get_repo)) -> dict[str, Any]:
    """Execute the full formal invariant suite against persisted DB records."""
    run = repo.run_and_persist_invariants(scope="FULL_DB")
    return _serialize_inv_run(run)


@router.get("/latest")
def get_latest_invariants(repo: SafetyRepository = Depends(get_repo)) -> dict[str, Any]:
    """Fetch the most recent persisted invariant verification run."""
    run = repo.get_latest_invariant_run()
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No invariant verification runs yet")
    return _serialize_inv_run(run)


@router.get("/history")
def list_invariant_history(repo: SafetyRepository = Depends(get_repo)) -> dict[str, Any]:
    """Return historical invariant verification runs newest-first."""
    runs = repo.list_invariant_runs(limit=25)
    return {"total": len(runs), "items": [_serialize_inv_run(r) for r in runs]}
