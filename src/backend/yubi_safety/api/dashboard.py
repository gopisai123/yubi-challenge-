"""Dashboard overview endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from yubi_safety.api.deps import get_repo
from yubi_safety.db.repositories import SafetyRepository

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/overview")
def get_overview(repo: SafetyRepository = Depends(get_repo)) -> dict[str, object]:
    """Return aggregated call counts, verdict breakdown, risk distribution, and system health."""
    return repo.get_dashboard_overview()
