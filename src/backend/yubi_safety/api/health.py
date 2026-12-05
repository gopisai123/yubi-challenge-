"""Health and readiness endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import text

from yubi_safety.api.deps import get_db, get_engine, get_repo
from yubi_safety.core.engine import SafetyAuditEngine
from yubi_safety.db.repositories import NotFoundError, SafetyRepository
from yubi_safety.db.session import DatabaseManager

router = APIRouter(tags=["health"])


@router.get("/health")
def health_check(
    db: DatabaseManager = Depends(get_db),
    engine: SafetyAuditEngine = Depends(get_engine),
    repo: SafetyRepository = Depends(get_repo),
) -> dict[str, object]:
    """Return operational status, SQLite WAL state, and active policy metadata."""
    journal_mode = "unknown"
    with db.read_session() as session:
        if db.database_url.startswith("sqlite"):
            journal_mode = str(session.execute(text("PRAGMA journal_mode;")).scalar() or "unknown")
        else:
            journal_mode = "n/a"

    active_policy = None
    try:
        _, compiled = repo.get_active_compiled_policy()
        active_policy = {
            "version": compiled.version,
            "name": compiled.name,
            "policy_hash": compiled.policy_hash,
            "active_rules": len(compiled.active_rules),
        }
    except NotFoundError:
        active_policy = None

    return {
        "status": "ok",
        "engine_version": engine.engine_version,
        "sqlite_journal_mode": journal_mode,
        "concurrency_model": "single-worker-serialized-writer",
        "active_policy": active_policy,
    }
