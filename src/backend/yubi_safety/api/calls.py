"""Call ingestion (idempotent) and inspection endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Response, status

from yubi_safety.api.deps import get_repo
from yubi_safety.api.schemas import BatchIngestRequest
from yubi_safety.db.repositories import (
    DuplicatePayloadConflictError,
    NotFoundError,
    SafetyRepository,
)

router = APIRouter(prefix="/calls", tags=["calls"])


@router.post("/ingest")
def ingest_call(
    response: Response,
    payload: dict[str, Any] = Body(...),
    run_audit: bool = Query(default=True),
    repo: SafetyRepository = Depends(get_repo),
) -> dict[str, Any]:
    """Ingest a call payload idempotently and execute deterministic audit.

    Accepts raw JSON directly so malformed payloads are preserved and fail-closed
    as `EVALUATION_FAILED` rather than silently rejected.
    """
    try:
        call_orm, run_orm, tag = repo.ingest_and_audit(payload, run_audit=run_audit)
    except DuplicatePayloadConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "error": "PAYLOAD_CONFLICT",
                "message": str(exc),
                "external_call_id": exc.external_call_id,
                "existing_payload_hash": exc.existing_hash,
                "incoming_payload_hash": exc.incoming_hash,
            },
        ) from exc
    except NotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc

    response.status_code = status.HTTP_201_CREATED if tag == "created" else status.HTTP_200_OK
    return {
        "ingest_status": tag,
        "call_id": call_orm.id,
        "external_call_id": call_orm.external_call_id,
        "payload_hash": call_orm.payload_hash,
        "is_malformed": call_orm.is_malformed,
        "audit_state": call_orm.audit_state,
        "audit_run": repo._audit_run_dict(run_orm) if run_orm else None,
    }


@router.post("/ingest-batch", status_code=status.HTTP_200_OK)
def ingest_batch(
    req: BatchIngestRequest,
    repo: SafetyRepository = Depends(get_repo),
) -> dict[str, Any]:
    """Ingest a batch of calls, reporting per-item created, replayed, or conflict outcomes."""
    created = 0
    replayed = 0
    conflicts: list[dict[str, str]] = []
    results: list[dict[str, Any]] = []

    for item in req.calls:
        try:
            call_orm, run_orm, tag = repo.ingest_and_audit(item, run_audit=req.run_audit)
            if tag == "created":
                created += 1
            else:
                replayed += 1
            results.append(
                {
                    "external_call_id": call_orm.external_call_id,
                    "status": tag,
                    "audit_state": call_orm.audit_state,
                    "verdict": run_orm.verdict if run_orm else None,
                    "risk_score": run_orm.risk_score if run_orm else None,
                }
            )
        except DuplicatePayloadConflictError as exc:
            conflicts.append({"external_call_id": exc.external_call_id, "message": str(exc)})

    return {
        "total_submitted": len(req.calls),
        "created": created,
        "idempotent_replays": replayed,
        "conflicts": conflicts,
        "results": results,
    }


@router.get("")
def list_calls(
    verdict: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    audit_status: str | None = Query(default=None),
    min_risk: float | None = Query(default=None, ge=0, le=100),
    max_risk: float | None = Query(default=None, ge=0, le=100),
    date_from: str | None = Query(default=None),
    date_to: str | None = Query(default=None),
    agent_id: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    repo: SafetyRepository = Depends(get_repo),
) -> dict[str, Any]:
    """List calls with optional verdict, severity, status, risk, date, agent, and text search filters."""
    items, total = repo.list_calls(
        verdict=verdict,
        severity=severity,
        audit_status=audit_status,
        min_risk=min_risk,
        max_risk=max_risk,
        date_from=date_from,
        date_to=date_to,
        agent_id=agent_id,
        search=search,
        limit=limit,
        offset=offset,
    )
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@router.get("/{external_call_id}")
def get_call(
    external_call_id: str,
    repo: SafetyRepository = Depends(get_repo),
) -> dict[str, Any]:
    """Inspect a single call transcript, metadata, and full audit history."""
    try:
        return repo.get_call_detail(external_call_id)
    except NotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
