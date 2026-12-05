"""Violation investigation and disposition workflow endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status

from yubi_safety.api.deps import get_repo
from yubi_safety.api.schemas import ViolationReviewRequest
from yubi_safety.db.repositories import NotFoundError, SafetyRepository

router = APIRouter(prefix="/violations", tags=["violations"])


@router.get("")
def list_violations(
    severity: str | None = Query(default=None),
    rule_code: str | None = Query(default=None),
    review_status: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    repo: SafetyRepository = Depends(get_repo),
) -> dict[str, Any]:
    """List detected violations with evidence spans and review disposition."""
    items, total = repo.list_violations(
        severity=severity,
        rule_code=rule_code,
        review_status=review_status,
        limit=limit,
        offset=offset,
    )
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@router.patch("/{violation_id}")
def review_violation(
    violation_id: str,
    req: ViolationReviewRequest,
    repo: SafetyRepository = Depends(get_repo),
) -> dict[str, Any]:
    """Update investigator disposition status and notes for a violation."""
    try:
        return repo.update_violation_review(
            violation_id,
            review_status=req.review_status,
            reviewer_notes=req.reviewer_notes,
        )
    except NotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
