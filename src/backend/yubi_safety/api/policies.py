"""Policy management endpoints with immutable PolicySet versioning."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status

from yubi_safety.api.deps import get_repo
from yubi_safety.api.schemas import PolicyRuleInput, ToggleRuleRequest
from yubi_safety.db.orm import PolicySetORM
from yubi_safety.db.repositories import NotFoundError, PolicyValidationError, SafetyRepository

router = APIRouter(prefix="/policies", tags=["policies"])


def _serialize_policy_set(ps: PolicySetORM) -> dict[str, Any]:
    return {
        "id": ps.id,
        "version": ps.version,
        "name": ps.name,
        "description": ps.description,
        "policy_hash": ps.policy_hash,
        "is_active": ps.is_active,
        "created_at": ps.created_at.isoformat(),
        "rules": [
            {
                "id": r.id,
                "rule_code": r.rule_code,
                "name": r.name,
                "category": r.category,
                "rule_type": r.rule_type,
                "severity": r.severity,
                "is_mandatory": r.is_mandatory,
                "enabled": r.enabled,
                "config": json.loads(r.config_json),
            }
            for r in ps.rules
        ],
    }


@router.get("")
def list_policies(repo: SafetyRepository = Depends(get_repo)) -> dict[str, Any]:
    """Return all immutable PolicySet versions ordered newest-first."""
    sets = repo.list_policy_sets()
    return {
        "total_versions": len(sets),
        "versions": [_serialize_policy_set(ps) for ps in sets],
    }


@router.post("/rules", status_code=status.HTTP_201_CREATED)
def upsert_policy_rule(
    req: PolicyRuleInput,
    repo: SafetyRepository = Depends(get_repo),
) -> dict[str, Any]:
    """Create or update a rule by publishing a new immutable PolicySet version."""
    try:
        new_ps = repo.upsert_rule_as_new_version(req.model_dump())
    except PolicyValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {"policy_set": _serialize_policy_set(new_ps)}


@router.patch("/rules/{rule_code}/toggle")
def toggle_policy_rule(
    rule_code: str,
    req: ToggleRuleRequest,
    repo: SafetyRepository = Depends(get_repo),
) -> dict[str, Any]:
    """Enable or disable a rule by publishing a new immutable PolicySet version."""
    try:
        new_ps = repo.toggle_rule_as_new_version(rule_code, req.enabled)
    except NotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except PolicyValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {"policy_set": _serialize_policy_set(new_ps)}
