"""Versioned API router aggregating all endpoints."""

from fastapi import APIRouter, Depends

from yubi_safety.api import audits, benchmarks, calls, dashboard, health, invariants, policies, violations
from yubi_safety.api.auth import require_api_token

api_router = APIRouter()
api_router.include_router(health.router)

protected_router = APIRouter(dependencies=[Depends(require_api_token)])
protected_router.include_router(dashboard.router)
protected_router.include_router(calls.router)
protected_router.include_router(audits.router)
protected_router.include_router(policies.router)
protected_router.include_router(violations.router)
protected_router.include_router(invariants.router)
protected_router.include_router(benchmarks.router)
api_router.include_router(protected_router)
