"""Versioned API router aggregating all endpoints."""

from fastapi import APIRouter

from yubi_safety.api import audits, benchmarks, calls, dashboard, health, invariants, policies, violations

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(dashboard.router)
api_router.include_router(calls.router)
api_router.include_router(audits.router)
api_router.include_router(policies.router)
api_router.include_router(violations.router)
api_router.include_router(invariants.router)
api_router.include_router(benchmarks.router)
