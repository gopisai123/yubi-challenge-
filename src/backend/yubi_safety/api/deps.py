"""FastAPI dependency helpers retrieving app-scoped repository and engine."""

from __future__ import annotations

from fastapi import Request

from yubi_safety.core.engine import SafetyAuditEngine
from yubi_safety.db.repositories import SafetyRepository
from yubi_safety.db.session import DatabaseManager


def get_db(request: Request) -> DatabaseManager:
    return request.app.state.db


def get_engine(request: Request) -> SafetyAuditEngine:
    return request.app.state.engine


def get_repo(request: Request) -> SafetyRepository:
    return request.app.state.repo
