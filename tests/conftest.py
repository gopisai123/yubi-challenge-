"""Shared Pytest fixtures with isolated temporary SQLite databases."""

from __future__ import annotations

import json
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from yubi_safety.config import Settings
from yubi_safety.core.compiler import CompiledPolicySet, compile_policy_snapshot
from yubi_safety.core.engine import SafetyAuditEngine
from yubi_safety.main import create_app

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = REPO_ROOT / "data"
TEST_API_TOKEN = "test-token-for-unit-tests-only-00000000"


@pytest.fixture(scope="session")
def sample_policy_payload() -> dict:
    return json.loads((DATA_DIR / "sample_policies.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def compiled_sample_policy(sample_policy_payload: dict) -> CompiledPolicySet:
    return compile_policy_snapshot(
        sample_policy_payload["rules"],
        version=1,
        name=sample_policy_payload["name"],
        strict=True,
    )


@pytest.fixture()
def engine() -> SafetyAuditEngine:
    return SafetyAuditEngine(contextual_mode="disabled", rule_timeout_ms=500.0)


@pytest.fixture()
def app_client(tmp_path: Path) -> Generator[TestClient, None, None]:
    db_file = tmp_path / "test_yubi_safety.db"
    settings = Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        seed_on_startup=True,
        contextual_mode="disabled",
        api_token=TEST_API_TOKEN,
    )
    app = create_app(settings_override=settings)
    with TestClient(app, headers={"Authorization": f"Bearer {TEST_API_TOKEN}"}) as client:
        yield client
