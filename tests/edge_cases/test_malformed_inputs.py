"""Edge-case tests proving fail-closed behavior under malformed inputs and missing/corrupt fields."""

from __future__ import annotations

from yubi_safety.core.engine import SafetyAuditEngine
from yubi_safety.core.models import Verdict


def test_malformed_call_always_fails_closed(engine: SafetyAuditEngine, compiled_sample_policy) -> None:
    malformed_payloads = [
        {"external_call_id": "MAL-1", "turns": []},
        {"external_call_id": "MAL-2"},
        {"external_call_id": "MAL-3", "turns": [{"speaker": "unknown_role", "text": "hi"}]},
        {"external_call_id": "MAL-4", "turns": [{"speaker": "agent", "text": ""}]},
    ]
    for payload in malformed_payloads:
        norm, outcome = engine.evaluate_raw(payload, compiled_sample_policy)
        assert norm.is_malformed is True
        assert outcome.verdict == Verdict.EVALUATION_FAILED
        assert outcome.risk_score == 100.0
        assert outcome.failure_reason is not None


def test_malformed_ingest_via_api_persists_evaluation_failed(app_client) -> None:
    resp = app_client.post(
        "/api/v1/calls/ingest",
        json={"external_call_id": "API-MAL-01", "turns": []},
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["is_malformed"] is True
    assert data["audit_run"]["verdict"] == "EVALUATION_FAILED"
    assert data["audit_run"]["risk_score"] == 100.0
