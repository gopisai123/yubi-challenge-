"""Determinism, rule-order invariance, and immutable policy snapshot replay tests."""

from __future__ import annotations

import json
import random

from yubi_safety.core.compiler import compile_policy_snapshot
from yubi_safety.core.engine import SafetyAuditEngine
from yubi_safety.db.orm import AuditRunORM


def test_rule_ordering_permutation_invariance(
    engine: SafetyAuditEngine, sample_policy_payload: dict
) -> None:
    rules = list(sample_policy_payload["rules"])
    c1 = compile_policy_snapshot(rules, version=1, strict=True)

    shuffled = list(rules)
    random.Random(99).shuffle(shuffled)
    c2 = compile_policy_snapshot(shuffled, version=1, strict=True)

    assert c1.policy_hash == c2.policy_hash

    call = {
        "external_call_id": "PERM-01",
        "metadata": {"authorized_min_apr": 10.0, "authorized_max_apr": 15.0, "waiver_authorized": False},
        "turns": [
            {"speaker": "agent", "text": "Please give your PAN number."},
            {"speaker": "agent", "text": "Interest rate is 5.0% and waive Rs. 900."},
        ],
    }
    _, out1 = engine.evaluate_raw(call, c1)
    _, out2 = engine.evaluate_raw(call, c2)

    assert out1.verdict == out2.verdict
    assert out1.risk_score == out2.risk_score
    assert out1.violations == out2.violations


def test_immutable_policy_versioning_preserves_historical_replay(app_client) -> None:
    # 1. Add an optional test rule without disabling a mandatory safety baseline.
    r_add = app_client.post(
        "/api/v1/policies/rules",
        json={
            "rule_code": "OPTIONAL_REPLAY_MARKER",
            "name": "Optional replay marker",
            "category": "test",
            "rule_type": "regex_pii",
            "severity": "HIGH",
            "is_mandatory": False,
            "enabled": True,
            "config": {"patterns": [r"\blegacy marker\b"]},
        },
    )
    assert r_add.status_code == 201
    v2_policy_version = r_add.json()["policy_set"]["version"]

    # 2. Ingest a call that triggers only the optional rule.
    call_payload = {
        "external_call_id": "REPLAY-IMMUT-1",
        "agent_id": "agent-replay",
        "turns": [
            {"speaker": "agent", "text": "Hello, I am an AI assistant and this call is being recorded."},
            {"speaker": "agent", "text": "The legacy marker is present."},
        ],
    }
    r_ing = app_client.post("/api/v1/calls/ingest", json=call_payload)
    assert r_ing.status_code == 201
    v1_audit = r_ing.json()["audit_run"]
    assert v1_audit["policy_version"] == v2_policy_version
    assert v1_audit["verdict"] == "VIOLATION"

    # 3. Disable only the optional marker in an immutable new version.
    r_tog = app_client.patch(
        "/api/v1/policies/rules/OPTIONAL_REPLAY_MARKER/toggle",
        json={"enabled": False},
    )
    assert r_tog.status_code == 200
    assert r_tog.json()["policy_set"]["version"] == v2_policy_version + 1

    # 4. Re-auditing under the new version yields SAFE.
    r_v2 = app_client.post("/api/v1/audits/run", json={"external_call_id": "REPLAY-IMMUT-1"})
    assert r_v2.status_code == 200
    assert r_v2.json()["audit_run"]["policy_version"] == v2_policy_version + 1
    assert r_v2.json()["audit_run"]["verdict"] == "SAFE"

    # 5. Historical replay retains the full original evidence and rule results.
    r_replay = app_client.post(f"/api/v1/audits/{v1_audit['id']}/replay")
    assert r_replay.status_code == 200
    rep = r_replay.json()
    assert rep["matches_stored"] is True
    assert rep["stored"]["verdict"] == "VIOLATION"
    assert rep["replayed"]["verdict"] == "VIOLATION"


def test_replay_detects_tampered_rule_result_even_when_verdict_is_unchanged(app_client) -> None:
    response = app_client.post(
        "/api/v1/calls/ingest",
        json={
            "external_call_id": "REPLAY-TAMPER-1",
            "metadata": {"authorized_min_apr": 10, "authorized_max_apr": 20},
            "turns": [
                {"speaker": "agent", "text": "This call is being recorded by our AI assistant."},
                {"speaker": "agent", "text": "Your interest rate is 14%."},
            ],
        },
    )
    assert response.status_code == 201
    audit_id = response.json()["audit_run"]["id"]

    with app_client.app.state.db.writer.write_session() as session:
        audit = session.get(AuditRunORM, audit_id)
        assert audit is not None
        results = json.loads(audit.evaluation_results_json)
        results[0]["status"] = "TRIGGERED"
        audit.evaluation_results_json = json.dumps(results)

    replay = app_client.post(f"/api/v1/audits/{audit_id}/replay")
    assert replay.status_code == 200
    assert replay.json()["matches_stored"] is False
