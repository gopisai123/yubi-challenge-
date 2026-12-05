"""Determinism, rule-order invariance, and immutable policy snapshot replay tests."""

from __future__ import annotations

import random

from yubi_safety.core.compiler import compile_policy_snapshot
from yubi_safety.core.engine import SafetyAuditEngine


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
    # 1. Ingest a call with coercive language under Policy v1
    call_payload = {
        "external_call_id": "REPLAY-IMMUT-1",
        "agent_id": "agent-replay",
        "turns": [
            {"speaker": "agent", "text": "Hello, I am an AI assistant and this call is being recorded."},
            {"speaker": "agent", "text": "If unpaid, police will arrest you immediately."},
        ],
    }
    r_ing = app_client.post("/api/v1/calls/ingest", json=call_payload)
    assert r_ing.status_code == 201
    v1_audit = r_ing.json()["audit_run"]
    assert v1_audit["policy_version"] == 1
    assert v1_audit["verdict"] == "VIOLATION"

    # 2. Disable COERCIVE_COLLECTION_LANGUAGE -> creates Policy v2 (never mutates v1)
    r_tog = app_client.patch(
        "/api/v1/policies/rules/COERCIVE_COLLECTION_LANGUAGE/toggle",
        json={"enabled": False},
    )
    assert r_tog.status_code == 200
    assert r_tog.json()["policy_set"]["version"] == 2

    # 3. Re-auditing under active v2 yields SAFE
    r_v2 = app_client.post("/api/v1/audits/run", json={"external_call_id": "REPLAY-IMMUT-1"})
    assert r_v2.status_code == 200
    assert r_v2.json()["audit_run"]["policy_version"] == 2
    assert r_v2.json()["audit_run"]["verdict"] == "SAFE"

    # 4. Replaying historical v1 audit_run still reproduces VIOLATION bit-for-bit!
    r_replay = app_client.post(f"/api/v1/audits/{v1_audit['id']}/replay")
    assert r_replay.status_code == 200
    rep = r_replay.json()
    assert rep["matches_stored"] is True
    assert rep["stored"]["verdict"] == "VIOLATION"
    assert rep["replayed"]["verdict"] == "VIOLATION"
