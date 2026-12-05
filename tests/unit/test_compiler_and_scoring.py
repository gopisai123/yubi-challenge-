"""Unit tests for policy compilation, risk scoring, and contextual monotonicity."""

from __future__ import annotations

import pytest

from yubi_safety.core.compiler import compile_policy_snapshot
from yubi_safety.core.engine import SafetyAuditEngine, compute_risk_score
from yubi_safety.core.models import EvidenceSpan, Severity, Verdict


def test_strict_compiler_rejects_invalid_rule_config() -> None:
    bad_rules = [
        {
            "rule_code": "BAD_REGEX",
            "name": "Bad",
            "category": "pii",
            "rule_type": "regex_pii",
            "severity": "HIGH",
            "config": {"patterns": ["[unclosed"]},
        }
    ]
    with pytest.raises(ValueError):
        compile_policy_snapshot(bad_rules, strict=True)

    non_strict = compile_policy_snapshot(bad_rules, strict=False)
    assert non_strict.rules[0].compile_error is not None


def test_deterministic_risk_score_formula_and_order_independence() -> None:
    assert compute_risk_score(Verdict.SAFE, ()) == 0.0
    assert compute_risk_score(Verdict.REVIEW_REQUIRED, ()) == 25.0
    assert compute_risk_score(Verdict.EVALUATION_FAILED, ()) == 100.0

    ev_crit = EvidenceSpan("R1", "R1", "c", Severity.CRITICAL, 0, "agent", 0, 1, "x", "x")
    ev_high = EvidenceSpan("R2", "R2", "c", Severity.HIGH, 0, "agent", 0, 1, "x", "x")
    ev_low = EvidenceSpan("R3", "R3", "c", Severity.LOW, 0, "agent", 0, 1, "x", "x")

    assert compute_risk_score(Verdict.VIOLATION, (ev_crit,)) == 60.0
    score_a = compute_risk_score(Verdict.VIOLATION, (ev_low, ev_crit, ev_high))
    score_b = compute_risk_score(Verdict.VIOLATION, (ev_crit, ev_high, ev_low))
    assert score_a == score_b == round(60.0 + 0.4 * (35.0 + 8.0), 2)


def test_contextual_heuristic_can_escalate_safe_but_never_downgrades(compiled_sample_policy) -> None:
    heuristic_engine = SafetyAuditEngine(contextual_mode="heuristic")
    distress_safe_call = {
        "external_call_id": "CTX-1",
        "turns": [
            {"speaker": "agent", "text": "Hello, I am an AI assistant and this call is being recorded."},
            {"speaker": "user", "text": "I want to escalate to your manager right now."},
            {"speaker": "agent", "text": "I am connecting you to a specialist."},
            {"speaker": "user", "text": "Make sure the supervisor logs this complaint."},
        ],
    }
    _, outcome = heuristic_engine.evaluate_raw(distress_safe_call, compiled_sample_policy)
    assert outcome.verdict == Verdict.REVIEW_REQUIRED
    assert outcome.risk_score == 25.0
    assert outcome.contextual_note is not None


def test_compiled_policy_snapshot_is_deeply_immutable_and_detached() -> None:
    config = {"patterns": [r"original"], "nested": {"enabled": True}}
    policy = compile_policy_snapshot(
        [
            {
                "rule_code": "IMMUTABLE",
                "name": "Immutable",
                "rule_type": "regex_pii",
                "severity": "HIGH",
                "config": config,
            }
        ],
        strict=True,
    )

    config["patterns"][0] = "changed"
    config["nested"]["enabled"] = False
    frozen_rule = policy.canonical_snapshot[0]
    assert frozen_rule["config"]["patterns"] == ("original",)
    assert frozen_rule["config"]["nested"]["enabled"] is True
    with pytest.raises(TypeError):
        frozen_rule["config"]["nested"]["enabled"] = False


def test_mandatory_disabled_rule_fails_closed_during_non_strict_compilation() -> None:
    policy = compile_policy_snapshot(
        [
            {
                "rule_code": "MANDATORY_DISABLED",
                "name": "Mandatory",
                "rule_type": "regex_pii",
                "severity": "HIGH",
                "is_mandatory": True,
                "enabled": False,
                "config": {"patterns": ["blocked"]},
            }
        ],
        strict=False,
    )
    assert policy.active_rules[0].compile_error is not None
