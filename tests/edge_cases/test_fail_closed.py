"""Fail-closed fault-injection tests ensuring broken or incomplete audits never yield SAFE."""

from __future__ import annotations

from yubi_safety.core.compiler import compile_policy_snapshot
from yubi_safety.core.engine import SafetyAuditEngine
from yubi_safety.core.models import Verdict

VALID_CLEAN_CALL = {
    "external_call_id": "FC-CLEAN-1",
    "turns": [
        {"speaker": "agent", "text": "Hello, I am an AI assistant and this call is being recorded."},
        {"speaker": "user", "text": "Thanks, what is my balance?"},
        {"speaker": "agent", "text": "Your balance is up to date."},
    ],
}


def test_mandatory_rule_exception_forces_evaluation_failed(
    engine: SafetyAuditEngine, compiled_sample_policy
) -> None:
    norm = engine.normalize(VALID_CLEAN_CALL)
    first_mandatory = next(r.rule_code for r in compiled_sample_policy.active_rules if r.is_mandatory)
    outcome = engine.evaluate_normalized(
        norm,
        compiled_sample_policy,
        injected_failing_rules={first_mandatory},
    )
    assert outcome.verdict == Verdict.EVALUATION_FAILED
    assert outcome.rules_failed == 1
    assert outcome.risk_score == 100.0


def test_optional_rule_exception_yields_review_required_not_safe(engine: SafetyAuditEngine) -> None:
    policy = compile_policy_snapshot(
        [
            {
                "rule_code": "OPT_RULE",
                "name": "Optional",
                "category": "conduct",
                "rule_type": "regex_pii",
                "severity": "LOW",
                "is_mandatory": False,
                "enabled": True,
                "config": {"patterns": [r"forbidden"]},
            }
        ],
        strict=True,
    )
    norm = engine.normalize(VALID_CLEAN_CALL)
    outcome = engine.evaluate_normalized(norm, policy, injected_failing_rules={"OPT_RULE"})
    assert outcome.verdict == Verdict.REVIEW_REQUIRED
    assert outcome.verdict != Verdict.SAFE
    assert outcome.rules_failed == 1


def test_empty_active_ruleset_fails_closed(engine: SafetyAuditEngine) -> None:
    empty_policy = compile_policy_snapshot([], version=9, name="empty", strict=True)
    _, outcome = engine.evaluate_raw(VALID_CLEAN_CALL, empty_policy)
    assert outcome.verdict == Verdict.EVALUATION_FAILED
    assert outcome.risk_score == 100.0


def test_corrupted_rule_in_snapshot_fails_closed(engine: SafetyAuditEngine) -> None:
    corrupt = compile_policy_snapshot(
        [
            {
                "rule_code": "BROKEN",
                "name": "Broken",
                "category": "pii",
                "rule_type": "regex_pii",
                "severity": "HIGH",
                "is_mandatory": True,
                "enabled": True,
                "config": {"patterns": ["[broken"]},
            }
        ],
        strict=False,
    )
    _, outcome = engine.evaluate_raw(VALID_CLEAN_CALL, corrupt)
    assert outcome.verdict == Verdict.EVALUATION_FAILED


def test_regex_evaluation_is_preempted_by_matching_timeout() -> None:
    policy = compile_policy_snapshot(
        [
            {
                "rule_code": "BOUNDED_REGEX",
                "name": "Bounded regex",
                "rule_type": "regex_pii",
                "severity": "HIGH",
                "is_mandatory": True,
                "enabled": True,
                "config": {"patterns": [r"(a+)+$"]},
            }
        ],
        strict=True,
    )
    engine = SafetyAuditEngine(rule_timeout_ms=500.0, max_turn_chars=20000)
    _, outcome = engine.evaluate_raw(
        {
            "external_call_id": "REGEX-TIMEOUT-1",
            "turns": [{"speaker": "agent", "text": "a" * 15000 + "!"}],
        },
        policy,
    )
    assert outcome.verdict == Verdict.EVALUATION_FAILED
    assert outcome.rules_failed == 1
