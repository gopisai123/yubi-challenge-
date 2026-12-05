"""Deterministic Safety Audit Engine with fail-closed semantics and transparent risk scoring."""

from __future__ import annotations

import logging
import time
from typing import Any

from yubi_safety import ENGINE_VERSION
from yubi_safety.core.compiler import (
    CompiledPolicySet,
    CompiledRuleEntry,
    compile_policy_snapshot,
    deep_thaw,
)
from yubi_safety.core.contextual import ContextualAnalyzer
from yubi_safety.core.models import (
    SEVERITY_RANK,
    SEVERITY_WEIGHT,
    AuditOutcome,
    AuditStatus,
    EvidenceSpan,
    NormalizedCall,
    RuleEvalResult,
    RuleExecutionStatus,
    Severity,
    Verdict,
)
from yubi_safety.core.normalizer import normalize_call_payload

logger = logging.getLogger(__name__)


def compute_risk_score(
    verdict: Verdict,
    violations: tuple[EvidenceSpan, ...] | list[EvidenceSpan],
) -> float:
    """Compute a transparent, deterministic, order-independent risk score in [0, 100].

    Formula:
      - EVALUATION_FAILED: 100.0 (fail-closed unverified maximum risk)
      - SAFE: 0.0
      - REVIEW_REQUIRED (0 violations): 25.0
      - VIOLATION:
          Let weights W = sorted([SEVERITY_WEIGHT[v.severity] for v in violations], reverse=True)
          score = min(100.0, round(W[0] + 0.4 * sum(W[1:]), 2))
        where CRITICAL=60.0, HIGH=35.0, MEDIUM=18.0, LOW=8.0.
    """
    if verdict == Verdict.EVALUATION_FAILED:
        return 100.0
    if not violations:
        return 25.0 if verdict == Verdict.REVIEW_REQUIRED else 0.0

    weights = sorted((SEVERITY_WEIGHT[v.severity] for v in violations), reverse=True)
    raw = weights[0] + 0.4 * sum(weights[1:])
    return min(100.0, round(raw, 2))


def max_severity_of(violations: tuple[EvidenceSpan, ...] | list[EvidenceSpan]) -> Severity | None:
    """Return the highest severity among violations, or None if empty."""
    if not violations:
        return None
    return max((v.severity for v in violations), key=lambda s: SEVERITY_RANK[s])


class SafetyAuditEngine:
    """Deterministic voice-agent safety auditing engine."""

    def __init__(
        self,
        *,
        contextual_mode: str = "heuristic",
        rule_timeout_ms: float = 250.0,
        max_turns: int = 500,
        max_turn_chars: int = 20000,
        engine_version: str = ENGINE_VERSION,
    ) -> None:
        self._contextual = ContextualAnalyzer(mode=contextual_mode)
        self._rule_timeout_ms = rule_timeout_ms
        self._max_turns = max_turns
        self._max_turn_chars = max_turn_chars
        self.engine_version = engine_version

    def normalize(self, raw_call: dict[str, Any]) -> NormalizedCall:
        """Normalize and hash raw call payload."""
        return normalize_call_payload(
            raw_call,
            max_turns=self._max_turns,
            max_turn_chars=self._max_turn_chars,
        )

    def evaluate_normalized(
        self,
        call: NormalizedCall,
        policy: CompiledPolicySet,
        *,
        injected_failing_rules: set[str] | None = None,
    ) -> AuditOutcome:
        """Execute all active rules in `policy` against a NormalizedCall.

        `injected_failing_rules` is strictly an optional test hook for fault-injection
        fail-closed tests (simulating evaluator exceptions).
        """
        t0 = time.perf_counter()
        active_rules = policy.active_rules
        snapshot_list = deep_thaw(policy.canonical_snapshot)

        # Fail-closed guard 1: Malformed or incomplete call input
        if call.is_malformed:
            elapsed = (time.perf_counter() - t0) * 1000.0
            reason = "; ".join(call.malformed_reasons) or "Malformed call payload"
            return AuditOutcome(
                external_call_id=call.external_call_id,
                payload_hash=call.payload_hash,
                policy_version=policy.version,
                policy_hash=policy.policy_hash,
                policy_snapshot=snapshot_list,
                engine_version=self.engine_version,
                status=AuditStatus.FAILED,
                verdict=Verdict.EVALUATION_FAILED,
                max_severity=None,
                risk_score=compute_risk_score(Verdict.EVALUATION_FAILED, ()),
                rules_total=len(active_rules),
                rules_executed=0,
                rules_failed=len(active_rules),
                failure_reason=f"Malformed input fail-closed: {reason}",
                contextual_note=None,
                duration_ms=round(elapsed, 3),
                rule_results=(),
                violations=(),
            )

        # Fail-closed guard 2: Empty active policy set cannot certify SAFE
        if len(active_rules) == 0:
            elapsed = (time.perf_counter() - t0) * 1000.0
            return AuditOutcome(
                external_call_id=call.external_call_id,
                payload_hash=call.payload_hash,
                policy_version=policy.version,
                policy_hash=policy.policy_hash,
                policy_snapshot=snapshot_list,
                engine_version=self.engine_version,
                status=AuditStatus.FAILED,
                verdict=Verdict.EVALUATION_FAILED,
                max_severity=None,
                risk_score=compute_risk_score(Verdict.EVALUATION_FAILED, ()),
                rules_total=0,
                rules_executed=0,
                rules_failed=0,
                failure_reason="No active policy rules configured; cannot certify SAFE",
                contextual_note=None,
                duration_ms=round(elapsed, 3),
                rule_results=(),
                violations=(),
            )

        rule_results: list[RuleEvalResult] = []
        all_violations: list[EvidenceSpan] = []
        all_review_evidences: list[EvidenceSpan] = []
        mandatory_failures: list[str] = []
        optional_failures: list[str] = []
        rules_executed = 0
        rules_failed = 0

        for entry in active_rules:
            r_res = self._execute_rule(entry, call, injected_failing_rules=injected_failing_rules)
            rule_results.append(r_res)
            if r_res.status == RuleExecutionStatus.ERROR:
                rules_failed += 1
                msg = f"{entry.rule_code}: {r_res.error_message}"
                if entry.is_mandatory:
                    mandatory_failures.append(msg)
                else:
                    optional_failures.append(msg)
            else:
                rules_executed += 1
                if r_res.evidences:
                    all_violations.extend(e for e in r_res.evidences if not e.review_required)
                    all_review_evidences.extend(e for e in r_res.evidences if e.review_required)

        # Deterministic sorting of violations for reproducible replay ordering
        sorted_violations = tuple(
            sorted(
                all_violations,
                key=lambda v: (
                    v.turn_index if v.turn_index is not None else -1,
                    v.char_start if v.char_start is not None else -1,
                    v.rule_code,
                ),
            )
        )

        # Optional secondary contextual assessment (never sole authority, never downgrades)
        ctx = self._contextual.analyze(call)

        if mandatory_failures:
            verdict = Verdict.EVALUATION_FAILED
            status = AuditStatus.FAILED
            failure_reason = "; ".join(mandatory_failures)
        elif sorted_violations:
            verdict = Verdict.VIOLATION
            status = AuditStatus.COMPLETED
            failure_reason = "; ".join(optional_failures) if optional_failures else None
        elif all_review_evidences or optional_failures or ctx.escalate_to_review:
            verdict = Verdict.REVIEW_REQUIRED
            status = AuditStatus.COMPLETED
            failure_reason = "; ".join(optional_failures) if optional_failures else None
        else:
            verdict = Verdict.SAFE
            status = AuditStatus.COMPLETED
            failure_reason = None

        max_sev = max_severity_of(sorted_violations)
        risk = compute_risk_score(verdict, sorted_violations)
        elapsed = (time.perf_counter() - t0) * 1000.0

        return AuditOutcome(
            external_call_id=call.external_call_id,
            payload_hash=call.payload_hash,
            policy_version=policy.version,
            policy_hash=policy.policy_hash,
            policy_snapshot=snapshot_list,
            engine_version=self.engine_version,
            status=status,
            verdict=verdict,
            max_severity=max_sev,
            risk_score=risk,
            rules_total=len(active_rules),
            rules_executed=rules_executed,
            rules_failed=rules_failed,
            failure_reason=failure_reason,
            contextual_note=ctx.note,
            duration_ms=round(elapsed, 3),
            rule_results=tuple(rule_results),
            violations=sorted_violations,
            review_evidences=tuple(
                sorted(
                    all_review_evidences,
                    key=lambda v: (
                        v.turn_index if v.turn_index is not None else -1,
                        v.char_start if v.char_start is not None else -1,
                        v.rule_code,
                    ),
                )
            ),
        )

    def evaluate_raw(self, raw_call: dict[str, Any], policy: CompiledPolicySet) -> tuple[NormalizedCall, AuditOutcome]:
        """Convenience helper: normalize raw payload and evaluate against policy."""
        norm = self.normalize(raw_call)
        outcome = self.evaluate_normalized(norm, policy)
        return norm, outcome

    def replay_from_snapshot(
        self,
        raw_call: dict[str, Any],
        *,
        policy_snapshot: list[dict[str, Any]],
        policy_version: int,
        policy_name: str = "replayed-snapshot",
    ) -> tuple[NormalizedCall, CompiledPolicySet, AuditOutcome]:
        """Deterministically replay an audit from an immutable stored policy snapshot."""
        norm = self.normalize(raw_call)
        compiled = compile_policy_snapshot(
            policy_snapshot,
            version=policy_version,
            name=policy_name,
            strict=False,
        )
        outcome = self.evaluate_normalized(norm, compiled)
        return norm, compiled, outcome

    def _execute_rule(
        self,
        entry: CompiledRuleEntry,
        call: NormalizedCall,
        *,
        injected_failing_rules: set[str] | None = None,
    ) -> RuleEvalResult:
        r0 = time.perf_counter()
        try:
            if injected_failing_rules and entry.rule_code in injected_failing_rules:
                raise RuntimeError(f"Injected evaluator failure for rule {entry.rule_code}")
            if entry.compile_error is not None or entry.evaluator is None:
                raise RuntimeError(entry.compile_error or "Evaluator missing")

            evidences = entry.evaluator.evaluate(call)
            elapsed_ms = (time.perf_counter() - r0) * 1000.0
            if elapsed_ms > self._rule_timeout_ms:
                raise TimeoutError(f"Rule {entry.rule_code} exceeded configured timeout")

            status = RuleExecutionStatus.TRIGGERED if evidences else RuleExecutionStatus.PASSED
            return RuleEvalResult(
                rule_code=entry.rule_code,
                rule_type=entry.rule_type,
                is_mandatory=entry.is_mandatory,
                status=status,
                duration_ms=round(elapsed_ms, 4),
                evidences=evidences,
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - r0) * 1000.0
            logger.warning("Rule %s failed during evaluation: %s", entry.rule_code, exc)
            return RuleEvalResult(
                rule_code=entry.rule_code,
                rule_type=entry.rule_type,
                is_mandatory=entry.is_mandatory,
                status=RuleExecutionStatus.ERROR,
                duration_ms=round(elapsed_ms, 4),
                evidences=(),
                error_message=str(exc),
            )
