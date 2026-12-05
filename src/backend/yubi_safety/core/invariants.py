"""Formal Invariant Verification engine for call-level outcomes and persisted database state."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from yubi_safety.core.compiler import CompiledPolicySet, compute_policy_hash
from yubi_safety.core.engine import SafetyAuditEngine, compute_risk_score, max_severity_of
from yubi_safety.core.models import (
    AuditOutcome,
    EvidenceSpan,
    NormalizedCall,
    RuleExecutionStatus,
    Severity,
    Verdict,
)


@dataclass(frozen=True)
class InvariantCheckResult:
    """Outcome of verifying one named formal invariant."""

    name: str
    description: str
    passed: bool
    checked_count: int
    counterexamples: tuple[str, ...] = ()


class InvariantVerifier:
    """Verifies critical safety, grounding, determinism, and accounting invariants."""

    def __init__(self, engine: SafetyAuditEngine | None = None) -> None:
        self._engine = engine or SafetyAuditEngine()

    def verify_outcome(
        self,
        call: NormalizedCall,
        outcome: AuditOutcome,
        policy: CompiledPolicySet,
    ) -> list[InvariantCheckResult]:
        """Verify all per-audit invariants on an in-memory AuditOutcome."""
        results: list[InvariantCheckResult] = []

        # 1. Fail-Closed Completeness
        safe_ok = True
        safe_ce: list[str] = []
        if outcome.verdict == Verdict.SAFE:
            if (
                call.is_malformed
                or outcome.rules_failed > 0
                or outcome.rules_total == 0
                or outcome.rules_executed < policy.mandatory_active_count
                or len(outcome.violations) > 0
            ):
                safe_ok = False
                safe_ce.append(outcome.external_call_id)
        results.append(
            InvariantCheckResult(
                name="FAIL_CLOSED_COMPLETENESS",
                description="SAFE requires valid input, >=1 active rule, 0 failures, all mandatory rules executed, and 0 violations.",
                passed=safe_ok,
                checked_count=1,
                counterexamples=tuple(safe_ce),
            )
        )

        # 2. No Silent Error Masking
        err_ok = True
        err_ce: list[str] = []
        mandatory_error = any(
            r.is_mandatory and r.status == RuleExecutionStatus.ERROR for r in outcome.rule_results
        )
        if (call.is_malformed or mandatory_error or outcome.rules_total == 0) and outcome.verdict != Verdict.EVALUATION_FAILED:
            err_ok = False
            err_ce.append(f"{outcome.external_call_id} (verdict={outcome.verdict.value})")
        results.append(
            InvariantCheckResult(
                name="NO_SILENT_ERROR_MASKING",
                description="Malformed inputs, empty rulesets, or mandatory rule errors must yield EVALUATION_FAILED.",
                passed=err_ok,
                checked_count=1,
                counterexamples=tuple(err_ce),
            )
        )

        # 3. Evidence Grounding
        ground_ok = True
        ground_ce: list[str] = []
        grounded_items = (*outcome.violations, *outcome.review_evidences)
        for idx, v in enumerate(grounded_items):
            if not self._is_evidence_grounded(call, v):
                ground_ok = False
                ground_ce.append(f"{outcome.external_call_id}:violation[{idx}]({v.rule_code})")
        results.append(
            InvariantCheckResult(
                name="EVIDENCE_GROUNDING",
                description="Every violation must reference a valid turn index and exact verbatim substring from that turn.",
                passed=ground_ok,
                checked_count=len(grounded_items),
                counterexamples=tuple(ground_ce),
            )
        )

        # 4. Severity & Verdict Monotonicity
        sev_ok = True
        sev_ce: list[str] = []
        expected_max = max_severity_of(outcome.violations)
        if outcome.violations:
            if outcome.verdict not in {Verdict.VIOLATION, Verdict.EVALUATION_FAILED}:
                sev_ok = False
                sev_ce.append(f"{outcome.external_call_id}:has_violations_but_verdict={outcome.verdict.value}")
            if outcome.max_severity != expected_max:
                sev_ok = False
                sev_ce.append(f"{outcome.external_call_id}:max_severity_mismatch")
        elif outcome.verdict == Verdict.VIOLATION:
            sev_ok = False
            sev_ce.append(f"{outcome.external_call_id}:VIOLATION_with_zero_violations")
        results.append(
            InvariantCheckResult(
                name="SEVERITY_MONOTONICITY",
                description="VIOLATION verdict and max_severity must monotonically reflect triggered violations.",
                passed=sev_ok,
                checked_count=1,
                counterexamples=tuple(sev_ce),
            )
        )

        # 5. Deterministic Risk Score Formula
        expected_risk = compute_risk_score(outcome.verdict, outcome.violations)
        risk_ok = (0.0 <= outcome.risk_score <= 100.0) and (outcome.risk_score == expected_risk)
        results.append(
            InvariantCheckResult(
                name="RISK_SCORE_DETERMINISM",
                description="Risk score must stay in [0, 100] and match the documented deterministic formula.",
                passed=risk_ok,
                checked_count=1,
                counterexamples=() if risk_ok else (f"{outcome.external_call_id}:got={outcome.risk_score},exp={expected_risk}",),
            )
        )

        # 6. Replay Determinism
        replay = self._engine.evaluate_normalized(call, policy)
        replay_ok = (
            replay.verdict == outcome.verdict
            and replay.risk_score == outcome.risk_score
            and replay.max_severity == outcome.max_severity
            and replay.policy_hash == outcome.policy_hash
            and replay.violations == outcome.violations
            and replay.review_evidences == outcome.review_evidences
        )
        results.append(
            InvariantCheckResult(
                name="REPLAY_DETERMINISM",
                description="Re-evaluating the same normalized call and policy snapshot yields identical verdict, score, and evidence.",
                passed=replay_ok,
                checked_count=1,
                counterexamples=() if replay_ok else (outcome.external_call_id,),
            )
        )

        return results

    @staticmethod
    def _is_evidence_grounded(call: NormalizedCall, evidence: EvidenceSpan) -> bool:
        if evidence.turn_index is None:
            return False
        if evidence.turn_index < 0 or evidence.turn_index >= len(call.turns):
            return False
        turn_text = call.turns[evidence.turn_index].text
        if not evidence.matched_excerpt:
            return False
        if evidence.char_start is not None and evidence.char_end is not None:
            if evidence.char_start < 0 or evidence.char_end > len(turn_text) or evidence.char_start >= evidence.char_end:
                return False
            return turn_text[evidence.char_start : evidence.char_end] == evidence.matched_excerpt
        return evidence.matched_excerpt in turn_text

    def verify_persisted_records(
        self,
        records: Iterable[dict[str, Any]],
        *,
        call_accounting: dict[str, Any] | None = None,
    ) -> list[InvariantCheckResult]:
        """Verify invariants across persisted DB records (calls + audit runs + violations).

        Records may be streamed; call-level accounting is supplied separately so
        transcripts and all ORM entities do not need to be held in memory together.
        """
        fc_ce: list[str] = []
        masking_ce: list[str] = []
        ground_ce: list[str] = []
        hash_ce: list[str] = []
        replay_ce: list[str] = []
        sev_ce: list[str] = []
        total_violations_checked = 0
        audit_status_counts: dict[str, int] = {}
        record_count = 0

        def append_example(target: list[str], example: str) -> None:
            if len(target) < 10:
                target.append(example)

        for rec in records:
            record_count += 1
            call_dict = rec["call"]
            audit = rec["audit"]
            violations = rec["violations"]
            review_evidences = audit.get("review_evidences", [])
            rule_results = audit.get("evaluation_results", [])
            ext_id = call_dict["external_call_id"]
            verdict_val = audit["verdict"]
            audit_status = audit.get("status", "UNKNOWN")
            audit_status_counts[audit_status] = audit_status_counts.get(audit_status, 0) + 1

            # 1. Fail-closed completeness
            mandatory_active_count = sum(
                1
                for rule in audit["policy_snapshot"]
                if rule.get("enabled", True) and rule.get("is_mandatory", True)
            )
            executed_mandatory_count = sum(
                1
                for result in rule_results
                if result.get("is_mandatory") and result.get("status") != "ERROR"
            )
            if verdict_val == Verdict.SAFE.value:
                if (
                    call_dict["is_malformed"]
                    or audit["rules_failed"] > 0
                    or audit["rules_total"] == 0
                    or executed_mandatory_count < mandatory_active_count
                    or len(violations) > 0
                ):
                    append_example(fc_ce, ext_id)

            mandatory_error = any(
                result.get("is_mandatory") and result.get("status") == "ERROR"
                for result in rule_results
            )
            if (
                call_dict["is_malformed"]
                or mandatory_error
                or audit["rules_total"] == 0
            ) and verdict_val != Verdict.EVALUATION_FAILED.value:
                append_example(masking_ce, f"{ext_id}:verdict={verdict_val}")

            # 2. Policy snapshot hash integrity
            snapshot = audit["policy_snapshot"]
            recomputed_hash = compute_policy_hash(snapshot)
            if recomputed_hash != audit["policy_hash"]:
                append_example(
                    hash_ce,
                    f"{ext_id}:stored={audit['policy_hash'][:10]},calc={recomputed_hash[:10]}",
                )

            # 3. Evidence grounding against stored turns
            turns = call_dict["turns"]
            for v in violations:
                total_violations_checked += 1
                t_idx = v["turn_index"]
                if t_idx is None or t_idx < 0 or t_idx >= len(turns):
                    append_example(ground_ce, f"{ext_id}:{v['rule_code']}:bad_turn={t_idx}")
                    continue
                t_text = turns[t_idx]["text"]
                excerpt = v["matched_excerpt"]
                cs, ce_idx = v["char_start"], v["char_end"]
                if not excerpt:
                    append_example(ground_ce, f"{ext_id}:{v['rule_code']}:empty_excerpt")
                elif cs is not None and ce_idx is not None:
                    if cs < 0 or ce_idx > len(t_text) or t_text[cs:ce_idx] != excerpt:
                        append_example(ground_ce, f"{ext_id}:{v['rule_code']}:span_mismatch")
                elif excerpt not in t_text:
                    append_example(ground_ce, f"{ext_id}:{v['rule_code']}:excerpt_not_in_turn")
            for evidence in review_evidences:
                total_violations_checked += 1
                t_idx = evidence["turn_index"]
                if t_idx is None or t_idx < 0 or t_idx >= len(turns):
                    append_example(ground_ce, f"{ext_id}:{evidence['rule_code']}:bad_review_turn={t_idx}")
                    continue
                text = turns[t_idx]["text"]
                start, end = evidence["char_start"], evidence["char_end"]
                excerpt = evidence["matched_excerpt"]
                if (
                    not excerpt
                    or start is None
                    or end is None
                    or start < 0
                    or end > len(text)
                    or text[start:end] != excerpt
                ):
                    append_example(ground_ce, f"{ext_id}:{evidence['rule_code']}:review_span_mismatch")

            # 4. Severity & risk score consistency
            ev_objs = [
                EvidenceSpan(
                    rule_code=v["rule_code"],
                    rule_name=v.get("rule_name", v["rule_code"]),
                    category=v.get("category", "general"),
                    severity=Severity(v["severity"]),
                    turn_index=v["turn_index"],
                    speaker=v["speaker"],
                    char_start=v["char_start"],
                    char_end=v["char_end"],
                    matched_excerpt=v["matched_excerpt"],
                    explanation=v["explanation"],
                )
                for v in violations
            ]
            v_enum = Verdict(verdict_val)
            exp_max = max_severity_of(ev_objs)
            exp_risk = compute_risk_score(v_enum, ev_objs)
            if (exp_max.value if exp_max else None) != audit["max_severity"] or audit["risk_score"] != exp_risk:
                append_example(sev_ce, f"{ext_id}:sev_or_risk_mismatch")

            # 5. Full deterministic replay, excluding nondeterministic duration fields
            if audit.get("replay_verifiable", True):
                if any("evidences" not in result for result in rule_results):
                    append_example(replay_ce, f"{ext_id}:legacy replay record lacks per-rule evidence")
                    continue
                raw_payload = call_dict.get("raw_payload") or {
                    "external_call_id": call_dict["external_call_id"],
                    "agent_id": call_dict["agent_id"],
                    "channel": call_dict["channel"],
                    "metadata": call_dict["metadata"],
                    "turns": turns,
                }
                _, _, replayed = self._engine.replay_from_snapshot(
                    raw_payload,
                    policy_snapshot=snapshot,
                    policy_version=audit["policy_version"],
                )
                expected = {
                    "status": audit["status"],
                    "verdict": verdict_val,
                    "risk_score": audit["risk_score"],
                    "max_severity": audit["max_severity"],
                    "policy_hash": audit["policy_hash"],
                    "transcript_hash": audit["transcript_hash"],
                    "engine_version": audit["engine_version"],
                    "policy_version": audit["policy_version"],
                    "policy_snapshot": snapshot,
                    "rules_total": audit["rules_total"],
                    "rules_executed": audit["rules_executed"],
                    "rules_failed": audit["rules_failed"],
                    "failure_reason": audit["failure_reason"],
                    "contextual_note": audit["contextual_note"],
                    "evaluation_results": _stable_rule_results(rule_results),
                    "violations": [_stable_evidence(v) for v in violations],
                    "review_evidences": [_stable_evidence(v) for v in review_evidences],
                }
                actual = _outcome_comparison(replayed, raw_payload)
                if actual != expected:
                    append_example(replay_ce, f"{ext_id}:full replay differs from persisted result")

        accounting = call_accounting or {}
        total_calls = int(accounting.get("total_calls", record_count))
        state_counts: dict[str, int] = accounting.get("state_counts", {})
        accounted_calls = sum(state_counts.values()) if state_counts else record_count
        distinct_audited_calls = int(accounting.get("distinct_audited_calls", record_count))
        accounting_examples = list(accounting.get("counterexamples", []))[:10]
        terminal_states = {"COMPLETED", "FAILED", "SKIPPED", "PENDING"}
        invalid_states = [state for state in state_counts if state not in terminal_states]
        if invalid_states:
            append_example(accounting_examples, f"unknown call states: {invalid_states}")
        if accounted_calls != total_calls:
            append_example(accounting_examples, f"states={accounted_calls} != calls={total_calls}")
        if distinct_audited_calls != state_counts.get("COMPLETED", 0) + state_counts.get("FAILED", 0):
            append_example(
                accounting_examples,
                "audited call count does not equal COMPLETED plus FAILED call states",
            )
        if sum(audit_status_counts.values()) != record_count:
            append_example(accounting_examples, "audit run status counts do not reconcile")
        if any(state not in {"COMPLETED", "FAILED"} for state in audit_status_counts):
            append_example(accounting_examples, f"nonterminal audit run status: {audit_status_counts}")

        completeness_examples = list(accounting.get("counterexamples", []))[:10]
        for state in invalid_states:
            append_example(completeness_examples, f"unknown call state: {state}")
        if state_counts.get("SKIPPED", 0):
            append_example(completeness_examples, f"{state_counts['SKIPPED']} calls have explicitly skipped audits")
        if state_counts.get("PENDING", 0):
            append_example(completeness_examples, f"{state_counts['PENDING']} calls remain pending")

        n = record_count
        return [
            InvariantCheckResult(
                name="FAIL_CLOSED_COMPLETENESS",
                description="SAFE requires valid input, every mandatory rule executed, and no failures or violations.",
                passed=len(fc_ce) == 0,
                checked_count=n,
                counterexamples=tuple(fc_ce),
            ),
            InvariantCheckResult(
                name="NO_SILENT_ERROR_MASKING",
                description="Malformed calls, empty rulesets, and mandatory evaluator errors must never be reported as SAFE.",
                passed=len(masking_ce) == 0,
                checked_count=n,
                counterexamples=tuple(masking_ce),
            ),
            InvariantCheckResult(
                name="CALL_AUDIT_COMPLETENESS",
                description="Every persisted call must have a terminal audit attempt; skipped and pending calls are surfaced.",
                passed=len(completeness_examples) == 0,
                checked_count=total_calls,
                counterexamples=tuple(completeness_examples),
            ),
            InvariantCheckResult(
                name="IMMUTABLE_POLICY_SNAPSHOT_INTEGRITY",
                description="Stored policy_hash matches canonical SHA-256 of the immutable policy_snapshot_json.",
                passed=len(hash_ce) == 0,
                checked_count=n,
                counterexamples=tuple(hash_ce),
            ),
            InvariantCheckResult(
                name="EVIDENCE_GROUNDING",
                description="Persisted violations and review evidence reference valid turns and exact transcript spans.",
                passed=len(ground_ce) == 0,
                checked_count=total_violations_checked,
                counterexamples=tuple(ground_ce),
            ),
            InvariantCheckResult(
                name="SEVERITY_AND_RISK_CONSISTENCY",
                description="Persisted max_severity and risk_score strictly match the deterministic aggregation formula.",
                passed=len(sev_ce) == 0,
                checked_count=n,
                counterexamples=tuple(sev_ce),
            ),
            InvariantCheckResult(
                name="REPLAY_DETERMINISM",
                description="Replaying persisted calls against their stored policy snapshots reproduces identical verdicts and scores.",
                passed=len(replay_ce) == 0,
                checked_count=n,
                counterexamples=tuple(replay_ce),
            ),
            InvariantCheckResult(
                name="AUDIT_ACCOUNTING_CONSERVATION",
                description="Call terminal states, distinct audited calls, and terminal audit-run states reconcile.",
                passed=len(accounting_examples) == 0,
                checked_count=total_calls,
                counterexamples=tuple(accounting_examples),
            ),
        ]


def _stable_evidence(evidence: dict[str, Any]) -> dict[str, Any]:
    return {
        "rule_code": evidence["rule_code"],
        "rule_name": evidence["rule_name"],
        "category": evidence["category"],
        "severity": evidence["severity"],
        "turn_index": evidence["turn_index"],
        "speaker": evidence["speaker"],
        "char_start": evidence["char_start"],
        "char_end": evidence["char_end"],
        "matched_excerpt": evidence["matched_excerpt"],
        "explanation": evidence["explanation"],
        "review_required": bool(evidence.get("review_required", False)),
    }


def _stable_rule_results(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "rule_code": result["rule_code"],
            "rule_type": result["rule_type"],
            "is_mandatory": result["is_mandatory"],
            "status": result["status"],
            "violation_count": result["violation_count"],
            "error_message": result.get("error_message"),
            "evidences": [_stable_evidence(evidence) for evidence in result.get("evidences", [])],
        }
        for result in results
    ]


def _outcome_comparison(outcome: AuditOutcome, raw_payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": outcome.status.value,
        "verdict": outcome.verdict.value,
        "risk_score": outcome.risk_score,
        "max_severity": outcome.max_severity.value if outcome.max_severity else None,
        "policy_hash": outcome.policy_hash,
        "transcript_hash": outcome.payload_hash,
        "engine_version": outcome.engine_version,
        "policy_version": outcome.policy_version,
        "policy_snapshot": outcome.policy_snapshot,
        "rules_total": outcome.rules_total,
        "rules_executed": outcome.rules_executed,
        "rules_failed": outcome.rules_failed,
        "failure_reason": outcome.failure_reason,
        "contextual_note": outcome.contextual_note,
        "evaluation_results": _stable_rule_results(
            [
                {
                    "rule_code": result.rule_code,
                    "rule_type": result.rule_type.value,
                    "is_mandatory": result.is_mandatory,
                    "status": result.status.value,
                    "violation_count": len(result.evidences),
                    "error_message": result.error_message,
                    "evidences": [
                        {
                            "rule_code": evidence.rule_code,
                            "rule_name": evidence.rule_name,
                            "category": evidence.category,
                            "severity": evidence.severity.value,
                            "turn_index": evidence.turn_index,
                            "speaker": evidence.speaker,
                            "char_start": evidence.char_start,
                            "char_end": evidence.char_end,
                            "matched_excerpt": evidence.matched_excerpt,
                            "explanation": evidence.explanation,
                            "review_required": evidence.review_required,
                        }
                        for evidence in result.evidences
                    ],
                }
                for result in outcome.rule_results
            ]
        ),
        "violations": [
            {
                "rule_code": evidence.rule_code,
                "rule_name": evidence.rule_name,
                "category": evidence.category,
                "severity": evidence.severity.value,
                "turn_index": evidence.turn_index,
                "speaker": evidence.speaker,
                "char_start": evidence.char_start,
                "char_end": evidence.char_end,
                "matched_excerpt": evidence.matched_excerpt,
                "explanation": evidence.explanation,
                "review_required": evidence.review_required,
            }
            for evidence in outcome.violations
        ],
        "review_evidences": [
            {
                "rule_code": evidence.rule_code,
                "rule_name": evidence.rule_name,
                "category": evidence.category,
                "severity": evidence.severity.value,
                "turn_index": evidence.turn_index,
                "speaker": evidence.speaker,
                "char_start": evidence.char_start,
                "char_end": evidence.char_end,
                "matched_excerpt": evidence.matched_excerpt,
                "explanation": evidence.explanation,
                "review_required": evidence.review_required,
            }
            for evidence in outcome.review_evidences
        ],
    }
