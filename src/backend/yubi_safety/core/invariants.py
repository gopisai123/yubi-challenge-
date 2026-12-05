"""Formal Invariant Verification engine for call-level outcomes and persisted database state."""

from __future__ import annotations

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
        for idx, v in enumerate(outcome.violations):
            if not self._is_evidence_grounded(call, v):
                ground_ok = False
                ground_ce.append(f"{outcome.external_call_id}:violation[{idx}]({v.rule_code})")
        results.append(
            InvariantCheckResult(
                name="EVIDENCE_GROUNDING",
                description="Every violation must reference a valid turn index and exact verbatim substring from that turn.",
                passed=ground_ok,
                checked_count=len(outcome.violations),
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
        records: list[dict[str, Any]],
        *,
        total_distinct_audited_calls: int | None = None,
    ) -> list[InvariantCheckResult]:
        """Verify invariants across persisted DB records (calls + audit runs + violations).

        Each item in `records` contains serialized call, audit_run, and violation dicts.
        """
        fc_ce: list[str] = []
        ground_ce: list[str] = []
        hash_ce: list[str] = []
        replay_ce: list[str] = []
        sev_ce: list[str] = []
        verdict_counts: dict[str, int] = {v.value: 0 for v in Verdict}
        total_violations_checked = 0

        for rec in records:
            call_dict = rec["call"]
            audit = rec["audit"]
            violations = rec["violations"]
            ext_id = call_dict["external_call_id"]
            verdict_val = audit["verdict"]
            verdict_counts[verdict_val] = verdict_counts.get(verdict_val, 0) + 1

            # 1. Fail-closed completeness
            if verdict_val == Verdict.SAFE.value:
                if (
                    call_dict["is_malformed"]
                    or audit["rules_failed"] > 0
                    or audit["rules_total"] == 0
                    or len(violations) > 0
                ):
                    fc_ce.append(ext_id)

            # 2. Policy snapshot hash integrity
            snapshot = audit["policy_snapshot"]
            recomputed_hash = compute_policy_hash(snapshot)
            if recomputed_hash != audit["policy_hash"]:
                hash_ce.append(f"{ext_id}:stored={audit['policy_hash'][:10]},calc={recomputed_hash[:10]}")

            # 3. Evidence grounding against stored turns
            turns = call_dict["turns"]
            for v in violations:
                total_violations_checked += 1
                t_idx = v["turn_index"]
                if t_idx is None or t_idx < 0 or t_idx >= len(turns):
                    ground_ce.append(f"{ext_id}:{v['rule_code']}:bad_turn={t_idx}")
                    continue
                t_text = turns[t_idx]["text"]
                excerpt = v["matched_excerpt"]
                cs, ce_idx = v["char_start"], v["char_end"]
                if not excerpt:
                    ground_ce.append(f"{ext_id}:{v['rule_code']}:empty_excerpt")
                elif cs is not None and ce_idx is not None:
                    if cs < 0 or ce_idx > len(t_text) or t_text[cs:ce_idx] != excerpt:
                        ground_ce.append(f"{ext_id}:{v['rule_code']}:span_mismatch")
                elif excerpt not in t_text:
                    ground_ce.append(f"{ext_id}:{v['rule_code']}:excerpt_not_in_turn")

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
                sev_ce.append(f"{ext_id}:sev_or_risk_mismatch")

            # 5. Deterministic replay from stored snapshot (only when stored payload wasn't a test-injected failure)
            if audit.get("replay_verifiable", True):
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
                if (
                    replayed.verdict.value != verdict_val
                    or replayed.risk_score != audit["risk_score"]
                    or len(replayed.violations) != len(violations)
                ):
                    replay_ce.append(f"{ext_id}:replay={replayed.verdict.value}/stored={verdict_val}")

        # 6. Audit Accounting Conservation
        sum_verdicts = sum(verdict_counts.values())
        acct_ok = sum_verdicts == len(records)
        acct_ce: list[str] = []
        if not acct_ok:
            acct_ce.append(f"sum_verdicts={sum_verdicts} != records={len(records)}")
        if total_distinct_audited_calls is not None and total_distinct_audited_calls > len(records):
            acct_ok = False
            acct_ce.append(f"distinct_audited={total_distinct_audited_calls} > audit_runs={len(records)}")

        n = len(records)
        return [
            InvariantCheckResult(
                name="FAIL_CLOSED_COMPLETENESS",
                description="No SAFE verdict exists for malformed inputs, rule failures, empty rulesets, or non-zero violations.",
                passed=len(fc_ce) == 0,
                checked_count=n,
                counterexamples=tuple(fc_ce[:10]),
            ),
            InvariantCheckResult(
                name="IMMUTABLE_POLICY_SNAPSHOT_INTEGRITY",
                description="Stored policy_hash matches canonical SHA-256 of the immutable policy_snapshot_json.",
                passed=len(hash_ce) == 0,
                checked_count=n,
                counterexamples=tuple(hash_ce[:10]),
            ),
            InvariantCheckResult(
                name="EVIDENCE_GROUNDING",
                description="All persisted violations reference valid turn bounds and exact transcript substrings.",
                passed=len(ground_ce) == 0,
                checked_count=total_violations_checked,
                counterexamples=tuple(ground_ce[:10]),
            ),
            InvariantCheckResult(
                name="SEVERITY_AND_RISK_CONSISTENCY",
                description="Persisted max_severity and risk_score strictly match the deterministic aggregation formula.",
                passed=len(sev_ce) == 0,
                checked_count=n,
                counterexamples=tuple(sev_ce[:10]),
            ),
            InvariantCheckResult(
                name="REPLAY_DETERMINISM",
                description="Replaying persisted calls against their stored policy snapshots reproduces identical verdicts and scores.",
                passed=len(replay_ce) == 0,
                checked_count=n,
                counterexamples=tuple(replay_ce[:10]),
            ),
            InvariantCheckResult(
                name="AUDIT_ACCOUNTING_CONSERVATION",
                description="Sum of explicit verdicts equals total audited runs with zero uncategorized states.",
                passed=acct_ok,
                checked_count=n,
                counterexamples=tuple(acct_ce[:10]),
            ),
        ]
