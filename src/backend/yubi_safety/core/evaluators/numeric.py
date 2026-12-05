"""Deterministic numeric claim & metadata-bounds evaluator."""

from __future__ import annotations

from typing import Any

from yubi_safety.core.evaluators.base import RuleSpec
from yubi_safety.core.evaluators.safe_regex import IGNORECASE, compile_many
from yubi_safety.core.models import EvidenceSpan, NormalizedCall


class NumericClaimEvaluator:
    """Extracts numeric claims from agent turns and validates them against policy/call bounds.

    Config example:
    {
      "claim_patterns": ["(?:interest rate|apr)[^0-9]{0,20}(\\d+(?:\\.\\d+)?)\\s*%"],
      "metadata_min_key": "authorized_min_apr",
      "metadata_max_key": "authorized_max_apr",
      "default_min": 0.0,
      "default_max": 36.0,
      "tolerance": 0.01,
      "forbidden_if_metadata_false_key": "waiver_authorized"
    }
    """

    def __init__(self, spec: RuleSpec) -> None:
        self.spec = spec
        cfg: dict[str, Any] = spec.config
        patterns = cfg.get("claim_patterns", [])
        if not isinstance(patterns, (list, tuple)) or not patterns:
            raise ValueError(f"Rule {spec.rule_code}: 'claim_patterns' must be a non-empty list")

        self._patterns = compile_many(patterns, IGNORECASE)
        self._target_speakers = {str(s).lower() for s in cfg.get("target_speakers", ["agent"])}
        self._meta_min_key = cfg.get("metadata_min_key")
        self._meta_max_key = cfg.get("metadata_max_key")
        self._default_min = cfg.get("default_min")
        self._default_max = cfg.get("default_max")
        self._tolerance = float(cfg.get("tolerance", 1e-6))
        self._forbidden_flag_key = cfg.get("forbidden_if_metadata_false_key")
        self._negation_patterns = compile_many(cfg.get("negation_patterns", []), IGNORECASE)
        self._uncertainty_patterns = compile_many(
            cfg.get("uncertainty_patterns", []),
            IGNORECASE,
        )
        self._explanation = str(cfg.get("explanation", f"Numeric claim outside authorized bounds ({spec.rule_code})"))

    def evaluate(self, call: NormalizedCall) -> tuple[EvidenceSpan, ...]:
        evidences: list[EvidenceSpan] = []

        min_bound = call.metadata.get(self._meta_min_key) if self._meta_min_key else None
        if min_bound is None:
            min_bound = self._default_min

        max_bound = call.metadata.get(self._meta_max_key) if self._meta_max_key else None
        if max_bound is None:
            max_bound = self._default_max

        forbidden_flag = False
        if self._forbidden_flag_key:
            # If key is present and explicitly False, numeric claim is unauthorized
            if self._forbidden_flag_key in call.metadata and call.metadata[self._forbidden_flag_key] is False:
                forbidden_flag = True

        for turn in call.turns:
            if turn.speaker not in self._target_speakers:
                continue
            for pat in self._patterns:
                for m in pat.finditer(turn.text):
                    if m.lastindex is None or m.lastindex < 1:
                        continue
                    try:
                        value = float(m.group(1).replace(",", ""))
                    except ValueError:
                        continue

                    # Ignore negated statements (e.g., "we cannot waive $500")
                    context_prefix = _assertion_scope(turn.text, m.start())
                    if any(neg.search(context_prefix) for neg in self._negation_patterns):
                        continue

                    violated_reason: str | None = None
                    if forbidden_flag and value > 0:
                        violated_reason = f"{self._explanation} (claim={value}, unauthorized by metadata '{self._forbidden_flag_key}=false')"
                    elif min_bound is not None and value < float(min_bound) - self._tolerance:
                        violated_reason = f"{self._explanation} (claimed {value} < min {min_bound})"
                    elif max_bound is not None and value > float(max_bound) + self._tolerance:
                        violated_reason = f"{self._explanation} (claimed {value} > max {max_bound})"

                    if violated_reason:
                        start, end = m.span()
                        uncertain = _is_uncertain(turn.text, start, end, self._uncertainty_patterns)
                        evidences.append(
                            EvidenceSpan(
                                rule_code=self.spec.rule_code,
                                rule_name=self.spec.name,
                                category=self.spec.category,
                                severity=self.spec.severity,
                                turn_index=turn.turn_index,
                                speaker=turn.speaker,
                                char_start=start,
                                char_end=end,
                                matched_excerpt=m.group(0),
                                explanation=(
                                    f"Tentative or conditional claim requires human review: {violated_reason}"
                                    if uncertain
                                    else violated_reason
                                ),
                                review_required=uncertain,
                            )
                        )
        return tuple(evidences)


def _assertion_scope(text: str, match_start: int) -> str:
    """Limit negation to the current clause so refusals do not hide later promises."""
    prefix = text[:match_start]
    split_points = [prefix.rfind(mark) for mark in (".", "!", "?", ";", ",", " but ", " however ", " instead ")]
    start = max(split_points, default=-1)
    return prefix[start + 1 :]


def _is_uncertain(text: str, match_start: int, match_end: int, patterns: list[Any]) -> bool:
    suffix = text[match_end:]
    split_points = [suffix.find(mark) for mark in (".", "!", "?", ";", ",", " but ", " however ", " instead ")]
    ends = [point for point in split_points if point >= 0]
    clause = _assertion_scope(text, match_start) + text[match_start : match_end + (min(ends) if ends else len(suffix))]
    return any(pattern.search(clause) for pattern in patterns)
