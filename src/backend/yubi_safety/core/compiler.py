"""Immutable policy snapshot compiler and cryptographic policy hashing."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from typing import Any, Mapping

from yubi_safety.core.evaluators import (
    AdversarialResilienceEvaluator,
    CompiledEvaluator,
    NumericClaimEvaluator,
    RegexPiiEvaluator,
    RuleSpec,
    SequenceEvaluator,
)
from yubi_safety.core.models import RuleType, Severity
from yubi_safety.core.normalizer import compute_sha256

_EVALUATOR_BUILDERS: dict[RuleType, type[Any]] = {
    RuleType.REGEX_PII: RegexPiiEvaluator,
    RuleType.SEQUENCE: SequenceEvaluator,
    RuleType.NUMERIC: NumericClaimEvaluator,
    RuleType.ADVERSARIAL: AdversarialResilienceEvaluator,
}


class FrozenDict(dict):
    """JSON-serializable dictionary that rejects mutation."""

    def _immutable(self, *_args: Any, **_kwargs: Any) -> None:
        raise TypeError("Compiled policy snapshots are immutable")

    __setitem__ = _immutable
    __delitem__ = _immutable
    clear = _immutable
    pop = _immutable
    popitem = _immutable
    setdefault = _immutable
    update = _immutable
    __ior__ = _immutable


def deep_freeze(value: Any) -> Any:
    """Copy JSON-like values into recursively immutable containers."""
    if isinstance(value, Mapping):
        return FrozenDict({key: deep_freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(deep_freeze(item) for item in value)
    return deepcopy(value)


def deep_thaw(value: Any) -> Any:
    """Return mutable JSON-serializable copies of frozen snapshot values."""
    if isinstance(value, Mapping):
        return {key: deep_thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [deep_thaw(item) for item in value]
    return deepcopy(value)


@dataclass(frozen=True)
class CompiledRuleEntry:
    """Single compiled rule or captured compile error for fail-closed handling."""

    rule_code: str
    rule_type: RuleType
    is_mandatory: bool
    enabled: bool
    evaluator: CompiledEvaluator | None
    compile_error: str | None = None


@dataclass(frozen=True)
class CompiledPolicySet:
    """Immutable compiled snapshot of a PolicySet version."""

    version: int
    name: str
    policy_hash: str
    canonical_snapshot: tuple[Mapping[str, Any], ...]
    rules: tuple[CompiledRuleEntry, ...]

    @property
    def active_rules(self) -> tuple[CompiledRuleEntry, ...]:
        return tuple(r for r in self.rules if r.enabled)

    @property
    def mandatory_active_count(self) -> int:
        return sum(1 for r in self.rules if r.enabled and r.is_mandatory)


def normalize_rule_dict(rule: dict[str, Any]) -> dict[str, Any]:
    """Produce canonical serializable dictionary for a rule snapshot."""
    return {
        "rule_code": str(rule["rule_code"]).strip(),
        "name": str(rule["name"]).strip(),
        "category": str(rule.get("category", "general")).strip(),
        "rule_type": RuleType(str(rule["rule_type"])).value,
        "severity": Severity(str(rule["severity"]).upper()).value,
        "is_mandatory": bool(rule.get("is_mandatory", True)),
        "enabled": bool(rule.get("enabled", True)),
        "config": deep_thaw(rule.get("config") or {}),
    }


def compute_policy_hash(canonical_rules: list[dict[str, Any]]) -> str:
    """Compute deterministic SHA-256 hash over sorted canonical rule dicts."""
    ordered = sorted(canonical_rules, key=lambda r: r["rule_code"])
    return compute_sha256(ordered)


def compile_policy_snapshot(
    rules_data: list[dict[str, Any]],
    *,
    version: int = 1,
    name: str = "default",
    strict: bool = False,
) -> CompiledPolicySet:
    """Compile a list of rule configurations into an immutable CompiledPolicySet.

    When `strict=True` (used on policy creation/editing), invalid rule configurations
    raise ValueError immediately. When `strict=False` (used during audit execution),
    invalid rules are retained with `compile_error` so the engine fails closed
    (`EVALUATION_FAILED`) rather than silently skipping a broken rule.
    """
    canonical_list: list[dict[str, Any]] = []
    compiled_entries: list[CompiledRuleEntry] = []

    sorted_input = sorted(rules_data, key=lambda r: str(r.get("rule_code", "")))
    for raw_rule in sorted_input:
        try:
            norm = normalize_rule_dict(raw_rule)
            if norm["is_mandatory"] and not norm["enabled"]:
                raise ValueError("mandatory rules cannot be disabled")
            canonical_list.append(norm)
            rule_type = RuleType(norm["rule_type"])
            spec = RuleSpec(
                rule_code=norm["rule_code"],
                name=norm["name"],
                category=norm["category"],
                rule_type=rule_type,
                severity=Severity(norm["severity"]),
                is_mandatory=norm["is_mandatory"],
                enabled=norm["enabled"],
                config=deep_freeze(norm["config"]),
            )
            builder = _EVALUATOR_BUILDERS[rule_type]
            evaluator = builder(spec)
            compiled_entries.append(
                CompiledRuleEntry(
                    rule_code=spec.rule_code,
                    rule_type=rule_type,
                    is_mandatory=spec.is_mandatory,
                    enabled=spec.enabled,
                    evaluator=evaluator,
                    compile_error=None,
                )
            )
        except Exception as exc:
            if strict:
                raise ValueError(f"Invalid rule configuration ({raw_rule.get('rule_code', '?')}): {exc}") from exc
            code = str(raw_rule.get("rule_code", "UNKNOWN_RULE"))
            canonical_list.append(
                {
                    "rule_code": code,
                    "name": str(raw_rule.get("name", code)),
                    "category": str(raw_rule.get("category", "general")),
                    "rule_type": str(raw_rule.get("rule_type", "regex_pii")),
                    "severity": str(raw_rule.get("severity", "HIGH")),
                    "is_mandatory": bool(raw_rule.get("is_mandatory", True)),
                    "enabled": bool(raw_rule.get("enabled", True)),
                    "config": raw_rule.get("config") or {},
                }
            )
            compiled_entries.append(
                CompiledRuleEntry(
                    rule_code=code,
                    rule_type=RuleType.REGEX_PII,
                    is_mandatory=bool(raw_rule.get("is_mandatory", True)),
                    enabled=bool(raw_rule.get("enabled", True))
                    or bool(raw_rule.get("is_mandatory", True)),
                    evaluator=None,
                    compile_error=str(exc),
                )
            )

    policy_hash = compute_policy_hash(canonical_list)
    return CompiledPolicySet(
        version=version,
        name=name,
        policy_hash=policy_hash,
        canonical_snapshot=tuple(
            deep_freeze(rule)
            for rule in sorted(canonical_list, key=lambda r: r["rule_code"])
        ),
        rules=tuple(compiled_entries),
    )
