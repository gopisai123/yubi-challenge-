"""CLI entrypoint for reproducible 100k synthetic benchmarks."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from yubi_safety.benchmark.runner import execute_benchmark
from yubi_safety.config import get_settings
from yubi_safety.core.engine import SafetyAuditEngine


def main() -> None:
    parser = argparse.ArgumentParser(description="Yubi Safety Intelligence Benchmark CLI")
    parser.add_argument("--mode", choices=["ENGINE_ONLY", "END_TO_END"], default="ENGINE_ONLY")
    parser.add_argument("--calls", type=int, default=100_000)
    parser.add_argument("--batch-size", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--profile", choices=["active", "baseline", "strict_zero_waiver"], default="baseline")
    parser.add_argument("--no-dups", action="store_true", help="Disable injected duplicate/conflict calls")
    args = parser.parse_args()

    settings = get_settings()
    policies_path = Path(settings.data_dir) / "sample_policies.json"
    baseline_rules = json.loads(policies_path.read_text(encoding="utf-8"))["rules"]

    engine = SafetyAuditEngine(contextual_mode="disabled")
    result = execute_benchmark(
        mode=args.mode,
        total_calls=args.calls,
        batch_size=args.batch_size,
        seed=args.seed,
        policy_profile=args.profile,
        baseline_rules=baseline_rules,
        engine=engine,
        include_duplicates_and_conflicts=not args.no_dups,
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
