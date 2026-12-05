"""Smoke test for the real HTTP API benchmark path."""

from yubi_safety.benchmark.api_runner import execute_api_benchmark


def test_http_api_benchmark_accounts_for_all_submitted_calls() -> None:
    report = execute_api_benchmark(
        total_calls=40,
        batch_size=10,
        seed=7,
        include_duplicates_and_conflicts=True,
    )
    assert report["mode"] == "HTTP_API"
    assert report["status"] == "COMPLETED"
    assert report["total_attempted"] == report["submitted_calls"]
    assert (
        report["succeeded_count"]
        + report["replayed_count"]
        + report["conflict_count"]
        + report["failed_count"]
        == report["total_attempted"]
    )
