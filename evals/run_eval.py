"""Offline evaluation harness across all synthetic scenarios."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from app.agent import diagnose
from app.config import SCENARIOS_DIR


def evaluate_all(*, offline: bool = True) -> dict[str, Any]:
    manifest = json.loads((SCENARIOS_DIR / "manifest.json").read_text(encoding="utf-8"))
    entries = manifest.get("scenarios", [])

    rows: list[dict[str, Any]] = []
    tp = fp = fn = 0
    verifier_approved = 0
    dry_run_applicable = 0
    dry_run_passed = 0
    total_latency = 0.0

    for entry in entries:
        state = json.loads((SCENARIOS_DIR / entry["file"]).read_text(encoding="utf-8"))
        report = diagnose(
            state,
            entry["query"],
            scenario_id=entry["id"],
            force_offline=offline,
        )
        expected = set(entry.get("expected_categories") or [])
        predicted = {f.category for f in report.confirmed_findings}

        tp += len(expected & predicted)
        fp += len(predicted - expected)
        fn += len(expected - predicted)
        total_latency += report.latency_ms

        if report.verification.approved:
            verifier_approved += 1
        if report.dry_run and report.dry_run.simulated:
            dry_run_applicable += 1
            if report.dry_run.passed:
                dry_run_passed += 1

        passed = (expected == predicted) and report.verification.approved
        rows.append(
            {
                "id": entry["id"],
                "passed": passed,
                "expected": sorted(expected),
                "predicted": sorted(predicted),
                "verifier_approved": report.verification.approved,
                "dry_run_passed": report.dry_run.passed if report.dry_run else None,
                "latency_ms": report.latency_ms,
            }
        )

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    exact_match = sum(1 for r in rows if r["passed"])
    n = len(rows) or 1

    return {
        "total": len(rows),
        "exact_match": exact_match,
        "exact_match_rate": round(exact_match / n, 3),
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "verifier_pass_rate": round(verifier_approved / n, 3),
        "dry_run_pass_rate": round(dry_run_passed / dry_run_applicable, 3) if dry_run_applicable else 1.0,
        "avg_latency_ms": round(total_latency / n, 2),
        "scenarios": rows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run evaluation suite over synthetic scenarios.")
    parser.add_argument("--json", action="store_true", help="Print full JSON scorecard.")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any scenario fails.")
    parser.add_argument("--live-llm", action="store_true", help="Use configured LLM instead of offline mode.")
    args = parser.parse_args(argv)

    summary = evaluate_all(offline=not args.live_llm)
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"Evaluation Results ({summary['total']} scenarios)")
        print("-" * 64)
        for r in summary["scenarios"]:
            tag = "PASS" if r["passed"] else "FAIL"
            dr = "" if r["dry_run_passed"] is None else f" | dry-run={'ok' if r['dry_run_passed'] else 'warn'}"
            print(f"[{tag}] {r['id']:<24} {r['latency_ms']:>5.1f} ms{dr}")
            if not r["passed"]:
                print(f"       expected={r['expected']} predicted={r['predicted']}")
        print("-" * 64)
        print(
            f"Exact match: {summary['exact_match']}/{summary['total']} "
            f"| Precision: {summary['precision']:.2f} | Recall: {summary['recall']:.2f} "
            f"| Verifier: {summary['verifier_pass_rate']*100:.0f}% "
            f"| Dry-run: {summary['dry_run_pass_rate']*100:.0f}% "
            f"| Avg latency: {summary['avg_latency_ms']:.2f} ms"
        )

    if args.strict and summary["exact_match"] != summary["total"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
