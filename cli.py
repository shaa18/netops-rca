"""Simple CLI for running diagnoses, evals, or the web UI."""

from __future__ import annotations

import argparse
import json
import sys

from app.agent import diagnose
from app.config import SCENARIOS_DIR


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NetOps RCA — evidence-verified incident troubleshooting.")
    sub = parser.add_subparsers(dest="cmd")

    p_diag = sub.add_parser("diagnose", help="Diagnose a scenario or JSON snapshot.")
    p_diag.add_argument("--scenario", default="multi_fault_outage", help="Scenario ID from scenarios/manifest.json")
    p_diag.add_argument("--file", help="Path to a custom topology JSON file")
    p_diag.add_argument("--query", default="", help="Optional incident description")
    p_diag.add_argument("--offline", action="store_true", help="Force deterministic offline mode")
    p_diag.add_argument("--json", action="store_true", help="Print JSON output")

    p_eval = sub.add_parser("eval", help="Run the offline scenario evaluation benchmark.")
    p_eval.add_argument("--strict", action="store_true")
    p_eval.add_argument("--json", action="store_true")

    p_serve = sub.add_parser("serve", help="Start the FastAPI web dashboard.")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)

    args = parser.parse_args(argv)

    if args.cmd == "eval":
        from evals.run_eval import main as eval_main

        fwd = (["--strict"] if args.strict else []) + (["--json"] if args.json else [])
        return eval_main(fwd)

    if args.cmd == "serve":
        import uvicorn

        uvicorn.run("app.api:app", host=args.host, port=args.port, reload=False)
        return 0

    if args.cmd == "diagnose" or args.cmd is None:
        scenario_id = getattr(args, "scenario", "multi_fault_outage")
        custom_file = getattr(args, "file", None)
        query = getattr(args, "query", "")
        offline = getattr(args, "offline", False)
        as_json = getattr(args, "json", False)

        if custom_file:
            with open(custom_file, encoding="utf-8") as f:
                state = json.load(f)
            scenario_id = None
        else:
            manifest = json.loads((SCENARIOS_DIR / "manifest.json").read_text(encoding="utf-8"))
            match = next((s for s in manifest["scenarios"] if s["id"] == scenario_id), None)
            if not match:
                print(f"Unknown scenario: {scenario_id}", file=sys.stderr)
                return 2
            state = json.loads((SCENARIOS_DIR / match["file"]).read_text(encoding="utf-8"))
            query = query or match["query"]

        report = diagnose(state, query or "Investigate network issue.", scenario_id=scenario_id, force_offline=offline)
        if as_json:
            print(report.model_dump_json(indent=2))
            return 0

        print(f"=== NetOps RCA ({report.mode} | confidence={report.confidence} | verifier={'APPROVED' if report.verification.approved else 'REJECTED'}) ===")
        print(f"Query:   {report.query}")
        print(f"Summary: {report.summary}")
        if report.path_trace:
            print(f"Path:    {' -> '.join(report.path_trace)}")
        if report.confirmed_findings:
            print("\nConfirmed findings:")
            for f in report.confirmed_findings:
                loc = f"{f.device}:{f.interface}" if f.device and f.interface else (f.device or "topology")
                print(f"  - [{f.category}] {loc}: {f.description}")
        if report.dry_run:
            dr = report.dry_run
            print(f"\nDry-run simulation: {dr.before_issue_count} -> {dr.after_issue_count} issue(s) (passed={dr.passed})")
        if report.remediation_steps:
            print("\nAdvisory remediation (not executed):")
            for s in report.remediation_steps:
                print(f"  Step {s.step_id} ({s.category}): {' ; '.join(s.commands)}")
                print(f"    Rollback: {' ; '.join(s.rollback_commands)}")
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
