"""Hybrid troubleshooting loop: LLM tool-calling (optional) + deterministic verifier."""

from __future__ import annotations

import json
import time
import uuid
from typing import Any

from app.config import Settings, load_settings
from app.llm import LLMError, chat_with_tools
from app.models import DiagnosisReport, TraceEntry
from app.remediation import build_remediation_plan, run_dry_run, verify_report
from app.runbooks import search_runbooks
from app.topology import analyze_state, trace_path

SYSTEM_PROMPT = """You are a senior SRE / Network engineer troubleshooting a read-only topology snapshot.
Use the provided tools to inspect the topology, run diagnostics, trace the path, and look up runbooks.
When done, write a concise 2-4 sentence summary stating the confirmed root cause, impact, and key caveat.
Never invent IP addresses, devices, interfaces, or commands that were not returned by a tool.
"""

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "run_diagnostics",
            "description": "Run all deterministic L2/L3/OSPF/BGP/ACL/MTU checks and return findings and config diff.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "trace_network_path",
            "description": "Compute shortest hop-by-hop path between two devices using BFS.",
            "parameters": {
                "type": "object",
                "properties": {
                    "src_device": {"type": "string"},
                    "dst_device": {"type": "string"},
                },
                "required": ["src_device", "dst_device"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_runbooks",
            "description": "Search local markdown troubleshooting runbooks with BM25.",
            "parameters": {
                "type": "object",
                "properties": {"query": {"type": "string"}},
                "required": ["query"],
            },
        },
    },
]


def _run_tool(name: str, args: dict[str, Any], state: dict[str, Any], analysis: dict[str, Any]) -> Any:
    if name == "run_diagnostics":
        return {
            "findings": [f.model_dump() for f in analysis["findings"]],
            "observed_symptoms": analysis["observed_symptoms"],
            "config_diff": analysis["config_diff"][:1200],
            "path_trace": analysis["path_trace"],
        }
    if name == "trace_network_path":
        return {"path": trace_path(state, str(args.get("src_device", "")), str(args.get("dst_device", "")))}
    if name == "search_runbooks":
        return {"matches": search_runbooks(str(args.get("query", "")), top_k=3)}
    return {"error": f"Unknown tool: {name}"}


def _deterministic_summary(findings: list[Any], symptoms: list[str]) -> str:
    if not findings:
        if symptoms:
            return (
                "No configuration or protocol faults were confirmed in the snapshot. "
                "The reported symptom may involve unmodeled layers or transient issues."
            )
        return "No faults detected. Topology, interfaces, routing adjacencies, and policies look healthy."
    primary = findings[0]
    if len(findings) == 1:
        return f"Confirmed root cause: {primary.description}"
    return (
        f"Found {len(findings)} confirmed issue(s). Primary cause: {primary.description} "
        f"See remediation plan for full fix sequence and simulated dry-run verification."
    )


def _confidence_level(findings: list[Any], approved: bool, has_symptoms: bool) -> str:
    if not approved:
        return "low"
    if findings:
        return "high"
    return "medium" if not has_symptoms else "low"


def diagnose(
    state: dict[str, Any],
    query: str,
    *,
    scenario_id: str | None = None,
    settings: Settings | None = None,
    force_offline: bool = False,
) -> DiagnosisReport:
    """Run an end-to-end diagnosis with verification and simulated dry-run."""
    t0 = time.perf_counter()
    cfg = settings or load_settings()
    trace: list[TraceEntry] = []
    usage = {"prompt_tokens": 0, "completion_tokens": 0}

    # 1. Deterministic evidence snapshot (always runs so guardrails have ground truth).
    ts = time.perf_counter()
    analysis = analyze_state(state)
    findings = analysis["findings"]
    trace.append(
        TraceEntry(
            step=1,
            actor="diagnostics",
            action="analyze_state",
            detail=f"Scanned {len(analysis['known_devices'])} devices; found {len(findings)} confirmed issue(s).",
            latency_ms=round((time.perf_counter() - ts) * 1000, 2),
        )
    )

    # 2. Retrieve relevant runbook sections (BM25).
    ts = time.perf_counter()
    rb_query = " ".join([query] + [f.category.replace("_", " ") for f in findings[:3]])
    citations = search_runbooks(rb_query, top_k=3)
    trace.append(
        TraceEntry(
            step=2,
            actor="runbooks",
            action="bm25_search",
            detail=f"Matched {len(citations)} runbook section(s).",
            latency_ms=round((time.perf_counter() - ts) * 1000, 2),
        )
    )

    # 3. Optional live LLM tool-calling pass (falls back cleanly to offline summary).
    mode = "offline"
    summary = ""
    if cfg.llm_enabled and not force_offline:
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    f"Incident query: {query}\n"
                    f"Devices: {sorted(analysis['known_devices'])}\n"
                    f"Reported symptoms: {analysis['observed_symptoms']}"
                ),
            },
        ]
        try:
            for _ in range(cfg.max_agent_steps):
                ts = time.perf_counter()
                reply = chat_with_tools(cfg, messages, TOOL_SCHEMAS)
                usage["prompt_tokens"] += reply["usage"]["prompt_tokens"]
                usage["completion_tokens"] += reply["usage"]["completion_tokens"]
                tool_calls = reply["tool_calls"]
                if not tool_calls:
                    summary = reply["content"].strip()
                    mode = "llm"
                    trace.append(
                        TraceEntry(
                            step=len(trace) + 1,
                            actor=f"llm:{cfg.llm_provider}",
                            action="synthesize",
                            detail="Produced grounded root-cause summary.",
                            latency_ms=round((time.perf_counter() - ts) * 1000, 2),
                        )
                    )
                    break

                messages.append(
                    {
                        "role": "assistant",
                        "content": reply["content"],
                        "tool_calls": [
                            {
                                "id": tc["id"],
                                "type": "function",
                                "name": tc["name"],
                                "args": tc["args"],
                                "function": {
                                    "name": tc["name"],
                                    "arguments": json.dumps(tc["args"]),
                                },
                            }
                            for tc in tool_calls
                        ],
                    }
                )
                for tc in tool_calls:
                    tool_out = _run_tool(tc["name"], tc["args"], state, analysis)
                    trace.append(
                        TraceEntry(
                            step=len(trace) + 1,
                            actor=f"llm:{cfg.llm_provider}",
                            action=f"tool:{tc['name']}",
                            detail=f"args={tc['args']}",
                            latency_ms=round((time.perf_counter() - ts) * 1000, 2),
                        )
                    )
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc["id"],
                            "name": tc["name"],
                            "content": json.dumps(tool_out, default=str)[:4000],
                        }
                    )
        except LLMError as exc:
            trace.append(
                TraceEntry(
                    step=len(trace) + 1,
                    actor=f"llm:{cfg.llm_provider}",
                    action="fallback",
                    detail=f"LLM unavailable ({exc}); using deterministic summary.",
                )
            )

    if not summary:
        summary = _deterministic_summary(findings, analysis["observed_symptoms"])

    # 4. Remediation plan + in-memory dry-run simulation
    ts = time.perf_counter()
    steps = build_remediation_plan(findings)
    dry_run = run_dry_run(state, steps, findings) if steps else None
    if steps:
        trace.append(
            TraceEntry(
                step=len(trace) + 1,
                actor="remediation",
                action="dry_run",
                detail=(
                    f"{len(steps)} step(s) simulated: "
                    f"{dry_run.before_issue_count} -> {dry_run.after_issue_count} issue(s) "
                    f"(passed={dry_run.passed})."
                )
                if dry_run
                else "",
                latency_ms=round((time.perf_counter() - ts) * 1000, 2),
            )
        )

    # 5. Deterministic Critic/Verifier guardrail
    ts = time.perf_counter()
    verification = verify_report(findings, steps, analysis)
    trace.append(
        TraceEntry(
            step=len(trace) + 1,
            actor="verifier",
            action="guardrail_check",
            detail=(
                "Approved (all devices, IPs, and evidence verified)."
                if verification.approved
                else f"Rejected: {verification.errors}"
            ),
            latency_ms=round((time.perf_counter() - ts) * 1000, 2),
        )
    )

    return DiagnosisReport(
        run_id=uuid.uuid4().hex[:10],
        scenario_id=scenario_id,
        query=query,
        mode=mode,  # type: ignore[arg-type]
        provider=cfg.llm_provider if mode == "llm" else "offline",
        model=cfg.llm_model if mode == "llm" else None,
        summary=summary,
        primary_root_cause=findings[0].description if findings else None,
        confidence=_confidence_level(findings, verification.approved, bool(analysis["observed_symptoms"])),  # type: ignore[arg-type]
        confirmed_findings=findings,
        observed_symptoms=analysis["observed_symptoms"],
        unknowns=analysis["unknowns"],
        path_trace=analysis["path_trace"],
        config_diff=analysis["config_diff"],
        runbook_citations=citations,
        remediation_steps=steps,
        dry_run=dry_run,
        verification=verification,
        trace=trace,
        approval_status="pending" if steps else "not_required",
        latency_ms=round((time.perf_counter() - t0) * 1000, 2),
        token_usage=usage,
    )
