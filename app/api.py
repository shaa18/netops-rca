"""FastAPI server exposing diagnostics, raw CLI parsing, approvals, and the UI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from app.agent import diagnose
from app.config import SCENARIOS_DIR, load_settings
from app.db import get_run, list_runs, record_approval, save_run
from app.parsers import compute_config_diff, detect_cli_issues, parse_show_bundle

STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(title="NetOps RCA", version="1.0.0")


class DiagnoseRequest(BaseModel):
    scenario_id: str | None = None
    query: str = ""
    state: dict[str, Any] | None = None
    offline: bool = False


class ParseRequest(BaseModel):
    device: str = "rtr-1"
    raw_outputs: dict[str, str] = Field(default_factory=dict)
    baseline_config: str = ""
    current_config: str = ""


class ApprovalRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    operator: str = "oncall-engineer"
    note: str = ""


def _load_manifest() -> list[dict[str, Any]]:
    manifest = SCENARIOS_DIR / "manifest.json"
    if not manifest.is_file():
        return []
    return json.loads(manifest.read_text(encoding="utf-8")).get("scenarios", [])


def _load_scenario(scenario_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    for entry in _load_manifest():
        if entry["id"] == scenario_id:
            state_path = SCENARIOS_DIR / entry["file"]
            if not state_path.is_file():
                raise HTTPException(status_code=404, detail=f"Scenario file missing: {entry['file']}")
            return entry, json.loads(state_path.read_text(encoding="utf-8"))
    raise HTTPException(status_code=404, detail=f"Unknown scenario: {scenario_id}")


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health() -> dict[str, Any]:
    cfg = load_settings()
    return {
        "status": "ok",
        "llm_provider": cfg.llm_provider,
        "llm_enabled": cfg.llm_enabled,
        "model": cfg.llm_model if cfg.llm_enabled else None,
    }


@app.get("/api/scenarios")
def get_scenarios() -> list[dict[str, Any]]:
    return [
        {
            "id": e["id"],
            "title": e["title"],
            "category": e.get("expected_primary_category"),
            "default_query": e.get("query", ""),
        }
        for e in _load_manifest()
    ]


@app.get("/api/scenarios/{scenario_id}")
def get_scenario_detail(scenario_id: str) -> dict[str, Any]:
    entry, state = _load_scenario(scenario_id)
    return {"meta": entry, "state": state}


@app.post("/api/diagnose")
def run_diagnosis(req: DiagnoseRequest) -> dict[str, Any]:
    cfg = load_settings()
    scenario_id = req.scenario_id
    if req.state is not None:
        state = req.state
        query = req.query.strip() or "Analyze the provided network snapshot."
    elif scenario_id:
        entry, state = _load_scenario(scenario_id)
        query = req.query.strip() or entry.get("query") or "Investigate network incident."
    else:
        raise HTTPException(status_code=400, detail="Provide either scenario_id or state.")

    report = diagnose(
        state,
        query,
        scenario_id=scenario_id,
        settings=cfg,
        force_offline=req.offline,
    )
    save_run(cfg.db_path, report)
    return {"report": report.model_dump(), "state": state}


@app.post("/api/parse-show")
def parse_show(req: ParseRequest) -> dict[str, Any]:
    parsed = parse_show_bundle(req.device, req.raw_outputs)
    issues = detect_cli_issues(parsed)
    diff = compute_config_diff(req.baseline_config, req.current_config, label=req.device)
    return {"parsed": parsed, "issues": issues, "config_diff": diff}


@app.get("/api/runs")
def get_runs(limit: int = 20) -> list[dict[str, Any]]:
    cfg = load_settings()
    return list_runs(cfg.db_path, limit=min(max(limit, 1), 100))


@app.get("/api/runs/{run_id}")
def get_run_detail(run_id: str) -> dict[str, Any]:
    cfg = load_settings()
    row = get_run(cfg.db_path, run_id)
    if not row:
        raise HTTPException(status_code=404, detail="Run not found.")
    return row


@app.post("/api/runs/{run_id}/approval")
def approve_run(run_id: str, req: ApprovalRequest) -> dict[str, Any]:
    cfg = load_settings()
    updated = record_approval(
        cfg.db_path,
        run_id,
        decision=req.decision,
        operator=req.operator,
        note=req.note,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Run not found.")
    return updated
