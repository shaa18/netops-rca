"""SQLite audit log for troubleshooting runs and operator approvals."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.models import DiagnosisReport


def _connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS runs (
            run_id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            scenario_id TEXT,
            query TEXT NOT NULL,
            mode TEXT NOT NULL,
            confidence TEXT NOT NULL,
            issue_count INTEGER NOT NULL,
            approval_status TEXT NOT NULL,
            approved_by TEXT,
            approval_note TEXT,
            approved_at TEXT,
            latency_ms REAL NOT NULL,
            report_json TEXT NOT NULL
        )
        """
    )
    return conn


def save_run(db_path: Path, report: DiagnosisReport) -> None:
    now = datetime.now(timezone.utc).isoformat()
    with closing(_connect(db_path)) as conn:
        with conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO runs (
                    run_id, created_at, scenario_id, query, mode, confidence,
                    issue_count, approval_status, latency_ms, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.run_id,
                    now,
                    report.scenario_id,
                    report.query,
                    report.mode,
                    report.confidence,
                    len(report.confirmed_findings),
                    report.approval_status,
                    report.latency_ms,
                    report.model_dump_json(),
                ),
            )


def list_runs(db_path: Path, limit: int = 25) -> list[dict[str, Any]]:
    with closing(_connect(db_path)) as conn:
        rows = conn.execute(
            """
            SELECT run_id, created_at, scenario_id, query, mode, confidence,
                   issue_count, approval_status, approved_by, approved_at, latency_ms
            FROM runs
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_run(db_path: Path, run_id: str) -> dict[str, Any] | None:
    with closing(_connect(db_path)) as conn:
        row = conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
    if not row:
        return None
    data = dict(row)
    data["report"] = json.loads(data.pop("report_json"))
    return data


def record_approval(
    db_path: Path,
    run_id: str,
    decision: str,
    operator: str = "operator",
    note: str = "",
) -> dict[str, Any] | None:
    if decision not in {"approved", "rejected"}:
        raise ValueError("Decision must be 'approved' or 'rejected'.")
    now = datetime.now(timezone.utc).isoformat()
    with closing(_connect(db_path)) as conn:
        row = conn.execute("SELECT report_json FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if not row:
            return None
        report = json.loads(row["report_json"])
        report["approval_status"] = decision
        with conn:
            conn.execute(
                """
                UPDATE runs
                SET approval_status = ?, approved_by = ?, approval_note = ?, approved_at = ?, report_json = ?
                WHERE run_id = ?
                """,
                (decision, operator, note, now, json.dumps(report), run_id),
            )
    return get_run(db_path, run_id)
