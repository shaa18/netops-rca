"""Unit and integration tests (runs with stdlib unittest or pytest)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app.agent import diagnose
from app.api import app
from app.config import SCENARIOS_DIR
from app.db import get_run, list_runs, record_approval, save_run
from app.models import Finding, RemediationStep
from app.parsers import (
    compute_config_diff,
    detect_cli_issues,
    expand_vlan_list,
    parse_access_lists,
    parse_interfaces_trunk,
    parse_ip_int_brief,
    parse_ospf_neighbors,
    parse_vlan_brief,
)
from app.remediation import verify_report
from app.runbooks import search_runbooks
from app.topology import analyze_state, trace_path


class ParserTests(unittest.TestCase):
    def test_expand_vlan_list(self) -> None:
        self.assertEqual(expand_vlan_list("10, 20-22, 30"), [10, 20, 21, 22, 30])
        self.assertEqual(expand_vlan_list("none"), [])

    def test_ip_int_brief(self) -> None:
        raw = (
            "Interface              IP-Address      OK? Method Status                Protocol\n"
            "Gi0/0/0                10.20.0.1       YES manual up                    up\n"
            "Gi0/0/0.20             10.20.20.1      YES manual administratively down down\n"
        )
        rows = parse_ip_int_brief(raw)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["status"], "up")
        self.assertEqual(rows[1]["status"], "administratively down")

    def test_vlan_and_trunk(self) -> None:
        vlans = parse_vlan_brief("10   EMPLOYEES   active   Gi0/2, Gi0/3\n")
        self.assertEqual(vlans[0]["id"], 10)
        self.assertEqual(vlans[0]["ports"], ["Gi0/2", "Gi0/3"])

        trunk_raw = (
            "Port        Mode         Encapsulation  Status        Native vlan\n"
            "Gi0/1       on           802.1q         trunking      1\n"
            "Port        Vlans allowed on trunk\n"
            "Gi0/1       10,20-21\n"
        )
        trunks = parse_interfaces_trunk(trunk_raw)
        self.assertEqual(trunks[0]["allowed_vlans"], [10, 20, 21])

    def test_ospf_and_acl(self) -> None:
        ospf = parse_ospf_neighbors(
            "10.20.0.3   1   EXSTART/DR   00:00:30   10.20.12.2   Gi0/0/1\n"
        )
        self.assertFalse(ospf[0]["healthy"])

        acls = parse_access_lists(
            "Extended IP access list CORP_IN\n"
            "    10 deny tcp 10.20.10.0 0.0.0.255 10.20.20.0 0.0.0.255 (42 matches)\n"
        )
        issues = detect_cli_issues({"device": "fw-1", "ospf_neighbors": ospf, "acls": acls})
        self.assertEqual({i["category"] for i in issues}, {"ospf_neighbor_down", "acl_drop"})

    def test_config_diff(self) -> None:
        diff = compute_config_diff("ip address 10.20.10.1 255.255.255.0", "ip address 10.20.99.1 255.255.255.0", "r1")
        self.assertIn("-ip address 10.20.10.1", diff)
        self.assertIn("+ip address 10.20.99.1", diff)


class TopologyAndRunbookTests(unittest.TestCase):
    def test_bfs_path_trace(self) -> None:
        state = json.loads((SCENARIOS_DIR / "healthy_campus.json").read_text(encoding="utf-8"))
        path = trace_path(state, "emp-host-1", "app-srv-1")
        self.assertEqual(path, ["emp-host-1", "acc-sw-1", "dist-sw-1", "fw-1", "core-rtr-1", "app-srv-1"])

    def test_bm25_runbooks(self) -> None:
        hits = search_runbooks("ospf neighbor stuck exstart", top_k=2)
        self.assertTrue(hits)
        self.assertIn("routing-and-ospf.md", hits[0]["ref"])

    def test_verifier_rejects_hallucinated_ip_and_device(self) -> None:
        state = json.loads((SCENARIOS_DIR / "trunk_missing_vlan.json").read_text(encoding="utf-8"))
        analysis = analyze_state(state)
        bad_finding = Finding(category="test", device="ghost-rtr-9", description="fake", evidence={"x": 1})
        bad_step = RemediationStep(
            step_id=1,
            category="test",
            device="acc-sw-1",
            issue_summary="fake",
            commands=["ip address 203.0.113.99/24"],
            evidence={"x": 1},
        )
        res = verify_report([bad_finding], [bad_step], analysis)
        self.assertFalse(res.approved)
        self.assertTrue(any("ghost-rtr-9" in e for e in res.errors))
        self.assertTrue(any("203.0.113.99" in e for e in res.errors))


class ScenarioAndPersistenceTests(unittest.TestCase):
    def test_all_manifest_scenarios_pass_offline(self) -> None:
        manifest = json.loads((SCENARIOS_DIR / "manifest.json").read_text(encoding="utf-8"))
        for entry in manifest["scenarios"]:
            state = json.loads((SCENARIOS_DIR / entry["file"]).read_text(encoding="utf-8"))
            report = diagnose(state, entry["query"], scenario_id=entry["id"], force_offline=True)
            expected = set(entry["expected_categories"])
            predicted = {f.category for f in report.confirmed_findings}
            self.assertEqual(predicted, expected, f"Mismatch on {entry['id']}")
            self.assertTrue(report.verification.approved, f"Verifier failed on {entry['id']}: {report.verification.errors}")
            if expected and report.dry_run and report.dry_run.simulated:
                if entry["id"] == "vlan_undefined":
                    # Defining a new VLAN correctly surfaces that it still lacks a gateway.
                    self.assertIn("vlan_undefined", report.dry_run.resolved_categories)
                    self.assertTrue(
                        any("gateway" in msg.lower() for msg in report.dry_run.new_issues_introduced)
                    )
                else:
                    self.assertTrue(report.dry_run.passed, f"Dry-run failed on {entry['id']}")

    def test_sqlite_audit_and_approval_flow(self) -> None:
        state = json.loads((SCENARIOS_DIR / "acl_drop.json").read_text(encoding="utf-8"))
        report = diagnose(state, "Check 443 timeout", scenario_id="acl_drop", force_offline=True)
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "audit.db"
            save_run(db, report)
            runs = list_runs(db)
            self.assertEqual(len(runs), 1)
            self.assertEqual(runs[0]["approval_status"], "pending")

            updated = record_approval(db, report.run_id or "", "approved", operator="shashank", note="verified diff")
            self.assertIsNotNone(updated)
            self.assertEqual(updated["approval_status"], "approved")
            fetched = get_run(db, report.run_id or "")
            self.assertEqual(fetched["approved_by"], "shashank")


class ApiTests(unittest.TestCase):
    def test_api_endpoints(self) -> None:
        client = TestClient(app)
        self.assertEqual(client.get("/api/health").status_code, 200)
        scenarios = client.get("/api/scenarios").json()
        self.assertGreaterEqual(len(scenarios), 10)

        with tempfile.TemporaryDirectory() as tmp:
            import os

            old = os.environ.get("DB_PATH")
            os.environ["DB_PATH"] = str(Path(tmp) / "api.db")
            try:
                resp = client.post("/api/diagnose", json={"scenario_id": "multi_fault_outage", "offline": True})
                self.assertEqual(resp.status_code, 200)
                report = resp.json()["report"]
                self.assertTrue(report["verification"]["approved"])
                self.assertTrue(report["config_diff"])

                approve = client.post(
                    f"/api/runs/{report['run_id']}/approval",
                    json={"decision": "approved", "operator": "tester"},
                )
                self.assertEqual(approve.status_code, 200)
                self.assertEqual(approve.json()["approval_status"], "approved")
            finally:
                if old is None:
                    os.environ.pop("DB_PATH", None)
                else:
                    os.environ["DB_PATH"] = old


if __name__ == "__main__":
    unittest.main()
