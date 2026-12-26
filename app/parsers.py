"""Parsers for synthetic IOS-style show command outputs and config diffs."""

from __future__ import annotations

import difflib
import re
from typing import Any

# Example line: GigabitEthernet0/1   10.10.1.1   YES manual up   up
_IP_INT_BRIEF_RE = re.compile(
    r"^(?P<intf>\S+)\s+"
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|unassigned)\s+"
    r"\S+\s+\S+\s+"
    r"(?P<status>up|down|administratively down)\s+"
    r"(?P<proto>up|down)\s*$",
    re.IGNORECASE,
)

# Example line: 10   EMPLOYEES   active   Gi0/2, Gi0/3
_VLAN_BRIEF_RE = re.compile(
    r"^(?P<id>\d{1,4})\s+(?P<name>\S+)\s+(?P<status>active|suspended|act/unsup)\s*(?P<ports>.*)$",
    re.IGNORECASE,
)

# Example line: 10.10.0.2   1   FULL/DR   00:00:34   10.10.12.2   GigabitEthernet0/1
_OSPF_NEIGHBOR_RE = re.compile(
    r"^(?P<neighbor_id>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"(?P<pri>\d+)\s+"
    r"(?P<state>\S+)\s+"
    r"(?P<dead>\S+)\s+"
    r"(?P<address>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"(?P<intf>\S+)\s*$",
)

# Example line: Gi0/1   on   802.1q   trunking   1
_TRUNK_PORT_RE = re.compile(
    r"^(?P<intf>\S+)\s+\S+\s+\S+\s+trunking\s+(?P<native>\d+)\s*$",
    re.IGNORECASE,
)

# Example line: 10 deny ip 10.10.10.0 0.0.0.255 10.10.20.0 0.0.0.255 (120 matches)
_ACL_RULE_RE = re.compile(
    r"^\s*(?P<seq>\d+)\s+(?P<action>permit|deny)\s+(?P<proto>\S+)\s+"
    r"(?P<src>\S+(?:\s+\S+)?)\s+(?P<dst>\S+(?:\s+\S+)?)"
    r"(?:\s+\((?P<hits>\d+)\s+match(?:es)?\))?",
    re.IGNORECASE,
)


def expand_vlan_list(raw: str) -> list[int]:
    """Turn '10,20-22,30' into [10, 20, 21, 22, 30]."""
    out: set[int] = set()
    for part in raw.replace(" ", "").split(","):
        if not part or part.lower() == "none":
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            if lo.isdigit() and hi.isdigit():
                out.update(range(int(lo), int(hi) + 1))
        elif part.isdigit():
            out.add(int(part))
    return sorted(out)


def parse_ip_int_brief(text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        m = _IP_INT_BRIEF_RE.match(line.strip())
        if not m:
            continue
        status = m.group("status").lower()
        proto = m.group("proto").lower()
        rows.append(
            {
                "interface": m.group("intf"),
                "ip": None if m.group("ip").lower() == "unassigned" else m.group("ip"),
                "status": "up" if status == "up" and proto == "up" else status,
                "protocol": proto,
            }
        )
    return rows


def parse_vlan_brief(text: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in text.splitlines():
        m = _VLAN_BRIEF_RE.match(line.strip())
        if not m:
            continue
        ports = [p.strip() for p in m.group("ports").split(",") if p.strip()]
        rows.append(
            {
                "id": int(m.group("id")),
                "name": m.group("name"),
                "status": m.group("status").lower(),
                "ports": ports,
            }
        )
    return rows


def parse_interfaces_trunk(text: str) -> list[dict[str, Any]]:
    trunks: dict[str, dict[str, Any]] = {}
    section = ""
    for raw in text.splitlines():
        line = raw.strip()
        lower = line.lower()
        if "vlans allowed on trunk" in lower:
            section = "allowed"
            continue
        if "vlans allowed and active" in lower:
            section = "active"
            continue
        if "spanning tree forwarding state" in lower:
            section = "forwarding"
            continue
        if lower.startswith("port") and "mode" in lower:
            section = "ports"
            continue

        if section == "ports":
            m = _TRUNK_PORT_RE.match(line)
            if m:
                trunks[m.group("intf")] = {
                    "interface": m.group("intf"),
                    "native_vlan": int(m.group("native")),
                    "allowed_vlans": [],
                    "active_vlans": [],
                }
        elif section in {"allowed", "active"} and line:
            parts = line.split()
            if len(parts) == 2 and parts[0] in trunks:
                key = "allowed_vlans" if section == "allowed" else "active_vlans"
                trunks[parts[0]][key] = expand_vlan_list(parts[1])
    return list(trunks.values())


def parse_ospf_neighbors(text: str) -> list[dict[str, Any]]:
    neighbors: list[dict[str, Any]] = []
    for line in text.splitlines():
        m = _OSPF_NEIGHBOR_RE.match(line.strip())
        if not m:
            continue
        state = m.group("state").upper()
        neighbors.append(
            {
                "neighbor_id": m.group("neighbor_id"),
                "state": state,
                "healthy": state.startswith("FULL") or state.startswith("2WAY"),
                "address": m.group("address"),
                "interface": m.group("intf"),
            }
        )
    return neighbors


def parse_access_lists(text: str) -> list[dict[str, Any]]:
    acls: list[dict[str, Any]] = []
    current_acl = "unnamed"
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if "access list" in line.lower():
            current_acl = line.split()[-1]
            continue
        m = _ACL_RULE_RE.match(raw)
        if m:
            acls.append(
                {
                    "acl": current_acl,
                    "seq": int(m.group("seq")),
                    "action": m.group("action").lower(),
                    "protocol": m.group("proto").lower(),
                    "src": m.group("src"),
                    "dst": m.group("dst"),
                    "hits": int(m.group("hits")) if m.group("hits") else 0,
                }
            )
    return acls


def parse_show_bundle(device: str, raw_outputs: dict[str, str]) -> dict[str, Any]:
    """Parse a dict of command -> CLI text for one device into structured data."""
    parsed: dict[str, Any] = {"device": device}
    for cmd, output in raw_outputs.items():
        key = cmd.strip().lower()
        if "ip interface brief" in key:
            parsed["interfaces"] = parse_ip_int_brief(output)
        elif "vlan brief" in key:
            parsed["vlans"] = parse_vlan_brief(output)
        elif "interfaces trunk" in key:
            parsed["trunks"] = parse_interfaces_trunk(output)
        elif "ospf neighbor" in key:
            parsed["ospf_neighbors"] = parse_ospf_neighbors(output)
        elif "access-list" in key:
            parsed["acls"] = parse_access_lists(output)
    return parsed


def compute_config_diff(baseline: str, current: str, label: str = "device") -> str:
    """Return a clean unified diff showing what changed since last known good."""
    if not baseline and not current:
        return ""
    diff = list(
        difflib.unified_diff(
            baseline.splitlines(),
            current.splitlines(),
            fromfile=f"{label}:baseline",
            tofile=f"{label}:current",
            lineterm="",
        )
    )
    return "\n".join(diff)


def detect_cli_issues(parsed: dict[str, Any]) -> list[dict[str, Any]]:
    """Flag obvious faults straight from parsed show output."""
    device = parsed.get("device", "unknown")
    issues: list[dict[str, Any]] = []

    for iface in parsed.get("interfaces", []):
        if iface["status"] != "up":
            issues.append(
                {
                    "category": "interface_status",
                    "severity": "high",
                    "device": device,
                    "interface": iface["interface"],
                    "description": f"{device} {iface['interface']} is {iface['status']} (protocol {iface['protocol']}).",
                    "evidence": iface,
                }
            )

    for nbr in parsed.get("ospf_neighbors", []):
        if not nbr["healthy"]:
            issues.append(
                {
                    "category": "ospf_neighbor_down",
                    "severity": "high",
                    "device": device,
                    "interface": nbr["interface"],
                    "description": f"OSPF neighbor {nbr['neighbor_id']} on {device} {nbr['interface']} is stuck in {nbr['state']}.",
                    "evidence": nbr,
                }
            )

    for rule in parsed.get("acls", []):
        if rule["action"] == "deny" and rule["hits"] > 0:
            issues.append(
                {
                    "category": "acl_drop",
                    "severity": "high",
                    "device": device,
                    "interface": None,
                    "description": f"ACL {rule['acl']} rule {rule['seq']} is denying {rule['protocol']} {rule['src']} -> {rule['dst']} ({rule['hits']} hits).",
                    "evidence": rule,
                }
            )

    return issues
