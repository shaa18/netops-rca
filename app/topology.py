"""Multi-hop topology analysis, BFS path tracing, and diagnostic checks."""

from __future__ import annotations

import ipaddress
from collections import deque
from typing import Any

from app.models import Finding
from app.parsers import compute_config_diff, detect_cli_issues, parse_show_bundle


def build_adjacency(state: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Build an undirected adjacency map from topology links."""
    adj: dict[str, list[dict[str, Any]]] = {d: [] for d in state.get("devices", {})}
    for link in state.get("links", []):
        a, b = link["a"], link["b"]
        adj.setdefault(a, []).append(
            {
                "peer": b,
                "local_intf": link.get("a_intf", ""),
                "peer_intf": link.get("b_intf", ""),
                "status": link.get("status", "up"),
            }
        )
        adj.setdefault(b, []).append(
            {
                "peer": a,
                "local_intf": link.get("b_intf", ""),
                "peer_intf": link.get("a_intf", ""),
                "status": link.get("status", "up"),
            }
        )
    return adj


def trace_path(state: dict[str, Any], src: str, dst: str) -> list[str]:
    """Shortest path between src and dst using BFS (prefers up links, falls back to all)."""
    if not src or not dst:
        return []
    devices = state.get("devices", {})
    if src not in devices or dst not in devices:
        return []
    if src == dst:
        return [src]

    adj = build_adjacency(state)
    for up_only in (True, False):
        queue: deque[list[str]] = deque([[src]])
        visited = {src}
        while queue:
            path = queue.popleft()
            node = path[-1]
            for edge in adj.get(node, []):
                if up_only and str(edge["status"]).lower() not in {"up", "active"}:
                    continue
                peer = edge["peer"]
                if peer == dst:
                    return path + [peer]
                if peer not in visited:
                    visited.add(peer)
                    queue.append(path + [peer])
    return []


def _defined_vlans(state: dict[str, Any]) -> dict[int, dict[str, Any]]:
    out: dict[int, dict[str, Any]] = {}
    for k, v in (state.get("vlans") or {}).items():
        try:
            vid = int(v.get("id", k))
            out[vid] = v
        except (TypeError, ValueError):
            continue
    return out


def _ip_in_subnet(ip_cidr: str, subnet_cidr: str) -> bool | None:
    try:
        net_a = ipaddress.ip_network(ip_cidr, strict=False)
        net_b = ipaddress.ip_network(subnet_cidr, strict=False)
        return net_a.subnet_of(net_b) or net_a == net_b
    except ValueError:
        return None


def _host_ip(ip_cidr: str) -> str | None:
    try:
        return str(ipaddress.ip_interface(ip_cidr).ip)
    except ValueError:
        return None


def _ip_matches_prefix(ip_or_cidr: str, prefix: str) -> bool:
    if prefix.lower() == "any":
        return True
    try:
        ip = ipaddress.ip_interface(ip_or_cidr).ip
        return ip in ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        return ip_or_cidr == prefix


def analyze_state(state: dict[str, Any]) -> dict[str, Any]:
    """Run all deterministic L2/L3/policy checks over a topology state."""
    findings: list[Finding] = []
    vlans = _defined_vlans(state)
    interfaces = state.get("interfaces") or {}
    links = state.get("links") or []
    incident = state.get("incident") or {}

    # 1. Interface status, STP blocking, undefined access VLANs, trunk gaps, and gateways
    access_vlans_global: set[int] = set()
    router_gateways: dict[int, list[dict[str, Any]]] = {}

    for dev_id, dev_ifaces in interfaces.items():
        if not isinstance(dev_ifaces, dict):
            continue
        switch_access_vlans: set[int] = set()
        trunks: list[tuple[str, dict[str, Any]]] = []

        for if_name, cfg in dev_ifaces.items():
            if not isinstance(cfg, dict):
                continue
            status = str(cfg.get("status", "up")).lower()
            if status not in {"up", "active"}:
                findings.append(
                    Finding(
                        category="interface_status",
                        severity="high",
                        device=dev_id,
                        interface=if_name,
                        description=f"Interface {if_name} on {dev_id} is {status}.",
                        evidence={"device": dev_id, "interface": if_name, "status": status},
                        runbook_ref="runbooks/mtu-and-interfaces.md#interface-down",
                    )
                )

            if str(cfg.get("stp_state", "")).lower() in {"blocking", "blocked", "err-disabled"}:
                findings.append(
                    Finding(
                        category="stp_blocking",
                        severity="high",
                        device=dev_id,
                        interface=if_name,
                        description=f"Port {if_name} on {dev_id} is in STP {cfg['stp_state']} state.",
                        evidence={
                            "device": dev_id,
                            "interface": if_name,
                            "stp_state": cfg["stp_state"],
                        },
                        runbook_ref="runbooks/vlans-and-trunks.md#stp-blocking",
                    )
                )

            mode = str(cfg.get("mode", "")).lower()
            if mode == "access" and cfg.get("vlan") is not None:
                vid = int(cfg["vlan"])
                switch_access_vlans.add(vid)
                access_vlans_global.add(vid)
                if vlans and vid not in vlans:
                    findings.append(
                        Finding(
                            category="vlan_undefined",
                            severity="high",
                            device=dev_id,
                            interface=if_name,
                            description=f"Access port {if_name} on {dev_id} is assigned to undefined VLAN {vid}.",
                            evidence={
                                "device": dev_id,
                                "interface": if_name,
                                "vlan": vid,
                                "defined_vlans": sorted(vlans),
                            },
                            runbook_ref="runbooks/vlans-and-trunks.md#undefined-access-vlan",
                        )
                    )
            elif mode == "trunk":
                trunks.append((if_name, cfg))

            # Router / SVI gateway and subnet checks
            if cfg.get("ip_address") and (cfg.get("vlan") is not None or cfg.get("encapsulation_vlan") is not None):
                vid = int(cfg.get("vlan") if cfg.get("vlan") is not None else cfg["encapsulation_vlan"])
                enc_vid = cfg.get("encapsulation_vlan")
                if enc_vid is not None and int(enc_vid) != vid:
                    findings.append(
                        Finding(
                            category="encapsulation_mismatch",
                            severity="high",
                            device=dev_id,
                            interface=if_name,
                            description=f"{dev_id} {if_name} has dot1Q VLAN {enc_vid} which does not match VLAN {vid}.",
                            evidence={
                                "device": dev_id,
                                "interface": if_name,
                                "vlan": vid,
                                "encapsulation_vlan": int(enc_vid),
                            },
                            runbook_ref="runbooks/vlans-and-trunks.md#trunk-allowed-vlans",
                        )
                    )
                expected_subnet = (vlans.get(vid) or {}).get("subnet")
                if expected_subnet:
                    ok = _ip_in_subnet(str(cfg["ip_address"]), str(expected_subnet))
                    if ok is False:
                        findings.append(
                            Finding(
                                category="subnet_mismatch",
                                severity="high",
                                device=dev_id,
                                interface=if_name,
                                description=(
                                    f"{dev_id} {if_name} IP {cfg['ip_address']} does not match "
                                    f"VLAN {vid} subnet {expected_subnet}."
                                ),
                                evidence={
                                    "device": dev_id,
                                    "interface": if_name,
                                    "vlan": vid,
                                    "ip_address": cfg["ip_address"],
                                    "expected_subnet": expected_subnet,
                                },
                                runbook_ref="runbooks/routing-and-ospf.md#subnet-and-gateway-mismatch",
                            )
                        )
                router_gateways.setdefault(vid, []).append(
                    {
                        "device": dev_id,
                        "interface": if_name,
                        "ip_address": cfg["ip_address"],
                        "gateway_ip": _host_ip(str(cfg["ip_address"])),
                        "status": status,
                    }
                )

        # Check trunk allowed VLANs on switches that carry access ports
        for trunk_name, tcfg in trunks:
            allowed = {int(v) for v in (tcfg.get("allowed_vlans") or [])}
            missing = sorted(switch_access_vlans - allowed)
            if missing and switch_access_vlans:
                findings.append(
                    Finding(
                        category="trunk_missing_vlan",
                        severity="high",
                        device=dev_id,
                        interface=trunk_name,
                        description=(
                            f"Trunk {trunk_name} on {dev_id} allows {sorted(allowed)} but "
                            f"access ports use {sorted(switch_access_vlans)}; missing {missing}."
                        ),
                        evidence={
                            "device": dev_id,
                            "interface": trunk_name,
                            "allowed_vlans": sorted(allowed),
                            "access_vlans": sorted(switch_access_vlans),
                            "missing_vlans": missing,
                        },
                        runbook_ref="runbooks/vlans-and-trunks.md#trunk-allowed-vlans",
                    )
                )

    # 2. Missing default gateway for any active VLAN
    for vid in sorted(access_vlans_global):
        if vid not in vlans:
            continue  # already reported as vlan_undefined
        if vid not in router_gateways:
            vlan_name = vlans[vid].get("name", "")
            subnet = vlans[vid].get("subnet", "")
            findings.append(
                Finding(
                    category="missing_gateway",
                    severity="high",
                    device=None,
                    interface=None,
                    description=f"No router gateway IP configured for VLAN {vid} ({vlan_name}, {subnet}).",
                    evidence={
                        "vlan": vid,
                        "vlan_name": vlan_name,
                        "subnet": subnet,
                    },
                    runbook_ref="runbooks/routing-and-ospf.md#subnet-and-gateway-mismatch",
                )
            )

    # 3. Link-level MTU mismatch and link-down checks
    for link in links:
        a, b = link["a"], link["b"]
        a_intf, b_intf = link.get("a_intf", ""), link.get("b_intf", "")
        if str(link.get("status", "up")).lower() not in {"up", "active"}:
            findings.append(
                Finding(
                    category="link_down",
                    severity="high",
                    device=a,
                    interface=a_intf,
                    description=f"Link between {a}:{a_intf} and {b}:{b_intf} is {link.get('status')}.",
                    evidence=link,
                    runbook_ref="runbooks/mtu-and-interfaces.md#interface-down",
                )
            )
        a_mtu = ((interfaces.get(a) or {}).get(a_intf) or {}).get("mtu")
        b_mtu = ((interfaces.get(b) or {}).get(b_intf) or {}).get("mtu")
        if a_mtu and b_mtu and int(a_mtu) != int(b_mtu):
            findings.append(
                Finding(
                    category="mtu_mismatch",
                    severity="high",
                    device=a,
                    interface=a_intf,
                    description=f"MTU mismatch on link {a}:{a_intf} ({a_mtu}) <-> {b}:{b_intf} ({b_mtu}).",
                    evidence={
                        "a": a,
                        "a_intf": a_intf,
                        "a_mtu": int(a_mtu),
                        "b": b,
                        "b_intf": b_intf,
                        "b_mtu": int(b_mtu),
                    },
                    runbook_ref="runbooks/mtu-and-interfaces.md#mtu-mismatch",
                )
            )

    # 4. OSPF neighbor health
    for nbr in state.get("ospf_neighbors") or []:
        st = str(nbr.get("state", "")).upper()
        if not (st.startswith("FULL") or st.startswith("2WAY")):
            findings.append(
                Finding(
                    category="ospf_neighbor_down",
                    severity="high",
                    device=nbr.get("device"),
                    interface=nbr.get("interface"),
                    description=(
                        f"OSPF neighbor {nbr.get('neighbor_id')} on {nbr.get('device')} "
                        f"{nbr.get('interface')} is stuck in {st}."
                    ),
                    evidence=nbr,
                    runbook_ref="runbooks/routing-and-ospf.md#ospf-neighbor-down",
                )
            )

    # 5. BGP session health
    for peer in state.get("bgp_peers") or []:
        st = str(peer.get("state", "")).lower()
        if st != "established":
            findings.append(
                Finding(
                    category="bgp_session_down",
                    severity="high",
                    device=peer.get("device"),
                    interface=None,
                    description=(
                        f"BGP session on {peer.get('device')} to AS{peer.get('peer_as')} "
                        f"({peer.get('peer_ip')}) is {peer.get('state')}."
                    ),
                    evidence=peer,
                    runbook_ref="runbooks/routing-and-ospf.md#bgp-session-down",
                )
            )

    # 6. ACL policy drops matching the incident flow
    src_ip = incident.get("src_ip")
    dst_ip = incident.get("dst_ip")
    dst_port = incident.get("dst_port")
    for acl_entry in state.get("acls") or []:
        dev = acl_entry.get("device")
        intf = acl_entry.get("interface")
        name = acl_entry.get("name", "acl")
        for rule in acl_entry.get("rules") or []:
            if str(rule.get("action", "")).lower() != "deny":
                continue
            rule_port = rule.get("dst_port")
            port_match = (rule_port in (None, "any")) or (dst_port is None) or (str(rule_port) == str(dst_port))
            if (
                src_ip
                and dst_ip
                and _ip_matches_prefix(str(src_ip), str(rule.get("src", "any")))
                and _ip_matches_prefix(str(dst_ip), str(rule.get("dst", "any")))
                and port_match
            ):
                findings.append(
                    Finding(
                        category="acl_drop",
                        severity="high",
                        device=dev,
                        interface=intf,
                        description=(
                            f"ACL {name} on {dev} {intf} rule {rule.get('seq')} denies "
                            f"{src_ip} -> {dst_ip}"
                            + (f" tcp/{dst_port}" if dst_port else "")
                            + "."
                        ),
                        evidence={
                            "device": dev,
                            "interface": intf,
                            "acl_name": name,
                            "seq": rule.get("seq"),
                            "rule": rule,
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "dst_port": dst_port,
                        },
                        runbook_ref="runbooks/acls-and-firewalls.md#acl-deny",
                    )
                )
                break  # First matching deny rule wins per ACL.

    # 7. Parse any attached raw show outputs
    for dev_id, cmd_map in (state.get("raw_show") or {}).items():
        if not isinstance(cmd_map, dict):
            continue
        parsed = parse_show_bundle(dev_id, cmd_map)
        for item in detect_cli_issues(parsed):
            # Avoid duplicating findings already detected from structured fields
            dup = any(
                f.category == item["category"]
                and f.device == item["device"]
                and f.interface == item["interface"]
                for f in findings
            )
            if not dup:
                findings.append(
                    Finding(
                        category=item["category"],
                        severity=item["severity"],
                        device=item["device"],
                        interface=item["interface"],
                        description=item["description"],
                        evidence=item["evidence"],
                        runbook_ref="runbooks/incident-triage.md#show-output-checks",
                    )
                )

    # 8. Config drift diff if baseline/current snapshots are attached
    diff_parts: list[str] = []
    for dev_id, snap in (state.get("config_snapshots") or {}).items():
        if not isinstance(snap, dict):
            continue
        diff = compute_config_diff(
            str(snap.get("baseline", "")),
            str(snap.get("current", "")),
            label=dev_id,
        )
        if diff:
            diff_parts.append(diff)
    config_diff = "\n\n".join(diff_parts)

    # 9. Path trace
    src_node = incident.get("src_device", "")
    dst_node = incident.get("dst_device", "")
    path = trace_path(state, src_node, dst_node)

    # 10. Observed symptoms & honest unknowns
    symptoms: list[str] = []
    if incident.get("description"):
        symptoms.append(str(incident["description"]))
    for log_line in (state.get("syslogs") or [])[:5]:
        symptoms.append(f"syslog: {log_line}")

    unknowns: list[str] = [
        "Physical cabling, optics, and transceiver health are not modeled in snapshots.",
        "Live end-host firewall rules and application health checks are outside snapshot scope.",
    ]
    if not state.get("config_snapshots"):
        unknowns.append("No baseline config snapshot was provided to verify recent change drift.")

    return {
        "findings": findings,
        "observed_symptoms": symptoms,
        "unknowns": unknowns,
        "path_trace": path,
        "config_diff": config_diff,
        "known_devices": set((state.get("devices") or {}).keys()),
        "known_interfaces": {
            f"{d}:{i}"
            for d, ifs in interfaces.items()
            if isinstance(ifs, dict)
            for i in ifs
        },
        "known_vlans": set(vlans.keys()),
        "known_ips": _collect_known_ips(state),
    }


def _collect_known_ips(state: dict[str, Any]) -> set[str]:
    ips: set[str] = set()
    for d in (state.get("devices") or {}).values():
        if isinstance(d, dict) and d.get("mgmt_ip"):
            ips.add(str(d["mgmt_ip"]).split("/", 1)[0])
    for ifs in (state.get("interfaces") or {}).values():
        if not isinstance(ifs, dict):
            continue
        for cfg in ifs.values():
            if isinstance(cfg, dict) and cfg.get("ip_address"):
                ip = _host_ip(str(cfg["ip_address"]))
                if ip:
                    ips.add(ip)
    for v in (state.get("vlans") or {}).values():
        if isinstance(v, dict) and v.get("subnet"):
            ips.add(str(v["subnet"]).split("/", 1)[0])
            ips.add(str(v["subnet"]))
    for key in ("src_ip", "dst_ip"):
        val = (state.get("incident") or {}).get(key)
        if val:
            ips.add(str(val).split("/", 1)[0])
    for nbr in state.get("ospf_neighbors") or []:
        for key in ("neighbor_id", "address"):
            if nbr.get(key):
                ips.add(str(nbr[key]))
    for peer in state.get("bgp_peers") or []:
        if peer.get("peer_ip"):
            ips.add(str(peer["peer_ip"]))
    return ips
