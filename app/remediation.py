"""Advisory remediation plans, in-memory dry-run simulation, and guardrails."""

from __future__ import annotations

import copy
import re
from typing import Any

from app.models import DryRunResult, Finding, RemediationStep, VerificationResult
from app.topology import analyze_state

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")


def _build_step(step_id: int, f: Finding) -> RemediationStep | None:
    ev = f.evidence or {}
    dev = f.device
    intf = f.interface

    if f.category == "trunk_missing_vlan":
        missing = ev.get("missing_vlans") or []
        vlan_csv = ",".join(str(v) for v in missing)
        return RemediationStep(
            step_id=step_id,
            category=f.category,
            device=dev,
            interface=intf,
            issue_summary=f.description,
            pre_checks=[f"show interfaces {intf} trunk"],
            commands=[
                f"interface {intf}",
                f"switchport trunk allowed vlan add {vlan_csv}",
            ],
            rollback_commands=[
                f"interface {intf}",
                f"switchport trunk allowed vlan remove {vlan_csv}",
            ],
            post_checks=[f"show interfaces {intf} trunk"],
            expected_outcome=f"Trunk {dev} {intf} carries VLAN(s) {vlan_csv}.",
            evidence=ev,
            dry_run_patch={"op": "trunk_add_vlans", "device": dev, "interface": intf, "vlans": missing},
        )

    if f.category == "interface_status":
        return RemediationStep(
            step_id=step_id,
            category=f.category,
            device=dev,
            interface=intf,
            issue_summary=f.description,
            pre_checks=[f"show interfaces {intf}"],
            commands=[f"interface {intf}", "no shutdown"],
            rollback_commands=[f"interface {intf}", "shutdown"],
            post_checks=[f"show ip interface brief | include {intf}"],
            expected_outcome=f"Interface {dev} {intf} returns to up/up.",
            evidence=ev,
            dry_run_patch={"op": "interface_up", "device": dev, "interface": intf},
        )

    if f.category == "link_down":
        peer = ev.get("b")
        peer_intf = ev.get("b_intf")
        return RemediationStep(
            step_id=step_id,
            category=f.category,
            device=dev,
            interface=intf,
            issue_summary=f.description,
            pre_checks=[f"show interfaces {intf} status"],
            commands=[f"interface {intf}", "no shutdown"],
            rollback_commands=[f"interface {intf}", "shutdown"],
            post_checks=[f"show interfaces {intf} status", f"show cdp neighbors {intf}"],
            expected_outcome=f"Link {dev}:{intf} <-> {peer}:{peer_intf} is up.",
            evidence=ev,
            dry_run_patch={"op": "link_up", "a": dev, "b": peer, "a_intf": intf, "b_intf": peer_intf},
        )

    if f.category == "vlan_undefined":
        vid = ev.get("vlan")
        return RemediationStep(
            step_id=step_id,
            category=f.category,
            device=dev,
            interface=intf,
            issue_summary=f.description,
            pre_checks=["show vlan brief", f"show running-config interface {intf}"],
            commands=[f"vlan {vid}", f"name VLAN_{vid}"],
            rollback_commands=[f"no vlan {vid}"],
            post_checks=["show vlan brief", f"show interfaces {intf} switchport"],
            expected_outcome=f"VLAN {vid} exists so {dev} {intf} forwards traffic.",
            evidence=ev,
            dry_run_patch={"op": "define_vlan", "vlan": vid},
        )

    if f.category == "subnet_mismatch":
        vid = ev.get("vlan")
        subnet = ev.get("expected_subnet", "")
        old_ip = ev.get("ip_address", "")
        return RemediationStep(
            step_id=step_id,
            category=f.category,
            device=dev,
            interface=intf,
            issue_summary=f.description,
            pre_checks=[f"show running-config interface {intf}"],
            commands=[f"interface {intf}", f"ip address <gateway-ip-in-{subnet}>"],
            rollback_commands=[f"interface {intf}", f"ip address {old_ip}"],
            post_checks=[f"show ip interface {intf}"],
            expected_outcome=f"{dev} {intf} matches VLAN {vid} subnet {subnet}.",
            evidence=ev,
            dry_run_patch={"op": "fix_subnet", "device": dev, "interface": intf, "subnet": subnet},
        )

    if f.category == "encapsulation_mismatch":
        vid = ev.get("vlan")
        old_enc = ev.get("encapsulation_vlan")
        return RemediationStep(
            step_id=step_id,
            category=f.category,
            device=dev,
            interface=intf,
            issue_summary=f.description,
            pre_checks=[f"show running-config interface {intf}"],
            commands=[f"interface {intf}", f"encapsulation dot1Q {vid}"],
            rollback_commands=[f"interface {intf}", f"encapsulation dot1Q {old_enc}"],
            post_checks=[f"show vlans dot1q {vid}"],
            expected_outcome=f"{dev} {intf} dot1Q tag matches VLAN {vid}.",
            evidence=ev,
            dry_run_patch={"op": "fix_encap", "device": dev, "interface": intf, "vlan": vid},
        )

    if f.category == "missing_gateway":
        vid = ev.get("vlan")
        subnet = ev.get("subnet", "")
        return RemediationStep(
            step_id=step_id,
            category=f.category,
            device=dev,
            interface=intf,
            issue_summary=f.description,
            pre_checks=["show ip interface brief"],
            commands=[f"interface <router-uplink>.{vid}", f"encapsulation dot1Q {vid}", f"ip address <gateway-ip-in-{subnet}>"],
            rollback_commands=[f"no interface <router-uplink>.{vid}"],
            post_checks=["show ip route connected"],
            expected_outcome=f"VLAN {vid} ({subnet}) has an active default gateway.",
            evidence=ev,
        )

    if f.category == "mtu_mismatch":
        b_dev = ev.get("b")
        b_intf = ev.get("b_intf")
        target_mtu = min(int(ev.get("a_mtu", 1500)), int(ev.get("b_mtu", 1500)))
        old_mtu = ev.get("a_mtu") if int(ev.get("a_mtu", 0)) != target_mtu else ev.get("b_mtu")
        fix_dev = dev if int(ev.get("a_mtu", 0)) != target_mtu else b_dev
        fix_intf = intf if int(ev.get("a_mtu", 0)) != target_mtu else b_intf
        return RemediationStep(
            step_id=step_id,
            category=f.category,
            device=fix_dev,
            interface=fix_intf,
            issue_summary=f.description,
            pre_checks=[f"show interfaces {intf}", f"show interfaces {b_intf}"],
            commands=[f"interface {fix_intf}", f"mtu {target_mtu}"],
            rollback_commands=[f"interface {fix_intf}", f"mtu {old_mtu}"],
            post_checks=[f"show interfaces {fix_intf} | include MTU"],
            expected_outcome=f"Both ends of {dev}:{intf} <-> {b_dev}:{b_intf} share MTU {target_mtu}.",
            evidence=ev,
            dry_run_patch={"op": "set_mtu", "device": fix_dev, "interface": fix_intf, "mtu": target_mtu},
        )

    if f.category == "acl_drop":
        acl_name = ev.get("acl_name")
        seq = ev.get("seq")
        return RemediationStep(
            step_id=step_id,
            category=f.category,
            device=dev,
            interface=intf,
            issue_summary=f.description,
            pre_checks=[f"show access-lists {acl_name}"],
            commands=[f"ip access-list extended {acl_name}", f"no {seq}"],
            rollback_commands=[f"ip access-list extended {acl_name}", f"{seq} deny <restore-original-rule>"],
            post_checks=[f"show access-lists {acl_name}"],
            expected_outcome=f"Rule {seq} in ACL {acl_name} no longer drops the target flow.",
            evidence=ev,
            dry_run_patch={"op": "remove_acl_rule", "device": dev, "interface": intf, "acl_name": acl_name, "seq": seq},
        )

    if f.category == "ospf_neighbor_down":
        nbr_id = ev.get("neighbor_id")
        return RemediationStep(
            step_id=step_id,
            category=f.category,
            device=dev,
            interface=intf,
            issue_summary=f.description,
            pre_checks=[f"show ip ospf interface {intf}", "show ip ospf neighbor"],
            commands=[f"interface {intf}", "ip ospf hello-interval 10", "ip ospf dead-interval 40"],
            rollback_commands=[f"interface {intf}", "no ip ospf hello-interval", "no ip ospf dead-interval"],
            post_checks=["show ip ospf neighbor"],
            expected_outcome=f"OSPF neighbor {nbr_id} on {dev} {intf} reaches FULL state.",
            evidence=ev,
            dry_run_patch={"op": "ospf_full", "device": dev, "interface": intf, "neighbor_id": nbr_id},
        )

    if f.category == "bgp_session_down":
        peer_ip = ev.get("peer_ip")
        return RemediationStep(
            step_id=step_id,
            category=f.category,
            device=dev,
            interface=None,
            issue_summary=f.description,
            pre_checks=[f"show bgp neighbors {peer_ip}", "show ip bgp summary"],
            commands=[f"router bgp {ev.get('local_as', '<asn>')}", f"no neighbor {peer_ip} shutdown"],
            rollback_commands=[f"router bgp {ev.get('local_as', '<asn>')}", f"neighbor {peer_ip} shutdown"],
            post_checks=["show ip bgp summary"],
            expected_outcome=f"BGP peer {peer_ip} on {dev} transitions to Established.",
            evidence=ev,
            dry_run_patch={"op": "bgp_established", "device": dev, "peer_ip": peer_ip},
        )

    if f.category == "stp_blocking":
        return RemediationStep(
            step_id=step_id,
            category=f.category,
            device=dev,
            interface=intf,
            issue_summary=f.description,
            pre_checks=[f"show spanning-tree interface {intf} detail"],
            commands=[f"show spanning-tree root", f"interface {intf}", "shutdown", "no shutdown"],
            rollback_commands=["# Verify loop-free topology before forcing forwarding state"],
            post_checks=[f"show spanning-tree interface {intf}"],
            expected_outcome=f"Port {dev} {intf} exits err-disabled/blocking after loop root cause is cleared.",
            evidence=ev,
            dry_run_patch={"op": "stp_clear", "device": dev, "interface": intf},
        )

    return None


def build_remediation_plan(findings: list[Finding]) -> list[RemediationStep]:
    steps: list[RemediationStep] = []
    seen: set[tuple[str, str | None, str | None]] = set()
    for f in findings:
        key = (f.category, f.device, f.interface)
        if key in seen:
            continue
        seen.add(key)
        step = _build_step(len(steps) + 1, f)
        if step:
            steps.append(step)
    return steps


def _apply_patch(state: dict[str, Any], patch: dict[str, Any]) -> None:
    op = patch.get("op")
    interfaces = state.setdefault("interfaces", {})

    if op == "trunk_add_vlans":
        cfg = interfaces.setdefault(patch["device"], {}).setdefault(patch["interface"], {})
        allowed = set(int(v) for v in (cfg.get("allowed_vlans") or []))
        allowed.update(int(v) for v in (patch.get("vlans") or []))
        cfg["allowed_vlans"] = sorted(allowed)

    elif op == "interface_up":
        cfg = interfaces.setdefault(patch["device"], {}).setdefault(patch["interface"], {})
        cfg["status"] = "up"

    elif op == "link_up":
        for link in state.get("links") or []:
            if link.get("a") == patch.get("a") and link.get("b") == patch.get("b"):
                link["status"] = "up"

    elif op == "define_vlan":
        vid = int(patch["vlan"])
        state.setdefault("vlans", {})[str(vid)] = {
            "id": vid,
            "name": f"VLAN_{vid}",
            "subnet": f"10.250.{vid % 250}.0/24",
            "status": "active",
        }

    elif op == "fix_subnet":
        cfg = interfaces.setdefault(patch["device"], {}).setdefault(patch["interface"], {})
        subnet = str(patch["subnet"])
        # Derive a valid host inside the expected subnet for dry-run verification.
        prefix = subnet.split("/", 1)[0]
        parts = prefix.split(".")
        mask = subnet.split("/", 1)[1] if "/" in subnet else "24"
        if len(parts) == 4:
            parts[3] = "1"
            cfg["ip_address"] = f"{'.'.join(parts)}/{mask}"

    elif op == "fix_encap":
        cfg = interfaces.setdefault(patch["device"], {}).setdefault(patch["interface"], {})
        cfg["encapsulation_vlan"] = int(patch["vlan"])

    elif op == "set_mtu":
        cfg = interfaces.setdefault(patch["device"], {}).setdefault(patch["interface"], {})
        cfg["mtu"] = int(patch["mtu"])

    elif op == "remove_acl_rule":
        for acl in state.get("acls") or []:
            if acl.get("device") == patch.get("device") and acl.get("name") == patch.get("acl_name"):
                acl["rules"] = [r for r in (acl.get("rules") or []) if r.get("seq") != patch.get("seq")]

    elif op == "ospf_full":
        nbr_id = str(patch.get("neighbor_id", ""))
        for nbr in state.get("ospf_neighbors") or []:
            if nbr.get("device") == patch.get("device") and nbr.get("neighbor_id") == nbr_id:
                nbr["state"] = "FULL/DR"
        raw_dev = (state.get("raw_show") or {}).get(patch.get("device"))
        if isinstance(raw_dev, dict):
            for cmd, out in list(raw_dev.items()):
                if "ospf neighbor" in cmd.lower() and nbr_id in str(out):
                    raw_dev[cmd] = re.sub(
                        r"(?m)(^" + re.escape(nbr_id) + r"\s+\d+\s+)\S+",
                        r"\1FULL/DR",
                        str(out),
                    )

    elif op == "bgp_established":
        for peer in state.get("bgp_peers") or []:
            if peer.get("device") == patch.get("device") and peer.get("peer_ip") == patch.get("peer_ip"):
                peer["state"] = "Established"

    elif op == "stp_clear":
        cfg = interfaces.setdefault(patch["device"], {}).setdefault(patch["interface"], {})
        cfg["stp_state"] = "forwarding"


def run_dry_run(state: dict[str, Any], steps: list[RemediationStep], before_findings: list[Finding]) -> DryRunResult:
    """Clone state in memory, apply safe patches, and re-run diagnostics."""
    patches = [s.dry_run_patch for s in steps if s.dry_run_patch]
    if not patches:
        return DryRunResult(
            simulated=False,
            before_issue_count=len(before_findings),
            after_issue_count=len(before_findings),
            remaining_issues=[f.description for f in before_findings],
            passed=len(before_findings) == 0,
        )

    cloned = copy.deepcopy(state)
    for patch in patches:
        _apply_patch(cloned, patch)

    after_analysis = analyze_state(cloned)
    after_findings: list[Finding] = after_analysis["findings"]

    before_keys = {(f.category, f.device, f.interface) for f in before_findings}
    after_keys = {(f.category, f.device, f.interface) for f in after_findings}
    resolved = sorted({k[0] for k in before_keys - after_keys})
    new_keys = after_keys - before_keys

    return DryRunResult(
        simulated=True,
        before_issue_count=len(before_findings),
        after_issue_count=len(after_findings),
        resolved_categories=resolved,
        remaining_issues=[f.description for f in after_findings],
        new_issues_introduced=[f.description for f in after_findings if (f.category, f.device, f.interface) in new_keys],
        passed=len(new_keys) == 0 and len(after_findings) < len(before_findings),
    )


def verify_report(
    findings: list[Finding],
    steps: list[RemediationStep],
    analysis: dict[str, Any],
) -> VerificationResult:
    """
    Deterministic guardrail: reject hallucinated devices, interfaces, IPs,
    or ungrounded commands before anything is shown to an operator.
    """
    errors: list[str] = []
    warnings: list[str] = []

    known_devices: set[str] = analysis.get("known_devices", set())
    known_interfaces: set[str] = analysis.get("known_interfaces", set())
    known_ips: set[str] = analysis.get("known_ips", set())
    known_vlans: set[int] = analysis.get("known_vlans", set())

    for f in findings:
        if not f.evidence:
            errors.append(f"Finding '{f.category}' is missing supporting evidence.")
        if f.device and known_devices and f.device not in known_devices:
            errors.append(f"Finding references unknown device '{f.device}'.")
        if f.device and f.interface and known_interfaces:
            key = f"{f.device}:{f.interface}"
            if key not in known_interfaces:
                warnings.append(f"Interface '{key}' is not in structured interface map (may come from show output).")

    for step in steps:
        if step.device and known_devices and step.device not in known_devices:
            errors.append(f"Remediation step {step.step_id} references unknown device '{step.device}'.")
        if not step.evidence:
            errors.append(f"Remediation step {step.step_id} is missing evidence.")
        if not step.post_checks:
            warnings.append(f"Remediation step {step.step_id} has no post-check.")

        for cmd in step.commands:
            if not cmd.strip():
                errors.append(f"Remediation step {step.step_id} contains an empty command.")
            for token in _IP_RE.findall(cmd):
                bare = token.split("/", 1)[0]
                if bare not in known_ips and token not in known_ips:
                    errors.append(
                        f"Step {step.step_id} command references unverified IP '{token}' not in evidence."
                    )
            for m in re.findall(r"allowed vlan add ([\d,]+)", cmd):
                for raw_vid in m.split(","):
                    if raw_vid.isdigit() and known_vlans and int(raw_vid) not in known_vlans:
                        # Allow VLANs explicitly present in finding evidence (e.g. undefined access VLAN).
                        ev_vlans = set(step.evidence.get("missing_vlans") or [])
                        if int(raw_vid) not in ev_vlans:
                            errors.append(
                                f"Step {step.step_id} references unknown VLAN {raw_vid}."
                            )

    return VerificationResult(approved=not errors, errors=errors, warnings=warnings)
