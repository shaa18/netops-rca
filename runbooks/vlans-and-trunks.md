# VLANs, Trunks, and Spanning Tree

## Trunk Allowed VLANs
When hosts in a VLAN can reach local peers but fail to reach their gateway or remote subnets, compare the switch access VLANs against `allowed_vlans` on every uplink trunk. Add only the missing VLAN IDs with `switchport trunk allowed vlan add <id>` instead of overwriting the full list, which risks dropping unrelated VLANs.

## Undefined Access VLAN
An access port assigned to a VLAN missing from the local VLAN database silently drops traffic. Check `show vlan brief` before creating the VLAN or reassigning the port to the intended segment.

## STP Blocking
Ports stuck in `blocking` or `err-disabled` usually point to an unintended L2 loop or BPDU Guard trip. Always confirm the root bridge and peer link topology before bouncing the interface.
