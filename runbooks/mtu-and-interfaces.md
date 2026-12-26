# MTU, Interfaces, and Triage

## Interface Down
Administratively down interfaces require change verification before running `no shutdown`. Links that show `down/down` or `up/down` usually point to cabling, optics, or speed/duplex mismatches that cannot be confirmed from config snapshots alone.

## MTU Mismatch
Mismatched MTU values across a routed link often pass small ICMP pings while dropping larger TCP payloads or stalling OSPF at `EXSTART`. Align both ends to the lower intended value unless jumbo frames are supported end to end.

## Show Output Checks
Start from the shortest traced path between source and destination. Verify interface status first, then L2 VLAN/trunk alignment, then L3 routing adjacencies, and finally ACL policy drops. Separate confirmed config faults from unmodeled symptoms.
