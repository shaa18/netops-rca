# Routing, OSPF, and BGP

## Subnet and Gateway Mismatch
Every active VLAN needs a router or SVI interface with an IP inside that VLAN's subnet and a matching 802.1Q encapsulation tag. If a recent change modified a subinterface address, diff against the baseline snapshot before rolling forward.

## OSPF Neighbor Down
Adjacencies stuck in `EXSTART` or `EXCHANGE` are commonly caused by MTU mismatches or area/timer discrepancies. Adjacencies stuck in `INIT` indicate one-way hello traffic or an ACL/firewall blocking protocol 89. Run `show ip ospf neighbor` and `show ip ospf interface` on both peers.

## BGP Session Down
Sessions in `Active` or `Idle` point to reachability issues to the peer IP, mismatched ASN/MD5 auth, or an explicit `shutdown` on the neighbor statement. Confirm TCP/179 reachability before resetting the session.
