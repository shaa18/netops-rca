# ACLs and Firewalls

## ACL Deny
When routing tables look healthy and neighbors are up but a specific flow (for example TCP/443 to an app tier) times out, check extended ACL hit counters along the traced path. Always inspect config drift diffs to confirm whether a recent security rule introduced the drop before removing or tightening the sequence number.
