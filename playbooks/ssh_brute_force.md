# Playbook PB-01: SSH Brute-Force Containment

## Containment SLA
When repeated failed SSH logins are followed by a successful login from the same IP, classify as P1 Critical.
Containment must begin within 15 minutes and be posted in #soc-p1-warroom.

## Immediate Network Actions
Block the offending source IP at the perimeter firewall using an inbound DROP rule.
Capture active SSH session details before terminating the connection.
