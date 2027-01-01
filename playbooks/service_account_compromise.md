# Playbook PB-02: Service Account Compromise

## Identity Containment
If a service account without MFA is compromised, lock the account immediately and rotate its credentials within 30 minutes.
Notify the SOC Lead and IAM On-Call engineer.

## Persistence Checks
Audit /etc/crontab, systemd timers, and ~/.ssh/authorized_keys for unauthorized backdoors.
Review outbound network connections from the host over the last 24 hours.
