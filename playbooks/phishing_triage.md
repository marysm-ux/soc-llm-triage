# Playbook PB-03: Phishing Email Triage

## Header Analysis
Verify SPF, DKIM, and DMARC alignment on the reported email before escalating.
Extract suspicious URLs in an isolated sandbox and do not click links on corporate devices.

## Mailbox Containment
Purge matching phishing messages across all mailboxes within 60 minutes and notify #soc-email-triage.
