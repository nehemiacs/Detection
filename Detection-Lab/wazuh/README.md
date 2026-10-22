# Wazuh SIEM | Detection Engineering & Active Response

Wazuh SIEM lab on Proxmox monitoring a Windows Server domain controller, a domain-joined Windows 11 endpoint, and Ubuntu Linux hosts. It covers custom detection rules, authentication monitoring, file integrity monitoring, and automated response, validated through controlled test activity.

## Architecture
- **Wazuh manager and dashboard** for log collection, rule processing, and alerting
- **Agents** on Windows Server (Active Directory), Windows 11, and Ubuntu Linux
- **Windows Security auditing** configured to feed authentication and account events to Wazuh

## Windows Authentication Monitoring (MITRE ATT&CK T1110)
- Collected and analyzed Windows Security events: **4624** (successful logon), **4625** (failed logon), **4648** (explicit credentials), **4719** (audit policy change)
- Validated collection by generating a failed sign-in, locating the event in Event Viewer, and matching it in Wazuh by agent, Event ID, and timestamp
- Triaged events by target account, logon type, and source, and checked for a successful logon following failures to separate a mistyped password from a possible brute-force pattern
- Distinguished Windows Event IDs from Wazuh rule IDs and levels when investigating alerts

## SSH Brute-Force Detection & Automated Blocking (MITRE ATT&CK T1110)
- Collected Linux SSH authentication logs through the Wazuh agent
- Wrote a custom rule to detect repeated failed SSH logins within a defined time window
- Configured **Active Response** to block the source IP automatically when the threshold was reached
- Generated controlled failed logins to trigger the rule and confirmed the alert and the firewall block
- Tested block expiration to confirm the timeout restores access

| Stage | Result |
|---|---|
| Detection | Custom rule fired on repeated SSH failures |
| Response | Source IP blocked at the host firewall |
| Recovery | Block removed after the configured timeout |

## Custom Rules & Validation
- Developed custom detection rules for authentication and Windows activity
- Tested rules with `wazuh-logtest` against real sample events to confirm decoder, rule ID, level, and match logic
- Validated end to end by generating live events and checking alerts in the dashboard

## File Integrity Monitoring
- Configured FIM on monitored directories on lab agents
- Created, modified, and deleted test files and confirmed the changes were detected and alerted
- Compared real-time and scheduled scan behavior and its effect on alert timing

## Alert Triage
Documented each investigated alert with its rule ID and level, source agent and raw event, surrounding context, and an assessment (benign, false positive, suspicious, or inconclusive). This shows alerts are triaged before being treated as incidents.

## Troubleshooting
- Resolved agent enrollment and Windows event collection issues
- Investigated missing Event IDs by correcting Windows audit policy
- Tuned SSH detection thresholds and firewall block timing

## Skills
Wazuh, SIEM, Detection Engineering, Active Response, File Integrity Monitoring, Windows Event Logs, Active Directory, Linux Auth Logs, MITRE ATT&CK, Alert Triage
