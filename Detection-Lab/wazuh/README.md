# Wazuh — Detection Engineering and Active Response

## Scope and verified work
I deployed Wazuh in my Proxmox lab, connected Windows Server and Windows 11 agents, and reviewed Windows Security events in the dashboard. Confirmed event IDs seen during the project included **4624**, **4625**, **4648**, and **4719**. I also worked on custom detection rules, SSH failed-login detection and Wazuh Active Response firewall blocking, plus File Integrity Monitoring (FIM). Other Windows events listed below were targets for testing; I am not claiming they all produced confirmed alerts.

## 1. Validate log collection and agents
The environment included a Windows Server domain controller, a domain-joined Windows 11 endpoint, and Ubuntu Linux systems. Verify each enrolled agent in the Wazuh dashboard, then compare a known event in Windows Event Viewer with the corresponding Wazuh event. In the Wazuh Discover/Threat Hunting view, start with filters such as:

```text
agent.name: <WINDOWS_AGENT_NAME>
data.win.system.eventID: 4625
```

Field names vary with the Wazuh version and index mapping. Inspect the actual event JSON first. In the agent event, record the hostname, Windows Event ID, timestamp, user, and Wazuh rule ID/level. The Windows Event ID and Wazuh rule ID are **different identifiers**.

## 2. Windows authentication triage — candidate T1110
I reviewed Windows events for successful logons (4624), failed logons (4625), explicit credentials (4648), and audit policy changes (4719). A repeatable investigation:

1. Generate one authorized failed sign-in to a lab account.
2. Confirm 4625 in **Event Viewer → Windows Logs → Security**.
3. Locate the same event in Wazuh by agent, Event ID and time.
4. Inspect the target username, source workstation/IP when present, logon type and rule level.
5. Compare with 4624 events to see whether a subsequent success occurred.

**Finding to record:** actual event timestamps, account, source and conclusion. A failed sign-in alone is not brute force.

## 3. Account and privileged group changes — candidate T1098
I configured Active Directory accounts/groups in the Windows Server lab and investigated the audit events needed to monitor account creation and group changes. Target Windows Security events include 4720 (created), 4726 (deleted), 4728 (added to global group), 4732 (added to local group), and 4740 (lockout).

**Repeatable test:** On the lab domain controller, create a temporary test account or add it to a **nonprivileged lab group**. Check the matching Security event in Event Viewer, then check Wazuh. Record the actor, target account/group and event ID. Avoid claiming that Wazuh detected privilege escalation unless a specific tested rule alerted on the change.

## 4. SSH brute-force detection and Active Response — candidate T1110
This was the main end-to-end response exercise. I generated repeated failed SSH logins in the lab and tested Wazuh Active Response to temporarily block the source IP. I also investigated thresholds and block expiration.

**How to reproduce and document:**
1. Confirm SSH failure logs are collected from the Linux system (`journalctl -u ssh --since "10 minutes ago"` on systems using the `ssh` service; service names vary).
2. From an authorized lab client, make several **manual failed SSH login attempts** to a test account. Avoid public targets and real credentials.
3. In Wazuh, identify the actual repeated-failure rule ID, severity, source IP and timestamp.
4. On the Linux agent, check the Active Response log, typically `/var/ossec/logs/active-responses.log`.
5. Check the firewall backend actually used (`nft list ruleset`, `iptables -S`, or another configured backend) for a temporary block; don't assume all backends expose the same rule.
6. Wait for the configured timeout and verify that the block is removed.

**Configuration evidence to export from the manager (sanitized):**

```xml
<!-- Illustrative structure ONLY. Replace values with the tested configuration. -->
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>REPLACE_WITH_ACTUAL_RULE_ID</rules_id>
  <timeout>REPLACE_WITH_ACTUAL_SECONDS</timeout>
</active-response>
```

Do not publish this as your actual XML until you copy and verify it from the running system. The response command must exist and be supported by the agent; confirm it before rerunning.

| Test | Expected | Actual evidence | Status |
|---|---|---|---|
| Failed SSH logins | Linux auth events collected | Previously tested; capture timestamped lines | Recheck |
| Correlation | Wazuh repeated-failure alert | Previously tested; record actual rule ID | Recheck |
| Firewall response | Source temporarily blocked | Previously tested; capture response log + firewall state | Recheck |
| Timeout | Block removed after configured interval | Previously tested; record measured interval | Recheck |

## 5. Custom rules and validation
I worked with custom Wazuh detections for authentication and Windows activity. Before publishing any rule, export its **actual XML** from the current configuration and test it. Do not confuse an observed built-in rule (for example a rule ID seen in the dashboard) with a custom rule you wrote.

For a reproducible test, use the manager's rule testing utility:

```bash
sudo /var/ossec/bin/wazuh-logtest
```

Paste a **sanitized real event**, inspect the matched decoder, rule ID, level and description, and record whether it matched the intended rule. A `wazuh-logtest` match proves rule matching on the supplied sample; it does **not** by itself prove end-to-end agent ingestion or Active Response.

## 6. File Integrity Monitoring (FIM)
I worked with Wazuh FIM to monitor file changes. For a safe rerun, configure an explicitly monitored **temporary test directory** on a lab agent, then create, edit and remove a harmless file. Confirm the events in the Wazuh dashboard. Whether events appear immediately depends on real-time versus scheduled scanning settings.

**Evidence:** monitored path, configured scan mode, file action, agent, alert timestamp and actual Wazuh rule ID. Do not claim a deletion alert if it wasn't generated.

## 7. Alert triage and false positives
For a selected alert, I would document:

| Field | Evidence to capture |
|---|---|
| Trigger | Wazuh rule ID, level, description |
| Source | Agent, raw event, account/IP where available |
| Context | Related events before and after, expected admin activity |
| Assessment | Benign test / false positive / suspicious / inconclusive |
| Action | Response taken, or why none was needed |

An alert is not automatically an incident. I used controlled test events to understand the distinction between expected activity and suspicious behavior.

## 8. Troubleshooting actually encountered
- Verified agent enrollment and Windows event collection in the dashboard.
- Investigated missing Windows event IDs and Windows auditing configuration.
- Looked up Wazuh rule IDs and compared alerts with Event Viewer.
- Tested SSH detection thresholds and firewall block expiration.

## What I'd add next
- Export sanitized custom rule XML and the **actual** Active Response configuration.
- Add one full SSH case study with real alert, response log and firewall before/after evidence.
- Generate and validate one AD account-management alert end-to-end.
- Forward Suricata EVE JSON to Wazuh and correlate network and endpoint events.
