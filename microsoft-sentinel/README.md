# Microsoft Sentinel SOC Detection & Incident Response Lab

## Overview

Built a hybrid SOC lab using Microsoft Sentinel to investigate Windows activity from an on-premises Proxmox environment. Connected a Windows Server 2022 domain controller to Azure through Azure Arc, installed Azure Monitor Agent (AMA), and used Data Collection Rules (DCRs) to send security telemetry to a Log Analytics workspace. Expanded the lab with Windows Event Forwarding (WEF) from a Windows 11 domain client and began developing a safe phishing investigation scenario using Papercut SMTP.

**Validation:** Confirmed AMA heartbeat and Windows Security log ingestion from the domain controller. A previous KQL test returned 32 Event ID 4624 successful logons in a 24-hour window (October 27, 2026). Subsequent testing showed SecurityEvent records for both the domain controller and Windows 11 client. These results confirm log collection, not a completed attack detection or incident.

## Architecture

```text
Proxmox (isolated lab network)
  Windows 11 client — WIN11CLO1.corp.lab
    Windows Security / PowerShell / Sysmon logs
          |
          | Windows Event Forwarding (WEF)
          v
  Windows Server 2022 DC — SRV-DC01.corp.lab
    Active Directory / DNS
    Windows Security + Forwarded Events
    Azure Arc Connected Machine Agent + AMA
          |
          v
  Azure Monitor Data Collection Rules
          |
          v
  Log Analytics — law-cyber-lab
          |
          v
  Microsoft Sentinel — KQL investigation and detection development
```

**Important:** Forwarded Events reaching the domain controller does not by itself prove every forwarded event is ingested into Sentinel. Verify the correct DCR stream/table and the presence of the client events in KQL before making that claim.

## Lab Components

| Component | Configuration |
| --- | --- |
| Hypervisor | Proxmox VE |
| Domain | `corp.lab` |
| Domain controller | Windows Server 2022, `SRV-DC01.corp.lab` |
| Client | Windows 11, `WIN11CLO1.corp.lab` |
| Azure integration | Azure Arc + Azure Monitor Agent |
| Resource group | `rg-cyber-lab` |
| Region | East US |
| Log Analytics workspace | `law-cyber-lab` |
| DCR | `dcr-windows-security` (plus later collection configuration/testing) |
| SIEM | Microsoft Sentinel |
| Phishing test tools | Papercut SMTP; Thunderbird evaluated for message viewing |

## Implementation and Validation

### 1. Deployed the Azure monitoring environment

- Created `rg-cyber-lab` and `law-cyber-lab` in East US.
- Activated a Microsoft Sentinel trial and configured a 0.1 GB/day workspace ingestion cap for testing.
- Onboarded `SRV-DC01` with the Azure Arc Connected Machine Agent.
- Installed AMA, enabled the Windows Security Events via AMA connector, and associated a DCR with the server.
- Verified Arc connectivity and the AMA heartbeat.

**Cost note:** A daily ingestion cap is not a hard billing limit. Monitor trial status and Azure costs separately.

### 2. Validated Windows Security ingestion

```kql
Heartbeat
| where TimeGenerated > ago(24h)
| summarize LastHeartbeat=max(TimeGenerated) by Computer
```

```kql
SecurityEvent
| where TimeGenerated > ago(24h)
| summarize EventCount=count() by Computer, EventID
| sort by EventCount desc
```

**Observed:** A heartbeat from `SRV-DC01.corp.lab` and 32 Event ID 4624 records from that server in an October 27 test window. Later checks returned SecurityEvent records for both `SRV-DC01` and `WIN11CLO1`. Event counts demonstrate telemetry availability, not malicious activity.

### 3. Configured Windows Event Forwarding

Created a source-initiated Windows Event Forwarding subscription, `SOC-Lab-Windows11-Events`, on `SRV-DC01`. Configured the Windows 11 client's Subscription Manager policy to forward selected activity to the collector.

Selected event sources for testing:
- Windows Security **4688** — process creation
- PowerShell Operational **4104** — script block logging
- Sysmon Operational **1** — process creation

**Observed:** Forwarded Events populated on the server; Windows Security 4688 and PowerShell 4104 were visible during testing. Some initial channel access/subscription issues required troubleshooting.

**Collection caveat:** `SecurityEvent` and `Event` are different Log Analytics tables. Confirm each event channel and source machine in the appropriate table before reporting complete end-to-end coverage.

### 4. KQL investigation examples

**Check which hosts are reporting:**

```kql
SecurityEvent
| where TimeGenerated > ago(24h)
| summarize Events=count() by Computer
| order by Events desc
```

**Review failed sign-ins (when collected):**

```kql
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == 4625
| summarize Failures=count() by Computer, Account
| order by Failures desc
```

**Review process creation (when collected):**

```kql
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID == 4688
| project TimeGenerated, Computer, Account, Activity
| order by TimeGenerated desc
```

## Phishing Simulation Method: Papercut SMTP

**Status: setup and investigation workflow in progress; no completed phishing-to-lateral-movement incident is claimed here.**

Papercut SMTP is a **local SMTP test server / message sink**, not a phishing platform or a real mail provider. It can receive test emails without delivering them to external recipients. This makes it useful for safely creating a phishing-style message and examining what happens after a lab user interacts with it.

Planned/ongoing workflow:

1. Run Papercut SMTP on an isolated lab machine and confirm its SMTP listener and message viewer are available.
2. Send a **benign, simulated phishing email** to the local SMTP listener using a test script or mail client. Use a harmless subject, sender display name, and training-only link or attachment; do not send mail to real users.
3. Inspect the message in Papercut's viewer. Thunderbird was evaluated as a mail client, but it is **not required** to receive or inspect mail in Papercut. Thunderbird requires a separately configured account/server workflow if used.
4. On the Windows 11 lab endpoint, simulate a safe user action such as opening a training URL or running an explicitly harmless PowerShell test command.
5. Examine Windows Security 4688, PowerShell 4104, and Sysmon 1 events where available, then query Sentinel for related endpoint activity and build a timeline.
6. Document the initial-access scenario and any observed execution events. Map relevant behaviors to MITRE ATT&CK only when supported by actual telemetry.

**Visibility limitation:** Papercut receiving a message does **not** automatically create a phishing detection in Microsoft Sentinel. Sentinel requires relevant mail, endpoint, or other logs to be collected. Likewise, viewing a message in Papercut is not proof that an endpoint opened it.

## Microsoft Defender / ASR Testing

Microsoft Defender Attack Surface Reduction (ASR) rules are being explored as a preventive control for common execution techniques. Before marking a rule as successfully deployed or blocked, verify its configured state (audit or block), affected endpoint, and corresponding Defender event. No validated ASR block outcome is asserted in this README yet.

## Detection Engineering Roadmap

The following work is **planned or requires further validation**:

- Failed logon spikes and failed-to-successful authentication correlation (MITRE ATT&CK **T1110**, where applicable)
- Active Directory account and group changes (4720, 4728, 4732, 4740)
- Phishing-related endpoint activity and suspicious PowerShell execution
- Microsoft Defender ASR audit/block event validation
- Sentinel scheduled analytics rule testing, incident creation, triage, and documentation

Do not describe a custom analytics rule as deployed or an incident as triggered until the rule configuration and resulting incident have been verified.

## Evidence and Safety

This repository uses sanitized KQL, configuration notes, and observed results rather than screenshots. Do not commit passwords, SMTP credentials, authentication tokens, Azure subscription/tenant IDs, or sensitive event contents. All email and endpoint simulations should remain inside the isolated training lab.

## Next Steps

1. Verify Windows 11 and forwarded process/PowerShell events end to end in Sentinel.
2. Finish the Papercut SMTP benign email scenario and capture a defensible event timeline.
3. Verify ASR rule state and Defender events.
4. Test a Sentinel analytics rule and document an incident only after observing it.
