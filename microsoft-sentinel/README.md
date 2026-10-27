# Microsoft Sentinel SOC Detection & Incident Response Lab

## Overview
Built a cloud-connected security monitoring lab using Microsoft Sentinel and an existing on-premises Windows Server 2022 domain controller hosted on Proxmox. Connected the server to Azure using Azure Arc, deployed Azure Monitor Agent (AMA), and configured a Data Collection Rule (DCR) to ingest Windows Security events into a Log Analytics workspace.

**Current result:** Confirmed end-to-end telemetry ingestion by querying AMA heartbeats and Windows Security events. A validation query returned **32 Windows Event ID 4624 (successful logon)** records from the domain controller within a 24-hour window (October 27, 2026). Detection engineering and incident simulation are upcoming phases.

## Architecture

```text
Proxmox VE (on-premises)
  └── Windows Server 2022 — SRV-DC01.corp.lab
        ├── Active Directory Domain Services
        ├── Windows Security Event Log
        ├── Azure Arc Connected Machine Agent
        └── Azure Monitor Agent (AMA)
                │
                ▼
Azure Monitor Data Collection Rule
  dcr-windows-security (Common events)
                │
                ▼
Log Analytics Workspace — law-cyber-lab
                │
                ▼
Microsoft Sentinel
  ├── KQL investigations
  └── Analytics rules / incidents (planned)
```

## Lab Components

| Component | Configuration |
| --- | --- |
| Hypervisor | Proxmox VE |
| Monitored host | Windows Server 2022 domain controller, `SRV-DC01.corp.lab` |
| Cloud management | Azure Arc |
| Monitoring agent | Azure Monitor Agent (Windows) |
| Azure resource group | `rg-cyber-lab` |
| Azure region | East US |
| Log Analytics workspace | `law-cyber-lab` |
| Data Collection Rule | `dcr-windows-security` |
| Windows event selection | Common |
| SIEM | Microsoft Sentinel |

## Implementation

### 1. Azure workspace and cost controls
- Created resource group `rg-cyber-lab` and Log Analytics workspace `law-cyber-lab` in East US.
- Selected the pay-as-you-go workspace pricing tier and configured a **0.1 GB/day** ingestion cap for lab testing.
- Activated the Microsoft Sentinel 30-day trial.
- **Cost note:** Daily ingestion caps are not hard billing limits; monitor Azure costs and trial eligibility separately.

### 2. Onboarded an on-premises domain controller with Azure Arc
- Generated a Windows onboarding script from the Azure Arc portal.
- Disabled unnecessary SQL Server onboarding and TPM-backed identity options.
- Executed the generated script with administrator permissions on the Windows Server 2022 VM.
- Authenticated to Azure and verified the connected machine agent with:

```powershell
& "$env:ProgramW6432\AzureConnectedMachineAgent\azcmagent.exe" show
```

**Observed:** `Agent Status: Connected`; Azure Arc agent services were running.

### 3. Configured Windows Security event collection
- Enabled the **Windows Security Events via AMA** Microsoft Sentinel data connector.
- Created `dcr-windows-security` using the **Common** Windows Security event filter.
- Associated the DCR with the Arc-enabled server `SRV-DC01`.
- Installed Azure Monitor Agent and verified telemetry ingestion through Log Analytics.

### 4. Validated log ingestion using KQL

**AMA heartbeat validation**

```kql
Heartbeat
| where TimeGenerated > ago(24h)
| summarize LastHeartbeat=max(TimeGenerated) by Computer
```

**Observed:** A heartbeat from `SRV-DC01.corp.lab`, confirming monitoring data reached the workspace.

**Windows Security event counts**

```kql
SecurityEvent
| where TimeGenerated > ago(24h)
| summarize EventCount=count() by Computer, EventID
| sort by EventCount desc
```

**Observed:** `SRV-DC01.corp.lab` — Event ID **4624** — **32 events** in the selected 24-hour window. Event ID 4624 represents a successful Windows logon; the count alone does not indicate malicious activity.

## Detection Development Roadmap

These investigations are **planned and not yet validated**:

1. **Authentication anomaly detection (MITRE ATT&CK T1110):** Generate controlled failed logons using a dedicated lab account, verify Event ID 4625 ingestion, and create a threshold-based KQL analytics rule.
2. **Failed-to-successful logon correlation:** Investigate account, source, and timing context around Events 4625 and 4624.
3. **Active Directory account changes:** Monitor security events such as 4720 (user created), 4728 (member added to global security group), and 4740 (account locked out), subject to audit policy and DCR coverage.
4. **Phishing-related endpoint investigation:** Onboard the lab Windows 11 client, collect appropriate endpoint telemetry, simulate benign phishing-associated behavior, and investigate suspicious PowerShell execution in Sentinel.
5. **SOC incident workflow:** Create analytics rules, investigate resulting incidents, document triage findings, map activity to MITRE ATT&CK, and recommend response actions.

## Evidence and Scope

Evidence is documented using sanitized KQL queries, observed event counts, and configuration outcomes rather than screenshots. No passwords, authentication tokens, Azure subscription IDs, tenant IDs, or real-world sensitive logs are included.

**Scope:** This is an isolated training lab. The successful logon events validate ingestion, not a completed threat detection or incident response investigation.

## Next Milestone

Verify Event ID 4625 collection, conduct a controlled failed-logon test, and create the first Sentinel scheduled analytics rule with documented investigation results.
