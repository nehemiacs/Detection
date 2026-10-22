# Splunk SIEM | Windows Threat Hunting, WAF Detection & Log Analysis

Splunk Enterprise lab on Proxmox for detection engineering and threat hunting. It ingests Windows Security and Sysmon telemetry from domain endpoints, plus Apache2 ModSecurity WAF audit logs, and validates detections through controlled attack simulation.

## Architecture
- **Splunk Enterprise** on Ubuntu Server (Proxmox) for indexing, search, and alerting
- **Universal Forwarders** on Windows endpoints collecting Security and Sysmon logs
- **Apache2 + ModSecurity** as a monitored web tier forwarding audit logs to Splunk

## Windows Threat Hunting
Developed SPL detections mapped to MITRE ATT&CK:

| Technique | Telemetry | Detection Logic |
|---|---|---|
| T1059.001 PowerShell | Sysmon Event ID 1 | Encoded commands and download-cradle patterns in `CommandLine` |
| T1547.001 Registry Run Keys | Sysmon Event ID 13 | Value writes to autorun registry locations |
| T1110 Brute Force | Security Event IDs 4625 / 4624 | Failed-logon spikes followed by a success per account and source |

```spl
sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
Image="*\\powershell.exe" (CommandLine="*-enc*" OR CommandLine="*IEX*")
| table _time host User ParentImage CommandLine ProcessGuid
```

- Pivoted on Sysmon `ProcessGuid` and `ParentProcessGuid` to rebuild process trees and trace execution from initial process to child activity
- Correlated process, registry, network, and authentication events across sources to build an investigation timeline

## WAF Detection Engineering
- Deployed Apache2 with ModSecurity in blocking mode (`SecRuleEngine On`)
- Wrote custom phase 1 rules to deny administrative path access and restricted Host headers with HTTP 403 and audit logging
- Ingested ModSecurity audit logs into Splunk and built searches keyed on rule messages to surface blocked requests

```apache
SecRule REQUEST_URI "@rx ^/admin(?:/|$|\?)" \
"id:1000001,phase:1,deny,status:403,log,auditlog,msg:'Unauthorized Admin Access Blocked'"
```

## Validation
- Generated controlled requests and attack simulations against each rule
- Confirmed expected HTTP 403 responses and audit log entries
- Verified the resulting events were searchable and attributable in Splunk
- Reviewed event boundaries to make sure multi-line audit records were parsed correctly

## Additional Analysis
Reviewed imported DNS and network logs to identify unusual traffic patterns and strengthen investigation workflow.

## Skills
Splunk Enterprise, SPL, Sysmon, Windows Event Logs, ModSecurity, Apache2, MITRE ATT&CK, Detection Engineering, Threat Hunting, Log Analysis
