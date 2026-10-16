# Splunk — Windows Threat Hunting and Uploaded Log Analysis

## Scope and verified work
I installed Splunk Enterprise on an Ubuntu Server VM (Proxmox VM 101) and configured a Splunk Universal Forwarder on Windows to ingest Windows Security and Sysmon events. I verified events in Event Viewer and then Splunk, resolved a Sysmon Operational channel subscription permission error, and investigated why some events appeared as XML. I created a `soc_lab` index; earlier exercises also used `windowslogs`. I uploaded and examined sample DNS and network-style logs, including Zeek-style records. **Not every query below has been validated against the current index.** The searches are a reproducible investigation playbook, not claims of malware detection.

## 1. Verify collection before hunting
In Splunk Search & Reporting, set an appropriate time range (sample logs may have historical timestamps):

```spl
index=soc_lab
| stats count min(_time) as first max(_time) as last by host source sourcetype
| convert ctime(first) ctime(last)
```

```spl
index=soc_lab
| table _time host source sourcetype EventCode EventID _raw
| head 10
```
**Log Validation:** Verified that Splunk was receiving Windows Security and Sysmon events through the Universal Forwarder. Confirmed the event sources, index names, and Event IDs before performing threat-hunting searches.

## 2. Authentication investigation — candidate ATT&CK T1110
**Detect:** Do repeated failed logons to one account lead to a successful logon? This is a hunting hypothesis, not a confirmed brute-force incident.

```spl
index=soc_lab EventCode=4625
| bin _time span=5m
| stats count as failures by _time host TargetUserName IpAddress
| where failures>=5
| sort - failures
```

**Pivot:** Once a real account/source/time window is identified, search both 4625 and 4624 around that time:

```spl
index=soc_lab EventCode IN (4624,4625) TargetUserName="<ACCOUNT_FROM_RESULT>"
| table _time host EventCode TargetUserName IpAddress LogonType
| sort _time
```

**Record after testing:** account, source, failure count, success (if any), logon type, and whether the behavior was a controlled test or suspicious. Do not assume a successful logon was caused by the preceding failures.


## 3. Sysmon PowerShell Hunt (MITRE ATT&CK T1059.001)

**Objective:** Detect encoded PowerShell commands that may indicate suspicious script execution.

**Detection Query:**
```spl
index=windows_lab EventCode=1
source="*Sysmon/Operational*"
(Image="*powershell.exe" OR Image="*pwsh.exe")
(CommandLine="*-enc*" OR CommandLine="*-EncodedCommand*")
| table _time host User Image CommandLine ParentImage ProcessGuid
| sort - _time
```

**Investigation:** Analyzed PowerShell execution using Sysmon Event ID 1, reviewing command-line arguments, user context, and parent processes.

**Validation:** Executed a harmless encoded PowerShell command on Windows 11 and confirmed the matching event appeared in Splunk.

**Result:** Successfully detected the simulated encoded PowerShell execution and verified process creation logging.

### 4. Registry Persistence Hunt (MITRE ATT&CK T1547.001)

**Objective:** Detect modifications to Windows Run registry keys that may indicate persistence activity.

**Detection Query:**
```spl
index=windows_lab EventCode=13
source="*Sysmon/Operational*"
TargetObject="*CurrentVersion*Run*"
| table _time host Image TargetObject Details ProcessGuid
| sort - _time
```
**Investigation:** Reviewed registry value modifications to identify processes creating or modifying Windows startup entries.

**Validation:** Created a temporary `SOCLabTest` registry value under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` and confirmed that Sysmon Event ID 13 was collected in Splunk.

**Result:** Successfully detected the simulated registry modification and identified `powershell.exe` as the process responsible.

### 5. Sysmon Process Correlation

**Objective:** Correlate process creation and registry modifications using Sysmon ProcessGuid.

**Correlation Query:**
```spl
index=windows_lab source="*Sysmon/Operational*"
EventCode IN (1,3,13)
| eval guid=coalesce(ProcessGuid,'EventData.ProcessGuid')
| where guid="<PROCESS_GUID>"
| table _time host EventCode Image CommandLine DestinationIp DestinationPort TargetObject Details guid
| sort _time
```

**Investigation:** Used a shared ProcessGuid to investigate activity associated with `sihost.exe` on a Windows 11 endpoint.

**Validation:** Correlated Sysmon Event IDs 1 and 13 in Splunk, identifying 25 matching events associated with the selected process.

**Result:** Successfully correlated process creation and registry modification events to reconstruct process activity. Network connection correlation (Event ID 3) remains unverified.
## 5. Correlate one process across events
First find an actual `ProcessGuid` from Sysmon Event ID 1. Then use the same GUID to pivot across process creation (1), network connections (3), and registry value changes (13), provided those event types are enabled and collected:

```spl
index=soc_lab (source="*Sysmon/Operational*" OR sourcetype="*Sysmon/Operational*")
| eval guid=coalesce(ProcessGuid,'EventData.ProcessGuid')
| where guid="<REAL_PROCESS_GUID>"
| table _time host EventCode EventID Image ParentImage CommandLine DestinationIp DestinationPort TargetObject Details guid
| sort _time
```

**Evidence:** Copy a few sanitized matching rows and explain the event sequence. If only Event ID 1 is present, document that limitation rather than implying network or registry activity occurred.

## 6. Uploaded DNS and network log investigation
I practiced reading Zeek-style DNS records with source IP, destination DNS server, transport, query and record type. One sample showed a query for `dns.msftncsi.com` to `8.8.8.8` over UDP/53; that is not inherently suspicious. Other sample network data included UDP/137 traffic.

First locate the real index and fields (sample imports were not confirmed to use `dns_logs` or `network_logs`):

```spl
index=* "dns.msftncsi.com"
| table _time index source sourcetype _raw query id_orig_h id_resp_h
| head 10
```

If `query` and `id_orig_h` are properly extracted, inspect domain frequency and long or diverse queries:

```spl
index=<ACTUAL_DNS_INDEX> query=*
| eval query_length=len(query)
| stats count as requests avg(query_length) as avg_length dc(query) as unique_queries by id_orig_h
| where avg_length>25 OR unique_queries>100
| sort - requests
```

For extracted Zeek connection fields, investigate infrequent destination ports:

```spl
index=<ACTUAL_CONN_INDEX> id_resp_p=*
| stats count as connections dc(id_orig_h) as source_hosts by id_resp_p
| where connections<10
| sort connections
```

**Limitations:** These are candidate anomaly searches, not validated DGA, beaconing, or nonstandard-port detections. Time range and field extraction change the results. The exact imported index names must be checked.

## 7. Real troubleshooting performed
| Issue | What I checked / changed | How to verify |
|---|---|---|
| Universal Forwarder could not subscribe to `Microsoft-Windows-Sysmon/Operational` (`errorCode=5`) | Reviewed forwarder logs and changed the service account/context to one with access | Event visible in Event Viewer **and** searchable in Splunk |
| Events appeared as XML | Reviewed `renderXml`/Windows input formatting and compared `_raw` against extracted fields | Inspect `source`, `sourcetype`, `EventCode`/`EventID`, and fields |
| Uploaded sample logs did not split/extract correctly | Reviewed event boundaries and field extraction | Compare raw Zeek line to source/destination/query fields |
| Sample search returned no results | Checked index, time range, source and sourcetype | Search broad `index=*` and narrow only after locating the dataset |

## Results / evidence to add from a rerun
| Exercise | Expected evidence | Actual observation | Status |
|---|---|---|---|
| Windows log forwarding | Security event in Event Viewer and Splunk | Previously verified; add sanitized event | Recheck |
| Sysmon forwarding | Event ID 1 and ProcessGuid | Previously verified ingestion; add actual event | Recheck |
| Authentication hunt | Counts by account and source | Not recorded here | Pending |
| Process correlation | Same ProcessGuid across available event types | Not recorded here | Pending |
| DNS sample | Parsed source, resolver and query | Raw sample examined; parsing was troublesome | Recheck |

## What I'd add next
- Save one real case study: question → SPL → matching events → interpretation → conclusion.
- Validate a persistence test in an isolated VM and correlate its Sysmon events.
- Forward Suricata EVE JSON into Splunk and correlate a network alert with endpoint telemetry.
