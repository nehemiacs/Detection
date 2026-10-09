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

**Validation:** Confirm the Sysmon source contains `Microsoft-Windows-Sysmon/Operational`; Windows Security logs should have a different source. Some configurations use `EventCode`, others `EventID` or XML-nested fields. Use actual values observed above before running the hunts. Replace `soc_lab` with `windowslogs` where applicable.

## 2. Authentication investigation — candidate ATT&CK T1110
**Question:** Do repeated failed logons to one account lead to a successful logon? This is a hunting hypothesis, not a confirmed brute-force incident.

```spl
index=soc_lab (EventCode=4625 OR EventID=4625)
| eval account=coalesce(TargetUserName, Account_Name, user)
| eval source_ip=coalesce(IpAddress, Source_Network_Address, src_ip)
| bin _time span=5m
| stats count as failures by _time host account source_ip
| where failures>=5
| sort - failures
```

**Pivot:** Once a real account/source/time window is identified, search both 4625 and 4624 around that time:

```spl
index=soc_lab (EventCode IN (4624,4625) OR EventID IN (4624,4625))
| eval account=coalesce(TargetUserName, Account_Name, user)
| eval source_ip=coalesce(IpAddress, Source_Network_Address, src_ip)
| search account="<ACCOUNT_FROM_RESULT>"
| table _time host EventCode EventID account source_ip LogonType
| sort _time
```

**Record after testing:** account, source, failure count, success (if any), logon type, and whether the behavior was a controlled test or suspicious. Do not assume a successful logon was caused by the preceding failures.

## 3. Sysmon process and PowerShell hunt — candidate T1059.001
Sysmon Event ID 1 can show process image, command line, parent and `ProcessGuid`. Source filtering matters because Event ID 1 means something else in other Windows channels.

```spl
index=soc_lab (source="*Sysmon/Operational*" OR sourcetype="*Sysmon/Operational*") (EventCode=1 OR EventID=1)
| eval process=coalesce(Image,'EventData.Image'), command=coalesce(CommandLine,'EventData.CommandLine')
| where match(lower(process), "(powershell|pwsh)\\.exe$")
| where match(lower(command), "(-enc(odedcommand)?|frombase64string|downloadstring|invoke-webrequest|iex)")
| table _time host User ParentImage process command ProcessGuid
| sort _time
```

**Interpretation:** Review the complete command, parent process and user. A matching string is not proof of malware. For an authorized rerun, launch ordinary PowerShell commands and confirm they appear in Event Viewer and Splunk; don't label normal commands malicious.

## 4. Registry persistence hunt — candidate T1547.001
Sysmon Event ID 13 tracks registry value changes, if enabled. Focus on Run/RunOnce locations rather than every Microsoft registry path:

```spl
index=soc_lab (source="*Sysmon/Operational*" OR sourcetype="*Sysmon/Operational*") (EventCode=13 OR EventID=13)
| eval registry_path=coalesce(TargetObject,'EventData.TargetObject')
| where match(lower(registry_path), "\\\\currentversion\\\\run(once)?(\\\\|$)")
| table _time host Image registry_path Details ProcessGuid
| sort _time
```

**Record after testing:** full key, process image, changed value, and whether the modification was expected. This is a **proposed focused hunt**, not a previously confirmed persistence finding.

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
