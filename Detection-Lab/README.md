# Detection Lab | Network Security, SIEM & Threat Hunting

## Overview
A Proxmox-based home lab for practicing network administration, endpoint log collection, security monitoring, and detection validation. I used pfSense and Suricata for network visibility, Splunk for Windows/Sysmon and imported log analysis, and Wazuh for host monitoring and automated SSH response.

The goal was to generate known activity, find the corresponding evidence, and understand the difference between normal administration and potentially suspicious events. This repository focuses on configuration, commands, and repeatable investigations rather than dashboard screenshots.

## Lab components
| Component | Purpose |
|---|---|
| Proxmox VE | Virtualization platform |
| pfSense | LAN gateway, firewall states, routing and IDS host |
| Suricata on pfSense | ET Open signatures and two custom lab rules |
| Windows Server 2022 | Active Directory, DNS, DHCP, Windows audit events |
| Windows 11 | Domain-joined workstation and test endpoint |
| Ubuntu Server | Splunk Enterprise and Linux log collection/testing |
| Splunk Universal Forwarder | Windows Security/Sysmon forwarding |
| Wazuh | Endpoint security events, rules, FIM and SSH Active Response |

## Architecture
See `network-diagram.png` if included. My lab used the internal `10.20.20.0/24` subnet during later testing. IP addresses and interfaces may change when I rebuild the lab; current values should be checked in the VMs rather than assumed from the diagram.

## Project walkthroughs
- [pfSense + Suricata: routing, custom IDS rules and validation](pfsense-suricata/README.md)
- [Splunk: Windows/Sysmon forwarding, uploaded logs and SPL investigations](splunk/README.md)
- [Wazuh: monitoring, FIM and SSH Active Response](wazuh/README.md)

## Approach
For each test I document the log source, the action taken, the expected detection, the observed result when verified, and the next troubleshooting step when the evidence is missing. Queries and rules marked **retest** are working examples to verify against the current lab, not claimed historical findings.

## Future work
- Forward Suricata EVE JSON to Splunk or Wazuh and correlate network alerts with host events.
- Validate a narrowly scoped firewall allowlist and compare states before/after.
- Explore Suricata IPS mode safely after validating IDS-only rules.
- Add a repeatable investigation with sanitized event snippets and a full timeline.
