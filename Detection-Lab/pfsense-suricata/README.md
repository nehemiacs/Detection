# pfSense Network Security & Suricata IDS

pfSense gateway for a Proxmox lab with Suricata IDS monitoring the internal network. It uses custom detection rules validated through simulated reconnaissance traffic, alongside a Windows Server environment providing Active Directory, DNS, and DHCP.

## Architecture
- **pfSense** as the lab gateway: LAN addressing, firewall rules, and state inspection
- **Suricata** on the internal interface in IDS (alert-only) mode with the ET Open ruleset and custom rules
- **Windows Server** providing AD, DNS, and DHCP, with outbound DNS resolved through a configured forwarder and routed via pfSense
- **Windows 11** domain client and **Nmap** host used to generate test traffic

## Custom Detection Rules

```suricata
alert icmp $HOME_NET any -> $HOME_NET any (msg:"LAB ICMP echo request"; itype:8; classtype:misc-activity; sid:1000001; rev:2;)

alert tcp $HOME_NET any -> $HOME_NET any (msg:"LAB Possible TCP SYN scan"; flags:S,12; detection_filter:track by_src, count 20, seconds 5; classtype:attempted-recon; metadata:mitre_technique_id T1046; sid:1000002; rev:2;)
```

- **ICMP echo detection** for host discovery and connectivity testing
- **SYN-burst detection** with a per-source threshold (20 SYNs in 5 seconds) mapped to MITRE ATT&CK T1046, Network Service Discovery
- Tuned for IDS mode: rules alert and do not block

## Validation
- Generated ICMP traffic with `ping` and scan traffic with Nmap
- Confirmed both custom signatures fired in the Suricata alerts view with the expected SIDs
- Verified sensor placement: Suricata only sees traffic crossing the monitored interface, so same-subnet host-to-host traffic can bypass pfSense and go undetected

## Troubleshooting
Resolved an empty Suricata alert log and a restart/PID-file error using a repeatable sequence:
1. Confirm the service is running and bound to the correct interface
2. Confirm custom rules are enabled and load without errors
3. Confirm test traffic actually crosses the monitored interface
4. Check `HOME_NET`, rule direction, thresholds, and timestamps
5. Review startup and error logs, then retest with ICMP before SYN

Also used pfSense firewall states to inspect active connections, and fixed external name resolution by correcting the Windows DNS forwarder and checking gateway behavior.

## Skills
pfSense, Suricata, Network Segmentation, Firewall State Inspection, IDS Rule Development, MITRE ATT&CK, Nmap, DNS/DHCP, Windows Server


## October 25, 2026 — Custom Rule Testing and Tuning

Expanded the lab tests using a Raspberry Pi as an external test client and an Apache web server behind pfSense. The Raspberry Pi generated controlled Nmap traffic toward the lab server while pfSense packet capture, firewall states, and Suricata alerts were used to validate visibility and detections.

### Test commands

```bash
sudo nmap -sS -Pn -p 23 10.20.20.103
sudo nmap -sS -Pn -p 1-1000 10.20.20.103
```

The first command tests a SYN connection attempt to Telnet (TCP/23). The second probes TCP ports 1–1000 to simulate service discovery. Nmap reported port 23 as **closed** once the test firewall rule permitted a response, and port 80 as **open**. Earlier attempts showed **filtered**, illustrating how firewall policy affects scan results.

### Recent custom signatures and results

| Detection | SID | Test / observation | Validation |
|---|---|---|---|
| TCP SYN scan | 1000002 | SYN scan rule produced alerts, but also alerted on ordinary TCP/443 connections | **Detected; tuning needed** |
| TCP NULL scan | Not confirmed in captured evidence | Created a custom NULL-scan signature; attempted packet tests did not produce a confirmed matching alert | **Not yet validated** |
| Telnet connection attempt | 1000008 | Nmap SYN probe to TCP/23 from Raspberry Pi; Suricata alert showed source, destination, port 23, and signature | **Validated** |

The Telnet signature observed in the lab used this structure:

```suricata
alert tcp any any -> $HOME_NET 23 (msg:"SOC LAB Telnet Connection Attempt"; flags:S; classtype:policy-violation; sid:1000008; rev:1;)
```

*Rule above is a documented reconstruction of the tested detection; compare against the currently saved pfSense custom rule before reusing it.*

### Packet path and firewall verification

- Captured Raspberry Pi traffic on the pfSense **WAN (vtnet0)** interface, including TCP SYN packets to the lab web server on port 80. This confirmed packets reached pfSense.
- Added narrowly scoped WAN pass rules for the Raspberry Pi test source and lab server destinations on TCP/80 and TCP/23. Verified the test traffic and firewall state behavior.
- Kept Suricata on the **LAN (vtnet1)** interface in alert-only IDS mode. Packet capture on WAN does **not** by itself prove Suricata saw the same packets on LAN; rule visibility depends on forwarding, interface selection, and state handling.
- Verified a **Telnet connection attempt** alert (SID 1000008) in Suricata, classified as a potential corporate privacy violation.
- Confirmed SYN scan alerts (SID 1000002) could be triggered by routine HTTPS traffic. A signature matching TCP SYN flags alone is not sufficient evidence of an actual port scan.

### SYN rule tuning — next iteration

The existing SYN rule has produced noisy alerts, including ordinary HTTPS connections. Tune the **actual loaded** SID 1000002 rule by narrowing the source/destination networks and requiring a meaningful burst of SYN packets per source. Validate against both an Nmap multiport scan and normal browsing traffic, then record the resulting alert counts. Do not mark this tuning complete until the revised rule is tested.

**Key lesson:** A successful Nmap probe, a pfSense pass state, a packet capture, and a Suricata alert are four different pieces of evidence. Verify each independently rather than treating an open or closed port as proof that an IDS signature fired.
