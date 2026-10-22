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
