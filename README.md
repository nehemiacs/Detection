# pfSense Network Security & Suricata IDS

## What I built
I deployed pfSense as the gateway for my Proxmox lab, worked with LAN addressing and firewall states, and configured Suricata on the internal interface in **IDS/alert-only mode**. I enabled ET Open where available and added custom ICMP and TCP scan detection signatures. I tested connectivity using ping and generated network scan traffic with Nmap, then reviewed Suricata alerts. I also troubleshot an initially empty alert log and a Suricata restart/pid-file issue.

My Windows Server provided Active Directory, DNS and DHCP. During DNS troubleshooting I adjusted the Windows DNS forwarder to support external resolution; pfSense routed the outbound traffic. Do not interpret this as pfSense and Windows Server both actively serving the same DHCP scope.

## Traffic flow
Windows 11 -> Windows Server DNS -> external resolver (routed via pfSense). The internal lab subnet later used `10.20.20.0/24`; replace sample addresses with the actual current interface assignments when retesting. Internal traffic between two hosts on the same subnet may be switched locally and **not traverse pfSense**. Suricata on pfSense only sees packets that cross its monitored interface; verify capture visibility before assuming it detects all host-to-host traffic.

## Custom rules
The following are **tuned candidate revisions** of my two lab signatures, not a claim that these exact rev:2 lines were historically installed. Confirm `$HOME_NET` includes the lab subnet and check Suricata syntax in the pfSense UI before enabling.

**ICMP echo request — SID 1000001**
```suricata
alert icmp $HOME_NET any -> $HOME_NET any (msg:"LAB ICMP echo request"; itype:8; classtype:misc-activity; sid:1000001; rev:2;)
```

**Repeated TCP SYNs — SID 1000002**
```suricata
alert tcp $HOME_NET any -> $HOME_NET any (msg:"LAB Possible TCP SYN scan"; flags:S,12; detection_filter:track by_src, count 20, seconds 5; classtype:attempted-recon; metadata:mitre_technique_id T1046; sid:1000002; rev:2;)
```
The TCP rule detects a burst of SYN packets from a source; it does **not prove** a port scan on its own. Legitimate connection bursts can also match. Confirm direction, threshold, and visibility in the current Suricata build. In IDS mode these rules **alert**, not block.

## Repeatable validation
Run tests only inside my authorized lab. Replace placeholders with current addresses and test from a host whose packets actually pass the monitored interface.

```bash
ping -c 4 <TARGET_IP>            # Linux ICMP test
nmap -sS -p 1-1000 <DC_IP>     # SYN scan; requires suitable privileges
```
On Windows, `ping <TARGET_IP>` can be used instead. If the Nmap host lacks raw-socket privileges, the `-sS` test may not work; use a privileged shell or a Linux VM. Verify the target and route before running it.

### Evidence to collect when retesting
- Confirm Suricata is running on the expected pfSense interface and the custom rules are enabled.
- Note the test timestamp, scanner IP, destination IP and actual alert signature/SID.
- Review the pfSense Suricata **Alerts** view or `alerts.log`; if EVE JSON output is enabled, collect one sanitized `eve.json` event. Do not claim an `eve.json` event exists until verified.
- Copy only a short, redacted alert excerpt into this README; screenshots are optional.

| Rule | Test traffic | Expected result | Observed result | Status |
|---|---|---|---|---|
| 1000001 | ICMP echo request | Alert with SID 1000001 | Previous tests produced ICMP alerts; rerun for current evidence | Retest |
| 1000002 | Nmap SYN scan | Alert with SID 1000002 if threshold and packet visibility are met | Previous scan alerts were reviewed; exact rev:2 behavior not yet verified | Retest |

**Example evidence template — replace with real log text:**
```text
timestamp=<actual time>  signature_id=<actual SID>  src_ip=<redacted>  dest_ip=<redacted>
```

## Troubleshooting: empty Suricata alert log
I initially found the alert log empty and later confirmed alerts appeared after troubleshooting. The exact root cause was not established in the historical notes, so I would not claim it was definitely a wrong interface or disabled rule. My repeatable diagnostic sequence is:
1. Confirm the Suricata service is running and check its interface binding (previously `vtnet1`).
2. Confirm the custom rules are enabled and loaded without errors.
3. Check whether test traffic crosses the monitored interface; same-subnet host traffic may bypass pfSense.
4. Check HOME_NET, direction, rule threshold and timestamps.
5. Review Suricata startup/error logs and alert output settings; investigate stale PID/restart errors if present.
6. Repeat the ICMP test first, then the SYN test, and capture an actual alert record.

## Firewall states and DNS troubleshooting
I used pfSense States to inspect source/destination addresses and active connections. I also diagnosed external DNS resolution by reviewing Windows Server DNS forwarding and gateway behavior. I have **not** documented a verified LAN-to-DC allowlist with before/after firewall-state evidence, so that remains a future exercise rather than a completed result.

## Next steps
- Export and sanitize one real Suricata alert for each SID.
- Verify a narrow firewall allowlist with before/after connectivity tests.
- Enable and forward EVE JSON to Splunk or Wazuh.
- Experiment with IPS blocking only after the alert-only behavior is understood.
