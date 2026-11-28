[![Validate SOC Detection & Configs](https://github.com/hamdinouyhy/ElKeihelNet/actions/workflows/validate-soc.yml/badge.svg)](https://github.com/hamdinouyhy/ElKeihelNet/actions/workflows/validate-soc.yml)

# ElKeihelNet ? Zero-Trust Enterprise Network, NSM, Wazuh SIEM & Autonomous AI-SOAR Lab

Built by **Hamdinou El Keihel** ([LinkedIn](https://www.linkedin.com/in/hamdinou-el-keihel-b7955b3b0/) | [GitHub](https://github.com/hamdinouyhy))

**ElKeihelNet** is an end-to-end segmented enterprise security lab engineered to run inside a **12 GB physical RAM** laptop using **GNS3**, **VMware Workstation**, **pfSense**, **Suricata**, **Zeek**, **Wazuh SIEM (4.14.10)**, and a lightweight pure-Python **AI SOC & Autonomous SOAR Engine** (~13?27 MB RAM).

---

## Architecture Overview

~~~text
  [GUEST / CORP / DMZ / SERVERS / IT-ADMIN] (VLANs behind ELKEIHEL-FW1 pfSense)
                     ?
         ?????????????????????????
         ?                       ?
  UDP 514 Syslog          TAP / SPAN Mirror (ens35, PROMISC)
         ?                       ?
         ?                       ?
  [Wazuh Manager]      [Suricata IDS + Zeek NSM]
         ?                       ?
         ?????????????????????????
                     ?
        [ElKeihelNet AI SOC & SOAR Engine]  (:8505, Pure Python 3.14, ~13?27 MB RSS)
           ?                       ?
    Closed-Loop Alerts      Dynamic Containment Feeds
    (ai_alerts.json)        (/feeds/quarantine_ips.txt)
           ?                       ?
           ?                       ?
   [Wazuh Rules 10013x]    [pfSense SOAR_Quarantine Alias]
   & OpenSearch Discover   (Top-priority Block Rule: SOAR-00)
~~~

---

## Network Zones

| Zone | Subnet | Trust Tier | Purpose |
| :--- | :--- | :--- | :--- |
| **MGMT** | `192.168.10.0/24` | Tier-0 | Firewall (`192.168.10.1`), NSM/SIEM/AI-SOC (`192.168.10.20`) |
| **CORP** | `192.168.20.0/24` | Standard | Corporate workstations |
| **IT-ADMIN** | `192.168.30.0/24` | Privileged | Administrative jump hosts |
| **SERVERS** | `192.168.40.0/24` | Restricted | Internal application servers |
| **GUEST** | `192.168.50.0/24` | Untrusted | Isolated guest segment (tested with `GUEST-PC1` `192.168.50.50`) |
| **DMZ** | `192.168.60.0/24` | Exposed | Public-facing services |

---

## Key Capabilities & Verified Detections

- **Custom pfSense PCRE2 Decoder & Rules (`100100?100104`):** Fixes pfSense's omitted-hostname BSD syslog format so Wazuh parses firewall drops accurately while suppressing DHCP broadcast noise (`0.0.0.0:68`).
- **Dual-Sensor Passive NSM:** Suricata (`ELKEIHELNET-IDS` rules `9000001?9000005`) + Zeek JSON (`conn.log`, `dns.log`) inspecting mirrored traffic on `ens35` (`UP,PROMISC`).
- **Lightweight AI Detection Engine (`ai-soc/engine.py`):**
  - `AI-DNS-01`: Shannon entropy, query length, and digit-ratio scoring for DGA / DNS tunneling (verified live at **4.242?4.625 bits/char**, Risk **95/100**).
  - `AI-IDS-01`: Suricata alert surge correlation.
  - `AI-FUSION-01`: Multi-sensor threat convergence across Wazuh SIEM + Zeek DNS/Conn (**CRITICAL 100/100**).
  - `AI-DNS-02`: DGA / NXDOMAIN burst detection across a 120s sliding window (verified live at **5 NXDOMAIN responses**, Risk **72/100**, MITRE `T1568.002`).
  - `AI-BEACON-01`: Periodic C2 beaconing via Coefficient of Variation on Zeek `conn.log` (verified live at **6 flows, 2.80s mean, CV=0.000, 100.0% confidence**, Risk **84/100**, MITRE `T1071`).
  - `AI-RECON-01`: Anomalous scan / lateral fan-out across distinct `ip:port` endpoints in 60s (verified live across **8 targets**, Risk **78/100**, MITRE `T1046`).
  - `AI-EXFIL-01`: Asymmetric outbound exfiltration via Median/MAD robust Z-score (verified live at **250,084B vs 1,079B, 231.8x ratio, Z=1,026,121.1**, Risk **86/100**, MITRE `T1048`).
- **Closed-Loop Wazuh Integration (`100130?100136`):** AI detections and SOAR actions write back to `ai_alerts.json`, ingested by `wazuh-logcollector` into OpenSearch & Wazuh Discover (`rule.groups: ai_soc`), with loop prevention.
- **Autonomous SOAR & pfSense Enforcement (`SOAR-ACTION-01`):** High-risk hosts (`>= 90` in `AUTO-CONTAIN` mode) are automatically quarantined (`192.168.50.50` verified live) and served via `/feeds/quarantine_ips.txt` (with RFC 5737 `192.0.2.254` empty-feed fallback) to pfSense's `SOAR_Quarantine` URL Table alias.

---

## Repository Structure

~~~text
ElKeihelNet/
??? ai-soc/
?   ??? engine.py                  # Pure-Python AI SOC & SOAR daemon + Web Console (:8505)
?   ??? elkeihel-ai-soc.service    # Systemd unit (MemoryMax=128M)
??? nsm/
?   ??? suricata/
?       ??? elkeihelnet.rules      # Custom Suricata detection signatures (SID 9000001?9000005)
??? wazuh/
?   ??? docker-compose.yml         # Single-node Wazuh 4.14.10 stack tuned for low RAM (sanitized)
?   ??? config/
?       ??? wazuh_manager.conf     # Syslog, Suricata/Zeek/AI-SOC logcollector config (sanitized)
?       ??? local_decoder.xml      # Custom PCRE2 decoder for pfSense filterlog
?       ??? local_rules.xml        # Custom rules (100100?100136) for FW, IDS, DNS & AI-SOC
??? docs/
?   ??? ARCHITECTURE.md            # Engineering deep dive & troubleshooting notes
?   ??? LINKEDIN_POST.md           # Project showcase summary
??? screenshots/                   # Lab verification screenshots
~~~

---

## Engineering Challenges Solved

1. **pfSense Syslog Decoding in Wazuh:** pfSense omits the hostname in RFC 3164 syslog (`filterlog[pid]: ...`), causing Wazuh's pre-decoder to misplace `filterlog` into `hostname`. Custom non-anchored PCRE2 regexes fixed decoding.
2. **Wazuh Memory Budget on a 12 GB Laptop:** Tuned single-node OpenSearch + Wazuh containers and built the AI/SOAR daemon in pure Python 3.14 stdlib (`~13?27 MB` RSS).
3. **pfSense Empty Alias Skip Bug:** Returning RFC 5737 `192.0.2.254` when 0 hosts are quarantined prevents pfSense from skipping the top `SOAR-00` block rule.

---

## Disclaimer

This repository contains configuration templates, detection rules, and code built for an isolated educational lab environment. Passwords have been replaced with `<CHANGE_ME_PASSWORD>`. Always rotate credentials and validate rules before deploying anywhere.

---

## Screenshots

### 1. Network & Security Topology (GNS3)
![GNS3 Network Topology](screenshots/gns3-topology.png)

### 2. AI SOC & Autonomous SOAR Console (Live `AUTO-CONTAIN` Trigger)
![AI SOC and Autonomous SOAR Console](screenshots/ai-soc-console.png)

### 3. Wazuh Discover Closed-Loop AI Telemetry (`rule.groups: ai_soc`)
![Wazuh Discover AI SOC Alerts](screenshots/wazuh-discover-ai-soc.png)

### 4. pfSense Dynamic `SOAR_Quarantine` Table Enforcement
![pfSense SOAR Quarantine Table](screenshots/pfsense-soar-table.png)
