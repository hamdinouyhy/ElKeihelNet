# ElKeihelNet Architecture & Engineering Notes

## 1. Host & Virtualization Footprint
- **Host:** Windows 11 laptop (11.64 GB physical RAM)
- **Topology & Routing:** GNS3 + VMware Workstation (`ELKEIHEL-FW1` pfSense + `ELKEIHEL-NSM1` Ubuntu Server + `GUEST-PC1` VPCS)
- **NSM/SIEM VM (`ELKEIHEL-NSM1`):** 2143 MB RAM + 2047 MB Swap, `ens33` (`192.168.10.20` MGMT), `ens35` (`UP,PROMISC` TAP/SPAN mirror)

## 2. Telemetry Pipeline
1. **Perimeter Logs:** `ELKEIHEL-FW1` forwards UDP/514 RFC 3164 syslog to Wazuh Manager.
2. **Packet Inspection:** `elkeihel-suricata` inspects `ens35` using `elkeihelnet.rules` (SIDs `9000001?9000005`), writing `eve.json`.
3. **Network Metadata:** `elkeihel-zeek` extracts JSON `conn.log` and `dns.log` from `ens35`.
4. **SIEM Indexing:** Wazuh Manager decodes pfSense, Suricata, Zeek, and AI-SOC JSON events into OpenSearch (`green`, 28 active shards).

## 3. AI Scoring & Closed-Loop SOAR
- `elkeihel-ai-soc.service` tails `alerts.json`, `eve.json`, `dns.log`, and `conn.log` while ignoring rule IDs `100130?100136` to avoid self-ingestion loops.
- `SOARManager` supports `ASSIST` and `AUTO-CONTAIN (>=90)` modes with a protected Tier-0 IP allowlist (`PROTECTED_IPS`).
- Containment feeds served at `http://192.168.10.20:8505/feeds/quarantine_ips.txt` populate pfSense's `SOAR_Quarantine` table used by rule `SOAR-00 Block AI-Quarantined Hosts`.
