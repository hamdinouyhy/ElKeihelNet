# Playbook 03: Anomalous Scan & Lateral Fan-Out

- **Rule ID:** `AI-RECON-01` (Risk `78`, HIGH)
- **MITRE ATT&CK:** `T1046` (Network Service Discovery)
- **Sensors:** Zeek `conn.log`, Suricata `eve.json`

## 1. Trigger Conditions
- Source host probes an anomalous number of distinct `dst_ip:dst_port` endpoints within a `60s` window across internal VLANs or DMZ/Server subnets.

## 2. Triage & Investigation
~~~bash
# Inspect AI-RECON-01 alert details and latest probed target
sudo grep "AI-RECON-01" /opt/elkeihelnet/ai-soc/logs/ai_alerts.json | tail -n 5

# List top targeted IPs/ports from the scanning host in Zeek conn.log
sudo grep "\"id.orig_h\":\"<SRC_IP>\"" /opt/elkeihelnet/nsm/zeek-logs/conn.log | tail -n 25

# Correlate with Suricata scan signatures
sudo grep "<SRC_IP>" /opt/elkeihelnet/nsm/suricata-logs/eve.json | grep "\"event_type\":\"alert\"" | tail -n 10
~~~

## 3. False Positive Checks
- [ ] Scheduled vulnerability scan or authorized administrative discovery from `ADMIN-HOST` (`192.168.10.250`).
- [ ] Multicast/broadcast discovery (`mDNS`, `SSDP`, `ARP`) or legitimate IT asset inventory tool.
- [ ] Check `conn_state` (`S0`/`REJ` = blocked/closed ports vs `SF` = successful connection).

## 4. Containment
- Confirm `ELKEIHEL-FW1` inter-VLAN Zero-Trust rules prevented unauthorized access to `VLAN 40 (SERVERS)` or `VLAN 10 (MGMT)`.
- Quarantine unauthorized scanning host:
~~~bash
curl -s -X POST http://127.0.0.1:8505/api/soar/quarantine \
  -H "Content-Type: application/json" \
  -d '{"ip":"<SRC_IP>","reason":"Unauthorized lateral port scan / discovery"}'
~~~

## 5. Recovery & Verification
- [ ] Inspect target hosts where `conn_state` was `SF` for follow-on authentication attempts in Wazuh SIEM.
- [ ] Remove unauthorized scanning tools (`nmap`, `masscan`) and release host when cleared.
