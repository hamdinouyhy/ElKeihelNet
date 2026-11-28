# Playbook 02: Periodic C2 Beaconing Pattern

- **Rule ID:** `AI-BEACON-01` (Risk `84`, HIGH)
- **MITRE ATT&CK:** `T1071` (Application Layer Protocol)
- **Sensors:** Zeek `conn.log`

## 1. Trigger Conditions
- **6+ outbound connections** from the same `(src_ip, dst_ip, dst_port)` tuple (excluding NTP `:123`) with tight timing regularity (low jitter Coefficient of Variation `CV`).

## 2. Triage & Investigation
~~~bash
# Inspect AI-BEACON-01 evidence (interval, CV, confidence, destination)
sudo grep "AI-BEACON-01" /opt/elkeihelnet/ai-soc/logs/ai_alerts.json | tail -n 5

# Inspect matching Zeek conn.log flows and verify byte consistency
sudo grep "<DST_IP>" /opt/elkeihelnet/nsm/zeek-logs/conn.log | tail -n 15

# Check TLS SNI / JA3 or HTTP user-agent if encrypted or cleartext
sudo grep "<DST_IP>" /opt/elkeihelnet/nsm/zeek-logs/ssl.log /opt/elkeihelnet/nsm/zeek-logs/http.log 2>/dev/null | tail -n 10
~~~

## 3. False Positive Checks
- [ ] Authorized monitoring/health-check cron jobs, Wazuh agent heartbeats, or telemetry agents.
- [ ] NTP or scheduled enterprise software update polling.
- [ ] Verify destination IP reputation and whether the destination port (`4444`, `8443`, `8080`, etc.) is expected for that VLAN.

## 4. Containment
- Block egress to `<DST_IP>:<DST_PORT>` on `ELKEIHEL-FW1` (`pfSense`) WAN/interface rules.
- Quarantine the beaconing source host:
~~~bash
curl -s -X POST http://127.0.0.1:8505/api/soar/quarantine \
  -H "Content-Type: application/json" \
  -d '{"ip":"<SRC_IP>","reason":"Confirmed C2 beaconing to <DST_IP>:<DST_PORT>"}'
~~~

## 5. Recovery & Verification
- [ ] Isolate/re-image compromised host or terminate unauthorized implant/cron task.
- [ ] Verify zero new outbound SYNs to `<DST_IP>:<DST_PORT>` in `zeek-logs/conn.log`.
- [ ] Release host once clean and document IOCs in Wazuh/Notion.
