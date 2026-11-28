# Playbook 04: Asymmetric Outbound Data Exfiltration

- **Rule ID:** `AI-EXFIL-01` (Risk `86`, CRITICAL)
- **MITRE ATT&CK:** `T1048` (Exfiltration Over Alternative Protocol)
- **Sensors:** Zeek `conn.log`, `files.log`, `ssl.log`

## 1. Trigger Conditions
- Outbound transfer with `orig_bytes >= 100,000`, `upload/download ratio >= 8.0`, at least `5` baseline host flows, and `robust_z >= 3.0` computed via **Median / MAD** statistics.

## 2. Triage & Investigation
~~~bash
# Inspect AI-EXFIL-01 alert (orig_bytes, resp_bytes, ratio, robust_z)
sudo grep "AI-EXFIL-01" /opt/elkeihelnet/ai-soc/logs/ai_alerts.json | tail -n 5

# Inspect the large outbound flow in Zeek conn.log
sudo grep "\"id.orig_h\":\"<SRC_IP>\"" /opt/elkeihelnet/nsm/zeek-logs/conn.log | grep "<DST_IP>" | tail -n 10

# Check extracted file metadata or TLS SNI if present
sudo grep "<DST_IP>" /opt/elkeihelnet/nsm/zeek-logs/ssl.log /opt/elkeihelnet/nsm/zeek-logs/files.log 2>/dev/null | tail -n 10
~~~

## 3. False Positive Checks
- [ ] Authorized cloud backup, Git repository push, or large file upload from `IT_DEPT` / `ADMIN-HOST`.
- [ ] Verify destination IP ownership (`whois` / ASN) and whether transfer occurred outside normal working hours.

## 4. Containment
- **Immediate containment** recommended for unexpected transfers from `SERVERS` (`VLAN 40`) or `GUEST` (`VLAN 50`):
~~~bash
curl -s -X POST http://127.0.0.1:8505/api/soar/quarantine \
  -H "Content-Type: application/json" \
  -d '{"ip":"<SRC_IP>","reason":"Asymmetric outbound exfiltration to <DST_IP>"}'
~~~
- Add destination `<DST_IP>` to pfSense outbound block alias if malicious.

## 5. Recovery & Verification
- [ ] Preserve `conn.log` and `eve.json` timestamps for incident timeline and impact assessment.
- [ ] Identify what data was staged/read on `<SRC_IP>`, rotate exposed credentials, then release host post-remediation.
