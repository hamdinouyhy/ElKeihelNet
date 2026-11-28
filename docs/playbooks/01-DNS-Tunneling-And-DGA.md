# Playbook 01: DNS Tunneling & DGA / NXDOMAIN Burst

- **Rule IDs:** `AI-DNS-01` (Risk `95`, CRITICAL) | `AI-DNS-02` (Risk `72`, HIGH)
- **MITRE ATT&CK:** `T1071.004` (DNS Tunneling) | `T1568.002` (Domain Generation Algorithms)
- **Sensors:** Zeek `dns.log`, pfSense DNS Resolver

## 1. Trigger Conditions
- `AI-DNS-01`: High Shannon entropy, long subdomain labels, and elevated digit ratio indicating encoded payloads inside DNS queries.
- `AI-DNS-02`: Rapid burst of `NXDOMAIN` responses within a `120s` sliding window indicating DGA malware seeking an active C2 domain.

## 2. Triage & Investigation
~~~bash
# Inspect recent AI DNS alerts
sudo grep -E "AI-DNS-01|AI-DNS-02" /opt/elkeihelnet/ai-soc/logs/ai_alerts.json | tail -n 5

# Inspect suspicious queries and NXDOMAIN bursts in Zeek dns.log
sudo grep -E "NXDOMAIN|elkeihel\.test" /opt/elkeihelnet/nsm/zeek-logs/dns.log | tail -n 20
~~~
- Identify `src_ip`, VLAN zone (`GUEST`, `EMPLOYEES`, `SERVERS`, `MGMT`), and queried parent domain.

## 3. False Positive Checks
- [ ] Legitimate CDN/SaaS randomized subdomains (e.g., CloudFront, Akamai, AWS endpoints).
- [ ] DKIM/SPF/DMARC or ACME TXT verification records.
- [ ] Internal misconfigured service polling an expired hostname repeatedly (`NXDOMAIN`).

## 4. Containment
- If `Risk >= 90` in `AUTO-CONTAIN` mode, verify `SOAR-ACTION-01` quarantined the host (unless in `PROTECTED_IPS`).
- For manual containment or domain sinkholing:
~~~bash
# Quarantine source host IP
curl -s -X POST http://127.0.0.1:8505/api/soar/quarantine \
  -H "Content-Type: application/json" \
  -d '{"ip":"<SRC_IP>","reason":"Confirmed DNS tunneling / DGA activity"}'

# Sinkhole malicious parent domain
curl -s -X POST http://127.0.0.1:8505/api/soar/sinkhole \
  -H "Content-Type: application/json" \
  -d '{"domain":"<MALICIOUS_DOMAIN>"}'
~~~

## 5. Recovery & Verification
- [ ] Remediate endpoint process / flush local DNS resolver cache.
- [ ] Confirm no new high-entropy or NXDOMAIN spikes in `zeek-logs/dns.log` for 15 minutes.
- [ ] Release host from SOAR quarantine via `/api/soar/release` and verify pfSense table clears.
