# Playbook 05: Multi-Sensor Threat Convergence & Autonomous SOAR

- **Rule IDs:** `AI-IDS-01`, `AI-FUSION-01` (Risk `75–100`, CRITICAL), `SOAR-ACTION-01`
- **MITRE ATT&CK:** Cross-Tactic Convergence (`Execution`, `Discovery`, `C2`, `Exfiltration`)
- **Sensors:** Suricata IDS + Zeek NSM + Wazuh SIEM + pfSense URL Table (`SOAR_Quarantine`)

## 1. Trigger Conditions
- `AI-IDS-01`: High-rate Suricata signature surge from a single source host.
- `AI-FUSION-01`: Single host triggers correlated detections across **2+ independent telemetry planes** (`suricata`, `zeek-conn`, `zeek-dns`, `wazuh`).
- `SOAR-ACTION-01`: Any host reaching `Risk >= 90` in `AUTO-CONTAIN` mode is automatically added to `/feeds/quarantine_ips.txt` unless listed in `PROTECTED_IPS` (`192.168.10.1`, `192.168.10.20`, `192.168.10.250`).

## 2. Triage & Verification
~~~bash
# View converged incident breakdown and quarantined hosts
curl -s http://127.0.0.1:8505/api/state | python3 -m json.tool | head -n 70

# Verify live pfSense SOAR feed output
curl -s http://127.0.0.1:8505/feeds/quarantine_ips.txt
~~~
- In `ELKEIHEL-FW1` (`pfSense`), confirm the IP appears under **Diagnostics -> Tables -> `SOAR_Quarantine`** and hits the top-priority `SOAR-00` block rule.
- Notice: if `0` hosts are quarantined, `/feeds/quarantine_ips.txt` returns RFC 5737 `192.0.2.254` so pfSense never skips the `SOAR-00` alias rule.

## 3. Tier-0 Protected Host Handling
- If a `PROTECTED_IPS` host (`192.168.10.20`, `192.168.10.1`, `192.168.10.250`) reaches `Risk 100`, `AUTO-CONTAIN` intentionally skips self-quarantine to avoid locking out SOC management. Triage immediately via Termius before taking manual action.

## 4. Safe Release & Mode Control
~~~bash
# Release a remediated host from quarantine
curl -s -X POST http://127.0.0.1:8505/api/soar/release \
  -H "Content-Type: application/json" \
  -d '{"ip":"<SRC_IP>"}'

# Switch SOAR mode during maintenance/purple-team drills (true = AUTO-CONTAIN, false = MONITOR)
curl -s -X POST http://127.0.0.1:8505/api/soar/mode \
  -H "Content-Type: application/json" \
  -d '{"auto_contain":true}'
~~~

## 5. Post-Incident Checklist
- [ ] All triggered detectors (`DNS`, `Beaconing`, `Recon`, `Exfil`, `IDS`) reviewed in Wazuh Discover (`rule.groups: ai_soc`).
- [ ] `SOAR_Quarantine` table verified cleared after `/api/soar/release`.
- [ ] Lessons learned and rule tuning recorded in Notion SOC Binder.
