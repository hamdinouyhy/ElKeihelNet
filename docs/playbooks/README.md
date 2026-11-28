# ElKeihelNet SOC Incident Response Playbooks

Operational Tier-1 / Tier-2 runbooks for **ElKeihelNet** (`ELKEIHEL-NSM1`, `192.168.10.20`). Each playbook maps an `engine.py` detection rule to **MITRE ATT&CK**, **Zeek/Suricata triage commands**, **false-positive checks**, **pfSense SOAR containment**, and **verified recovery**.

## Playbook Index

| Playbook | Rule IDs | MITRE ATT&CK | Severity / Risk |
| :--- | :--- | :--- | :--- |
| [01 — DNS Tunneling & DGA](./01-DNS-Tunneling-And-DGA.md) | `AI-DNS-01`, `AI-DNS-02` | `T1071.004`, `T1568.002` | CRITICAL `95` / HIGH `72` |
| [02 — Periodic C2 Beaconing](./02-C2-Beaconing-Detection.md) | `AI-BEACON-01` | `T1071` | HIGH `84` |
| [03 — Lateral Recon & Fan-Out](./03-Lateral-Recon-And-Port-Scan.md) | `AI-RECON-01` | `T1046` | HIGH `78` |
| [04 — Asymmetric Exfiltration](./04-Asymmetric-Data-Exfiltration.md) | `AI-EXFIL-01` | `T1048` | CRITICAL `86` |
| [05 — Multi-Sensor Fusion & SOAR](./05-Multi-Sensor-Fusion-And-SOAR-Containment.md) | `AI-IDS-01`, `AI-FUSION-01`, `SOAR-ACTION-01` | Cross-Tactic | CRITICAL `90–100` |

## Severity & SLA Matrix

| Posture / Severity | Risk Score | Action | Target SLA |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | `85–100` | Auto-contain (`>= 90` unless `PROTECTED_IPS`), analyst triage | `< 15 min` |
| **HIGH** | `65–84` | Analyst triage, correlate in Wazuh/Zeek, manual quarantine if true positive | `< 30 min` |
| **MEDIUM / LOW** | `1–64` | Log review and baseline tuning | `< 4 hr` |

## Quick Triage Commands (Termius)

~~~bash
# Check overall SOC posture, active incidents, and quarantined hosts
curl -s http://127.0.0.1:8505/api/state | python3 -m json.tool | head -n 60

# Check active pfSense SOAR block feed (192.0.2.254 = clean/empty fallback)
curl -s http://127.0.0.1:8505/feeds/quarantine_ips.txt
~~~
