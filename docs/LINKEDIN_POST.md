I just built and documented **ElKeihelNet** ? an end-to-end Zero-Trust Enterprise Network, Passive NSM, SIEM, and Autonomous AI-SOAR lab running entirely inside a 12 GB RAM laptop!

Why I built this:
I wanted to go beyond theory and engineer a real defensive pipeline from packet capture all the way to automated firewall containment:

- **Zero-Trust Segmentation (`pfSense`):** 6 isolated network zones (MGMT Tier-0, CORP, IT-ADMIN, SERVERS, GUEST, DMZ) with explicit deny policies.
- **Passive NSM (`Suricata + Zeek`):** Live SPAN/TAP traffic inspection (`ens35` in promiscuous mode) generating custom IDS alerts and JSON DNS/connection metadata.
- **SIEM Correlation (`Wazuh 4.14.10 + OpenSearch`):** Custom PCRE2 decoders for pfSense `filterlog` quirks and custom rules (`100100?100136`) mapped to MITRE ATT&CK.
- **Lightweight AI SOC & SOAR (`Pure Python 3.14`):** Built a ~13?27 MB RAM detection daemon scoring DNS Shannon entropy (`AI-DNS-01`), multi-sensor convergence (`AI-FUSION-01`), and triggering `AUTO-CONTAIN` feeds (`SOAR_Quarantine`) enforced directly on pfSense ? with closed-loop alerts back into Wazuh Discover.

Biggest engineering lessons:
1. Solving pfSense's omitted-hostname BSD syslog behavior in Wazuh PCRE2 decoders.
2. Preventing self-ingestion loops in closed-loop AI-to-SIEM alerting.
3. Handling pfSense's empty URL-table alias skip behavior with an RFC 5737 (`192.0.2.254`) fallback.

Full code, rules, decoders, and architecture notes on GitHub:
https://github.com/hamdinouyhy/ElKeihelNet

#Cybersecurity #NetworkSecurity #SOC #SIEM #Wazuh #Suricata #Zeek #pfSense #ZeroTrust #SOAR #BlueTeam #InfoSec
