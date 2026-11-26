#!/usr/bin/env python3
import collections
import datetime
import hashlib
import http.server
import ipaddress
import json
import math
import os
import socketserver
import statistics
import threading
import time
import urllib.parse

ZEEK_DNS = "/opt/elkeihelnet/nsm/zeek-logs/dns.log"
ZEEK_CONN = "/opt/elkeihelnet/nsm/zeek-logs/conn.log"
SURICATA_EVE = "/opt/elkeihelnet/nsm/suricata-logs/eve.json"
WAZUH_ALERTS = "/var/lib/docker/volumes/single-node_wazuh_logs/_data/alerts/alerts.json"
AI_ALERTS_OUT = "/opt/elkeihelnet/ai-soc/logs/ai_alerts.json"
SOAR_STATE_FILE = "/opt/elkeihelnet/ai-soc/soar_state.json"

STATE_LOCK = threading.RLock()

PROTECTED_IPS = {
    "192.168.10.1", "192.168.10.20", "192.168.10.250",
    "192.168.20.1", "192.168.30.1", "192.168.40.1",
    "192.168.50.1", "192.168.60.1", "127.0.0.1",
}

ZONE_MAP = [
    ("192.168.10.", "MGMT (Tier-0)"),
    ("192.168.20.", "CORP"),
    ("192.168.30.", "IT-ADMIN"),
    ("192.168.40.", "SERVER/PROTECTED"),
    ("192.168.50.", "GUEST"),
    ("192.168.60.", "DMZ"),
]

def is_noise_ip(ip: str) -> bool:
    return (
        not ip
        or ip in ("0.0.0.0", "255.255.255.255", "::")
        or ip.startswith(("169.254.", "224.", "239.", "fe80:", "ff02:", "ff05:"))
    )

def get_zone(ip: str) -> str:
    if not ip:
        return "UNKNOWN"
    for prefix, name in ZONE_MAP:
        if ip.startswith(prefix):
            return name
    return "EXTERNAL"

def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = collections.Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())

def utc_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "+0000"

def write_wazuh_ai_event(event: dict):
    os.makedirs(os.path.dirname(AI_ALERTS_OUT), exist_ok=True)
    try:
        with open(AI_ALERTS_OUT, "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
    except OSError:
        pass


class SOARManager:
    def __init__(self):
        self.auto_contain = False
        self.quarantined = {}
        self.sinkholed_domains = []
        self.audit_log = []
        self._load()

    def _load(self):
        if not os.path.exists(SOAR_STATE_FILE):
            return
        try:
            with open(SOAR_STATE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.auto_contain = bool(data.get("auto_contain", False))
            self.quarantined = data.get("quarantined", {})
            self.sinkholed_domains = data.get("sinkholed_domains", [])
            self.audit_log = data.get("audit_log", [])[:60]
        except Exception:
            pass

    def _save(self):
        os.makedirs(os.path.dirname(SOAR_STATE_FILE), exist_ok=True)
        payload = {
            "auto_contain": self.auto_contain,
            "quarantined": self.quarantined,
            "sinkholed_domains": self.sinkholed_domains,
            "audit_log": self.audit_log[:60],
        }
        with open(SOAR_STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)

    def _record_audit(self, action: str, target: str, actor: str, reason: str):
        ts = utc_iso()
        entry = {
            "timestamp": ts,
            "action": action,
            "target": target,
            "actor": actor,
            "reason": reason,
        }
        self.audit_log.insert(0, entry)
        self.audit_log = self.audit_log[:60]
        self._save()
        write_wazuh_ai_event({
            "integration": "elkeihel_ai_soc",
            "timestamp": ts,
            "ai_rule_id": "SOAR-ACTION-01",
            "severity": "HIGH",
            "risk_score": 0 if action == "RELEASE" else 90,
            "src_ip": target,
            "src_zone": get_zone(target) if "." in target else "DNS",
            "soar_action": action,
            "soar_actor": actor,
            "title": f"SOAR {action} executed on {target} by {actor}",
            "narrative": reason,
        })
        return entry

    def set_mode(self, auto_contain: bool, actor: str = "ANALYST"):
        with STATE_LOCK:
            self.auto_contain = bool(auto_contain)
            mode_str = "AUTO_CONTAIN" if self.auto_contain else "ASSIST"
            self._record_audit("MODE_CHANGE", mode_str, actor, f"SOAR mode switched to {mode_str}")
            return {"ok": True, "auto_contain": self.auto_contain}

    def quarantine(self, ip: str, reason: str, actor: str = "ANALYST") -> dict:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return {"ok": False, "error": "Invalid IP address"}
        if ip in PROTECTED_IPS or is_noise_ip(ip):
            return {"ok": False, "error": f"{ip} is protected Tier-0/infrastructure IP"}
        with STATE_LOCK:
            if ip in self.quarantined:
                return {"ok": True, "already": True, "ip": ip}
            self.quarantined[ip] = {
                "ip": ip,
                "zone": get_zone(ip),
                "timestamp": utc_iso(),
                "actor": actor,
                "reason": reason[:200],
            }
            self._record_audit("QUARANTINE", ip, actor, reason[:200])
            return {"ok": True, "ip": ip, "quarantined": True}

    def release(self, ip: str, actor: str = "ANALYST") -> dict:
        with STATE_LOCK:
            if ip not in self.quarantined:
                return {"ok": False, "error": f"{ip} is not quarantined"}
            del self.quarantined[ip]
            self._record_audit("RELEASE", ip, actor, f"Host {ip} released from quarantine")
            return {"ok": True, "ip": ip, "quarantined": False}

    def sinkhole(self, domain: str, reason: str, actor: str = "ANALYST") -> dict:
        d = domain.strip().lower().strip(".")
        if not d or " " in d or len(d) > 120 or "." not in d:
            return {"ok": False, "error": "Invalid domain"}
        with STATE_LOCK:
            if d not in self.sinkholed_domains:
                self.sinkholed_domains.append(d)
                self._record_audit("SINKHOLE_DOMAIN", d, actor, reason[:200])
            return {"ok": True, "domain": d}

    def snapshot(self) -> dict:
        with STATE_LOCK:
            return {
                "auto_contain": self.auto_contain,
                "quarantined": list(self.quarantined.values()),
                "quarantined_ips": sorted(self.quarantined.keys()),
                "sinkholed_domains": list(self.sinkholed_domains),
                "audit_log": self.audit_log[:20],
            }


class AISocEngine:
    def __init__(self):
        self.start_time = time.time()
        self.soar = SOARManager()
        self.events_processed = collections.Counter()
        self.incidents = []
        self.recent_dedup = {}
        self.hosts = collections.defaultdict(lambda: {
            "ip": "",
            "zone": "",
            "risk_score": 0,
            "sensors": set(),
            "detectors": set(),
            "dns_queries": 0,
            "nxdomain_times": collections.deque(maxlen=200),
            "fanout_targets": collections.deque(maxlen=300),
            "upload_ratios": collections.deque(maxlen=100),
            "ids_hits": 0,
            "fw_blocks": 0,
            "last_seen": "",
        })
        self.beacon_tracker = collections.defaultdict(lambda: collections.deque(maxlen=40))
        self.dns_telemetry = collections.deque(maxlen=40)
        self.tail_state = {}
        self.bootstrapping = True

    def _emit_incident(self, dedup_key: str, rule_id: str, level: int, risk: int,
                       src_ip: str, dst_ip: str, mitre_id: str, mitre_tactic: str,
                       title: str, narrative: str, playbook: str, evidence: dict):
        now = time.time()
        if dedup_key in self.recent_dedup and (now - self.recent_dedup[dedup_key]) < 45:
            return
        self.recent_dedup[dedup_key] = now

        ts = utc_iso()
        risk_clamped = min(100, max(1, risk))
        sev = "CRITICAL" if risk_clamped >= 85 else ("HIGH" if risk_clamped >= 65 else ("MEDIUM" if risk_clamped >= 40 else "LOW"))
        inc = {
            "id": hashlib.sha1(f"{ts}-{dedup_key}".encode()).hexdigest()[:10],
            "timestamp": ts,
            "ai_rule_id": rule_id,
            "wazuh_level": level,
            "risk_score": risk_clamped,
            "severity": sev,
            "src_ip": src_ip,
            "src_zone": get_zone(src_ip),
            "dst_ip": dst_ip or "-",
            "dst_zone": get_zone(dst_ip) if dst_ip else "-",
            "mitre_id": mitre_id,
            "mitre_tactic": mitre_tactic,
            "title": title,
            "narrative": narrative,
            "playbook": playbook,
            "evidence": evidence,
        }
        with STATE_LOCK:
            self.incidents.insert(0, inc)
            self.incidents = self.incidents[:120]

        write_wazuh_ai_event({
            "integration": "elkeihel_ai_soc",
            "timestamp": ts,
            "ai_rule_id": rule_id,
            "severity": sev,
            "risk_score": inc["risk_score"],
            "src_ip": src_ip,
            "src_zone": inc["src_zone"],
            "dst_ip": inc["dst_ip"],
            "dst_zone": inc["dst_zone"],
            "mitre_id": mitre_id,
            "mitre_tactic": mitre_tactic,
            "title": title,
            "narrative": narrative,
            "playbook": playbook,
        })

        if not self.bootstrapping and self.soar.auto_contain and risk_clamped >= 90 and src_ip not in PROTECTED_IPS:
            self.soar.quarantine(src_ip, f"Auto-contained by {rule_id} (Risk {risk_clamped}/100): {title}", actor="AUTO-SOAR")

        self._check_fusion(src_ip, dst_ip)

    def _touch_host(self, ip: str, sensor: str, detector: str = None, add_risk: int = 0):
        if is_noise_ip(ip):
            return None
        h = self.hosts[ip]
        h["ip"] = ip
        h["zone"] = get_zone(ip)
        h["sensors"].add(sensor)
        if detector:
            h["detectors"].add(detector)
        if add_risk:
            h["risk_score"] = min(100, h["risk_score"] + add_risk)
        h["last_seen"] = utc_iso()
        return h

    def _check_fusion(self, src_ip: str, dst_ip: str):
        if not src_ip or src_ip not in self.hosts:
            return
        h = self.hosts[src_ip]
        if len(h["sensors"]) >= 2 and h["risk_score"] >= 55:
            sensors_str = "+".join(sorted(h["sensors"]))
            detectors_str = ", ".join(sorted(h["detectors"])) or "multi-sensor telemetry"
            fused_risk = min(100, h["risk_score"] + 15)
            h["risk_score"] = fused_risk
            self._emit_incident(
                dedup_key=f"fusion:{src_ip}:{len(h['sensors'])}",
                rule_id="AI-FUSION-01",
                level=14,
                risk=fused_risk,
                src_ip=src_ip,
                dst_ip=dst_ip,
                mitre_id="T1046",
                mitre_tactic="Multi-Stage / Kill-Chain Correlation",
                title=f"Multi-Sensor Threat Convergence on {src_ip} ({sensors_str})",
                narrative=(
                    f"Host {src_ip} ({h['zone']}) triggered correlated detections across {len(h['sensors'])} "
                    f"independent telemetry planes ({sensors_str}) including [{detectors_str}]. "
                    f"FW blocks={h['fw_blocks']}, IDS hits={h['ids_hits']}, DNS queries={h['dns_queries']}."
                ),
                playbook=f"Quarantine {src_ip} via pfSense {h['zone']} alias/block rule & capture live pcap on TAP-SPAN.",
                evidence={"sensors": sorted(h["sensors"]), "detectors": sorted(h["detectors"]), "fw_blocks": h["fw_blocks"], "ids_hits": h["ids_hits"]},
            )

    def process_zeek_dns(self, rec: dict):
        self.events_processed["zeek_dns"] += 1
        src_ip = rec.get("id.orig_h", "")
        query = rec.get("query", "")
        rcode = rec.get("rcode_name", "")
        if is_noise_ip(src_ip) or not query:
            return
        h = self._touch_host(src_ip, "zeek-dns")
        h["dns_queries"] += 1

        if query.endswith(".in-addr.arpa") or query.endswith(".ip6.arpa"):
            return

        parts = query.split(".")
        subdomain = ".".join(parts[:-2]) if len(parts) > 2 else parts[0]
        ent = round(shannon_entropy(subdomain), 3)
        qlen = len(query)
        digits = sum(c.isdigit() for c in subdomain)
        digit_ratio = round(digits / max(len(subdomain), 1), 2)

        with STATE_LOCK:
            self.dns_telemetry.appendleft({
                "ts": utc_iso(),
                "src_ip": src_ip,
                "query": query[:64],
                "len": qlen,
                "entropy": ent,
                "rcode": rcode or "-",
            })

        now = float(rec.get("ts") or time.time())
        if rcode == "NXDOMAIN":
            h["nxdomain_times"].append(now)
            recent_nx = sum(1 for t in h["nxdomain_times"] if abs(now - t) <= 120)
            if recent_nx >= 5:
                self._touch_host(src_ip, "zeek-dns", "NXDOMAIN-Burst", 18)
                self._emit_incident(
                    dedup_key=f"nxburst:{src_ip}",
                    rule_id="AI-DNS-02",
                    level=10,
                    risk=72,
                    src_ip=src_ip,
                    dst_ip=rec.get("id.resp_h", ""),
                    mitre_id="T1568.002",
                    mitre_tactic="Command and Control",
                    title=f"DGA / NXDOMAIN Burst Detected from {src_ip}",
                    narrative=f"{src_ip} ({get_zone(src_ip)}) generated {recent_nx} NXDOMAIN responses within 120s (latest: {query}).",
                    playbook="Inspect DNS resolver cache & sinkhole suspicious domain patterns on pfSense Unbound DNS.",
                    evidence={"nxdomain_120s": recent_nx, "latest_query": query},
                )

        is_tunnel = (qlen >= 45) or (ent >= 3.45 and len(subdomain) >= 20) or (ent >= 3.2 and digit_ratio >= 0.35 and qlen >= 32)
        if is_tunnel:
            score = min(95, int(52 + ent * 8 + max(0, qlen - 35) * 0.6))
            self._touch_host(src_ip, "zeek-dns", "DNS-Tunneling-ML", 28)
            base_dom = ".".join(parts[-2:]) if len(parts) >= 2 else query
            if not self.bootstrapping and self.soar.auto_contain:
                self.soar.sinkhole(base_dom, f"Auto-sinkholed high-entropy tunneling query {query}", actor="AUTO-SOAR")
            self._emit_incident(
                dedup_key=f"dnstun:{src_ip}:{query}",
                rule_id="AI-DNS-01",
                level=12,
                risk=score,
                src_ip=src_ip,
                dst_ip=rec.get("id.resp_h", ""),
                mitre_id="T1071.004",
                mitre_tactic="Command and Control",
                title=f"High-Entropy DNS Tunneling / C2 Payload from {src_ip}",
                narrative=(
                    f"Unsupervised lexical anomaly scored query '{query}' at Shannon entropy {ent} bits/char, "
                    f"length {qlen} chars, digit ratio {digit_ratio} (rcode={rcode or 'UNKNOWN'})."
                ),
                playbook=f"Sinkhole domain '{base_dom}' in pfSense Unbound DNS & quarantine host {src_ip}.",
                evidence={"query": query, "entropy": ent, "length": qlen, "digit_ratio": digit_ratio, "rcode": rcode},
            )

    def process_zeek_conn(self, rec: dict):
        self.events_processed["zeek_conn"] += 1
        src_ip = rec.get("id.orig_h", "")
        dst_ip = rec.get("id.resp_h", "")
        dst_port = rec.get("id.resp_p")
        proto = rec.get("proto", "")
        if is_noise_ip(src_ip) or is_noise_ip(dst_ip):
            return
        if src_ip == "192.168.10.20" and dst_port in (53, 80, 123, 443):
            return
        h = self._touch_host(src_ip, "zeek-conn")
        now = float(rec.get("ts") or time.time())

        if dst_port != 123:
            key = (src_ip, dst_ip, dst_port)
            dq = self.beacon_tracker[key]
            dq.append(now)
            if len(dq) >= 6:
                times = list(dq)
                deltas = [times[i] - times[i - 1] for i in range(1, len(times)) if times[i] > times[i - 1]]
                if len(deltas) >= 5:
                    mean_dt = statistics.mean(deltas)
                    if 1.5 <= mean_dt <= 300.0:
                        sd = statistics.stdev(deltas)
                        cv = sd / mean_dt
                        if cv <= 0.25:
                            conf = round((1.0 - cv) * 100, 1)
                            self._touch_host(src_ip, "zeek-conn", "C2-Beaconing", 24)
                            self._emit_incident(
                                dedup_key=f"beacon:{src_ip}:{dst_ip}:{dst_port}",
                                rule_id="AI-BEACON-01",
                                level=12,
                                risk=84,
                                src_ip=src_ip,
                                dst_ip=dst_ip,
                                mitre_id="T1071",
                                mitre_tactic="Command and Control",
                                title=f"Periodic C2 Beaconing Pattern ({src_ip} -> {dst_ip}:{dst_port})",
                                narrative=(
                                    f"Detected {len(times)} periodic {proto} connections with mean interval {mean_dt:.2f}s, "
                                    f"jitter CV={cv:.3f} ({conf}% periodicity confidence)."
                                ),
                                playbook=f"Block egress {dst_ip}:{dst_port} on pfSense WAN/zone interface and quarantine {src_ip}.",
                                evidence={"mean_interval_s": round(mean_dt, 2), "cv": round(cv, 4), "confidence_pct": conf, "samples": len(times)},
                            )

        h["fanout_targets"].append((now, f"{dst_ip}:{dst_port}"))
        cutoff = now - 60
        recent_targets = {t for ts_val, t in h["fanout_targets"] if ts_val >= cutoff}
        if len(recent_targets) >= 8 and src_ip.startswith("192.168.") and not src_ip.endswith(".1"):
            self._touch_host(src_ip, "zeek-conn", "Recon-FanOut", 22)
            self._emit_incident(
                dedup_key=f"fanout:{src_ip}",
                rule_id="AI-RECON-01",
                level=11,
                risk=78,
                src_ip=src_ip,
                dst_ip=dst_ip,
                mitre_id="T1046",
                mitre_tactic="Discovery",
                title=f"Anomalous Scan / Lateral Fan-Out from {src_ip}",
                narrative=f"Host {src_ip} ({get_zone(src_ip)}) probed {len(recent_targets)} distinct ip:port endpoints in 60s.",
                playbook=f"Quarantine {src_ip} on pfSense {get_zone(src_ip)} VLAN.",
                evidence={"unique_targets_60s": len(recent_targets), "latest_target": f"{dst_ip}:{dst_port}"},
            )

        ob = rec.get("orig_bytes") or 0
        rb = rec.get("resp_bytes") or 0
        if ob > 0:
            ratio = ob / max(rb, 1)
            h["upload_ratios"].append(ratio)
            if ob >= 100000 and ratio >= 8.0 and len(h["upload_ratios"]) >= 5:
                med = statistics.median(h["upload_ratios"])
                mad = statistics.median([abs(x - med) for x in h["upload_ratios"]]) or 0.5
                robust_z = (ratio - med) / (1.4826 * mad)
                if robust_z >= 3.0:
                    self._touch_host(src_ip, "zeek-conn", "Exfil-Asymmetry", 26)
                    self._emit_incident(
                        dedup_key=f"exfil:{src_ip}:{dst_ip}",
                        rule_id="AI-EXFIL-01",
                        level=12,
                        risk=86,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        mitre_id="T1048",
                        mitre_tactic="Exfiltration",
                        title=f"Asymmetric Data Exfiltration Anomaly ({src_ip} -> {dst_ip})",
                        narrative=f"Outbound upload {ob}B vs {rb}B response (ratio {ratio:.1f}x, robust Z-score {robust_z:.1f}).",
                        playbook=f"Quarantine {src_ip} and block {dst_ip} session; inspect Zeek files.log/ssl.log.",
                        evidence={"orig_bytes": ob, "resp_bytes": rb, "ratio": round(ratio, 2), "robust_z": round(robust_z, 2)},
                    )

    def process_suricata_eve(self, rec: dict):
        if rec.get("event_type") != "alert":
            return
        self.events_processed["suricata_alert"] += 1
        src_ip = rec.get("src_ip", "")
        dst_ip = rec.get("dest_ip", "")
        sig = rec.get("alert", {}).get("signature", "Suricata Alert")
        sid = rec.get("alert", {}).get("signature_id", 0)
        if is_noise_ip(src_ip):
            return
        if src_ip == "192.168.10.20" and "ELKEIHELNET" not in sig:
            return
        add_r = 12 if "ELKEIHELNET" in sig else 0
        h = self._touch_host(src_ip, "suricata-ids", "IDS-Pivot" if "ELKEIHELNET" in sig else None, add_r)
        h["ids_hits"] += 1
        if "ELKEIHELNET" in sig and h["ids_hits"] >= 3:
            self._emit_incident(
                dedup_key=f"suri:{src_ip}:{dst_ip}:{sid}",
                rule_id="AI-IDS-01",
                level=11,
                risk=76,
                src_ip=src_ip,
                dst_ip=dst_ip,
                mitre_id="T1046",
                mitre_tactic="Discovery / Lateral Movement",
                title=f"Repeated IDS Pivot Signature ({sig}) from {src_ip}",
                narrative=f"Suricata SID {sid} triggered {h['ids_hits']} times from {src_ip} ({get_zone(src_ip)}) toward {dst_ip} ({get_zone(dst_ip)}).",
                playbook=f"Confirm pfSense block state & quarantine {src_ip}.",
                evidence={"sid": sid, "signature": sig, "ids_hits": h["ids_hits"]},
            )

    def process_wazuh_alert(self, rec: dict):
        rule = rec.get("rule", {})
        rid = str(rule.get("id", ""))
        if not rid.startswith("1001") or rid.startswith("10013"):
            return
        self.events_processed["wazuh_siem"] += 1
        data = rec.get("data", {})
        src_ip = data.get("srcip") or data.get("src_ip") or data.get("id", {}).get("orig_h", "")
        dst_ip = data.get("dstip") or data.get("dest_ip") or data.get("id", {}).get("resp_h", "")
        if is_noise_ip(src_ip):
            return
        if src_ip == "192.168.10.20" and rid == "100121":
            return
        h = self._touch_host(src_ip, "wazuh-siem", add_risk=4)
        if "zerotrust" in rule.get("groups", []) or rid in ("100101", "100102", "100103"):
            h["fw_blocks"] += 1
            h["detectors"].add("ZeroTrust-FW-Block")
            if rid == "100103":
                h["risk_score"] = min(100, h["risk_score"] + 16)
        self._check_fusion(src_ip, dst_ip)

    def tail_file(self, path: str, handler, bootstrap_lines: int = 400):
        if not os.path.exists(path):
            return
        st = os.stat(path)
        prev = self.tail_state.get(path)
        if prev is None:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                lines = collections.deque(f, maxlen=bootstrap_lines)
                offset = f.tell()
            self.tail_state[path] = (st.st_ino, offset)
            for line in lines:
                line = line.strip()
                if line.startswith("{"):
                    try:
                        handler(json.loads(line))
                    except Exception:
                        pass
            return

        prev_ino, offset = prev
        if st.st_ino != prev_ino or st.st_size < offset:
            offset = 0
        if st.st_size > offset:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                f.seek(offset)
                for line in f:
                    line = line.strip()
                    if line.startswith("{"):
                        try:
                            handler(json.loads(line))
                        except Exception:
                            pass
                offset = f.tell()
            self.tail_state[path] = (st.st_ino, offset)

    def run_loop(self):
        self.tail_file(ZEEK_DNS, self.process_zeek_dns)
        self.tail_file(ZEEK_CONN, self.process_zeek_conn)
        self.tail_file(SURICATA_EVE, self.process_suricata_eve)
        self.tail_file(WAZUH_ALERTS, self.process_wazuh_alert)
        self.bootstrapping = False
        while True:
            self.tail_file(ZEEK_DNS, self.process_zeek_dns)
            self.tail_file(ZEEK_CONN, self.process_zeek_conn)
            self.tail_file(SURICATA_EVE, self.process_suricata_eve)
            self.tail_file(WAZUH_ALERTS, self.process_wazuh_alert)
            time.sleep(2.0)

    def snapshot(self) -> dict:
        with STATE_LOCK:
            hosts_list = []
            for h in self.hosts.values():
                hosts_list.append({
                    "ip": h["ip"],
                    "zone": h["zone"],
                    "risk_score": h["risk_score"],
                    "sensors": sorted(h["sensors"]),
                    "detectors": sorted(h["detectors"]),
                    "dns_queries": h["dns_queries"],
                    "ids_hits": h["ids_hits"],
                    "fw_blocks": h["fw_blocks"],
                    "last_seen": h["last_seen"],
                    "protected": h["ip"] in PROTECTED_IPS,
                })
            hosts_list.sort(key=lambda x: x["risk_score"], reverse=True)
            max_risk = max((h["risk_score"] for h in hosts_list), default=0)
            rss_mb = 0.0
            try:
                with open("/proc/self/status", "r") as f:
                    for line in f:
                        if line.startswith("VmRSS:"):
                            rss_mb = round(int(line.split()[1]) / 1024.0, 1)
                            break
            except OSError:
                pass
            return {
                "uptime_s": int(time.time() - self.start_time),
                "rss_mb": rss_mb,
                "max_risk": max_risk,
                "posture": "CRITICAL" if max_risk >= 85 else ("ELEVATED" if max_risk >= 50 else "NOMINAL"),
                "events_processed": dict(self.events_processed),
                "incident_count": len(self.incidents),
                "incidents": self.incidents[:35],
                "hosts": hosts_list[:15],
                "dns_telemetry": list(self.dns_telemetry)[:20],
                "soar": self.soar.snapshot(),
            }

ENGINE = AISocEngine()

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ElKeihelNet AI SOC &amp; SOAR Console</title>
<style>
  :root{--bg:#0b111b;--card:#121b2b;--border:#1e2d45;--text:#e2e8f0;--muted:#8fa3bf;--accent:#38bdf8;--crit:#ef4444;--high:#f97316;--med:#eab308;--ok:#22c55e}
  *{box-sizing:border-box;font-family:system-ui,-apple-system,Segoe UI,Roboto,monospace}
  body{margin:0;background:var(--bg);color:var(--text);padding:18px 24px}
  header{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;border-bottom:1px solid var(--border);padding-bottom:12px;margin-bottom:18px}
  h1{margin:0;font-size:20px;letter-spacing:.4px}
  .sub{color:var(--muted);font-size:12px;margin-top:3px}
  .hdr-right{display:flex;align-items:center;gap:10px}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:18px}
  .kpi{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:12px 14px}
  .kpi .lbl{font-size:11px;color:var(--muted);text-transform:uppercase}
  .kpi .val{font-size:22px;font-weight:700;margin-top:4px}
  .grid{display:grid;grid-template-columns:2fr 1fr;gap:16px}
  @media(max-width:1050px){.grid{grid-template-columns:1fr}}
  .panel{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:14px;margin-bottom:16px;overflow:auto}
  .panel h2{margin:0 0 12px;font-size:14px;text-transform:uppercase;color:var(--accent);letter-spacing:.6px}
  table{width:100%;border-collapse:collapse;font-size:12px}
  th,td{text-align:left;padding:8px 7px;border-bottom:1px solid var(--border);vertical-align:top}
  th{color:var(--muted);font-weight:600;font-size:11px;text-transform:uppercase}
  .badge{display:inline-block;padding:2px 7px;border-radius:4px;font-size:11px;font-weight:700}
  .CRITICAL{background:rgba(239,68,68,.2);color:#fca5a5;border:1px solid rgba(239,68,68,.45)}
  .HIGH,.ELEVATED{background:rgba(249,115,22,.2);color:#fdba74;border:1px solid rgba(249,115,22,.45)}
  .MEDIUM{background:rgba(234,179,8,.2);color:#fde047;border:1px solid rgba(234,179,8,.4)}
  .LOW,.NOMINAL{background:rgba(34,197,94,.2);color:#86efac;border:1px solid rgba(34,197,94,.4)}
  .playbook{color:#93c5fd;font-size:11px;margin-top:4px}
  .mono{font-family:ui-monospace,Consolas,monospace}
  .btn{cursor:pointer;border:1px solid var(--border);background:#1b283f;color:var(--text);padding:5px 10px;border-radius:5px;font-size:11px;font-weight:600}
  .btn:hover{filter:brightness(1.2)}
  .btn-red{background:rgba(239,68,68,.22);border-color:rgba(239,68,68,.55);color:#fca5a5}
  .btn-ok{background:rgba(34,197,94,.2);border-color:rgba(34,197,94,.5);color:#86efac}
  .feedbox{font-size:11px;color:var(--muted);background:#0d1522;padding:8px 10px;border-radius:6px;border:1px solid var(--border);margin-bottom:10px}
</style>
</head>
<body>
<header>
  <div>
    <h1>ElKeihelNet AI SOC &amp; Autonomous SOAR Console</h1>
    <div class="sub">Phase 6: Behavioral ML + Multi-Sensor Fusion + Automated Containment Feeds</div>
  </div>
  <div class="hdr-right">
    <button id="soarModeBtn" class="btn" onclick="toggleMode()">SOAR: LOADING</button>
    <div id="statusBadge" class="badge NOMINAL">INITIALIZING</div>
  </div>
</header>
<div class="kpis">
  <div class="kpi"><div class="lbl">Peak Host Risk</div><div class="val" id="kRisk">0</div></div>
  <div class="kpi"><div class="lbl">AI Incidents</div><div class="val" id="kInc">0</div></div>
  <div class="kpi"><div class="lbl">Quarantined IPs</div><div class="val" id="kQuar">0</div></div>
  <div class="kpi"><div class="lbl">Events Scored</div><div class="val" id="kEv">0</div></div>
  <div class="kpi"><div class="lbl">Engine Footprint</div><div class="val" id="kMem">0 MB</div></div>
</div>
<div class="grid">
  <div>
    <div class="panel">
      <h2>Active AI Incidents &amp; Playbooks</h2>
      <table>
        <thead><tr><th>Severity</th><th>Rule / MITRE</th><th>Source &rarr; Target</th><th>AI Analysis &amp; SOAR Response</th></tr></thead>
        <tbody id="incBody"></tbody>
      </table>
    </div>
    <div class="panel">
      <h2>Live DNS Entropy &amp; Lexical Inspector</h2>
      <table>
        <thead><tr><th>Source</th><th>Query</th><th>Len</th><th>Entropy</th><th>RCode</th></tr></thead>
        <tbody id="dnsBody"></tbody>
      </table>
    </div>
  </div>
  <div>
    <div class="panel">
      <h2>SOAR Containment &amp; pfSense Feed</h2>
      <div class="feedbox">
        pfSense Alias Feed: <span class="mono" style="color:var(--accent)">/feeds/quarantine_ips.txt</span><br>
        DNS Sinkhole Feed: <span class="mono" style="color:var(--accent)">/feeds/sinkhole_domains.txt</span>
      </div>
      <table>
        <thead><tr><th>Quarantined IP / Zone</th><th>Actor</th><th>Action</th></tr></thead>
        <tbody id="quarBody"></tbody>
      </table>
    </div>
    <div class="panel">
      <h2>Monitored Asset Risk Leaderboard</h2>
      <table>
        <thead><tr><th>Host / Zone</th><th>Risk</th><th>Telemetry &amp; Hits</th></tr></thead>
        <tbody id="hostBody"></tbody>
      </table>
    </div>
    <div class="panel">
      <h2>SOAR Audit Trail (Synced to Wazuh 100136)</h2>
      <table>
        <thead><tr><th>Action</th><th>Target</th><th>Actor</th></tr></thead>
        <tbody id="auditBody"></tbody>
      </table>
    </div>
  </div>
</div>
<script>
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let currentAuto = false;

async function postJson(url, body){
  await fetch(url, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
  refresh();
}
function toggleMode(){ postJson('/api/soar/mode', {auto_contain: !currentAuto}); }
function quarantineIp(ip, title){ postJson('/api/soar/quarantine', {ip, reason: title || 'Analyst manual quarantine'}); }
function releaseIp(ip){ postJson('/api/soar/release', {ip}); }

async function refresh(){
  try{
    const r = await fetch('/api/state');
    const d = await r.json();
    const soar = d.soar || {auto_contain:false, quarantined:[], quarantined_ips:[], audit_log:[]};
    currentAuto = !!soar.auto_contain;
    const mb = document.getElementById('soarModeBtn');
    mb.className = 'btn ' + (currentAuto ? 'btn-red' : 'btn-ok');
    mb.textContent = currentAuto ? 'SOAR MODE: AUTO-CONTAIN (>=90)' : 'SOAR MODE: ASSIST (MANUAL)';

    const sb = document.getElementById('statusBadge');
    sb.className = 'badge ' + esc(d.posture);
    sb.textContent = d.posture + ' | UP ' + d.uptime_s + 's';
    document.getElementById('kRisk').textContent = d.max_risk + '/100';
    document.getElementById('kInc').textContent = d.incident_count;
    document.getElementById('kQuar').textContent = soar.quarantined.length;
    const totalEv = Object.values(d.events_processed || {}).reduce((a,b)=>a+b,0);
    document.getElementById('kEv').textContent = totalEv;
    document.getElementById('kMem').textContent = d.rss_mb + ' MB';

    const qSet = new Set(soar.quarantined_ips || []);
    document.getElementById('incBody').innerHTML = d.incidents.map(i => {
      const isQ = qSet.has(i.src_ip);
      const btn = isQ
        ? `<button class="btn btn-ok" onclick="releaseIp('${esc(i.src_ip)}')">Quarantined (Release)</button>`
        : `<button class="btn btn-red" onclick="quarantineIp('${esc(i.src_ip)}','${esc(i.ai_rule_id)}')">Quarantine ${esc(i.src_ip)}</button>`;
      return `<tr>
        <td><span class="badge ${esc(i.severity)}">${esc(i.severity)} (${esc(i.risk_score)})</span></td>
        <td class="mono">${esc(i.ai_rule_id)}<br><span style="color:var(--muted)">${esc(i.mitre_id)}</span></td>
        <td class="mono">${esc(i.src_ip)}<br><span style="color:var(--muted)">${esc(i.src_zone)} &rarr; ${esc(i.dst_ip)}</span></td>
        <td><strong>${esc(i.title)}</strong><div style="color:var(--muted);margin-top:2px">${esc(i.narrative)}</div><div class="playbook">Playbook: ${esc(i.playbook)}</div><div style="margin-top:6px">${btn}</div></td>
      </tr>`;
    }).join('') || '<tr><td colspan="4" style="color:var(--muted)">No AI incidents yet.</td></tr>';

    document.getElementById('quarBody').innerHTML = soar.quarantined.map(q => `
      <tr>
        <td class="mono">${esc(q.ip)}<br><span style="color:var(--muted)">${esc(q.zone)}</span></td>
        <td>${esc(q.actor)}</td>
        <td><button class="btn btn-ok" onclick="releaseIp('${esc(q.ip)}')">Release</button></td>
      </tr>`).join('') || '<tr><td colspan="3" style="color:var(--muted)">No hosts quarantined.</td></tr>';

    document.getElementById('hostBody').innerHTML = d.hosts.map(h => `
      <tr>
        <td class="mono">${esc(h.ip)}<br><span style="color:var(--muted)">${esc(h.zone)}</span></td>
        <td><strong>${esc(h.risk_score)}</strong></td>
        <td><span style="color:var(--muted)">${esc(h.sensors.join(', '))}</span><br>FW:${esc(h.fw_blocks)} IDS:${esc(h.ids_hits)} DNS:${esc(h.dns_queries)}</td>
      </tr>`).join('');

    document.getElementById('dnsBody').innerHTML = d.dns_telemetry.map(x => `
      <tr>
        <td class="mono">${esc(x.src_ip)}</td>
        <td class="mono">${esc(x.query)}</td>
        <td>${esc(x.len)}</td>
        <td>${esc(x.entropy)}</td>
        <td>${esc(x.rcode)}</td>
      </tr>`).join('');

    document.getElementById('auditBody').innerHTML = soar.audit_log.slice(0, 8).map(a => `
      <tr>
        <td><span class="badge ${a.action === 'QUARANTINE' ? 'CRITICAL' : 'NOMINAL'}">${esc(a.action)}</span></td>
        <td class="mono">${esc(a.target)}</td>
        <td>${esc(a.actor)}</td>
      </tr>`).join('') || '<tr><td colspan="3" style="color:var(--muted)">No SOAR actions yet.</td></tr>';
  }catch(e){}
}
refresh();
setInterval(refresh, 5000);
</script>
</body>
</html>"""

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send(self, code: int, ctype: str, body: bytes):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path).path
        if parsed == "/api/state":
            self._send(200, "application/json", json.dumps(ENGINE.snapshot()).encode("utf-8"))
        elif parsed == "/feeds/quarantine_ips.txt":
            ips = ENGINE.soar.snapshot()["quarantined_ips"]
            txt = ("\n".join(ips) + "\n") if ips else "192.0.2.254\n"
            self._send(200, "text/plain; charset=utf-8", txt.encode("utf-8"))
        elif parsed == "/feeds/sinkhole_domains.txt":
            doms = ENGINE.soar.snapshot()["sinkholed_domains"]
            txt = ("\n".join(doms) + "\n") if doms else ""
            self._send(200, "text/plain; charset=utf-8", txt.encode("utf-8"))
        elif parsed in ("/", "/index.html"):
            self._send(200, "text/html; charset=utf-8", DASHBOARD_HTML.encode("utf-8"))
        else:
            self.send_error(404)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path).path
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send(400, "application/json", b'{"ok":false,"error":"Invalid JSON"}')
            return

        if parsed == "/api/soar/mode":
            res = ENGINE.soar.set_mode(bool(data.get("auto_contain", False)))
        elif parsed == "/api/soar/quarantine":
            res = ENGINE.soar.quarantine(str(data.get("ip", "")), str(data.get("reason", "Analyst quarantine")))
        elif parsed == "/api/soar/release":
            res = ENGINE.soar.release(str(data.get("ip", "")))
        elif parsed == "/api/soar/sinkhole":
            res = ENGINE.soar.sinkhole(str(data.get("domain", "")), str(data.get("reason", "Analyst sinkhole")))
        else:
            self.send_error(404)
            return
        self._send(200, "application/json", json.dumps(res).encode("utf-8"))

class ThreadedHTTP(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

if __name__ == "__main__":
    t = threading.Thread(target=ENGINE.run_loop, daemon=True)
    t.start()
    srv = ThreadedHTTP(("0.0.0.0", 8505), Handler)
    srv.serve_forever()
