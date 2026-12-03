import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parents[1]
AI_SOC_DIR = ROOT_DIR / "ai-soc"
if str(AI_SOC_DIR) not in sys.path:
    sys.path.insert(0, str(AI_SOC_DIR))

import engine  # noqa: E402


class TestElKeihelNetEngine(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.alerts_file = str(Path(self.tmp_dir.name) / "ai_alerts.json")
        self.soar_file = str(Path(self.tmp_dir.name) / "soar_state.json")
        self.p_alerts = patch.object(engine, "AI_ALERTS_OUT", self.alerts_file)
        self.p_soar = patch.object(engine, "SOAR_STATE_FILE", self.soar_file)
        self.p_alerts.start()
        self.p_soar.start()
        self.eng = engine.AISocEngine()
        self.eng.bootstrapping = False

    def tearDown(self):
        self.p_alerts.stop()
        self.p_soar.stop()
        self.tmp_dir.cleanup()

    def _rule_ids(self):
        return [inc["ai_rule_id"] for inc in self.eng.incidents]

    def test_helpers_zone_noise_and_entropy(self):
        self.assertEqual(engine.get_zone("192.168.10.20"), "MGMT (Tier-0)")
        self.assertEqual(engine.get_zone("192.168.50.15"), "GUEST")
        self.assertEqual(engine.get_zone("8.8.8.8"), "EXTERNAL")
        self.assertTrue(engine.is_noise_ip("224.0.0.251"))
        self.assertFalse(engine.is_noise_ip("192.168.20.15"))
        self.assertEqual(engine.shannon_entropy("aaaaaaaa"), 0.0)
        self.assertGreater(engine.shannon_entropy("a9f3x8k2q7m1z4p6"), 3.5)

    def test_soar_protects_tier0_and_quarantines_host(self):
        blocked = self.eng.soar.quarantine("192.168.10.20", "Should refuse Tier-0")
        self.assertFalse(blocked["ok"])

        res = self.eng.soar.quarantine("192.168.20.55", "Unit test quarantine")
        self.assertTrue(res["ok"])
        self.assertIn("192.168.20.55", self.eng.soar.quarantined)

        rel = self.eng.soar.release("192.168.20.55")
        self.assertTrue(rel["ok"])
        self.assertNotIn("192.168.20.55", self.eng.soar.quarantined)

    def test_ai_dns_01_tunneling_and_auto_sinkhole(self):
        self.eng.soar.set_mode(True)
        self.eng.process_zeek_dns({
            "id.orig_h": "192.168.20.30",
            "id.resp_h": "192.168.20.1",
            "query": "a9f3k8m2q7z1p4w6x5y3b8n2c7v1.c2-exfil.example",
            "rcode_name": "NOERROR",
            "ts": 1000.0,
        })
        self.assertIn("AI-DNS-01", self._rule_ids())
        self.assertIn("c2-exfil.example", self.eng.soar.sinkholed_domains)

    def test_ai_dns_02_nxdomain_burst(self):
        for i in range(5):
            self.eng.process_zeek_dns({
                "id.orig_h": "192.168.20.31",
                "id.resp_h": "192.168.20.1",
                "query": f"dga-{i}-98a7bc.bad.example",
                "rcode_name": "NXDOMAIN",
                "ts": 1000.0 + i * 5.0,
            })
        self.assertIn("AI-DNS-02", self._rule_ids())

    def test_ai_beacon_01_periodic_c2_and_ntp_ignored(self):
        for i in range(6):
            self.eng.process_zeek_conn({
                "id.orig_h": "192.168.20.40",
                "id.resp_h": "129.6.15.28",
                "id.resp_p": 123,
                "proto": "udp",
                "ts": 2000.0 + i * 3.0,
            })
        self.assertNotIn("AI-BEACON-01", self._rule_ids())

        for i in range(6):
            self.eng.process_zeek_conn({
                "id.orig_h": "192.168.20.41",
                "id.resp_h": "203.0.113.50",
                "id.resp_p": 4444,
                "proto": "tcp",
                "ts": 2000.0 + i * 3.0,
            })
        self.assertIn("AI-BEACON-01", self._rule_ids())

    def test_ai_recon_01_lateral_fanout(self):
        for i in range(8):
            self.eng.process_zeek_conn({
                "id.orig_h": "192.168.20.42",
                "id.resp_h": f"192.168.40.{10 + i}",
                "id.resp_p": 22 + i,
                "proto": "tcp",
                "ts": 3000.0 + i,
            })
        self.assertIn("AI-RECON-01", self._rule_ids())

    def test_ai_exfil_01_asymmetric_upload(self):
        irregular_ts = [4001.0, 4012.0, 4047.0, 4130.0, 4410.0]
        for t in irregular_ts:
            self.eng.process_zeek_conn({
                "id.orig_h": "192.168.40.15",
                "id.resp_h": "198.51.100.77",
                "id.resp_p": 443,
                "proto": "tcp",
                "orig_bytes": 500,
                "resp_bytes": 1500,
                "ts": t,
            })
        self.eng.process_zeek_conn({
            "id.orig_h": "192.168.40.15",
            "id.resp_h": "198.51.100.77",
            "id.resp_p": 443,
            "proto": "tcp",
            "orig_bytes": 250000,
            "resp_bytes": 1000,
            "ts": 4900.0,
        })
        self.assertIn("AI-EXFIL-01", self._rule_ids())

    def test_ai_ids_01_suricata_pivot(self):
        for _ in range(3):
            self.eng.process_suricata_eve({
                "event_type": "alert",
                "src_ip": "192.168.20.60",
                "dest_ip": "192.168.40.10",
                "alert": {"signature": "ELKEIHELNET Lateral SSH Probe", "signature_id": 900001},
            })
        self.assertIn("AI-IDS-01", self._rule_ids())

    def test_ai_fusion_01_and_auto_soar_containment(self):
        self.eng.soar.set_mode(True)
        self.eng.process_zeek_dns({
            "id.orig_h": "192.168.20.77",
            "id.resp_h": "192.168.20.1",
            "query": "b8c4d9e2f1a7k3m6p9q2r5t8w1z4.fusion-c2.example",
            "rcode_name": "NOERROR",
            "ts": 5000.0,
        })
        for _ in range(3):
            self.eng.process_suricata_eve({
                "event_type": "alert",
                "src_ip": "192.168.20.77",
                "dest_ip": "192.168.40.20",
                "alert": {"signature": "ELKEIHELNET Pivot Alert", "signature_id": 900002},
            })
        self.eng.process_wazuh_alert({
            "rule": {"id": "100103", "groups": ["zerotrust"]},
            "data": {"srcip": "192.168.20.77", "dstip": "192.168.40.20"},
        })
        self.assertIn("AI-FUSION-01", self._rule_ids())
        self.assertIn("192.168.20.77", self.eng.soar.quarantined)
        self.assertTrue(Path(self.alerts_file).exists())
        lines = Path(self.alerts_file).read_text(encoding="utf-8").splitlines()
        self.assertTrue(any(json.loads(l)["ai_rule_id"] == "AI-FUSION-01" for l in lines))

    def test_benign_dns_produces_no_incident(self):
        self.eng.process_zeek_dns({
            "id.orig_h": "192.168.20.99",
            "id.resp_h": "192.168.20.1",
            "query": "www.example.com",
            "rcode_name": "NOERROR",
            "ts": 6000.0,
        })
        self.eng.process_zeek_dns({
            "id.orig_h": "192.168.20.99",
            "id.resp_h": "192.168.20.1",
            "query": "1.10.168.192.in-addr.arpa",
            "rcode_name": "NOERROR",
            "ts": 6001.0,
        })
        self.assertEqual(len(self.eng.incidents), 0)


if __name__ == "__main__":
    unittest.main()