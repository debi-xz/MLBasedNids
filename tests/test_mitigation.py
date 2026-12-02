import unittest
from core.mitigation_engine import MitigationEngine
from database.models import IncidentModel, MitigationModel

class TestMitigationEngine(unittest.TestCase):
    def test_rule_matrix_categories(self):
        categories = ["DoS / DDoS", "PortScan", "Brute Force", "Web Attack", "Botnet"]
        for cat in categories:
            recom = MitigationEngine.get_recommendation(
                attack_category=cat,
                src_ip="203.0.113.5",
                dst_ip="192.168.1.50",
                src_port=44555,
                dst_port=80
            )
            self.assertIn("threat_name", recom)
            self.assertIn("steps", recom)
            self.assertIn("firewall_rules", recom)
            self.assertIn("203.0.113.5", recom["firewall_rules"]["windows_netsh"])
            self.assertIn("203.0.113.5", recom["firewall_rules"]["linux_iptables"])
            self.assertIn("203.0.113.5", recom["firewall_rules"]["cisco_acl"])

    def test_log_and_mitigate_execution(self):
        # 1. Log incident
        flow_data = {
            "src_ip": "198.51.100.99",
            "dst_ip": "10.0.0.10",
            "src_port": 50123,
            "dst_port": 22,
            "protocol_name": "TCP"
        }
        classification = {
            "is_malicious": True,
            "predicted_label": "Brute Force",
            "confidence": 0.965,
            "severity": "High"
        }
        res = MitigationEngine.log_and_recommend(flow_data, classification)
        incident_id = res["incident_id"]
        self.assertIsNotNone(incident_id)

        # 2. Execute mitigation action
        exec_res = MitigationEngine.execute_mitigation(
            incident_id=incident_id,
            action_type="firewall_block",
            platform="windows_netsh",
            executed_by="admin"
        )
        self.assertTrue(exec_res["success"])
        self.assertEqual(exec_res["status"], "Logged")
        self.assertIn("NIDS_BRUTE_FORCE_BLOCK_198.51.100.99", exec_res["command_syntax"])

        # 3. Verify DB records updated with accurate 'Logged' mitigation action status
        updated_inc = IncidentModel.get_by_id(incident_id)
        self.assertEqual(updated_inc["status"], "Mitigated")
        history = MitigationModel.get_all(limit=10)
        matching = [h for h in history if h["id"] == exec_res["action_id"]]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["status"], "Logged")

if __name__ == "__main__":
    unittest.main()

