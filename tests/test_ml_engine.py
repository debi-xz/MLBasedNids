import unittest
from unittest.mock import patch
from core.ml_engine import MLEngine

class TestMLEngine(unittest.TestCase):
    def setUp(self):
        self.engine = MLEngine()

    def test_model_loaded(self):
        self.assertIsNotNone(self.engine.binary_model)
        self.assertIsNotNone(self.engine.multiclass_model)

    def test_benign_classification(self):
        # Sample normal web flow features
        benign_flow = {
            "flow_duration": 1.2,
            "src_port": 54321,
            "dst_port": 443,
            "protocol": 6,
            "tot_fwd_pkts": 8,
            "tot_bwd_pkts": 12,
            "tot_fwd_bytes": 600,
            "tot_bwd_bytes": 12000,
            "pkt_len_min": 40,
            "pkt_len_max": 1460,
            "pkt_len_mean": 630.0,
            "pkt_len_std": 450.0,
            "flow_bytes_per_sec": 10500.0,
            "flow_pkts_per_sec": 16.6,
            "flow_iat_mean": 0.06,
            "flow_iat_std": 0.04,
            "syn_flag_cnt": 1,
            "fin_flag_cnt": 1,
            "rst_flag_cnt": 0,
            "psh_flag_cnt": 4,
            "ack_flag_cnt": 18,
            "urg_flag_cnt": 0,
            "header_len_fwd": 160,
            "header_len_bwd": 240,
            "fwd_pkt_mean": 75.0,
            "bwd_pkt_mean": 1000.0
        }
        # Warm-up inference
        self.engine.classify_flow(benign_flow)
        
        # Measured steady-state inference
        res = self.engine.classify_flow(benign_flow)
        self.assertFalse(res["is_malicious"])
        self.assertEqual(res["predicted_label"], "Normal")
        self.assertLess(res["latency_ms"], 25.0) # Lightweight sub-25ms per-flow threshold

    def test_dos_classification(self):
        # Sample DoS SYN Flood flow (high SYN, zero backward packets, identical small packets)
        dos_flow = {
            "flow_duration": 0.1,
            "src_port": 49201,
            "dst_port": 80,
            "protocol": 6,
            "tot_fwd_pkts": 200,
            "tot_bwd_pkts": 0,
            "tot_fwd_bytes": 8000,
            "tot_bwd_bytes": 0,
            "pkt_len_min": 40,
            "pkt_len_max": 44,
            "pkt_len_mean": 40.0,
            "pkt_len_std": 0.5,
            "flow_bytes_per_sec": 80000.0,
            "flow_pkts_per_sec": 2000.0,
            "flow_iat_mean": 0.0005,
            "flow_iat_std": 0.0001,
            "syn_flag_cnt": 200,
            "fin_flag_cnt": 0,
            "rst_flag_cnt": 0,
            "psh_flag_cnt": 0,
            "ack_flag_cnt": 0,
            "urg_flag_cnt": 0,
            "header_len_fwd": 4000,
            "header_len_bwd": 0,
            "fwd_pkt_mean": 40.0,
            "bwd_pkt_mean": 0.0
        }
        res = self.engine.classify_flow(dos_flow)
        self.assertTrue(res["is_malicious"])
        self.assertIn(res["predicted_label"], ["DoS / DDoS", "Anomaly"])
        self.assertEqual(res["severity"], "Critical")

    def test_no_redundant_multiclass_predict_call(self):
        dos_flow = {
            "flow_duration": 0.1,
            "src_port": 49201,
            "dst_port": 80,
            "protocol": 6,
            "tot_fwd_pkts": 200,
            "tot_bwd_pkts": 0,
            "tot_fwd_bytes": 8000,
            "tot_bwd_bytes": 0,
            "pkt_len_min": 40,
            "pkt_len_max": 44,
            "pkt_len_mean": 40.0,
            "pkt_len_std": 0.5,
            "flow_bytes_per_sec": 80000.0,
            "flow_pkts_per_sec": 2000.0,
            "flow_iat_mean": 0.0005,
            "flow_iat_std": 0.0001,
            "syn_flag_cnt": 200,
            "fin_flag_cnt": 0,
            "rst_flag_cnt": 0,
            "psh_flag_cnt": 0,
            "ack_flag_cnt": 0,
            "urg_flag_cnt": 0,
            "header_len_fwd": 4000,
            "header_len_bwd": 0,
            "fwd_pkt_mean": 40.0,
            "bwd_pkt_mean": 0.0
        }
        with patch.object(self.engine.multiclass_model, "predict", side_effect=AssertionError("Redundant predict() must not be called")), \
             patch.object(self.engine.multiclass_model, "predict_proba", wraps=self.engine.multiclass_model.predict_proba) as mock_proba:
            res = self.engine.classify_flow(dos_flow)
            self.assertTrue(res["is_malicious"])
            self.assertEqual(mock_proba.call_count, 1)

if __name__ == "__main__":
    unittest.main()
