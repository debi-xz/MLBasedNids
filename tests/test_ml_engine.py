import os
import unittest
from unittest.mock import patch
import numpy as np
from config import Config
from core.dataset_loader import FEATURE_COLUMNS, load_unsw_nb15_dataset
from core.ml_engine import MLEngine

_RAW_UNSW_DIR = os.path.join(Config.DATA_DIR, "raw", "unsw_nb15")
_HAS_RAW_UNSW = os.path.isfile(
    os.path.join(_RAW_UNSW_DIR, "UNSW_NB15_training-set.csv")
) and os.path.isfile(
    os.path.join(_RAW_UNSW_DIR, "UNSW_NB15_testing-set.csv")
)


# Authentic CNS2022 25-feature test records (microsecond duration/IAT, L4 payload bytes, L4-only headers)
CNS2022_BENIGN_FLOW = {
    "flow_duration": 112740690.0,
    "dst_port": 3268.0,
    "protocol": 6.0,
    "tot_fwd_pkts": 32.0,
    "tot_bwd_pkts": 16.0,
    "tot_fwd_bytes": 6448.0,
    "tot_bwd_bytes": 1152.0,
    "pkt_len_min": 0.0,
    "pkt_len_max": 403.0,
    "pkt_len_mean": 158.3333,
    "pkt_len_std": 177.3418,
    "flow_bytes_per_sec": 67.4113,
    "flow_pkts_per_sec": 0.4258,
    "flow_iat_mean": 2398738.0851,
    "flow_iat_std": 5798697.9396,
    "syn_flag_cnt": 0.0,
    "fin_flag_cnt": 0.0,
    "rst_flag_cnt": 0.0,
    "psh_flag_cnt": 32.0,
    "ack_flag_cnt": 48.0,
    "urg_flag_cnt": 0.0,
    "header_len_fwd": 1024.0,
    "header_len_bwd": 512.0,
    "fwd_pkt_mean": 201.5,
    "bwd_pkt_mean": 72.0,
}

CNS2022_DDOS_FLOW = {
    "flow_duration": 9157589.0,
    "dst_port": 80.0,
    "protocol": 6.0,
    "tot_fwd_pkts": 8.0,
    "tot_bwd_pkts": 6.0,
    "tot_fwd_bytes": 20.0,
    "tot_bwd_bytes": 11595.0,
    "pkt_len_min": 0.0,
    "pkt_len_max": 4380.0,
    "pkt_len_mean": 829.6429,
    "pkt_len_std": 1473.9722,
    "flow_bytes_per_sec": 1268.3469,
    "flow_pkts_per_sec": 1.5288,
    "flow_iat_mean": 704429.9231,
    "flow_iat_std": 2233504.6559,
    "syn_flag_cnt": 2.0,
    "fin_flag_cnt": 1.0,
    "rst_flag_cnt": 1.0,
    "psh_flag_cnt": 2.0,
    "ack_flag_cnt": 13.0,
    "urg_flag_cnt": 0.0,
    "header_len_fwd": 172.0,
    "header_len_bwd": 132.0,
    "fwd_pkt_mean": 2.5,
    "bwd_pkt_mean": 1932.5,
}


class TestMLEngine(unittest.TestCase):
    def setUp(self):
        self.engine = MLEngine()

    def test_model_loaded(self):
        self.assertIsNotNone(self.engine.binary_model)
        self.assertIsNotNone(self.engine.multiclass_model)
        self.assertIsNotNone(self.engine.transformer.scaler)
        self.assertEqual(len(FEATURE_COLUMNS), 25)
        self.assertEqual(self.engine.binary_model.n_features_in_, 25)
        self.assertEqual(self.engine.multiclass_model.n_features_in_, 25)
        self.assertEqual(self.engine.transformer.scaler.n_features_in_, 25)

    def test_benign_classification(self):
        # Warm-up inference
        self.engine.classify_flow(CNS2022_BENIGN_FLOW)

        # Measured steady-state inference
        res = self.engine.classify_flow(CNS2022_BENIGN_FLOW)
        self.assertFalse(res["is_malicious"])
        self.assertEqual(res["predicted_label"], "Normal")
        self.assertLess(res["latency_ms"], 25.0)

    def test_dos_classification(self):
        res = self.engine.classify_flow(CNS2022_DDOS_FLOW)
        self.assertTrue(res["is_malicious"])
        self.assertEqual(res["predicted_label"], "DoS / DDoS")
        self.assertEqual(res["severity"], "Critical")

    def test_no_redundant_multiclass_predict_call(self):
        with patch.object(
            self.engine.multiclass_model,
            "predict",
            side_effect=AssertionError("Redundant predict() must not be called"),
        ), patch.object(
            self.engine.multiclass_model,
            "predict_proba",
            wraps=self.engine.multiclass_model.predict_proba,
        ) as mock_proba:
            res = self.engine.classify_flow(CNS2022_DDOS_FLOW)
            self.assertTrue(res["is_malicious"])
            self.assertEqual(mock_proba.call_count, 1)

    def test_uncategorized_malicious_fallback_for_rare_attacks(self):
        # High-confidence binary detection (>= 0.75) + low-confidence multiclass -> preserve alert
        n_classes = len(self.engine.multiclass_model.classes_)
        flat_probs = np.full((1, n_classes), 1.0 / n_classes, dtype=np.float64)
        with patch.object(
            self.engine.binary_model, "predict_proba", return_value=np.array([[0.10, 0.90]])
        ), patch.object(
            self.engine.multiclass_model, "predict_proba", return_value=flat_probs
        ):
            res = self.engine.classify_flow(CNS2022_DDOS_FLOW)
            self.assertTrue(res["is_malicious"])
            self.assertEqual(res["predicted_label"], "Uncategorized Malicious Flow")
            self.assertEqual(res["severity"], "High")

    @unittest.skipUnless(
        _HAS_RAW_UNSW,
        "Raw UNSW-NB15 CSVs not present in data/raw/unsw_nb15",
    )
    def test_unsw_nb15_loader_verification_assertions(self):
        X_tr, X_te, yb_tr, yb_te, ym_tr, ym_te, meta = load_unsw_nb15_dataset()
        self.assertEqual(meta["train_rows"], 175341)
        self.assertEqual(meta["test_rows"], 82332)
        self.assertEqual(meta["feature_count"], 42)
        self.assertNotIn("id", X_tr.columns)
        self.assertNotIn("attack_cat", X_tr.columns)
        self.assertNotIn("label", X_tr.columns)
        self.assertEqual(meta["unseen_test_categories"]["state"], ["ACC", "CLO"])


if __name__ == "__main__":
    unittest.main()
