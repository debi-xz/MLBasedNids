import unittest
from scapy.layers.inet import IP, TCP, UDP
from core.flow_extractor import FlowExtractor
from core.dataset_loader import FEATURE_COLUMNS

class TestFlowExtractor(unittest.TestCase):
    def setUp(self):
        self.extractor = FlowExtractor(timeout_seconds=0.5, max_packets=10)

    def test_bidirectional_aggregation(self):
        # Client -> Server SYN
        pkt1 = IP(src="192.168.1.10", dst="10.0.0.1") / TCP(sport=50000, dport=80, flags="S")
        # Server -> Client SYN-ACK
        pkt2 = IP(src="10.0.0.1", dst="192.168.1.10") / TCP(sport=80, dport=50000, flags="SA")
        # Client -> Server ACK + data
        pkt3 = IP(src="192.168.1.10", dst="10.0.0.1") / TCP(sport=50000, dport=80, flags="PA")
        # Client -> Server FIN
        pkt4 = IP(src="192.168.1.10", dst="10.0.0.1") / TCP(sport=50000, dport=80, flags="FA")

        self.assertIsNone(self.extractor.process_packet(pkt1))
        self.assertIsNone(self.extractor.process_packet(pkt2))
        self.assertIsNone(self.extractor.process_packet(pkt3))
        
        # FIN flag finishes flow
        finished_flow = self.extractor.process_packet(pkt4)
        self.assertIsNotNone(finished_flow)
        
        flow_features = finished_flow.to_feature_dict()
        self.assertEqual(flow_features["src_ip"], "192.168.1.10")
        self.assertEqual(flow_features["dst_ip"], "10.0.0.1")
        self.assertEqual(flow_features["protocol"], 6)
        self.assertEqual(flow_features["tot_fwd_pkts"], 3)
        self.assertEqual(flow_features["tot_bwd_pkts"], 1)
        self.assertEqual(flow_features["fin_flag_cnt"], 1)
        
        # Ensure all columns required by ML exist
        for col in FEATURE_COLUMNS:
            self.assertIn(col, flow_features)

if __name__ == "__main__":
    unittest.main()

