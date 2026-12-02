import math
import unittest
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether
from scapy.packet import Raw, Padding
from core.flow_extractor import FlowExtractor
from core.dataset_loader import FEATURE_COLUMNS


class TestFlowExtractor(unittest.TestCase):
    def setUp(self):
        self.extractor = FlowExtractor(timeout_seconds=2.0, max_packets=10)

    def test_bidirectional_aggregation_and_mutual_fin(self):
        # Client -> Server SYN (0 payload, 20B TCP header)
        pkt1 = IP(src="192.168.1.10", dst="10.0.0.1") / TCP(sport=50000, dport=80, flags="S")
        # Server -> Client SYN-ACK (0 payload, 20B TCP header)
        pkt2 = IP(src="10.0.0.1", dst="192.168.1.10") / TCP(sport=80, dport=50000, flags="SA")
        # Client -> Server PSH-ACK + 100B L4 payload
        pkt3 = IP(src="192.168.1.10", dst="10.0.0.1") / TCP(sport=50000, dport=80, flags="PA") / Raw(b"A" * 100)
        # Client -> Server FIN (single FIN must NOT close flow prematurely)
        pkt4 = IP(src="192.168.1.10", dst="10.0.0.1") / TCP(sport=50000, dport=80, flags="FA")
        # Server -> Client FIN (mutual FIN completes TCP teardown)
        pkt5 = IP(src="10.0.0.1", dst="192.168.1.10") / TCP(sport=80, dport=50000, flags="FA")

        self.assertIsNone(self.extractor.process_packet(pkt1, arrival_time=1000.000))
        self.assertIsNone(self.extractor.process_packet(pkt2, arrival_time=1000.100))
        self.assertIsNone(self.extractor.process_packet(pkt3, arrival_time=1000.200))
        self.assertIsNone(self.extractor.process_packet(pkt4, arrival_time=1000.300))

        finished_flow = self.extractor.process_packet(pkt5, arrival_time=1000.400)
        self.assertIsNotNone(finished_flow)

        f = finished_flow.to_feature_dict()
        self.assertEqual(f["src_ip"], "192.168.1.10")
        self.assertEqual(f["dst_ip"], "10.0.0.1")
        self.assertEqual(f["protocol"], 6)
        self.assertEqual(f["tot_fwd_pkts"], 3)
        self.assertEqual(f["tot_bwd_pkts"], 2)
        # L4 payload bytes only: 100B forward, 0B backward
        self.assertEqual(f["tot_fwd_bytes"], 100)
        self.assertEqual(f["tot_bwd_bytes"], 0)
        # L4-only TCP headers: 3 * 20 = 60B fwd, 2 * 20 = 40B bwd
        self.assertEqual(f["header_len_fwd"], 60)
        self.assertEqual(f["header_len_bwd"], 40)
        # Multi-packet TCP flags
        self.assertEqual(f["syn_flag_cnt"], 2)
        self.assertEqual(f["fin_flag_cnt"], 2)
        self.assertEqual(f["psh_flag_cnt"], 1)
        self.assertEqual(f["ack_flag_cnt"], 4)
        # Microsecond duration & IAT (no duplicate initial timestamp: 4 equal 100,000 us gaps)
        self.assertAlmostEqual(f["flow_duration"], 400000.0, places=2)
        self.assertAlmostEqual(f["flow_iat_mean"], 100000.0, places=2)
        self.assertAlmostEqual(f["flow_iat_std"], 0.0, places=2)
        self.assertAlmostEqual(f["flow_bytes_per_sec"], 250.0, places=2)
        self.assertAlmostEqual(f["flow_pkts_per_sec"], 12.5, places=2)
        # All 25 locked ML features present
        self.assertEqual(len(FEATURE_COLUMNS), 25)
        for col in FEATURE_COLUMNS:
            self.assertIn(col, f)

    def test_ddof1_sample_std_and_ethernet_padding_strip(self):
        # 2-packet flow: 0B padded SYN + 100B payload RST -> exact ddof=1 ratio 1/sqrt(2)
        pkt1 = Ether() / IP(src="10.0.0.2", dst="10.0.0.3") / TCP(sport=44444, dport=443, flags="S") / Padding(b"\x00" * 6)
        pkt2 = Ether() / IP(src="10.0.0.3", dst="10.0.0.2") / TCP(sport=443, dport=44444, flags="R") / Raw(b"B" * 100)
        # Serialize & re-parse so IP.len is populated exactly as on wire
        pkt1 = Ether(bytes(pkt1))
        pkt2 = Ether(bytes(pkt2))

        self.assertIsNone(self.extractor.process_packet(pkt1, arrival_time=10.0))
        flow = self.extractor.process_packet(pkt2, arrival_time=10.5)
        self.assertIsNotNone(flow)
        f = flow.to_feature_dict()
        self.assertEqual(f["pkt_len_min"], 0.0)
        self.assertEqual(f["pkt_len_max"], 100.0)
        self.assertAlmostEqual(f["pkt_len_mean"], 50.0, places=4)
        self.assertAlmostEqual(f["pkt_len_std"], 100.0 / math.sqrt(2.0), places=4)

    def test_udp_and_icmp_l4_headers_and_zero_duration_policy(self):
        # Single UDP packet (zero duration -> 0.0 rates, 8B header, 12B payload)
        udp_pkt = IP(src="192.168.1.5", dst="8.8.8.8") / UDP(sport=53000, dport=53) / Raw(b"0123456789ab")
        self.extractor.process_packet(udp_pkt, arrival_time=20.0)
        expired = self.extractor.get_expired_flows(force_all=True)
        self.assertEqual(len(expired), 1)
        uf = expired[0].to_feature_dict()
        self.assertEqual(uf["protocol"], 17)
        self.assertEqual(uf["header_len_fwd"], 8)
        self.assertEqual(uf["tot_fwd_bytes"], 12)
        self.assertEqual(uf["flow_duration"], 0.0)
        self.assertEqual(uf["flow_bytes_per_sec"], 0.0)
        self.assertEqual(uf["flow_pkts_per_sec"], 0.0)

        # Single ICMP packet (0B L4 header per CNS2022)
        icmp_pkt = IP(src="192.168.1.5", dst="8.8.8.8") / ICMP() / Raw(b"ping")
        self.extractor.process_packet(icmp_pkt, arrival_time=21.0)
        expired_icmp = self.extractor.get_expired_flows(force_all=True)
        icf = expired_icmp[0].to_feature_dict()
        self.assertEqual(icf["protocol"], 1)
        self.assertEqual(icf["header_len_fwd"], 0)
        self.assertEqual(icf["tot_fwd_bytes"], 4)


if __name__ == "__main__":
    unittest.main()
