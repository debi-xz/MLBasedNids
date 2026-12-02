import threading
import time
import unittest
from scapy.automaton import ObjectPipe
from scapy.layers.inet import IP, TCP
from core.packet_sniffer import PacketSnifferManager


class TestPacketSnifferManager(unittest.TestCase):
    def setUp(self):
        self.manager = PacketSnifferManager(db_queue_maxsize=50)

    def tearDown(self):
        self.manager.shutdown(timeout=3.0)

    def test_async_sniffer_stops_promptly_on_zero_packets(self):
        pipe = ObjectPipe("silent_iface")
        try:
            start_res = self.manager.start_sniffing(opened_socket=pipe)
            self.assertEqual(start_res["status"], "started")
            self.assertTrue(self.manager.is_running)

            # Receive ZERO packets for 0.3s, then stop and measure wall-clock shutdown
            time.sleep(0.3)
            t0 = time.perf_counter()
            stop_res = self.manager.stop_sniffing()
            elapsed_ms = (time.perf_counter() - t0) * 1000.0

            self.assertEqual(stop_res["status"], "stopped")
            self.assertFalse(self.manager.is_running)
            self.assertTrue(stop_res["db_flushed"])
            self.assertLess(elapsed_ms, 250.0)
        finally:
            pipe.close()

    def test_thread_safe_concurrent_flow_access(self):
        errors = []

        def producer(worker_id):
            try:
                for i in range(60):
                    pkt = IP(src=f"10.0.{worker_id}.{i % 250}", dst="192.168.1.50") / TCP(
                        sport=30000 + i, dport=80, flags="S"
                    )
                    self.manager._process_packet_callback(pkt)
            except Exception as exc:
                errors.append(exc)

        def flusher():
            try:
                for _ in range(30):
                    with self.manager._flow_lock:
                        self.manager.flow_extractor.get_expired_flows(force_all=False)
                    self.manager.get_stats()
                    time.sleep(0.002)
            except Exception as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=producer, args=(1,)),
            threading.Thread(target=producer, args=(2,)),
            threading.Thread(target=flusher),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        self.assertEqual(errors, [])
        self.assertEqual(self.manager.total_packets_captured, 120)

    def test_simulated_attack_persists_via_background_queue_and_backfills_id(self):
        res = self.manager.inject_simulated_traffic("DoS / DDoS", count=1)
        self.assertTrue(res["success"])
        self.assertEqual(res["mode"], "cns2022_heldout_test_replay")
        self.assertEqual(res["predicted_labels"], ["DoS / DDoS"])
        self.assertGreaterEqual(res["total_attacks"], 1)

        stats = self.manager.get_stats()
        self.assertIn("db_write_queue", stats)
        self.assertGreaterEqual(stats["db_write_queue"]["written"], 1)
        self.assertEqual(stats["db_write_queue"]["errors"], 0)
        self.assertGreaterEqual(len(stats["recent_alerts"]), 1)
        self.assertIsNotNone(stats["recent_alerts"][-1]["id"])
        self.assertEqual(stats["recent_alerts"][-1]["attack_type"], "DoS / DDoS")

    def test_all_six_cns2022_heldout_replay_categories_classify_accurately(self):
        for cat in ["Normal", "DoS / DDoS", "PortScan", "Brute Force", "Web Attack", "Botnet"]:
            res = self.manager.inject_simulated_traffic(cat, count=1)
            self.assertTrue(res["success"])
            self.assertEqual(res["predicted_labels"], [cat], f"Mismatch for {cat}: {res}")

    def test_startup_failure_reports_error_cleanly(self):
        # Invalid interface name must fail fast at start_sniffing() instead of claiming 'started'
        res = self.manager.start_sniffing(iface="NON_EXISTENT_IFACE_XYZ_999")
        self.assertEqual(res["status"], "error")
        self.assertIn("error", res)
        self.assertFalse(self.manager.is_running)


if __name__ == "__main__":
    unittest.main()
