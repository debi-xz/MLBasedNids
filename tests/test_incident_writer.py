import logging
import threading
import time
import unittest
from core.incident_writer import IncidentWriteQueue
from database.models import IncidentModel


class TestIncidentWriteQueue(unittest.TestCase):
    def _sample_payload(self, idx=0):
        return {
            "src_ip": f"198.51.100.{(idx % 200) + 1}",
            "dst_ip": "192.168.1.50",
            "src_port": 40000 + idx,
            "dst_port": 80,
            "protocol": "TCP",
            "predicted_label": "DoS / DDoS",
            "is_malicious": True,
            "confidence": 0.95,
            "severity": "Critical",
            "flow_summary": {"tot_fwd_pkts": 40, "tot_bwd_pkts": 0},
        }

    def test_async_write_and_id_backfill(self):
        backfilled = {}
        writer = IncidentWriteQueue(maxsize=10)
        try:
            accepted = writer.enqueue(
                self._sample_payload(1),
                on_persisted=lambda inc_id: backfilled.__setitem__("id", inc_id),
            )
            self.assertTrue(accepted)
            self.assertTrue(writer.flush(timeout=3.0))
            self.assertIn("id", backfilled)
            self.assertIsNotNone(backfilled["id"])

            row = IncidentModel.get_by_id(backfilled["id"])
            self.assertIsNotNone(row)
            self.assertEqual(row["predicted_label"], "DoS / DDoS")

            stats = writer.get_stats()
            self.assertEqual(stats["enqueued"], 1)
            self.assertEqual(stats["written"], 1)
            self.assertEqual(stats["dropped"], 0)
            self.assertEqual(stats["errors"], 0)
            self.assertEqual(stats["overflow_policy"], "drop_newest")
        finally:
            self.assertTrue(writer.shutdown(timeout=3.0))

    def test_bounded_capacity_and_overflow_drop_newest(self):
        gate = threading.Event()
        written_ids = []

        def slow_writer(payload):
            gate.wait(timeout=2.0)
            written_ids.append(payload["src_port"])
            return len(written_ids)

        writer = IncidentWriteQueue(maxsize=3, writer_fn=slow_writer)
        try:
            # First item gets pulled immediately by worker and blocks on gate;
            # next 3 fill the bounded queue; remaining items must be dropped immediately without blocking.
            with self.assertLogs("nids.incident_writer", level=logging.WARNING) as logs:
                results = []
                # Enqueue first item and give worker a tiny moment to dequeue it onto the gate
                results.append(writer.enqueue(self._sample_payload(0)))
                time.sleep(0.05)
                for i in range(1, 8):
                    results.append(writer.enqueue(self._sample_payload(i)))

            self.assertTrue(any(not r for r in results))
            self.assertTrue(any("queue full" in msg for msg in logs.output))
            stats_mid = writer.get_stats()
            self.assertGreaterEqual(stats_mid["dropped"], 3)
            self.assertEqual(stats_mid["capacity"], 3)
        finally:
            gate.set()
            self.assertTrue(writer.shutdown(timeout=3.0))

        stats_end = writer.get_stats()
        self.assertEqual(stats_end["written"], stats_end["enqueued"])
        self.assertEqual(stats_end["pending"], 0)

    def test_error_logging_and_worker_resilience(self):
        calls = {"n": 0}

        def flaky_writer(payload):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("Simulated SQLite I/O failure")
            return 999

        writer = IncidentWriteQueue(maxsize=10, writer_fn=flaky_writer)
        try:
            with self.assertLogs("nids.incident_writer", level=logging.ERROR) as logs:
                writer.enqueue(self._sample_payload(1))
                writer.enqueue(self._sample_payload(2))
                self.assertTrue(writer.flush(timeout=3.0))

            self.assertTrue(any("Failed to persist incident" in m for m in logs.output))
            stats = writer.get_stats()
            self.assertEqual(stats["errors"], 1)
            self.assertEqual(stats["written"], 1)
            self.assertIn("Simulated SQLite I/O failure", stats["last_error"])
            self.assertTrue(stats["worker_alive"])
        finally:
            self.assertTrue(writer.shutdown(timeout=3.0))

    def test_shutdown_drains_all_queued_items(self):
        processed = []

        def tracked_writer(payload):
            time.sleep(0.01)
            processed.append(payload["src_port"])
            return len(processed)

        writer = IncidentWriteQueue(maxsize=20, writer_fn=tracked_writer)
        for i in range(10):
            self.assertTrue(writer.enqueue(self._sample_payload(i)))

        # Shutdown must flush all 10 pending items before returning
        self.assertTrue(writer.shutdown(timeout=3.0))
        self.assertEqual(len(processed), 10)
        # Subsequent enqueue after shutdown must be rejected cleanly
        self.assertFalse(writer.enqueue(self._sample_payload(99)))


if __name__ == "__main__":
    unittest.main()
