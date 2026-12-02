import atexit
import collections
import json
import logging
import os
import random
import threading
import time
from scapy.all import AsyncSniffer, IP, TCP, UDP, ICMP, Raw
from scapy.error import Scapy_Exception
from config import Config
from core.flow_extractor import FlowExtractor
from core.incident_writer import IncidentWriteQueue
from core.ml_engine import MLEngine
from core.mitigation_engine import MitigationEngine

logger = logging.getLogger("nids.packet_sniffer")


class PacketSnifferManager:
    def __init__(self, db_queue_maxsize=None):
        self.flow_extractor = FlowExtractor(
            timeout_seconds=Config.FLOW_TIMEOUT_SECONDS,
            max_packets=Config.FLOW_MAX_PACKETS
        )
        self.ml_engine = MLEngine()
        self.db_writer = IncidentWriteQueue(maxsize=db_queue_maxsize)

        self._flow_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._stop_event = threading.Event()

        self.is_running = False
        self.sniffer = None
        self.cleanup_thread = None
        self.interface = Config.SNIFFER_INTERFACE

        # In-memory streaming ring buffers for real-time dashboard
        self.recent_packets = collections.deque(maxlen=100)
        self.recent_flows = collections.deque(maxlen=100)
        self.recent_alerts = collections.deque(maxlen=50)

        # Real-time metrics
        self.total_packets_captured = 0
        self.total_flows_processed = 0
        self.total_attacks_detected = 0
        self.total_bytes_captured = 0
        self.attack_distribution = {
            "Normal": 0,
            "DoS / DDoS": 0,
            "PortScan": 0,
            "Brute Force": 0,
            "Web Attack": 0,
            "Botnet": 0
        }
        self.throughput_history = collections.deque(maxlen=30) # 30 seconds throughput history
        self.last_stat_time = time.time()
        self.last_stat_packets = 0
        self.last_stat_bytes = 0
        self.last_shutdown_latency_ms = None
        self._demo_test_samples = None
        self._demo_cursor = {}

    def start_sniffing(self, iface=None, opened_socket=None):
        with self._state_lock:
            if self.is_running:
                return {"status": "already_running", "message": "Packet sniffer is already active."}

            if iface:
                self.interface = iface

            self._stop_event.clear()
            self.db_writer.start()
            started_event = threading.Event()

            sniffer_kwargs = {
                "prn": self._process_packet_callback,
                "store": False,
                "started_callback": started_event.set,
            }
            if opened_socket is not None:
                sniffer_kwargs["opened_socket"] = opened_socket
            elif self.interface:
                sniffer_kwargs["iface"] = self.interface

            try:
                sniffer = AsyncSniffer(**sniffer_kwargs)
                sniffer.start()

                # Wait briefly until capture socket is confirmed open or startup fails
                deadline = time.monotonic() + 2.0
                while not started_event.is_set() and time.monotonic() < deadline:
                    if getattr(sniffer, "exception", None) is not None:
                        break
                    if sniffer.thread is None or not sniffer.thread.is_alive():
                        break
                    time.sleep(0.01)

                startup_exc = getattr(sniffer, "exception", None)
                if startup_exc is not None:
                    raise startup_exc
                if not started_event.is_set() and (sniffer.thread is None or not sniffer.thread.is_alive()):
                    raise RuntimeError("Packet capture thread exited before opening capture socket.")
            except Exception as exc:
                logger.exception("Failed to start AsyncSniffer on interface '%s'.", self.interface)
                self.sniffer = None
                self.is_running = False
                return {
                    "status": "error",
                    "error": f"Unable to start packet capture: {exc}",
                    "interface": str(self.interface)
                }

            self.sniffer = sniffer
            self.is_running = True
            self.cleanup_thread = threading.Thread(
                target=self._cleanup_loop,
                name="FlowCleanupWorker",
                daemon=True
            )
            self.cleanup_thread.start()

            return {"status": "started", "interface": str(self.interface)}

    def stop_sniffing(self, flush_timeout=None):
        with self._state_lock:
            if not self.is_running:
                return {"status": "not_running", "message": "Packet sniffer is not active."}
            self.is_running = False
            self._stop_event.set()
            sniffer = self.sniffer
            self.sniffer = None
            cleanup_thread = self.cleanup_thread
            self.cleanup_thread = None

        t0 = time.perf_counter()

        # 1. Stop AsyncSniffer promptly (wakes event-driven socket even with 0 packets)
        if sniffer is not None:
            try:
                if getattr(sniffer, "running", False):
                    sniffer.stop(join=True)
                elif getattr(sniffer, "thread", None) is not None and sniffer.thread.is_alive():
                    sniffer.join(timeout=2.0)
            except Scapy_Exception as exc:
                logger.warning("AsyncSniffer stop notice: %s", exc)
            except Exception:
                logger.exception("Unexpected error stopping AsyncSniffer.")

        # 2. Join flow cleanup thread promptly (woken by _stop_event)
        if cleanup_thread is not None and cleanup_thread.is_alive():
            cleanup_thread.join(timeout=2.0)

        shutdown_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        self.last_shutdown_latency_ms = shutdown_ms

        # 3. Flush remaining active flows and drain queued SQLite incident writes
        with self._flow_lock:
            remaining_flows = self.flow_extractor.get_expired_flows(force_all=True)
        for flow in remaining_flows:
            self._handle_completed_flow(flow)

        flushed = self.db_writer.flush(timeout=flush_timeout)

        return {
            "status": "stopped",
            "message": "Packet sniffer stopped successfully.",
            "shutdown_latency_ms": shutdown_ms,
            "db_flushed": flushed,
        }

    def shutdown(self, timeout=None):
        """Graceful process shutdown hook: stops active capture and drains SQLite write queue."""
        if self.is_running:
            self.stop_sniffing(flush_timeout=timeout)
        return self.db_writer.shutdown(timeout=timeout)

    def _cleanup_loop(self):
        """Periodically flushes inactive flows that reached timeout; wakes immediately on stop."""
        while not self._stop_event.wait(timeout=1.0):
            with self._flow_lock:
                expired_flows = self.flow_extractor.get_expired_flows()
            for flow in expired_flows:
                self._handle_completed_flow(flow)

            # Update throughput rate
            now = time.time()
            with self._state_lock:
                dt = max(0.001, now - self.last_stat_time)
                if dt >= 1.0:
                    pkts_delta = self.total_packets_captured - self.last_stat_packets
                    bytes_delta = self.total_bytes_captured - self.last_stat_bytes
                    self.throughput_history.append({
                        "timestamp": time.strftime("%H:%M:%S"),
                        "pps": round(pkts_delta / dt, 1),
                        "kbps": round((bytes_delta * 8) / (dt * 1000), 2)
                    })
                    self.last_stat_time = now
                    self.last_stat_packets = self.total_packets_captured
                    self.last_stat_bytes = self.total_bytes_captured

    def _process_packet_callback(self, pkt):
        try:
            pkt_len = len(pkt)
            src_ip = pkt[IP].src if pkt.haslayer(IP) else "unknown"
            dst_ip = pkt[IP].dst if pkt.haslayer(IP) else "unknown"
            proto = "TCP" if pkt.haslayer(TCP) else ("UDP" if pkt.haslayer(UDP) else "OTHER")
            sport = pkt[TCP].sport if pkt.haslayer(TCP) else (pkt[UDP].sport if pkt.haslayer(UDP) else 0)
            dport = pkt[TCP].dport if pkt.haslayer(TCP) else (pkt[UDP].dport if pkt.haslayer(UDP) else 0)

            with self._state_lock:
                self.total_packets_captured += 1
                self.total_bytes_captured += pkt_len
                self.recent_packets.append({
                    "time": time.strftime("%H:%M:%S"),
                    "src": f"{src_ip}:{sport}",
                    "dst": f"{dst_ip}:{dport}",
                    "proto": proto,
                    "length": pkt_len
                })

            with self._flow_lock:
                completed_flow = self.flow_extractor.process_packet(pkt)

            if completed_flow:
                self._handle_completed_flow(completed_flow)
        except Exception:
            logger.exception("Error processing captured packet in callback.")

    def _handle_completed_flow(self, flow):
        flow_dict = flow.to_feature_dict()
        return self._handle_flow_dict(flow_dict, source="live")

    def _handle_flow_dict(self, flow_dict, source="live"):
        # 1. Real-time ML Inference (identical pipeline for live capture and held-out test replay)
        classification = self.ml_engine.classify_flow(flow_dict)
        label = classification["predicted_label"]

        src_ip = flow_dict.get("src_ip", "0.0.0.0")
        dst_ip = flow_dict.get("dst_ip", "0.0.0.0")
        src_port = int(flow_dict.get("src_port", 0) or 0)
        dst_port = int(flow_dict.get("dst_port", 0) or 0)
        proto_name = flow_dict.get("protocol_name", "TCP")

        # 2. Build recent flow entry (flow_duration is in microseconds; display in seconds)
        flow_entry = {
            "timestamp": time.strftime("%H:%M:%S"),
            "src": f"{src_ip}:{src_port}",
            "dst": f"{dst_ip}:{dst_port}",
            "protocol": proto_name,
            "duration": round(float(flow_dict.get("flow_duration", 0.0)) / 1e6, 3),
            "packets": int(flow_dict.get("tot_fwd_pkts", 0)) + int(flow_dict.get("tot_bwd_pkts", 0)),
            "bytes": int(flow_dict.get("tot_fwd_bytes", 0)) + int(flow_dict.get("tot_bwd_bytes", 0)),
            "label": label,
            "is_malicious": classification["is_malicious"],
            "confidence": f"{classification['confidence'] * 100:.1f}%",
            "latency_ms": classification["latency_ms"],
            "severity": classification["severity"],
            "source": source,
        }

        with self._state_lock:
            self.total_flows_processed += 1
            self.attack_distribution[label] = self.attack_distribution.get(label, 0) + 1
            self.recent_flows.append(flow_entry)

        # 3. If malicious, build in-memory recommendation and enqueue non-blocking SQLite write
        if classification["is_malicious"]:
            recommendation = MitigationEngine.get_recommendation(
                label, src_ip, dst_ip, src_port, dst_port
            )
            alert_entry = {
                "id": None,
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": proto_name,
                "attack_type": label,
                "severity": classification["severity"],
                "confidence": f"{classification['confidence'] * 100:.1f}%",
                "recommendation": recommendation,
                "flow_summary": flow_entry,
                "source": source,
            }

            with self._state_lock:
                self.total_attacks_detected += 1
                self.recent_alerts.append(alert_entry)

            db_payload = {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": proto_name,
                "predicted_label": label,
                "is_malicious": True,
                "confidence": classification["confidence"],
                "severity": classification["severity"],
                "flow_summary": flow_dict,
            }

            def _backfill_incident_id(incident_id, entry=alert_entry):
                with self._state_lock:
                    entry["id"] = incident_id

            self.db_writer.enqueue(db_payload, on_persisted=_backfill_incident_id)

        return classification

    def _load_demo_test_samples(self):
        if self._demo_test_samples is not None:
            return self._demo_test_samples
        sample_path = os.path.join(Config.DATA_DIR, "demo_test_samples.json")
        if not os.path.exists(sample_path):
            raise FileNotFoundError(
                f"Held-out CNS2022 demo test samples not found at {sample_path}. "
                "Run scripts/export_demo_test_samples.py to generate them."
            )
        with open(sample_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        self._demo_test_samples = data.get("samples", {})
        return self._demo_test_samples

    def _flush_all_active_flows(self):
        with self._flow_lock:
            flows = self.flow_extractor.get_expired_flows(force_all=True)
        for flow in flows:
            self._handle_completed_flow(flow)

    def inject_simulated_traffic(self, attack_type="DoS / DDoS", count=5):
        """
        Replays authentic unseen held-out test flows from the 20% CNS2022 CICIDS2017 test
        partition through the production FeatureTransformer -> MLEngine -> MitigationEngine ->
        IncidentWriteQueue pipeline (no training rows, no synthetic toy packet overrides).
        """
        samples_by_cat = self._load_demo_test_samples()
        cat_pool = samples_by_cat.get(attack_type)
        if not cat_pool:
            return {
                "success": False,
                "error": f"No held-out CNS2022 test samples available for category '{attack_type}'.",
            }

        replayed_results = []
        for _ in range(count):
            with self._state_lock:
                idx = self._demo_cursor.get(attack_type, 0) % len(cat_pool)
                self._demo_cursor[attack_type] = idx + 1
            sample = dict(cat_pool[idx])

            tot_pkts = int(sample.get("tot_fwd_pkts", 0)) + int(sample.get("tot_bwd_pkts", 0))
            tot_bytes = int(sample.get("tot_fwd_bytes", 0)) + int(sample.get("tot_bwd_bytes", 0))
            proto_name = sample.get("protocol_name", "TCP")
            src_ip = sample.get("src_ip", "0.0.0.0")
            dst_ip = sample.get("dst_ip", "0.0.0.0")
            src_port = int(sample.get("src_port", 0) or 0)
            dst_port = int(sample.get("dst_port", 0) or 0)

            with self._state_lock:
                self.total_packets_captured += max(1, tot_pkts)
                self.total_bytes_captured += max(0, tot_bytes)
                self.recent_packets.append({
                    "time": time.strftime("%H:%M:%S"),
                    "src": f"{src_ip}:{src_port}",
                    "dst": f"{dst_ip}:{dst_port}",
                    "proto": proto_name,
                    "length": max(0, tot_bytes),
                })

            cls_res = self._handle_flow_dict(sample, source="cns2022_test_replay")
            replayed_results.append(cls_res["predicted_label"])

        # Drain queued writes so immediate UI/API queries see persisted DB incident IDs
        self.db_writer.flush(timeout=2.0)

        with self._state_lock:
            return {
                "success": True,
                "mode": "cns2022_heldout_test_replay",
                "injected_type": attack_type,
                "count": count,
                "predicted_labels": replayed_results,
                "total_packets": self.total_packets_captured,
                "total_attacks": self.total_attacks_detected,
            }

    def get_stats(self):
        """Returns comprehensive live telemetry for client dashboard."""
        with self._flow_lock:
            active_flows_count = len(self.flow_extractor.active_flows)

        with self._state_lock:
            return {
                "is_running": self.is_running,
                "interface": str(self.interface) if self.interface else "Default / Active",
                "total_packets": self.total_packets_captured,
                "total_flows": self.total_flows_processed,
                "total_attacks": self.total_attacks_detected,
                "total_bytes": self.total_bytes_captured,
                "active_flows_in_buffer": active_flows_count,
                "attack_distribution": dict(self.attack_distribution),
                "throughput_history": list(self.throughput_history),
                "recent_packets": list(self.recent_packets)[-15:],
                "recent_flows": list(self.recent_flows)[-15:],
                "recent_alerts": [dict(a) for a in list(self.recent_alerts)[-10:]],
                "db_write_queue": self.db_writer.get_stats(),
                "last_shutdown_latency_ms": self.last_shutdown_latency_ms,
            }


# Global singleton sniffer manager
sniffer_manager = PacketSnifferManager()
atexit.register(sniffer_manager.shutdown)
