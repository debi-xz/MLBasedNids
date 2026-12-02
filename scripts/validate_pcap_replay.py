"""
PCAP Replay Validation Gate Script (Track 1B/2B Verification Gate).

Streams an authentic CICIDS2017 .pcap/.pcapng file through the production FlowExtractor
using packet capture timestamps (pkt.time) at BOTH the production 2.0s idle timeout and
a 120.0s control timeout, then evaluates the trained CNS2022 MLEngine and quantifies
flow-splitting distribution shifts (including 1-packet flow rate and predicted alerts).

Usage:
    python scripts/validate_pcap_replay.py --pcap path/to/Friday-WorkingHours.pcap --max-packets 200000
"""
import argparse
import json
import os
import sys
import time
from collections import Counter
import numpy as np
from scapy.utils import PcapReader

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from core.dataset_loader import FEATURE_COLUMNS
from core.flow_extractor import FlowExtractor
from core.ml_engine import MLEngine


def replay_pcap(pcap_path, timeout_seconds, max_packets=None):
    extractor = FlowExtractor(timeout_seconds=timeout_seconds, max_packets=500)
    engine = MLEngine()

    pkt_count = 0
    flow_dicts = []
    label_counts = Counter()
    single_pkt_flows = 0
    zero_dur_flows = 0
    last_ts = None

    t0 = time.perf_counter()
    with PcapReader(pcap_path) as reader:
        for pkt in reader:
            pkt_count += 1
            ts = float(getattr(pkt, "time", 0.0) or 0.0)
            if ts > 0.0:
                last_ts = ts

            completed = extractor.process_packet(pkt, arrival_time=ts if ts > 0.0 else None)
            if completed is not None:
                flow_dicts.append(completed.to_feature_dict())

            if last_ts is not None and pkt_count % 2000 == 0:
                for exp in extractor.get_expired_flows(force_all=False, current_time=last_ts):
                    flow_dicts.append(exp.to_feature_dict())

            if max_packets is not None and pkt_count >= max_packets:
                break

    for exp in extractor.get_expired_flows(force_all=True, current_time=last_ts):
        flow_dicts.append(exp.to_feature_dict())

    latencies = []
    for fd in flow_dicts:
        tot_pkts = fd["tot_fwd_pkts"] + fd["tot_bwd_pkts"]
        if tot_pkts == 1:
            single_pkt_flows += 1
        if fd["flow_duration"] == 0.0:
            zero_dur_flows += 1
        res = engine.classify_flow(fd)
        label_counts[res["predicted_label"]] += 1
        latencies.append(res["latency_ms"])

    elapsed = time.perf_counter() - t0
    feature_medians = {}
    if flow_dicts:
        for col in FEATURE_COLUMNS:
            vals = np.array([float(fd[col]) for fd in flow_dicts], dtype=np.float64)
            feature_medians[col] = {
                "p50": round(float(np.percentile(vals, 50)), 4),
                "p95": round(float(np.percentile(vals, 95)), 4),
                "mean": round(float(np.mean(vals)), 4),
            }

    return {
        "pcap_file": os.path.basename(pcap_path),
        "timeout_seconds": timeout_seconds,
        "packets_replayed": pkt_count,
        "flows_extracted": len(flow_dicts),
        "single_packet_flows": single_pkt_flows,
        "single_packet_pct": round(100.0 * single_pkt_flows / max(1, len(flow_dicts)), 2),
        "zero_duration_flows": zero_dur_flows,
        "predicted_label_counts": dict(label_counts),
        "inference_latency_ms": {
            "mean": round(float(np.mean(latencies)), 3) if latencies else 0.0,
            "p95": round(float(np.percentile(latencies, 95)), 3) if latencies else 0.0,
        },
        "elapsed_seconds": round(elapsed, 2),
        "feature_quantiles": feature_medians,
    }


def main():
    parser = argparse.ArgumentParser(description="PCAP Replay Validation Gate for FlowExtractor")
    parser.add_argument("--pcap", required=True, help="Path to CICIDS2017 .pcap/.pcapng file")
    parser.add_argument("--max-packets", type=int, default=200000, help="Packet cap (default 200k)")
    parser.add_argument("--out", default=os.path.join("data", "pcap_replay_report.json"), help="Output JSON")
    args = parser.parse_args()

    if not os.path.exists(args.pcap):
        raise FileNotFoundError(f"PCAP file not found: {args.pcap}")

    prod_2s = replay_pcap(args.pcap, timeout_seconds=2.0, max_packets=args.max_packets)
    ctrl_120s = replay_pcap(args.pcap, timeout_seconds=120.0, max_packets=args.max_packets)

    report = {
        "gate": "PCAP Replay Validation (2.0s Production Idle Timeout vs 120.0s Control)",
        "production_2s": prod_2s,
        "control_120s": ctrl_120s,
    }
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"[+] Saved PCAP replay report to {args.out}")
    print("2.0s flows:", prod_2s["flows_extracted"], "single-pkt%:", prod_2s["single_packet_pct"], "labels:", prod_2s["predicted_label_counts"])
    print("120s flows:", ctrl_120s["flows_extracted"], "single-pkt%:", ctrl_120s["single_packet_pct"], "labels:", ctrl_120s["predicted_label_counts"])


if __name__ == "__main__":
    main()
