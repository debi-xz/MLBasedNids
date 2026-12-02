import time
import numpy as np
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.packet import Padding


def _extract_l4_lengths(pkt):
    """
    Extracts exact L4 transport header length and L4 transport payload length (in bytes),
    matching empirically verified CNS2022 (GintsEngelen/CICFlowMeter) definitions:
      - TCP: header = tcp.dataofs * 4 (default 20), payload = L4 TCP payload bytes only
      - UDP: header = 8, payload = L4 UDP payload bytes only
      - ICMP: header = 0, payload = L4 ICMP payload bytes only
    Strips Ethernet trailer padding when computing payload bytes from IP total length.
    """
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        hdr_len = int(tcp.dataofs) * 4 if getattr(tcp, "dataofs", None) else 20
        if pkt.haslayer(IP) and getattr(pkt[IP], "len", None) is not None:
            ip_hdr = int(pkt[IP].ihl) * 4 if getattr(pkt[IP], "ihl", None) else 20
            payload_len = max(0, int(pkt[IP].len) - ip_hdr - hdr_len)
        elif pkt.haslayer(IPv6) and getattr(pkt[IPv6], "plen", None) is not None:
            payload_len = max(0, int(pkt[IPv6].plen) - hdr_len)
        else:
            raw_payload = tcp.payload
            if raw_payload and isinstance(raw_payload, Padding):
                payload_len = 0
            else:
                payload_len = len(bytes(raw_payload)) if raw_payload else 0
                if raw_payload and raw_payload.haslayer(Padding):
                    payload_len = max(0, payload_len - len(bytes(raw_payload[Padding])))
        return hdr_len, payload_len

    if pkt.haslayer(UDP):
        udp = pkt[UDP]
        hdr_len = 8
        if getattr(udp, "len", None) is not None:
            payload_len = max(0, int(udp.len) - hdr_len)
        else:
            raw_payload = udp.payload
            if raw_payload and isinstance(raw_payload, Padding):
                payload_len = 0
            else:
                payload_len = len(bytes(raw_payload)) if raw_payload else 0
                if raw_payload and raw_payload.haslayer(Padding):
                    payload_len = max(0, payload_len - len(bytes(raw_payload[Padding])))
        return hdr_len, payload_len

    if pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        hdr_len = 0
        raw_payload = icmp.payload
        payload_len = len(bytes(raw_payload)) if (raw_payload and not isinstance(raw_payload, Padding)) else 0
        return hdr_len, payload_len

    return 0, 0


def _get_packet_time(pkt):
    """Returns packet capture timestamp (float seconds) when available, else wall-clock time."""
    pkt_t = getattr(pkt, "time", None)
    if pkt_t is not None:
        try:
            val = float(pkt_t)
            if val > 0.0:
                return val
        except (TypeError, ValueError):
            pass
    return time.time()


class FlowRecord:
    def __init__(self, key, first_pkt_time, src_ip, dst_ip, src_port, dst_port, protocol):
        self.key = key
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol  # 6=TCP, 17=UDP, 1=ICMP

        self.first_time = first_pkt_time
        self.last_time = first_pkt_time

        self.fwd_pkts = 0
        self.bwd_pkts = 0
        self.fwd_bytes = 0
        self.bwd_bytes = 0

        self.pkt_lengths = []
        self.fwd_pkt_lengths = []
        self.bwd_pkt_lengths = []
        self.arrival_times = []

        # TCP Flags (true multi-packet counts, matching CNS2022)
        self.syn_count = 0
        self.fin_count = 0
        self.rst_count = 0
        self.psh_count = 0
        self.ack_count = 0
        self.urg_count = 0

        # L4-only header lengths
        self.fwd_header_len = 0
        self.bwd_header_len = 0

        # Mutual-FIN + RST termination state (aligned with GintsEngelen/CICFlowMeter)
        self.fwd_fin_seen = False
        self.bwd_fin_seen = False
        self.is_finished = False

    def add_packet(self, pkt, arrival_time):
        if not self.arrival_times:
            self.first_time = arrival_time
        self.last_time = max(self.last_time, arrival_time)
        self.arrival_times.append(arrival_time)

        # Determine direction relative to initiating packet (src_ip, src_port)
        pkt_src = None
        if pkt.haslayer(IP):
            pkt_src = pkt[IP].src
        elif pkt.haslayer(IPv6):
            pkt_src = pkt[IPv6].src

        pkt_sport = 0
        if pkt.haslayer(TCP):
            pkt_sport = pkt[TCP].sport
        elif pkt.haslayer(UDP):
            pkt_sport = pkt[UDP].sport

        is_fwd = (pkt_src == self.src_ip) and (pkt_sport == self.src_port)

        # L4-only header length and L4 transport payload bytes
        header_len, payload_len = _extract_l4_lengths(pkt)
        self.pkt_lengths.append(payload_len)

        if is_fwd:
            self.fwd_pkts += 1
            self.fwd_bytes += payload_len
            self.fwd_pkt_lengths.append(payload_len)
            self.fwd_header_len += header_len
        else:
            self.bwd_pkts += 1
            self.bwd_bytes += payload_len
            self.bwd_pkt_lengths.append(payload_len)
            self.bwd_header_len += header_len

        # TCP Flags & mutual-FIN / RST teardown
        if pkt.haslayer(TCP):
            flags = pkt[TCP].flags
            if "S" in flags:
                self.syn_count += 1
            if "F" in flags:
                self.fin_count += 1
                if is_fwd:
                    self.fwd_fin_seen = True
                else:
                    self.bwd_fin_seen = True
                if self.fwd_fin_seen and self.bwd_fin_seen:
                    self.is_finished = True
            if "R" in flags:
                self.rst_count += 1
                self.is_finished = True
            if "P" in flags:
                self.psh_count += 1
            if "A" in flags:
                self.ack_count += 1
            if "U" in flags:
                self.urg_count += 1

    def to_feature_dict(self):
        # Flow duration in microseconds (matching CNS2022 Flow Duration unit)
        duration_us = max(0.0, (self.last_time - self.first_time) * 1e6)
        tot_pkts = self.fwd_pkts + self.bwd_pkts
        tot_bytes = self.fwd_bytes + self.bwd_bytes

        # L4 payload length statistics (sample std ddof=1, matching Apache Commons SummaryStatistics)
        pkt_min = float(min(self.pkt_lengths)) if self.pkt_lengths else 0.0
        pkt_max = float(max(self.pkt_lengths)) if self.pkt_lengths else 0.0
        pkt_mean = float(np.mean(self.pkt_lengths)) if self.pkt_lengths else 0.0
        pkt_std = float(np.std(self.pkt_lengths, ddof=1)) if len(self.pkt_lengths) > 1 else 0.0

        # Inter-arrival times (IAT) in microseconds (sample std ddof=1)
        iats_us = [
            max(0.0, (self.arrival_times[i] - self.arrival_times[i - 1]) * 1e6)
            for i in range(1, len(self.arrival_times))
        ]
        iat_mean = float(np.mean(iats_us)) if iats_us else 0.0
        iat_std = float(np.std(iats_us, ddof=1)) if len(iats_us) > 1 else 0.0

        # Unified zero-duration policy: return 0.0 rates instead of clamping to artificial 0.0001s
        if duration_us > 0.0:
            duration_sec = duration_us / 1e6
            bytes_per_sec = float(tot_bytes / duration_sec)
            pkts_per_sec = float(tot_pkts / duration_sec)
        else:
            bytes_per_sec = 0.0
            pkts_per_sec = 0.0

        fwd_mean = float(np.mean(self.fwd_pkt_lengths)) if self.fwd_pkt_lengths else 0.0
        bwd_mean = float(np.mean(self.bwd_pkt_lengths)) if self.bwd_pkt_lengths else 0.0

        return {
            # Metadata for logging/UI (src_port is excluded from the 25-feature ML schema)
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "protocol_name": "TCP" if self.protocol == 6 else ("UDP" if self.protocol == 17 else "ICMP"),

            # Locked 25 ML Features aligned with CNS2022 FEATURE_COLUMNS
            "flow_duration": duration_us,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "tot_fwd_pkts": self.fwd_pkts,
            "tot_bwd_pkts": self.bwd_pkts,
            "tot_fwd_bytes": self.fwd_bytes,
            "tot_bwd_bytes": self.bwd_bytes,
            "pkt_len_min": pkt_min,
            "pkt_len_max": pkt_max,
            "pkt_len_mean": pkt_mean,
            "pkt_len_std": pkt_std,
            "flow_bytes_per_sec": bytes_per_sec,
            "flow_pkts_per_sec": pkts_per_sec,
            "flow_iat_mean": iat_mean,
            "flow_iat_std": iat_std,
            "syn_flag_cnt": self.syn_count,
            "fin_flag_cnt": self.fin_count,
            "rst_flag_cnt": self.rst_count,
            "psh_flag_cnt": self.psh_count,
            "ack_flag_cnt": self.ack_count,
            "urg_flag_cnt": self.urg_count,
            "header_len_fwd": self.fwd_header_len,
            "header_len_bwd": self.bwd_header_len,
            "fwd_pkt_mean": fwd_mean,
            "bwd_pkt_mean": bwd_mean,
        }


class FlowExtractor:
    def __init__(self, timeout_seconds=2.0, max_packets=500):
        self.timeout_seconds = timeout_seconds
        self.max_packets = max_packets
        self.active_flows = {}  # canonical_key -> FlowRecord

    def _get_flow_key(self, pkt):
        src_ip = None
        dst_ip = None
        if pkt.haslayer(IP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
        elif pkt.haslayer(IPv6):
            src_ip = pkt[IPv6].src
            dst_ip = pkt[IPv6].dst
        else:
            return None, None

        src_port = 0
        dst_port = 0
        protocol = 0

        if pkt.haslayer(TCP):
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
            protocol = 6
        elif pkt.haslayer(UDP):
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport
            protocol = 17
        elif pkt.haslayer(ICMP):
            protocol = 1
            src_port = 0
            dst_port = 0
        else:
            return None, None

        # Canonical key ensures bidirectional grouping
        if (src_ip, src_port) <= (dst_ip, dst_port):
            canon_key = (src_ip, dst_ip, src_port, dst_port, protocol)
        else:
            canon_key = (dst_ip, src_ip, dst_port, src_port, protocol)

        meta = {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
        }
        return canon_key, meta

    def process_packet(self, pkt, arrival_time=None):
        """
        Processes a single packet. Returns a finished FlowRecord if flow completed
        (mutual TCP FIN, TCP RST, or max_packets threshold), else None.
        """
        now = float(arrival_time) if arrival_time is not None else _get_packet_time(pkt)
        canon_key, meta = self._get_flow_key(pkt)
        if not canon_key:
            return None

        if canon_key not in self.active_flows:
            flow = FlowRecord(
                key=canon_key,
                first_pkt_time=now,
                src_ip=meta["src_ip"],
                dst_ip=meta["dst_ip"],
                src_port=meta["src_port"],
                dst_port=meta["dst_port"],
                protocol=meta["protocol"],
            )
            self.active_flows[canon_key] = flow
        else:
            flow = self.active_flows[canon_key]

        flow.add_packet(pkt, now)

        # Check if flow finished (mutual TCP FIN, TCP RST, or packet threshold)
        if flow.is_finished or (flow.fwd_pkts + flow.bwd_pkts) >= self.max_packets:
            del self.active_flows[canon_key]
            return flow

        return None

    def get_expired_flows(self, force_all=False, current_time=None):
        """
        Flushes and returns flows that have exceeded timeout_seconds of inactivity.
        Accepts optional `current_time` for deterministic PCAP replay expiration.
        """
        now = float(current_time) if current_time is not None else time.time()
        expired = []
        keys_to_remove = []

        for key, flow in self.active_flows.items():
            if force_all or (now - flow.last_time >= self.timeout_seconds):
                expired.append(flow)
                keys_to_remove.append(key)

        for k in keys_to_remove:
            del self.active_flows[k]

        return expired
