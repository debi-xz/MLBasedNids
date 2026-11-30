import time
import math
import numpy as np
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6

class FlowRecord:
    def __init__(self, key, first_pkt_time, src_ip, dst_ip, src_port, dst_port, protocol):
        self.key = key
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol # 6=TCP, 17=UDP, 1=ICMP
        
        self.first_time = first_pkt_time
        self.last_time = first_pkt_time
        
        self.fwd_pkts = 0
        self.bwd_pkts = 0
        self.fwd_bytes = 0
        self.bwd_bytes = 0
        
        self.pkt_lengths = []
        self.fwd_pkt_lengths = []
        self.bwd_pkt_lengths = []
        self.arrival_times = [first_pkt_time]
        
        # Flags
        self.syn_count = 0
        self.fin_count = 0
        self.rst_count = 0
        self.psh_count = 0
        self.ack_count = 0
        self.urg_count = 0
        
        # Header lengths
        self.fwd_header_len = 0
        self.bwd_header_len = 0
        self.is_finished = False

    def add_packet(self, pkt, arrival_time):
        self.last_time = arrival_time
        self.arrival_times.append(arrival_time)
        
        pkt_len = len(pkt)
        self.pkt_lengths.append(pkt_len)
        
        # Determine direction
        pkt_src = None
        if pkt.haslayer(IP):
            pkt_src = pkt[IP].src
        elif pkt.haslayer(IPv6):
            pkt_src = pkt[IPv6].src
            
        is_fwd = (pkt_src == self.src_ip)
        
        # Header size calculation
        header_len = 20 # default IP header
        if pkt.haslayer(TCP):
            header_len += pkt[TCP].dataofs * 4 if pkt[TCP].dataofs else 20
        elif pkt.haslayer(UDP):
            header_len += 8
            
        if is_fwd:
            self.fwd_pkts += 1
            self.fwd_bytes += pkt_len
            self.fwd_pkt_lengths.append(pkt_len)
            self.fwd_header_len += header_len
        else:
            self.bwd_pkts += 1
            self.bwd_bytes += pkt_len
            self.bwd_pkt_lengths.append(pkt_len)
            self.bwd_header_len += header_len
            
        # TCP Flags
        if pkt.haslayer(TCP):
            flags = pkt[TCP].flags
            if 'S' in flags: self.syn_count += 1
            if 'F' in flags:
                self.fin_count += 1
                self.is_finished = True
            if 'R' in flags:
                self.rst_count += 1
                self.is_finished = True
            if 'P' in flags: self.psh_count += 1
            if 'A' in flags: self.ack_count += 1
            if 'U' in flags: self.urg_count += 1

    def to_feature_dict(self):
        duration = max(0.0001, self.last_time - self.first_time)
        tot_pkts = self.fwd_pkts + self.bwd_pkts
        tot_bytes = self.fwd_bytes + self.bwd_bytes
        
        # Length statistics
        pkt_min = min(self.pkt_lengths) if self.pkt_lengths else 0
        pkt_max = max(self.pkt_lengths) if self.pkt_lengths else 0
        pkt_mean = float(np.mean(self.pkt_lengths)) if self.pkt_lengths else 0.0
        pkt_std = float(np.std(self.pkt_lengths)) if len(self.pkt_lengths) > 1 else 0.0
        
        # Inter-arrival times (IAT)
        iats = [self.arrival_times[i] - self.arrival_times[i-1] for i in range(1, len(self.arrival_times))]
        iat_mean = float(np.mean(iats)) if iats else 0.0
        iat_std = float(np.std(iats)) if len(iats) > 1 else 0.0
        
        # Rates
        bytes_per_sec = float(tot_bytes / duration)
        pkts_per_sec = float(tot_pkts / duration)
        
        fwd_mean = float(np.mean(self.fwd_pkt_lengths)) if self.fwd_pkt_lengths else 0.0
        bwd_mean = float(np.mean(self.bwd_pkt_lengths)) if self.bwd_pkt_lengths else 0.0
        
        return {
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol_name": "TCP" if self.protocol == 6 else ("UDP" if self.protocol == 17 else "ICMP"),
            
            # ML Features aligned with FEATURE_COLUMNS
            "flow_duration": duration,
            "src_port": self.src_port,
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
            "bwd_pkt_mean": bwd_mean
        }


class FlowExtractor:
    def __init__(self, timeout_seconds=2.0, max_packets=500):
        self.timeout_seconds = timeout_seconds
        self.max_packets = max_packets
        self.active_flows = {} # canonical_key -> FlowRecord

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
            "protocol": protocol
        }
        return canon_key, meta

    def process_packet(self, pkt):
        """
        Processes a single packet. Returns a finished FlowRecord if flow completed or expired, else None.
        """
        now = time.time()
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
                protocol=meta["protocol"]
            )
            self.active_flows[canon_key] = flow
        else:
            flow = self.active_flows[canon_key]
            
        flow.add_packet(pkt, now)
        
        # Check if flow finished (e.g. TCP FIN/RST or packet threshold)
        if flow.is_finished or (flow.fwd_pkts + flow.bwd_pkts) >= self.max_packets:
            del self.active_flows[canon_key]
            return flow
            
        return None

    def get_expired_flows(self, force_all=False):
        """
        Flushes and returns flows that have exceeded timeout_seconds of inactivity.
        """
        now = time.time()
        expired = []
        keys_to_remove = []
        
        for key, flow in self.active_flows.items():
            if force_all or (now - flow.last_time >= self.timeout_seconds):
                expired.append(flow)
                keys_to_remove.append(key)
                
        for k in keys_to_remove:
            del self.active_flows[k]
            
        return expired

