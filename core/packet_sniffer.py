import threading
import time
import collections
import random
from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, conf
from config import Config
from core.flow_extractor import FlowExtractor
from core.ml_engine import MLEngine
from core.mitigation_engine import MitigationEngine

class PacketSnifferManager:
    def __init__(self):
        self.flow_extractor = FlowExtractor(
            timeout_seconds=Config.FLOW_TIMEOUT_SECONDS,
            max_packets=Config.FLOW_MAX_PACKETS
        )
        self.ml_engine = MLEngine()
        self.is_running = False
        self.sniffer_thread = None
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

    def start_sniffing(self, iface=None):
        if self.is_running:
            return {"status": "already_running", "message": "Packet sniffer is already active."}
            
        if iface:
            self.interface = iface
            
        self.is_running = True
        self.sniffer_thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self.sniffer_thread.start()
        
        self.cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        self.cleanup_thread.start()
        
        return {"status": "started", "interface": str(self.interface)}

    def stop_sniffing(self):
        if not self.is_running:
            return {"status": "not_running", "message": "Packet sniffer is not active."}
            
        self.is_running = False
        return {"status": "stopped", "message": "Packet sniffer stopped successfully."}

    def _sniff_loop(self):
        try:
            print(f"[*] Live sniffer thread launched on interface: {self.interface or 'default'}")
            while self.is_running:
                # Sniff in small windows so we can check is_running
                sniff(
                    iface=self.interface,
                    prn=self._process_packet_callback,
                    store=False,
                    timeout=1.0
                )
        except Exception as e:
            print(f"[!] Sniffer thread encountered error: {e}")
            self.is_running = False

    def _cleanup_loop(self):
        """Periodically flushes inactive flows that reached timeout."""
        while self.is_running:
            time.sleep(1.0)
            expired_flows = self.flow_extractor.get_expired_flows()
            for flow in expired_flows:
                self._handle_completed_flow(flow)
                
            # Update throughput rate
            now = time.time()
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
            self.total_packets_captured += 1
            pkt_len = len(pkt)
            self.total_bytes_captured += pkt_len
            
            src_ip = pkt[IP].src if pkt.haslayer(IP) else "unknown"
            dst_ip = pkt[IP].dst if pkt.haslayer(IP) else "unknown"
            proto = "TCP" if pkt.haslayer(TCP) else ("UDP" if pkt.haslayer(UDP) else "OTHER")
            sport = pkt[TCP].sport if pkt.haslayer(TCP) else (pkt[UDP].sport if pkt.haslayer(UDP) else 0)
            dport = pkt[TCP].dport if pkt.haslayer(TCP) else (pkt[UDP].dport if pkt.haslayer(UDP) else 0)
            
            self.recent_packets.append({
                "time": time.strftime("%H:%M:%S"),
                "src": f"{src_ip}:{sport}",
                "dst": f"{dst_ip}:{dport}",
                "proto": proto,
                "length": pkt_len
            })
            
            completed_flow = self.flow_extractor.process_packet(pkt)
            if completed_flow:
                self._handle_completed_flow(completed_flow)
        except Exception as e:
            pass

    def _handle_completed_flow(self, flow):
        self.total_flows_processed += 1
        flow_dict = flow.to_feature_dict()
        
        # 1. Real-time ML Inference
        classification = self.ml_engine.classify_flow(flow_dict)
        label = classification["predicted_label"]
        self.attack_distribution[label] = self.attack_distribution.get(label, 0) + 1
        
        # 2. Add to recent flows queue
        flow_entry = {
            "timestamp": time.strftime("%H:%M:%S"),
            "src": f"{flow.src_ip}:{flow.src_port}",
            "dst": f"{flow.dst_ip}:{flow.dst_port}",
            "protocol": flow_dict["protocol_name"],
            "duration": round(flow_dict["flow_duration"], 3),
            "packets": flow_dict["tot_fwd_pkts"] + flow_dict["tot_bwd_pkts"],
            "bytes": flow_dict["tot_fwd_bytes"] + flow_dict["tot_bwd_bytes"],
            "label": label,
            "is_malicious": classification["is_malicious"],
            "confidence": f"{classification['confidence'] * 100:.1f}%",
            "latency_ms": classification["latency_ms"],
            "severity": classification["severity"]
        }
        self.recent_flows.append(flow_entry)
        
        # 3. If malicious, log and generate actionable recommendation
        if classification["is_malicious"]:
            self.total_attacks_detected += 1
            result = MitigationEngine.log_and_recommend(flow_dict, classification)
            alert_entry = {
                "id": result["incident_id"],
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "src_ip": flow.src_ip,
                "dst_ip": flow.dst_ip,
                "src_port": flow.src_port,
                "dst_port": flow.dst_port,
                "protocol": flow_dict["protocol_name"],
                "attack_type": label,
                "severity": classification["severity"],
                "confidence": f"{classification['confidence'] * 100:.1f}%",
                "recommendation": result["recommendation"],
                "flow_summary": flow_entry
            }
            self.recent_alerts.append(alert_entry)

    def inject_simulated_traffic(self, attack_type="DoS / DDoS", count=5):
        """
        Synthesizes authentic Scapy packets matching specified attack signatures or normal traffic,
        and injects them directly through the live pipeline.
        """
        victim_ip = "192.168.1.50"
        attacker_ip = f"198.51.100.{random.randint(10, 200)}"
        
        for _ in range(count):
            if attack_type == "Normal":
                client_ip = f"192.168.1.{random.randint(100, 150)}"
                web_ip = f"93.184.216.{random.randint(20, 50)}"
                c_port = random.randint(30000, 60000)
                
                # Handshake SYN
                pkt1 = IP(src=client_ip, dst=web_ip) / TCP(sport=c_port, dport=443, flags="S", seq=100)
                # SYN-ACK
                pkt2 = IP(src=web_ip, dst=client_ip) / TCP(sport=443, dport=c_port, flags="SA", seq=200, ack=101)
                # ACK + HTTP GET
                pkt3 = IP(src=client_ip, dst=web_ip) / TCP(sport=c_port, dport=443, flags="PA", seq=101, ack=201) / Raw(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")
                # FIN
                pkt4 = IP(src=client_ip, dst=web_ip) / TCP(sport=c_port, dport=443, flags="FA", seq=150, ack=201)
                
                for p in [pkt1, pkt2, pkt3, pkt4]:
                    self._process_packet_callback(p)
                    
            elif attack_type == "DoS / DDoS":
                # Rapid SYN flood targeting port 80 (high SYN packet count on a single session)
                s_port = random.randint(1025, 65534)
                for i in range(40):
                    pkt = IP(src=attacker_ip, dst=victim_ip) / TCP(sport=s_port, dport=80, flags="S", seq=1000 + i)
                    self._process_packet_callback(pkt)
                # Flush the DoS flow
                time.sleep(0.01)
                for flow in self.flow_extractor.get_expired_flows(force_all=True):
                    self._handle_completed_flow(flow)
                    
            elif attack_type == "PortScan":
                # Sweep across multiple ports with TCP SYN probes
                target_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3389, 8080]
                s_port = random.randint(40000, 60000)
                for tport in target_ports[: random.randint(4, 8)]:
                    pkt = IP(src=attacker_ip, dst=victim_ip) / TCP(sport=s_port, dport=tport, flags="S")
                    self._process_packet_callback(pkt)
                    # RST response from closed port
                    rst = IP(src=victim_ip, dst=attacker_ip) / TCP(sport=tport, dport=s_port, flags="R")
                    self._process_packet_callback(rst)
                for flow in self.flow_extractor.get_expired_flows(force_all=True):
                    self._handle_completed_flow(flow)
                    
            elif attack_type == "Brute Force":
                # SSH brute force: repeated authentication attempts on port 22
                s_port = random.randint(30000, 50000)
                pkt_syn = IP(src=attacker_ip, dst=victim_ip) / TCP(sport=s_port, dport=22, flags="S")
                pkt_sa = IP(src=victim_ip, dst=attacker_ip) / TCP(sport=22, dport=s_port, flags="SA")
                self._process_packet_callback(pkt_syn)
                self._process_packet_callback(pkt_sa)
                
                for i in range(12):
                    auth_req = IP(src=attacker_ip, dst=victim_ip) / TCP(sport=s_port, dport=22, flags="PA") / Raw(f"SSH-AUTH-USER-root-PASS-{i}".encode() * 4)
                    auth_fail = IP(src=victim_ip, dst=attacker_ip) / TCP(sport=22, dport=s_port, flags="PA") / Raw(b"SSH-2.0-OpenSSH-Auth-Denied-Failed")
                    self._process_packet_callback(auth_req)
                    self._process_packet_callback(auth_fail)
                    
                pkt_fin = IP(src=attacker_ip, dst=victim_ip) / TCP(sport=s_port, dport=22, flags="FA")
                self._process_packet_callback(pkt_fin)
                for flow in self.flow_extractor.get_expired_flows(force_all=True):
                    self._handle_completed_flow(flow)
                    
            elif attack_type == "Web Attack":
                # Web Application Exploit (SQL Injection / Path Traversal)
                s_port = random.randint(20000, 45000)
                pkt_syn = IP(src=attacker_ip, dst=victim_ip) / TCP(sport=s_port, dport=80, flags="S")
                pkt_sa = IP(src=victim_ip, dst=attacker_ip) / TCP(sport=80, dport=s_port, flags="SA")
                self._process_packet_callback(pkt_syn)
                self._process_packet_callback(pkt_sa)
                
                for i in range(3):
                    payload = b"GET /query.php?id=1%20UNION%20SELECT%20null,password,username%20FROM%20users-- HTTP/1.1\r\nHost: target\r\n\r\n" + b"X" * 250
                    p_req = IP(src=attacker_ip, dst=victim_ip) / TCP(sport=s_port, dport=80, flags="PA") / Raw(payload)
                    resp = IP(src=victim_ip, dst=attacker_ip) / TCP(sport=80, dport=s_port, flags="PA") / Raw(b"HTTP/1.1 500 Internal Database Error (SQL syntax error)\r\n\r\n" + b"Y" * 150)
                    self._process_packet_callback(p_req)
                    self._process_packet_callback(resp)
                    
                pkt_fin = IP(src=attacker_ip, dst=victim_ip) / TCP(sport=s_port, dport=80, flags="FA")
                self._process_packet_callback(pkt_fin)
                for flow in self.flow_extractor.get_expired_flows(force_all=True):
                    self._handle_completed_flow(flow)
                    
            elif attack_type == "Botnet":
                # Botnet C2 beacon to port 6667 / 4444
                s_port = random.randint(50000, 60000)
                c2_ip = "203.0.113.88"
                beacon = b"BEACON_ID=90841&CMD=HEARTBEAT&STATUS=ACTIVE"
                pkt1 = IP(src=victim_ip, dst=c2_ip) / TCP(sport=s_port, dport=4444, flags="S")
                pkt2 = IP(src=c2_ip, dst=victim_ip) / TCP(sport=4444, dport=s_port, flags="SA")
                pkt3 = IP(src=victim_ip, dst=c2_ip) / TCP(sport=s_port, dport=4444, flags="PA") / Raw(beacon)
                pkt4 = IP(src=c2_ip, dst=victim_ip) / TCP(sport=4444, dport=s_port, flags="PA") / Raw(b"ACK_HEARTBEAT_SLEEP_60")
                for p in [pkt1, pkt2, pkt3, pkt4]:
                    self._process_packet_callback(p)
                for flow in self.flow_extractor.get_expired_flows(force_all=True):
                    self._handle_completed_flow(flow)

        return {
            "success": True,
            "injected_type": attack_type,
            "count": count,
            "total_packets": self.total_packets_captured,
            "total_attacks": self.total_attacks_detected
        }

    def get_stats(self):
        """Returns comprehensive live telemetry for client dashboard."""
        return {
            "is_running": self.is_running,
            "interface": str(self.interface) if self.interface else "Default / Active",
            "total_packets": self.total_packets_captured,
            "total_flows": self.total_flows_processed,
            "total_attacks": self.total_attacks_detected,
            "total_bytes": self.total_bytes_captured,
            "active_flows_in_buffer": len(self.flow_extractor.active_flows),
            "attack_distribution": self.attack_distribution,
            "throughput_history": list(self.throughput_history),
            "recent_packets": list(self.recent_packets)[-15:],
            "recent_flows": list(self.recent_flows)[-15:],
            "recent_alerts": list(self.recent_alerts)[-10:]
        }

# Global singleton sniffer manager
sniffer_manager = PacketSnifferManager()

