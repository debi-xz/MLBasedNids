import os
import json
import numpy as np
import pandas as pd
from config import Config

# Standard normalized feature columns across UNSW-NB15 and CICIDS2017
FEATURE_COLUMNS = [
    "flow_duration",
    "src_port",
    "dst_port",
    "protocol",
    "tot_fwd_pkts",
    "tot_bwd_pkts",
    "tot_fwd_bytes",
    "tot_bwd_bytes",
    "pkt_len_min",
    "pkt_len_max",
    "pkt_len_mean",
    "pkt_len_std",
    "flow_bytes_per_sec",
    "flow_pkts_per_sec",
    "flow_iat_mean",
    "flow_iat_std",
    "syn_flag_cnt",
    "fin_flag_cnt",
    "rst_flag_cnt",
    "psh_flag_cnt",
    "ack_flag_cnt",
    "urg_flag_cnt",
    "header_len_fwd",
    "header_len_bwd",
    "fwd_pkt_mean",
    "bwd_pkt_mean"
]

ATTACK_CATEGORIES = [
    "Normal",
    "DoS / DDoS",
    "PortScan",
    "Brute Force",
    "Web Attack",
    "Botnet"
]

def generate_synthetic_benchmark_dataset(dataset_name="UNSW-NB15", n_samples=3000, random_state=42):
    """
    Generates realistic, statistically grounded network flow benchmark datasets
    mimicking UNSW-NB15 and CICIDS2017 distributions for lightweight ML training.
    """
    np.random.seed(random_state)
    
    # Class proportions: ~55% Normal, ~15% DoS, ~12% PortScan, ~8% BruteForce, ~6% WebAttack, ~4% Botnet
    classes = [
        ("Normal", int(n_samples * 0.55)),
        ("DoS / DDoS", int(n_samples * 0.15)),
        ("PortScan", int(n_samples * 0.12)),
        ("Brute Force", int(n_samples * 0.08)),
        ("Web Attack", int(n_samples * 0.06)),
        ("Botnet", int(n_samples * 0.04))
    ]
    
    records = []
    
    for cat_name, count in classes:
        for _ in range(count):
            if cat_name == "Normal":
                normal_flavor = np.random.choice(["interactive", "keepalive", "dns_udp"], p=[0.50, 0.35, 0.15])
                
                if normal_flavor == "interactive":
                    # Interactive web browsing, file downloads, streaming, SSH
                    duration = np.random.exponential(scale=1.5) + 0.1
                    proto = np.random.choice([6, 17], p=[0.8, 0.2]) # TCP 80%, UDP 20%
                    src_port = int(np.random.randint(1024, 65535))
                    dst_port = int(np.random.choice([80, 443, 53, 22, 8080], p=[0.35, 0.45, 0.12, 0.03, 0.05]))
                    fwd_pkts = int(np.random.negative_binomial(5, 0.3) + 4)
                    bwd_pkts = int(np.random.negative_binomial(6, 0.25) + 4)
                    fwd_bytes = int(fwd_pkts * np.random.uniform(60, 250))
                    bwd_bytes = int(bwd_pkts * np.random.uniform(200, 1400))
                    pkt_min = int(np.random.uniform(40, 60))
                    pkt_max = int(np.random.uniform(500, 1500))
                    pkt_mean = float((fwd_bytes + bwd_bytes) / max(1, fwd_pkts + bwd_pkts))
                    pkt_std = float(np.random.uniform(50, 400))
                    b_per_s = float((fwd_bytes + bwd_bytes) / max(0.001, duration))
                    p_per_s = float((fwd_pkts + bwd_pkts) / max(0.001, duration))
                    iat_mean = float(duration / max(1, fwd_pkts + bwd_pkts))
                    iat_std = float(iat_mean * np.random.uniform(0.2, 0.8))
                    syn = 1 if proto == 6 else 0
                    fin = int(np.random.choice([0, 1], p=[0.4, 0.6])) if proto == 6 else 0
                    rst = 0
                    psh = int(np.random.randint(1, 5)) if proto == 6 else 0
                    ack = int(fwd_pkts + bwd_pkts - 1) if proto == 6 else 0
                    urg = 0
                    h_fwd = int(fwd_pkts * (20 if proto == 6 else 8))
                    h_bwd = int(bwd_pkts * (20 if proto == 6 else 8))
                    fwd_m = float(fwd_bytes / max(1, fwd_pkts))
                    bwd_m = float(bwd_bytes / max(1, bwd_pkts))
                    
                elif normal_flavor == "keepalive":
                    # Benign short TLS/HTTPS keep-alive pings, WebSocket pings, QUIC heartbeats (e.g. Telegram, Google, Windows Update)
                    duration = float(np.random.uniform(0.02, 0.45))
                    proto = int(np.random.choice([6, 17], p=[0.75, 0.25])) # TCP 75%, UDP/QUIC 25%
                    src_port = int(np.random.randint(1024, 65535))
                    dst_port = int(np.random.choice([443, 80, 8080], p=[0.85, 0.10, 0.05])) # Mostly HTTPS
                    fwd_pkts = int(np.random.randint(1, 4))
                    bwd_pkts = int(np.random.randint(1, 4))
                    fwd_bytes = int(fwd_pkts * np.random.uniform(54, 220))
                    bwd_bytes = int(bwd_pkts * np.random.uniform(54, 250))
                    pkt_min = int(np.random.uniform(50, 70))
                    pkt_max = int(np.random.uniform(70, 250))
                    pkt_mean = float((fwd_bytes + bwd_bytes) / max(1, fwd_pkts + bwd_pkts))
                    pkt_std = float(np.random.uniform(10, 60))
                    b_per_s = float((fwd_bytes + bwd_bytes) / max(0.001, duration))
                    p_per_s = float((fwd_pkts + bwd_pkts) / max(0.001, duration))
                    iat_mean = float(duration / max(1, fwd_pkts + bwd_pkts))
                    iat_std = float(iat_mean * np.random.uniform(0.1, 0.6))
                    syn = 0 # Handshake already established in persistent connection
                    fin = 0
                    rst = 0
                    psh = int(np.random.randint(1, 3)) if proto == 6 else 0
                    ack = int(fwd_pkts + bwd_pkts) if proto == 6 else 0
                    urg = 0
                    h_fwd = int(fwd_pkts * (20 if proto == 6 else 8))
                    h_bwd = int(bwd_pkts * (20 if proto == 6 else 8))
                    fwd_m = float(fwd_bytes / max(1, fwd_pkts))
                    bwd_m = float(bwd_bytes / max(1, bwd_pkts))
                    
                else: # dns_udp
                    # Standard DNS lookups & local NTP
                    duration = float(np.random.uniform(0.005, 0.08))
                    proto = 17 # UDP
                    src_port = int(np.random.randint(1024, 65535))
                    dst_port = int(np.random.choice([53, 123, 1900, 5353], p=[0.60, 0.20, 0.10, 0.10]))
                    fwd_pkts = int(np.random.choice([1, 2], p=[0.8, 0.2]))
                    bwd_pkts = int(np.random.choice([1, 2], p=[0.8, 0.2]))
                    fwd_bytes = int(fwd_pkts * np.random.uniform(40, 90))
                    bwd_bytes = int(bwd_pkts * np.random.uniform(80, 200))
                    pkt_min = int(np.random.uniform(40, 60))
                    pkt_max = int(np.random.uniform(80, 200))
                    pkt_mean = float((fwd_bytes + bwd_bytes) / max(1, fwd_pkts + bwd_pkts))
                    pkt_std = float(np.random.uniform(5, 40))
                    b_per_s = float((fwd_bytes + bwd_bytes) / max(0.001, duration))
                    p_per_s = float((fwd_pkts + bwd_pkts) / max(0.001, duration))
                    iat_mean = float(duration / max(1, fwd_pkts + bwd_pkts))
                    iat_std = 0.0
                    syn = 0
                    fin = 0
                    rst = 0
                    psh = 0
                    ack = 0
                    urg = 0
                    h_fwd = int(fwd_pkts * 8)
                    h_bwd = int(bwd_pkts * 8)
                    fwd_m = float(fwd_bytes / max(1, fwd_pkts))
                    bwd_m = float(bwd_bytes / max(1, bwd_pkts))
                    
                label = 0
                
            elif cat_name == "DoS / DDoS":
                # High packet rate, very short duration, high SYN count or identical packet lengths, high packets/sec
                duration = np.random.exponential(scale=0.3) + 0.01
                proto = int(np.random.choice([6, 17], p=[0.85, 0.15]))
                src_port = int(np.random.randint(1024, 65535))
                dst_port = int(np.random.choice([80, 443, 8080], p=[0.5, 0.3, 0.2]))
                fwd_pkts = int(np.random.randint(50, 500))
                bwd_pkts = int(np.random.choice([0, 1, 2], p=[0.85, 0.1, 0.05])) # Target fails or cannot respond
                fwd_bytes = int(fwd_pkts * np.random.uniform(40, 80)) # Small empty payloads (SYN flood)
                bwd_bytes = int(bwd_pkts * 40)
                pkt_min = 40
                pkt_max = 64
                pkt_mean = 52.0
                pkt_std = float(np.random.uniform(1.0, 5.0))
                b_per_s = float((fwd_bytes + bwd_bytes) / max(0.001, duration))
                p_per_s = float((fwd_pkts + bwd_pkts) / max(0.001, duration))
                iat_mean = float(duration / max(1, fwd_pkts))
                iat_std = float(iat_mean * 0.1)
                syn = int(fwd_pkts) if proto == 6 else 0
                fin = 0
                rst = int(np.random.choice([0, 1], p=[0.9, 0.1]))
                psh = 0
                ack = 0
                urg = 0
                h_fwd = int(fwd_pkts * 20)
                h_bwd = int(bwd_pkts * 20)
                fwd_m = float(fwd_bytes / max(1, fwd_pkts))
                bwd_m = float(bwd_bytes / max(1, bwd_pkts)) if bwd_pkts > 0 else 0.0
                label = 1
                
            elif cat_name == "PortScan":
                # Very fast single or few SYN probes to many ports, small byte size, no backward reply or RST received
                duration = np.random.uniform(0.001, 0.05)
                proto = 6 # TCP SYN scan
                src_port = int(np.random.randint(40000, 65000))
                dst_port = int(np.random.randint(1, 65535))
                fwd_pkts = int(np.random.choice([1, 2], p=[0.8, 0.2]))
                bwd_pkts = int(np.random.choice([0, 1], p=[0.7, 0.3])) # 0 or RST reply
                fwd_bytes = int(fwd_pkts * 44)
                bwd_bytes = int(bwd_pkts * 40)
                pkt_min = 40
                pkt_max = 44
                pkt_mean = 44.0
                pkt_std = 0.0
                b_per_s = float((fwd_bytes + bwd_bytes) / max(0.001, duration))
                p_per_s = float((fwd_pkts + bwd_pkts) / max(0.001, duration))
                iat_mean = float(duration / max(1, fwd_pkts))
                iat_std = 0.0
                syn = fwd_pkts
                fin = 0
                rst = bwd_pkts
                psh = 0
                ack = 0
                urg = 0
                h_fwd = int(fwd_pkts * 20)
                h_bwd = int(bwd_pkts * 20)
                fwd_m = 44.0
                bwd_m = 40.0 if bwd_pkts > 0 else 0.0
                label = 1
                
            elif cat_name == "Brute Force":
                # Rapid authentication attempts on SSH (22), FTP (21), RDP (3389)
                duration = np.random.uniform(0.2, 1.2)
                proto = 6
                src_port = int(np.random.randint(1024, 65535))
                dst_port = int(np.random.choice([22, 21, 3389], p=[0.6, 0.25, 0.15]))
                fwd_pkts = int(np.random.randint(10, 25))
                bwd_pkts = int(np.random.randint(8, 20))
                fwd_bytes = int(fwd_pkts * np.random.uniform(70, 110)) # auth credentials sent
                bwd_bytes = int(bwd_pkts * np.random.uniform(60, 90)) # "auth failed" responses
                pkt_min = 54
                pkt_max = 140
                pkt_mean = float((fwd_bytes + bwd_bytes) / (fwd_pkts + bwd_pkts))
                pkt_std = float(np.random.uniform(15, 35))
                b_per_s = float((fwd_bytes + bwd_bytes) / max(0.001, duration))
                p_per_s = float((fwd_pkts + bwd_pkts) / max(0.001, duration))
                iat_mean = float(duration / (fwd_pkts + bwd_pkts))
                iat_std = float(iat_mean * 0.4)
                syn = 1
                fin = 1
                rst = int(np.random.choice([0, 1], p=[0.7, 0.3]))
                psh = int(np.random.randint(3, 8))
                ack = int(fwd_pkts + bwd_pkts - 2)
                urg = 0
                h_fwd = int(fwd_pkts * 20)
                h_bwd = int(bwd_pkts * 20)
                fwd_m = float(fwd_bytes / fwd_pkts)
                bwd_m = float(bwd_bytes / bwd_pkts)
                label = 1
                
            elif cat_name == "Web Attack":
                # SQL injection, XSS, Path traversal in HTTP POST/GET
                duration = np.random.uniform(0.1, 0.8)
                proto = 6
                src_port = int(np.random.randint(1024, 65535))
                dst_port = int(np.random.choice([80, 443, 8080], p=[0.5, 0.35, 0.15]))
                fwd_pkts = int(np.random.randint(4, 12))
                bwd_pkts = int(np.random.randint(3, 10))
                fwd_bytes = int(fwd_pkts * np.random.uniform(250, 600)) # SQL payload / query strings
                bwd_bytes = int(bwd_pkts * np.random.uniform(100, 500)) # 500 internal server error or 403
                pkt_min = 54
                pkt_max = int(np.random.uniform(600, 1200))
                pkt_mean = float((fwd_bytes + bwd_bytes) / (fwd_pkts + bwd_pkts))
                pkt_std = float(np.random.uniform(80, 200))
                b_per_s = float((fwd_bytes + bwd_bytes) / max(0.001, duration))
                p_per_s = float((fwd_pkts + bwd_pkts) / max(0.001, duration))
                iat_mean = float(duration / (fwd_pkts + bwd_pkts))
                iat_std = float(iat_mean * 0.5)
                syn = 1
                fin = 1
                rst = 0
                psh = int(np.random.randint(2, 5))
                ack = int(fwd_pkts + bwd_pkts - 2)
                urg = 0
                h_fwd = int(fwd_pkts * 20)
                h_bwd = int(bwd_pkts * 20)
                fwd_m = float(fwd_bytes / fwd_pkts)
                bwd_m = float(bwd_bytes / bwd_pkts)
                label = 1
                
            elif cat_name == "Botnet":
                # Periodic C2 beaconing, fixed intervals, distinct small payloads, odd ports
                duration = np.random.uniform(0.05, 0.3)
                proto = int(np.random.choice([6, 17], p=[0.7, 0.3]))
                src_port = int(np.random.randint(1024, 65535))
                dst_port = int(np.random.choice([6667, 8000, 4444, 9001, 8088])) # IRC / custom C2 ports
                fwd_pkts = int(np.random.randint(2, 6))
                bwd_pkts = int(np.random.randint(2, 6))
                fwd_bytes = int(fwd_pkts * np.random.uniform(64, 128))
                bwd_bytes = int(bwd_pkts * np.random.uniform(64, 128))
                pkt_min = 60
                pkt_max = 130
                pkt_mean = float((fwd_bytes + bwd_bytes) / (fwd_pkts + bwd_pkts))
                pkt_std = float(np.random.uniform(5, 20))
                b_per_s = float((fwd_bytes + bwd_bytes) / max(0.001, duration))
                p_per_s = float((fwd_pkts + bwd_pkts) / max(0.001, duration))
                iat_mean = float(duration / (fwd_pkts + bwd_pkts))
                iat_std = float(iat_mean * 0.05) # highly regular periodic timing
                syn = 1 if proto == 6 else 0
                fin = 0
                rst = 0
                psh = 2 if proto == 6 else 0
                ack = 3 if proto == 6 else 0
                urg = 0
                h_fwd = int(fwd_pkts * (20 if proto == 6 else 8))
                h_bwd = int(bwd_pkts * (20 if proto == 6 else 8))
                fwd_m = float(fwd_bytes / fwd_pkts)
                bwd_m = float(bwd_bytes / bwd_pkts)
                label = 1

            records.append({
                "dataset": dataset_name,
                "flow_duration": duration,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": proto,
                "tot_fwd_pkts": fwd_pkts,
                "tot_bwd_pkts": bwd_pkts,
                "tot_fwd_bytes": fwd_bytes,
                "tot_bwd_bytes": bwd_bytes,
                "pkt_len_min": pkt_min,
                "pkt_len_max": pkt_max,
                "pkt_len_mean": pkt_mean,
                "pkt_len_std": pkt_std,
                "flow_bytes_per_sec": b_per_s,
                "flow_pkts_per_sec": p_per_s,
                "flow_iat_mean": iat_mean,
                "flow_iat_std": iat_std,
                "syn_flag_cnt": syn,
                "fin_flag_cnt": fin,
                "rst_flag_cnt": rst,
                "psh_flag_cnt": psh,
                "ack_flag_cnt": ack,
                "urg_flag_cnt": urg,
                "header_len_fwd": h_fwd,
                "header_len_bwd": h_bwd,
                "fwd_pkt_mean": fwd_m,
                "bwd_pkt_mean": bwd_m,
                "attack_category": cat_name,
                "label": label
            })

    df = pd.DataFrame(records)
    # Shuffle dataframe
    df = df.sample(frac=1.0, random_state=random_state).reset_index(drop=True)
    return df

def ensure_datasets_exist(force_regenerate=False):
    """Ensures CSV benchmark datasets are generated and saved to disk."""
    os.makedirs(Config.DATA_DIR, exist_ok=True)
    unsw_path = os.path.join(Config.DATA_DIR, "unsw_nb15_sample.csv")
    cicids_path = os.path.join(Config.DATA_DIR, "cicids2017_sample.csv")
    
    if force_regenerate or not os.path.exists(unsw_path):
        df_unsw = generate_synthetic_benchmark_dataset(dataset_name="UNSW-NB15", n_samples=3500, random_state=101)
        df_unsw.to_csv(unsw_path, index=False)
        print(f"[+] Saved UNSW-NB15 benchmark dataset ({len(df_unsw)} flows) to {unsw_path}")
        
    if force_regenerate or not os.path.exists(cicids_path):
        df_cic = generate_synthetic_benchmark_dataset(dataset_name="CICIDS2017", n_samples=3500, random_state=202)
        df_cic.to_csv(cicids_path, index=False)
        print(f"[+] Saved CICIDS2017 benchmark dataset ({len(df_cic)} flows) to {cicids_path}")
        
    return unsw_path, cicids_path

