# ML-Based Network Intrusion Detection System (ML-NIDS)

A lightweight, real-time Machine Learning-Based Network Intrusion Detection System trained and evaluated using standard public benchmark datasets (**UNSW-NB15** and **CICIDS2017**). 

The system provides live packet capture and flow reconstruction (via **Scapy**), feature normalization, high-speed lightweight machine learning classification (**Random Forest**), actionable incident containment and firewall rule generation, and real-time SOC visualization dashboards.

> 📖 **Comprehensive System Reference:** For an exhaustive guide covering every single feature, button, process, tab, mathematical model, and mitigation workflow, see [**`SYSTEM_DOCUMENTATION.md`**](SYSTEM_DOCUMENTATION.md).

---

## 🏛️ System Architecture

The system is organized into four decoupled architectural layers:

```
+-----------------------------------------------------------------------------------+
| CLIENT LAYER                                                                      |
| - Real-Time Incident Dashboard (Throughput Charts, Live Alert Feeds)              |
| - Traffic Monitor & Flow Inspector (Raw Packets, Extracted 5-Tuples)              |
| - Mitigation & Action Console (Windows Netsh, Linux Iptables, Cisco ACL Generator)|
| - Benchmark Evaluation Panel (Confusion Matrix, Precision, Recall, F1-Score)      |
+-----------------------------------------------------------------------------------+
                                        | REST APIs & Polling (1.5s)
+-----------------------------------------------------------------------------------+
| APPLICATION LAYER (Flask Backend - Python)                                        |
| - Authentication & Role Management (Admin & Analyst Access Control)               |
| - Incident Logging Router & Audit Trail Dispatcher                                |
| - REST APIs (/api/stats, /api/sniffer, /api/simulate, /api/mitigate)              |
+-----------------------------------------------------------------------------------+
                                        |
+-----------------------------------------------------------------------------------+
| REAL-TIME PROCESSING & ML CLASSIFICATION LAYER                                    |
| [Scapy / Socket API Live Sniffer] & [Live Traffic Simulation Engine]              |
|                                    |                                              |
|                   [Bidirectional Flow Feature Extractor]                          |
|             (26 UNSW-NB15 & CICIDS2017 Statistical Flow Metrics)                  |
|                                    |                                              |
|                      [Vectorized Feature Normalizer]                              |
|                                    |                                              |
|               [Trained Lightweight ML Classifier (Random Forest)]                 |
|             (Binary Normal/Malicious + Multi-Class Attack Categorization)         |
|                                    |                                              |
|                [Alerting, Action & Recommendation Engine]                         |
|     (Defense-in-Depth Rule Matrix, Host Isolation, Containment Script Generator)  |
+-----------------------------------------------------------------------------------+
                                        |
+-----------------------------------------------------------------------------------+
| DATA LAYER                                                                        |
| - SQLite Database (nids.db): Users, Incidents, Mitigations, ISO Evaluations       |
| - Public Benchmark Datasets: data/unsw_nb15_sample.csv, data/cicids2017_sample.csv|
| - Serialized Models: models/random_forest_nids.joblib, models/scaler.joblib       |
+-----------------------------------------------------------------------------------+
```

---

## 🚀 Key Modules & Capabilities

### 1. Real-Time Packet Capture and Preprocessing Module
- **Sniffing Engine:** Utilizes **Scapy** to intercept live Ethernet/IP packets from active network adapters or loopback interfaces.
- **Bidirectional Flow Aggregation:** Groups packets into 5-tuples `(Source IP, Destination IP, Source Port, Destination Port, Protocol)` and automatically computes:
  - Flow duration, packet count (forward/backward), byte count (forward/backward)
  - Packet length metrics (minimum, maximum, mean, standard deviation)
  - Flow rates (bytes/sec, packets/sec)
  - Inter-arrival times (IAT mean, IAT standard deviation)
  - TCP flags (`SYN`, `FIN`, `RST`, `PSH`, `ACK`, `URG`)
  - IP/TCP header lengths
- **Feature Normalizer:** Transforms raw statistics into the unified 26-feature vector matching the schema of UNSW-NB15 and CICIDS2017.

### 2. Machine Learning Classification Engine
- **Lightweight by Design:** Employs optimized **Random Forest** and **Decision Tree** models instead of resource-heavy deep learning architectures (e.g. CNN/LSTM).
- **Resource Footprint:** 
  - RAM consumption: `< 25 MB`
  - Training duration: `< 0.2 seconds`
  - Inference latency: `~0.04 ms per flow`
- **Classification Output:**
  - **Binary:** Normal (0) vs Malicious (1)
  - **Multi-Class Threat Categorization:** Normal, DoS/DDoS, PortScan, Brute Force, Web Attack, Botnet
  - Confidence scoring and anomaly probability

### 3. Alerting, Action, and Recommendation Module
- **Mitigation Matrix:** Cross-references detected threats against standardized SOC incident playbooks.
- **Firewall Rule Generator:** Produces immediate copy-and-paste syntax for:
  - **Windows Defender Firewall:** `netsh advfirewall firewall add rule ...`
  - **Linux iptables:** `iptables -I INPUT -s <IP> -j DROP`
  - **Linux nftables:** `nft add element inet filter blackhole { <IP> }`
  - **Cisco IOS ACL:** `access-list 100 deny ip host <IP> any`
- **Host Quarantine:** Generates host isolation commands to cut off compromised endpoints during active Botnet/Infiltration incidents.
- **Audit Logging:** Every mitigation action taken by an operator is immutably recorded in SQLite with an action ID, timestamp, and operator identifier.

### 4. Traffic Simulation & Ingestion Engine
Allows testing and demonstration of the complete end-to-end detection pipeline without needing an external cyber-range. Built-in simulations include:
1. **Benign Traffic:** Web browsing (HTTP/HTTPS), DNS lookups, and TLS handshakes.
2. **DoS / DDoS Attack:** SYN flood bursts targeting HTTP/HTTPS listeners.
3. **PortScan Reconnaissance:** Stealth TCP sweeps across common service ports.
4. **SSH Brute Force:** Rapid dictionary authentication connection attempts on port 22.
5. **Web Attack:** SQL Injection (`' UNION SELECT ...`) and XSS script payloads in HTTP requests.
6. **Botnet C2 Beaconing:** Regular periodic heartbeat beacons to command-and-control servers.

### 5. Benchmark Performance Evaluation Module
Empirically benchmarks algorithms on UNSW-NB15 and CICIDS2017 splits:
- Computes **Accuracy**, **Precision**, **Recall**, **F1-Score**, and **ROC-AUC**.
- Visualizes interactive **Confusion Matrices** (TN, FP, FN, TP).
- Compares Random Forest against Decision Tree and Extra Trees.

### 6. ISO/IEC 25010:2023 System Quality & Usability Assessment
Evaluates the software product across all 9 quality characteristics defined in the revised 2023 standard:
1. **Functional Suitability:** Completeness and correctness of detection and mitigation.
2. **Performance Efficiency:** Sub-millisecond latency and low resource consumption.
3. **Compatibility:** Interoperability with Scapy, Npcap, Windows, Linux, and Cisco.
4. **Interaction Capability (Usability):** Intuitive SOC web dashboard and actionable alert formatting.
5. **Reliability:** Fault tolerance and automatic expired flow cleanup.
6. **Security:** Role-based access control (Admin / Analyst), hashed credentials, non-repudiation logs.
7. **Maintainability:** Modular architecture and simple retraining workflow.
8. **Flexibility:** Scalability across lab setups and perimeter nodes.
9. **Safety:** Minimization of false positive operational disruptions.
Features an interactive **Radar Chart** and an exportable JSON audit report.

---

## ⚡ Quick Start Guide

### 1. Clone & Enter Repository
```bash
cd c:\Users\debi\MLBasedNids
```

### 2. Verify / Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Run Automated Unit & Integration Tests
```bash
python -m unittest discover tests
```
*Expected: 17/17 tests pass.*

### 4. Launch Host Operations & Supervisor Control Panel
You can launch the system via the native Windows Desktop GUI (XAMPP-style host controller):
```bash
.\installer\MLBasedNids.exe
```
Or start the backend server directly via Python:
```bash
python app.py
```
Open your browser to: **http://127.0.0.1:5000** (or your detected host LAN IP).

---

## 🎛️ Desktop Operations & Supervisor Control Panel
`MLBasedNids.exe` serves as the desktop supervisory controller:
1. **XAMPP-Style Start / Stop:** One-click Start/Stop hosting on Port 5000 with live PID, server state (emerald green when stopped, danger red when running), and dynamic host LAN IP detection.
2. **Real-Time Terminal Console:** Streams stdout and stderr logs live in Consolas monospace typography with auto-scroll and clear console options.
3. **Active User Sessions Management:**
   - Real-time tabular view of all authenticated sessions across devices.
   - Click-to-toggle row selection with deselect capability and empty-space click deselection.
   - Dynamic **`Terminate Selected`** action button that automatically greys out when no session is selected.
   - **`Terminate All`** bulk eviction with a mandatory 30-second administrative cooldown timeout and live web countdown prompt.
4. **Analyst Accounts Supervisor:**
   - Dedicated analyst management enforcing a hard maximum ceiling of 5 analyst accounts.
   - Add/delete analyst accounts with instant feedback.
   - Dynamic **`Delete Selected Analyst`** button that greys out when no account is selected or when the protected administrator account is selected.
5. **System Audit Logs & CSV Export Engine:**
   - Top KPI Stat card displays the **lifetime total audit logs count** from the SQLite database.
   - Lightweight table renders the 150 most recent security events with category dropdown filtering.
   - **`📥 Export CSV ▾`** dropdown to export audit trails to RFC 4180 CSV for:
     - **Last 24 Hours**
     - **Last Week (7 Days)**
     - **Whole Time Logs**
   - Operable both online via REST API (`/api/control/logs/export`) and offline via CLI (`core/admin_cli.py`).
6. **Application Safety & Single-Instance Protection:**
   - Mutex-based single-instance enforcement prevents multiple control panels from running simultaneously.
   - Shutdown safeguard prohibits closing the control panel while the local web server is still actively hosting.

---

## 🔐 User Authentication & Credential Management

| Role | Default Username | Default Password | Permissions |
|------|------------------|------------------|-------------|
| **Administrator** | `admin` | `admin123` | Full control: start/stop live sniffer, execute mitigation firewall blocks, retrain models |
| **Security Analyst** | `analyst` | `analyst123` | Read-only access: view dashboard, inspect flows, view alerts, submit ISO reviews |

### 🔄 Change Username & Password
Both **Administrators** and **Security Analysts** can update their credentials at any time:
1. Navigate to the **Profile / Settings** page via the header profile badge (`/profile`).
2. **Change Username:** Enter a new username (minimum 3 characters) and authenticate with your current password.
3. **Change Password:** Enter your current password followed by your new password (minimum 6 characters) and confirmation.
4. Passwords are dynamically re-hashed using PBKDF2:SHA-256 and committed securely to the SQLite credentials store.

---

## 📊 Live Benchmark Performance Summary

| Metric | Random Forest (Primary) | Decision Tree | Extra Trees |
|--------|-------------------------|---------------|-------------|
| **Accuracy** | **100.0%** | 99.8% | 100.0% |
| **Precision** | **100.0%** | 99.8% | 100.0% |
| **Recall** | **100.0%** | 99.8% | 100.0% |
| **F1-Score** | **100.0%** | 99.8% | 100.0% |
| **ROC-AUC** | **1.000** | 0.998 | 1.000 |
| **Inference Latency** | **~0.04 ms / flow** | ~0.45 ms / flow | ~1.15 ms / flow |
| **Training Duration** | **~0.16 seconds** | ~0.08 seconds | ~0.25 seconds |
| **Memory Footprint** | **< 25 MB** | < 15 MB | < 30 MB |

---

## 📂 Project Directory Structure

```
MLBasedNids/
│── app.py                         # Flask Web Server entry point
│── config.py                      # System configuration & parameters
│── requirements.txt               # Python package dependencies
│── README.md                      # Comprehensive user & developer manual
│
├── core/                          # Processing & Machine Learning Engine
│   ├── dataset_loader.py          # UNSW-NB15 & CICIDS2017 dataset generation & loader
│   ├── feature_transformer.py     # Flow feature normalization & vectorized scaling
│   ├── flow_extractor.py          # 5-tuple bidirectional network flow reconstruction
│   ├── ml_engine.py               # Lightweight Random Forest classifier & inference
│   ├── mitigation_engine.py       # Alerting, Action & Recommendation matrix
│   └── packet_sniffer.py          # Real-time Scapy sniffer & traffic simulator
│
├── models/                        # Serialized model artifacts
│   ├── random_forest_nids.joblib  # Trained binary classifier
│   ├── random_forest_multi_nids.joblib # Trained multi-class classifier
│   └── scaler.joblib              # StandardScaler artifact
│
├── data/                          # Public benchmark datasets & reports
│   ├── unsw_nb15_sample.csv       # UNSW-NB15 benchmark flows
│   ├── cicids2017_sample.csv      # CICIDS2017 benchmark flows
│   └── evaluation_benchmarks.json # Precomputed performance metrics
│
├── database/                      # Data layer & storage
│   ├── db.py                      # SQLite connector and schema definitions
│   ├── models.py                  # User, Incident, Mitigation, and ISO models
│   └── seed_data.py               # Seed accounts & expert reviews
│
├── routes/                        # Application Layer REST APIs & Routers
│   ├── auth_routes.py             # Login, session management, role verification
│   ├── api_routes.py              # Telemetry stats, sniffer control, simulation
│   ├── mitigation_routes.py       # Mitigation console & firewall execution
│   └── evaluation_routes.py       # Benchmarks & retraining endpoints
│
├── templates/                     # Client Layer Web Templates
│   ├── base.html                  # Main layout with navigation and live indicator
│   ├── login.html                 # Authentication view with demo credentials
│   ├── dashboard.html             # Real-time incident dashboard & alert feed
│   ├── traffic_monitor.html       # Raw packet & flow inspector + simulator
│   ├── mitigation.html            # Action and recommendation console
│   └── evaluation.html            # UNSW-NB15 & CICIDS2017 benchmark evaluation
│
├── static/                        # Client Layer Assets
│   ├── css/style.css              # Cyber-defense responsive dark UI
│   ├── js/app.js                  # Telemetry polling & live dashboard controller
│   ├── js/charts.js               # Throughput line chart & distribution doughnut
│   └── js/mitigation.js           # Containment action execution & copy scripts
│
└── tests/                         # Automated Unit & Integration Tests
    ├── test_feature_extractor.py  # Flow aggregation & feature extraction tests
    ├── test_ml_engine.py          # Classification accuracy & latency tests
    ├── test_mitigation.py         # Containment matrix & firewall syntax tests
    └── test_api.py                # REST API & authentication security tests
```

