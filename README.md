# ML-Based Network Intrusion Detection System (ML-NIDS)

A locally hosted, real-time Machine Learning-Based Network Intrusion Detection System powered by a two-stage **Random Forest** classifier trained on the peer-reviewed **CNS2022 Improved CICIDS2017** dataset (`25` live-compatible bidirectional flow features), complemented by an independent native-schema benchmark on **UNSW-NB15** (**Strategy A**).

The platform integrates asynchronous live packet capture via Scapy `AsyncSniffer` over Windows **Npcap**, CNS2022-aligned bidirectional flow extraction, live 25-feature raw-vs.-Z-score preprocessing inspection (**Feature A**), interactive SOC visualization and multi-criteria alert filtering (**Feature D**), advisory-only incident mitigation playbooks recorded with `"Logged"` status (**Feature E**), PBKDF2-SHA256 role-based authentication, and a native C# Windows Desktop Operations Control Panel (`installer/MLBasedNids.exe`, **Feature F**).

> **Comprehensive System Reference:** For detailed module internals, routes, UI controls, dataset cleaning governance, and verification procedures, see [**`SYSTEM_DOCUMENTATION.md`**](SYSTEM_DOCUMENTATION.md).  
> **Revised Capstone Paper (Chapters 1–3):** See [**`Chapters_1_to_3_Revised.md`**](Chapters_1_to_3_Revised.md) and [**`Chapters_1_to_3_Revised.pdf`**](Chapters_1_to_3_Revised.pdf).

---

## System Architecture

The application is organized into four decoupled architectural layers:

```text
+-----------------------------------------------------------------------------------+
| LAYER 4: CLIENT & PRESENTATION LAYER                                              |
| - Web Analyst Console (/dashboard, /traffic, /mitigation, /profile)               |
| - Live KPI Cards, Chart.js Visuals, Multi-Filter Alert Feed & Feature A Inspector |
| - Native C# Windows Control Panel (installer/MLBasedNids.exe)                     |
+-----------------------------------------------------------------------------------+
                                        | 30 Flask Routes (9 Web/Form + 21 /api/*)
+-----------------------------------------------------------------------------------+
| LAYER 3: APPLICATION, PERSISTENCE & AUTHENTICATION LAYER (app.py + SQLite WAL)    |
| - PBKDF2-SHA256 Auth, Single-Session Enforcement, 30s Lockout & RBAC Guardrails   |
| - Bounded Background IncidentWriter Queue (capacity=1000, drop_newest, 4.8 us)    |
| - SQLite 3 WAL Database (database/nids.db): users, incident_logs,                 |
|   mitigation_actions, iso25010_evaluations, system_logs                           |
+-----------------------------------------------------------------------------------+
                                        |
+-----------------------------------------------------------------------------------+
| LAYER 2: PREPROCESSING & TWO-STAGE ML INFERENCE LAYER                             |
| - FeatureTransformer: Train-Only StandardScaler (models/scaler.joblib, 1.1 KB)    |
| - Stage 1: Binary Random Forest (models/random_forest_nids.joblib, 1,361.9 KB)    |
| - Stage 2: 6-Class Random Forest (models/random_forest_multi_nids.joblib, 1.5 MB) |
|   + "Uncategorized Malicious Flow" Fallback (malicious_prob >= 0.75)              |
| - Advisory Mitigation Playbook Engine (core/mitigation_engine.py, "Logged" only)  |
+-----------------------------------------------------------------------------------+
                                        |
+-----------------------------------------------------------------------------------+
| LAYER 1: CAPTURE, FLOW EXTRACTION & HOLDOUT REPLAY LAYER                          |
| - Scapy AsyncSniffer over Windows Npcap (conf.use_pcap=True, started_callback)    |
| - CNS2022-Aligned Bidirectional FlowExtractor (25 features, 2.0s idle timeout)    |
| - 20% Holdout Test-Split Demo Replay (data/demo_test_samples.json, 0 train rows)  |
+-----------------------------------------------------------------------------------+
```

---

## Key Modules & Capabilities (Modules A–F)

### Module A — Data Preprocessing & Analysis (`/traffic`, `GET /api/preprocessing/stats`)
- Displays CNS2022 cleaning provenance (`2,099,976` raw rows -> `1,813,394` cleaned rows + `11,979` Policy-1 `Attempted` holdout rows) and train-only `StandardScaler` status (`25` features).
- Surfaces live `IncidentWriter` persistence queue telemetry (queue depth, committed writes, dropped writes, error count).
- Provides an interactive **25-Feature Vector Inspector** comparing exact raw extracted flow metrics side-by-side with standardized Z-score values for recently classified flows.

### Module B — Live Packet Capture & Bidirectional Flow Extraction (`core/packet_sniffer.py`, `core/flow_extractor.py`)
- **Non-Blocking Capture:** Uses Scapy `AsyncSniffer` with `started_callback` fail-fast Npcap validation, deterministic `stop(join=True)` teardown, and a `threading.Event`-driven idle cleanup thread.
- **CNS2022-Aligned 25-Feature Math:** Aggregates IPv4 TCP/UDP/ICMP packets into canonical bidirectional 5-tuples using L4 transport payload length (stripping Ethernet trailer padding via IP length), L4-only header lengths (TCP `dataofs * 4`, UDP `8`, ICMP `0`), microsecond duration/IAT from `pkt.time`, sample standard deviation (`ddof=1`), multi-packet TCP flag counts, unified `0.0` zero-duration rate sanitization, and mutual-FIN / RST teardown alongside a `2.0-second` idle timeout (`FLOW_TIMEOUT_SECONDS`).
- **Locked 25 Features:** `flow_duration`, `dst_port`, `protocol`, `tot_fwd_pkts`, `tot_bwd_pkts`, `tot_fwd_bytes`, `tot_bwd_bytes`, `pkt_len_min`, `pkt_len_max`, `pkt_len_mean`, `pkt_len_std`, `flow_bytes_per_sec`, `flow_pkts_per_sec`, `flow_iat_mean`, `flow_iat_std`, `syn_flag_cnt`, `fin_flag_cnt`, `rst_flag_cnt`, `psh_flag_cnt`, `ack_flag_cnt`, `urg_flag_cnt`, `header_len_fwd`, `header_len_bwd`, `fwd_pkt_mean`, `bwd_pkt_mean` (ephemeral `src_port` excluded; `protocol` retained).
- **Holdout Test-Split Demo Replay (`POST /api/simulate`):** Replays `120` genuine unseen flows (`20` per class, strictly `0` training rows) exported from the 20% CNS2022 test split (`data/demo_test_samples.json`) through the real `StandardScaler` + two-stage Random Forest pipeline.

### Module C — Two-Stage Machine Learning Detection Engine (`core/ml_engine.py`, `train_models.py`)
- **Model Configuration:** Binary RF + 6-Class RF (`n_estimators=60`, `max_depth=18`, `min_samples_leaf=2`, `max_features="sqrt"`, `class_weight="balanced_subsample"`, inference `n_jobs=1`), benchmarked on identical splits against **Decision Tree** and **Extra Trees** baselines.
- **Categories & Rare-Attack Fallback:** `Normal`, `DoS / DDoS`, `PortScan` (grouping `Portscan` + `Infiltration - Portscan`), `Brute Force`, `Web Attack`, and `Botnet`. Rare binary-positive attacks (`Heartbleed`, `Infiltration`) are retained in Binary training (`label=1`) and surfaced via the **`"Uncategorized Malicious Flow"`** fallback (`malicious_prob >= 0.75`).
- **Measured Performance & Footprint (Strategy A):**
  - **CNS2022 Stratified 80/20 Binary RF:** Accuracy `99.99%`, Precision `99.98%`, Recall `99.98%`, F1 `99.98%`, ROC-AUC `1.0000` (`82.88 s` training).
  - **CNS2022 Stratified 80/20 6-Class RF:** Accuracy `99.99%`, Macro-F1 `0.9951`, Weighted-F1 `0.9999`.
  - **CNS2022 Chronological 80/20 Leakage Diagnostic:** Binary F1 `0.9989`, 6-Class Macro-F1 `0.9147`.
  - **Independent UNSW-NB15 Evaluation (`evaluate_unsw_nb15.py`, native `42` -> `194` encoded features, no cross-dataset claims):** Binary RF Accuracy `90.37%`, F1 `0.9175`, ROC-AUC `0.9849`; Native 10-Class RF Accuracy `68.08%`, Weighted-F1 `0.7328`, Macro-F1 `0.4831`.
  - **Measured Runtime Footprint:** Serialized models = **`2.87 MB`** on disk (`1,361.9 KB` binary + `1,511.8 KB` multiclass + `1.1 KB` scaler); Full running Python/Flask/scikit-learn/Scapy backend OS Process RSS = **`225.92–236.89 MB`**; Live single-flow `classify_flow()` = **`5.81 ms`** (benign) / **`11.47 ms`** (malicious); SQLite queue enqueue = **`4.8 μs`** mean.

### Module D — Interactive Data Visualization & Monitoring (`/dashboard`, `static/js/app.js`, `static/js/charts.js`)
- Live KPI cards: Total Flows Inspected, Active Threat Alerts, Critical Alerts (`stat-critical-count`), and Mean / P95 Inference Latency (`stat-latency`).
- Live Chart.js visualizations: Traffic Throughput line chart, Attack Category doughnut chart (including `Uncategorized`), and Severity Breakdown bar chart (`Critical`, `High`, `Medium`, `Low`).
- Real-time incident feed with interactive Severity, Attack Category, and Source/Destination IP filtering.

### Module E — Advisory Mitigation Guidance & Incident Response (`/mitigation`, `core/mitigation_engine.py`)
- Generates category-specific incident response playbooks with copyable firewall/ACL CLI templates for **Windows Defender Firewall (`netsh`)**, **Linux `iptables` / `nftables`**, and **Cisco IOS ACLs** (including an `"Uncategorized Malicious Flow"` playbook).
- **Advisory-Only Safety Policy:** Clicking **Log Advisory Action** records the analyst-reviewed command in SQLite (`mitigation_actions`) with **`status = "Logged"`** and writes a `system_logs` audit entry. The application **never** executes automatic OS-level firewall changes.

### Module F — Role-Based Access Control (RBAC) & Desktop Control Panel (`installer/MLBasedNids.exe`)
- **Web Authentication:** PBKDF2-SHA256 password hashing, single-active-session enforcement per account across device IPs, 30-second administrative termination lockout with live browser countdown, and self-service username/password updates (`/profile`).
- **Desktop Operations Control Panel (`installer/MLBasedNids.exe`):** XAMPP-style Start/Stop hosting on Port 5000, live stdout/stderr console, active session viewer (`Terminate Selected` / `Terminate All`), analyst account supervisor (hard 5-analyst ceiling), lifetime audit log counter, RFC 4180 CSV export (`24h` / `7d` / `all`), single-instance mutex, and active-server close safeguard.

---

## Important Methodological Scope & Limitations

- **Pending Raw PCAP Replay Parity Gate:** `core/flow_extractor.py` is aligned to audited CNS2022 formulas and verified via unit tests and live Windows Npcap capture, and a standalone replay harness ([`scripts/validate_pcap_replay.py`](scripts/validate_pcap_replay.py)) is ready to run. Because raw CICIDS2017 PCAP archives exceed 50 GB (~8–12 GB/day), live-vs.-CSV detection parity on raw attack PCAPs is currently documented as **Pending** rather than claimed as validated.
- **Timeout Trade-Off:** Live `FlowExtractor` evicts idle flows after a `2.0-second idle timeout` (`FLOW_TIMEOUT_SECONDS`) for responsive alerting, whereas `GintsEngelen/CICFlowMeter` uses a `120-second flow timeout` (`flowTimeOut`, max total lifetime) and a `5-second activity timeout` (`flowActivityTimeOut`, internal Active/Idle sub-period metric boundary that does not terminate flows).
- **Zero Single-Packet Flows in CNS2022:** Upstream CNS2022 `CICFlowMeter` drops single-packet flows (`packetCount() > 1`).
- **Strategy A (No Cross-Dataset Generalization Claim):** CNS2022 Improved CICIDS2017 and UNSW-NB15 are evaluated independently on their respective schemas.

---

## Quick Start Guide

### 1. Enter Repository & Install Dependencies
```bash
cd c:\Users\debi\MLBasedNids
pip install -r requirements.txt
```
*(For live Windows packet capture, install **Npcap** with WinPcap API-compatible mode enabled.)*

### 2. Run Automated Verification Suite
```bash
python -m unittest discover -s tests -v
```
*Expected: **33 / 33 tests OK**.*

### 3. (Optional) Retrain Models or Re-run Independent Benchmarks
Place `CICIDS2017_improved.zip` in `data/raw/cicids2017/` and official UNSW-NB15 train/test CSVs in `data/raw/unsw_nb15/`, then run:
```bash
python train_models.py
python evaluate_unsw_nb15.py
python scripts/export_demo_test_samples.py
```

### 4. Launch the Application
Via the native Windows Desktop Control Panel:
```bash
.\installer\MLBasedNids.exe
```
Or directly via Python / batch launcher:
```bash
python app.py
# or .\run_nids.bat
```
Open your browser to **http://127.0.0.1:5000** (or your detected host LAN IP).

---

## Default Accounts & Roles

| Role | Default Username | Default Password | Permissions |
| :--- | :--- | :--- | :--- |
| **Administrator** | `admin` | `admin123` | Full control: start/stop live sniffer, log advisory mitigation actions, update incident status, access Control Panel admin actions |
| **Security Analyst** | `analyst` | `analyst123` | Monitoring & inspection: view dashboard, inspect 25-feature preprocessing vectors, trigger demo replay, inspect advisory playbooks, update own credentials |

Both roles can update their username and password on `/profile` (re-hashed via Werkzeug PBKDF2-SHA256).

---

## Project Directory Structure

```text
MLBasedNids/
├── app.py                              # Flask application entry point (30 routes total)
├── config.py                           # Runtime configuration, thresholds & paths
├── train_models.py                     # CNS2022 leak-free RF + DT/ET + chronological audit trainer
├── evaluate_unsw_nb15.py               # Independent native-schema UNSW-NB15 benchmark runner
├── run_nids.bat                        # Local Windows terminal server launcher
├── requirements.txt                    # Python package dependencies
├── README.md                           # Project overview & quick start guide
├── SYSTEM_DOCUMENTATION.md             # Exhaustive technical & UI reference manual
├── Chapters_1_to_3_Revised.md          # Revised capstone manuscript (Chapters 1–3 + IEEE Refs)
├── Chapters_1_to_3_Revised.pdf         # Formatted 34-page PDF copy of Chapters 1–3
│
├── core/                               # Capture, Flow, ML, Queue & Advisory Mitigation Engine
│   ├── dataset_loader.py               # CNS2022 cleaning, Policy-1 Attempted holdout & 25-feature schema
│   ├── feature_transformer.py          # Train-only StandardScaler wrapper & sanitization
│   ├── flow_extractor.py               # CNS2022-aligned bidirectional 5-tuple flow extractor
│   ├── incident_writer.py              # Bounded async SQLite WAL write queue (capacity=1000)
│   ├── ml_engine.py                    # Two-stage Random Forest inference + Uncategorized fallback
│   ├── mitigation_engine.py            # Advisory-only CLI playbook generator ("Logged" status)
│   ├── packet_sniffer.py               # Scapy AsyncSniffer manager + 20% holdout demo replay
│   ├── session_manager.py              # Single-session enforcement & 30s termination lockout
│   └── admin_cli.py                    # Offline SQLite administration & CSV log export CLI
│
├── models/                             # Serialized Artifacts (2.87 MB total on disk)
│   ├── random_forest_nids.joblib       # Production Binary Random Forest (1,361.9 KB)
│   ├── random_forest_multi_nids.joblib # Production 6-Class Random Forest (1,511.8 KB)
│   └── scaler.joblib                   # Train-only 25-feature StandardScaler (1.1 KB)
│
├── data/                               # Benchmark Reports & Holdout Demo Samples
│   ├── evaluation_benchmarks.json      # CNS2022 RF/DT/ET, chronological & Policy-1 metrics
│   ├── unsw_nb15_evaluation.json       # Independent UNSW-NB15 binary & 10-class metrics
│   └── demo_test_samples.json          # 120 unseen 20% CNS2022 test-split replay flows
│
├── database/                           # SQLite WAL Persistence Layer (5 Tables)
│   ├── db.py                           # SQLite WAL connector & schema initialization
│   ├── models.py                       # User, Incident, Mitigation, Evaluation & SystemLog models
│   └── seed_data.py                    # Initial admin/analyst account seeding
│
├── routes/                             # Flask Blueprints (21 /api/* Endpoints + Auth Views)
│   ├── api_routes.py                   # /api/stats, /api/preprocessing/stats, sniffer, simulate, incidents
│   ├── auth_routes.py                  # Login/logout, profile views & /api/auth/* credential endpoints
│   ├── mitigation_routes.py            # /api/mitigate/execute ("Logged") & /api/mitigate/history
│   └── control_panel_routes.py         # /api/control/* desktop supervisor APIs
│
├── scripts/                            # Dataset Replay & Validation Tooling
│   ├── export_demo_test_samples.py     # Exports strictly unseen 20% CNS2022 test flows for demos
│   └── validate_pcap_replay.py         # Ready-to-run raw CICIDS2017 PCAP replay parity gate
│
├── installer/                          # Native C# Windows Desktop Control Panel
│   ├── Launcher.cs                     # .NET WinForms Control Panel source
│   └── MLBasedNids.exe                 # Compiled Windows supervisor controller
│
├── templates/                          # HTML5 Web Views (base, login, dashboard, traffic, mitigation, profile)
├── static/                             # CSS & Vanilla JS (app.js, charts.js, mitigation.js, preprocessing.js)
└── tests/                              # Automated Unit & Integration Suite (8 files, 33/33 passing)
    ├── test_api.py
    ├── test_auth_credentials.py
    ├── test_control_panel.py
    ├── test_feature_extractor.py
    ├── test_incident_writer.py
    ├── test_mitigation.py
    ├── test_ml_engine.py
    └── test_packet_sniffer.py
```
