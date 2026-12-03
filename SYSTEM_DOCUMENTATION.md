# ML-Based Network Intrusion Detection System (ML-NIDS)
## Comprehensive System Reference Manual & Technical Documentation

---

### Table of Contents
1. [Executive Summary & Problem Statement](#1-executive-summary--problem-statement)
   - 1.1 [The Cybersecurity Problem](#11-the-cybersecurity-problem)
   - 1.2 [The ML-NIDS Solution (Strategy A & Engineering Design)](#12-the-ml-nids-solution-strategy-a--engineering-design)
2. [End-to-End System Architecture & Data Flow](#2-end-to-end-system-architecture--data-flow)
   - 2.1 [Four-Layer Decoupled Architecture](#21-four-layer-decoupled-architecture)
   - 2.2 [Data Flow Pipeline & Asynchronous Persistence](#22-data-flow-pipeline--asynchronous-persistence)
3. [Core Processing Engines & Pipelines](#3-core-processing-engines--pipelines)
   - 3.1 [Live Packet Capture Engine (`core/packet_sniffer.py`)](#31-live-packet-capture-engine-corepacket_snifferpy)
   - 3.2 [CNS2022-Aligned Bidirectional Flow Extractor (`core/flow_extractor.py`, 25 Features)](#32-cns2022-aligned-bidirectional-flow-extractor-coreflow_extractorpy-25-features)
   - 3.3 [Two-Stage Machine Learning Inference Engine (`core/ml_engine.py`)](#33-two-stage-machine-learning-inference-engine-coreml_enginepy)
   - 3.4 [Bounded Asynchronous SQLite WAL Writer (`core/incident_writer.py` & `database/db.py`)](#34-bounded-asynchronous-sqlite-wal-writer-coreincident_writerpy--databasedbpy)
   - 3.5 [Advisory-Only Mitigation & Multi-Platform CLI Playbook Engine (`core/mitigation_engine.py`)](#35-advisory-only-mitigation--multi-platform-cli-playbook-engine-coremitigation_enginepy)
   - 3.6 [Session Security, Single-Session Enforcement & 30-Second Lockout Engine](#36-session-security-single-session-enforcement--30-second-lockout-engine)
   - 3.7 [Desktop Operations Control Panel (`installer/MLBasedNids.exe`)](#37-desktop-operations-control-panel-installermlbasednidsexe)
   - 3.8 [System Audit Logs, Lifetime Metrics & RFC 4180 CSV Export Engine](#38-system-audit-logs-lifetime-metrics--rfc-4180-csv-export-engine)
4. [Master Tour of Every Tab, Screen, and Endpoint](#4-master-tour-of-every-tab-screen-and-endpoint)
   - 4.1 [Desktop Operations Control Panel (`MLBasedNids.exe`)](#41-desktop-operations-control-panel-mlbasednidsexe)
   - 4.2 [Web Security Operations Center (Web Portal — 30 Routes)](#42-web-security-operations-center-web-portal--30-routes)
5. [Complete Master Reference of Buttons, Controls, and Modals](#5-complete-master-reference-of-buttons-controls-and-modals)
6. [Dataset Governance, Benchmarks & Attack Taxonomy (Strategy A)](#6-dataset-governance-benchmarks--attack-taxonomy-strategy-a)
7. [Deployment, Driver Prerequisites, Testing & Limitations](#7-deployment-driver-prerequisites-testing--limitations)

---

## 1. Executive Summary & Problem Statement

### 1.1 The Cybersecurity Problem
Small-to-medium enterprises (SMEs), campus network laboratories, and entry-level Security Operations Center (SOC) teams face persistent limitations when relying solely on traditional signature-based Network Intrusion Detection Systems (e.g., static Snort/Suricata rules) or opaque academic ML scripts:
- **Zero-Day & Polymorphic Blindness:** Mutated payloads, slow-rate floods, and randomized reconnaissance probes evade static byte-pattern rules until signatures are authored and deployed.
- **Encrypted Payload Opacity:** Widespread TLS 1.3 and SSH encryption limits payload inspection without invasive TLS interception.
- **Unpatched Benchmark Artifacts & Feature Skew:** Many academic NIDS prototypes train on the flawed 2017 `MachineLearningCVE` CSV release of CICIDS2017 (affected by CICFlowMeter flag-clamping, packet-length mean double-counting, mislabeled failed `Attempted` flows, and duplicates) or rely on offline CSV features that live sniffers cannot reproduce.
- **Unsafe Automated Blocking Claims:** Unverified automated firewall blocking in an academic or SME prototype risks severe false-positive self-lockout and service disruption.

### 1.2 The ML-NIDS Solution (Strategy A & Engineering Design)
**ML-Based NIDS** delivers a transparent, operationally conservative local security monitoring platform built around six integrated functional modules (**Modules A–F**):
1. **Corrected Public Dataset Foundation (Strategy A):** Production models are trained exclusively on the cleaned **CNS2022 Improved CICIDS2017** dataset (`1,813,394` clean rows across **25 live-compatible bidirectional flow features**, with `11,979` `Attempted` records held out under Policy 1). Independently, the official **UNSW-NB15** train (`175,341`) and test (`82,332`) splits are evaluated on their native 42-feature (`194` one-hot encoded) schema with **no unsubstantiated cross-dataset transfer claims**.
2. **CPU-Friendly Two-Stage Random Forest Inference:** A train-only `StandardScaler` (`1.1 KB`) feeds a Binary Random Forest (`1,361.9 KB`) and a 6-Class Random Forest (`1,511.8 KB`) with an `"Uncategorized Malicious Flow"` fallback (`malicious_prob >= 0.75`). Compressed model artifacts total **`2.87 MB`** on disk; full running Python/Flask/scikit-learn/Scapy backend OS Process RSS measures **`225.92–236.89 MB`**, and live single-flow `classify_flow()` completes in **`5.81 ms`** (benign) to **`11.47 ms`** (malicious) on commodity CPU hardware.
3. **Transparent Preprocessing & Live Inspection (Feature A):** Analysts can inspect dataset cleaning provenance, bounded SQLite write-queue telemetry, and exact side-by-side raw vs. `StandardScaler` Z-score vectors for all 25 features on `/traffic`.
4. **Advisory-Only Containment (`"Logged"` Status, Feature E):** Detected threats map to deterministic CWE-referenced playbooks with copyable CLI syntax for **Windows Defender Firewall (`netsh`)**, **Linux `iptables` / `nftables`**, and **Cisco IOS ACLs**. Confirming an action records **`status = "Logged"`** in SQLite—the system **never** modifies host firewall rules automatically.

---

## 2. End-to-End System Architecture & Data Flow

### 2.1 Four-Layer Decoupled Architecture

```text
[ PHYSICAL / LOOPBACK WINDOWS NETWORK INTERFACES (Npcap) ]
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 1. CAPTURE, FLOW EXTRACTION & HOLDOUT REPLAY LAYER                          │
│ - core/packet_sniffer.py: Scapy AsyncSniffer (conf.use_pcap=True)           │
│   with started_callback fail-fast validation & stop(join=True) teardown     │
│ - core/flow_extractor.py: CNS2022-aligned 25-feature bidirectional flows    │
│   (L4 payload/headers, us IAT, ddof=1, mutual-FIN/RST, 2.0s idle timeout)   │
│ - data/demo_test_samples.json: 120 unseen 20% CNS2022 test-split flows      │
└─────────────────────────────────────┬───────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 2. PREPROCESSING, TWO-STAGE ML INFERENCE & ADVISORY PLAYBOOK LAYER          │
│ - core/feature_transformer.py: Train-only StandardScaler (models/scaler.joblib)
│ - core/ml_engine.py: Binary RF (threshold=0.50) -> 6-Class RF (conf>=0.55)  │
│   + "Uncategorized Malicious Flow" fallback (binary prob >= 0.75)           │
│ - core/mitigation_engine.py: Advisory CLI playbook generator ("Logged")     │
└─────────────────────────────────────┬───────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 3. ASYNCHRONOUS PERSISTENCE & AUTHENTICATION LAYER                          │
│ - core/incident_writer.py: Bounded queue (capacity=1000, drop_newest, 4.8us)│
│ - database/db.py: SQLite 3 WAL (PRAGMA journal_mode=WAL, busy_timeout=5000) │
│   Tables: users, incident_logs, mitigation_actions, iso25010_evaluations,   │
│           system_logs                                                       │
│ - core/session_manager.py & routes/auth_routes.py: PBKDF2-SHA256 & RBAC     │
└─────────────────────────────────────┬───────────────────────────────────────┘
                                      │
                         ┌────────────┴────────────┐
                         ▼                         ▼
┌──────────────────────────────────┐ ┌────────────────────────────────────────┐
│ 4A. DESKTOP OPERATIONS PANEL     │ │ 4B. WEB SOC CONSOLE & REST API         │
│ - installer/MLBasedNids.exe (C#) │ │ - Flask Server (app.py, 30 Routes)     │
│ - Host supervisor & LAN IP badge │ │ - /dashboard KPIs, Charts & Filters    │
│ - Session supervisor & 30s lock  │ │ - /traffic Sniffer & Feature A View    │
│ - Analyst account cap (max 5)    │ │ - /mitigation Advisory Playbooks       │
│ - RFC 4180 CSV log export        │ │ - /profile Credential Management       │
└──────────────────────────────────┘ └────────────────────────────────────────┘
```

### 2.2 Data Flow Pipeline & Asynchronous Persistence
1. **Packet Acquisition:** `PacketSnifferManager` (`core/packet_sniffer.py`) runs Scapy's `AsyncSniffer` on the chosen Windows Npcap interface and invokes `FlowExtractor.process_packet()` under `_flow_lock`.
2. **Bidirectional Flow Aggregation:** `core/flow_extractor.py` groups IPv4 TCP/UDP/ICMP packets into canonical bidirectional 5-tuples (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`) and emits completed 25-feature dictionaries upon TCP `RST`, mutual forward-and-backward `FIN`, `FLOW_MAX_PACKETS` (`500`), or `2.0-second` idle inactivity (`FLOW_TIMEOUT_SECONDS`).
3. **Standardization & Inspection Cache:** `FeatureTransformer` sanitizes non-finite values and applies the train-only `StandardScaler` (`models/scaler.joblib`). Recent raw + Z-score vectors are buffered for `GET /api/preprocessing/stats` (**Feature A**).
4. **Two-Stage Inference:** `MLEngine.classify_flow()` runs Stage 1 Binary RF (`n_jobs=1`) and, when flagged, Stage 2 6-Class RF via a single `predict_proba()` call per model.
5. **Non-Blocking Persistence:** Malicious alerts are enqueued to `IncidentWriter` (`capacity=1000`, `overflow_policy="drop_newest"`, `4.8 μs` mean enqueue), committed by a background worker to SQLite WAL (`incident_logs`), and backfilled with the assigned database ID in memory.

---

## 3. Core Processing Engines & Pipelines

### 3.1 Live Packet Capture Engine (`core/packet_sniffer.py`)
- **Primary Source File:** `core/packet_sniffer.py`
- **How It Works:**
  - Uses Scapy `AsyncSniffer` with `conf.use_pcap = True` over Windows Npcap.
  - Validates startup via `started_callback = started_event.set` and checks `sniffer.exception` immediately so missing Npcap permissions or invalid interfaces fail fast instead of silently hanging.
  - Stops cleanly via `sniffer.stop(join=True)` and flushes remaining active flows.
  - Uses a `threading.Event`-driven background cleanup loop to evict flows exceeding `FLOW_TIMEOUT_SECONDS` (`2.0 s`) without busy-waiting.
  - **Holdout Demo Replay (`inject_simulated_traffic()`):** Loads genuine unseen flows from `data/demo_test_samples.json` (exported strictly from the 20% CNS2022 test split by `scripts/export_demo_test_samples.py`, containing `20` flows per class / `120` total / `0` training rows) and passes them through the live `FeatureTransformer` -> `MLEngine` -> `IncidentWriter` pipeline.

### 3.2 CNS2022-Aligned Bidirectional Flow Extractor (`core/flow_extractor.py`, 25 Features)
- **Primary Source File:** `core/flow_extractor.py` (schema defined in `core/dataset_loader.py` `FEATURE_COLUMNS`)
- **Empirical Alignment to `GintsEngelen/CICFlowMeter` (CNS2022):**
  - **L4 Transport Payload Length:** Derived from IP header total length minus IP header length (`ihl * 4`) minus L4 header length (`TCP dataofs * 4`, `UDP 8`, `ICMP 0`), automatically stripping Ethernet minimum-frame trailer padding.
  - **L4-Only Header Lengths:** Cumulative `header_len_fwd` and `header_len_bwd` count Layer-4 headers only (TCP `dataofs * 4`, UDP `8`, ICMP `0`).
  - **Microsecond Timing & Sample Std:** Uses capture timestamps (`pkt.time`) in microseconds (`μs`), records each arrival once, computes sample standard deviation (`ddof=1`), and applies unified `0.0` zero-duration rate sanitization.
  - **TCP Flag Counts & Teardown:** Accumulates true multi-packet counts across all 6 TCP flags (`SYN`, `FIN`, `RST`, `PSH`, `ACK`, `URG`) and terminates TCP flows on `RST` or mutual forward+backward `FIN`.
- **The Locked 25 Live-Compatible Features** *(ephemeral `src_port` excluded; `protocol` retained)*:
  1. `flow_duration` — Elapsed flow lifetime (`μs`) from first to last `pkt.time`
  2. `dst_port` — Destination TCP/UDP port (`0` for ICMP)
  3. `protocol` — IPv4 protocol number (`6`=TCP, `17`=UDP, `1`=ICMP)
  4. `tot_fwd_pkts` — Forward packet count
  5. `tot_bwd_pkts` — Backward packet count
  6. `tot_fwd_bytes` — Cumulative forward L4 payload bytes
  7. `tot_bwd_bytes` — Cumulative backward L4 payload bytes
  8. `pkt_len_min` — Minimum L4 payload length across flow
  9. `pkt_len_max` — Maximum L4 payload length across flow
  10. `pkt_len_mean` — Mean L4 payload length ($\sum L_i / N$)
  11. `pkt_len_std` — Sample std (`ddof=1`) of L4 payload lengths (`0.0` if $N < 2$)
  12. `flow_bytes_per_sec` — Total payload bytes per second (`0.0` if duration = 0)
  13. `flow_pkts_per_sec` — Total packets per second (`0.0` if duration = 0)
  14. `flow_iat_mean` — Mean inter-arrival time (`μs`)
  15. `flow_iat_std` — Sample std (`ddof=1`) of inter-arrival times (`μs`)
  16. `syn_flag_cnt` — Multi-packet TCP SYN count
  17. `fin_flag_cnt` — Multi-packet TCP FIN count
  18. `rst_flag_cnt` — Multi-packet TCP RST count
  19. `psh_flag_cnt` — Multi-packet TCP PSH count
  20. `ack_flag_cnt` — Multi-packet TCP ACK count
  21. `urg_flag_cnt` — Multi-packet TCP URG count
  22. `header_len_fwd` — Cumulative forward L4 header bytes
  23. `header_len_bwd` — Cumulative backward L4 header bytes
  24. `fwd_pkt_mean` — Mean forward L4 payload bytes (`0.0` if `tot_fwd_pkts == 0`)
  25. `bwd_pkt_mean` — Mean backward L4 payload bytes (`0.0` if `tot_bwd_pkts == 0`)

### 3.3 Two-Stage Machine Learning Inference Engine (`core/ml_engine.py`)
- **Primary Source Files:** `core/ml_engine.py`, `train_models.py`, `models/random_forest_nids.joblib` (`1,361.9 KB`), `models/random_forest_multi_nids.joblib` (`1,511.8 KB`), `models/scaler.joblib` (`1.1 KB`)
- **Hyperparameters:** `RandomForestClassifier(n_estimators=60, max_depth=18, min_samples_leaf=2, max_features="sqrt", class_weight="balanced_subsample", random_state=42)`. Inference sets `n_jobs = 1` on loaded models to avoid per-flow thread-pool dispatch overhead.
- **Decision Logic:**
  1. Transform 25-feature flow via train-only `StandardScaler`.
  2. Stage 1 Binary RF predicts `malicious_prob`; flows with `malicious_prob < 0.50` return `Normal`.
  3. Stage 2 6-Class RF computes class probabilities via a single `predict_proba()` call.
  4. If the top multiclass label is a known attack with confidence `>= 0.55`, return that category (`DoS / DDoS`, `PortScan`, `Brute Force`, `Web Attack`, or `Botnet`).
  5. If the multiclass model predicts `Normal` or confidence `< 0.55`, yet `malicious_prob >= 0.75`, emit **`"Uncategorized Malicious Flow"`** so rare binary-positive attacks (`Heartbleed`, `Infiltration`) are not silently suppressed.
- **Measured Runtime Latency & Memory:** Isolated binary single-flow mean `5.574 ms` (`6.577 ms` P95; `0.00068 ms/flow` batch); live `classify_flow()` mean `5.81 ms` (benign) / `11.47 ms` (malicious); full backend OS Process RSS `225.92–236.89 MB`.

### 3.4 Bounded Asynchronous SQLite WAL Writer (`core/incident_writer.py` & `database/db.py`)
- **SQLite Configuration:** `PRAGMA journal_mode = WAL`, `PRAGMA foreign_keys = ON`, `PRAGMA busy_timeout = 5000`.
- **Database Tables (`database/nids.db`):** `users`, `incident_logs`, `mitigation_actions`, `iso25010_evaluations`, and `system_logs`.
- **Bounded Queue (`core/incident_writer.py`):** `capacity = 1000`, `overflow_policy = "drop_newest"`, structured error logging, `on_persisted` callback for live incident ID backfill, timeout-bounded `flush()` and `shutdown()`, and `4.8 μs` mean enqueue latency.

### 3.5 Advisory-Only Mitigation & Multi-Platform CLI Playbook Engine (`core/mitigation_engine.py`)
- **Primary Source Files:** `core/mitigation_engine.py`, `routes/mitigation_routes.py`
- **Supported Playbooks:**
  - `DoS / DDoS` (CWE-400) — Rate-limit and block offending source IP
  - `PortScan` (CWE-200) — Block reconnaissance source and tighten ingress rules
  - `Brute Force` (CWE-307) — Restrict authentication ports (SSH 22, FTP 21, RDP 3389)
  - `Web Attack` (CWE-89 / CWE-79) — Block offending client IP targeting HTTP/HTTPS services
  - `Botnet` (CWE-829) — Isolate compromised endpoint and block outbound C2 egress
  - `Uncategorized Malicious Flow` (CWE-284) — Inspect raw 25-feature vector, verify endpoint activity, and apply targeted containment
- **Generated Advisory CLI Syntax:** Windows Defender Firewall (`netsh advfirewall`), Linux `iptables`, Linux `nftables`, and Cisco IOS ACL templates.
- **Strict Non-Execution Policy:** `POST /api/mitigate/execute` persists analyst-reviewed actions in `mitigation_actions` with **`status = "Logged"`** and writes an audit event (`action_type = "MITIGATION_EXECUTE"` retained for Control Panel log filter compatibility). It **never** executes OS firewall commands automatically.

### 3.6 Session Security, Single-Session Enforcement & 30-Second Lockout Engine
- **Primary Source Files:** `core/session_manager.py`, `routes/auth_routes.py`, `app.py`, `config.py`
- **Capabilities:**
  - **Ephemeral Server Instance ID:** Regenerated on every server startup (`SERVER_INSTANCE_ID`), invalidating stale browser cookies (`/login?reason=restarted`).
  - **Single Active Session per Account Across Devices:** Prevents simultaneous use of the same account from different client IPs while allowing re-authentication from the same IP and immediate lock release on `/logout`.
  - **30-Second Administrative Termination Lockout:** Evicting a session from the Control Panel blocks re-login for that username for 30 seconds with a live browser countdown timer (`/login?reason=terminated&u=<user>`).

### 3.7 Desktop Operations Control Panel (`installer/MLBasedNids.exe`)
- **Primary Source Files:** `installer/Launcher.cs`, `installer/MLBasedNids.exe`, `routes/control_panel_routes.py`, `core/admin_cli.py`
- **Capabilities:** Native C# WinForms XAMPP-style host controller with `python -u app.py` subprocess management, live Consolas console streaming, LAN IP detection, single-instance global Windows Mutex, close-while-running safeguard, 5-analyst account cap, active session termination, and online (`/api/control/*`) + offline (`core/admin_cli.py`) database management.

### 3.8 System Audit Logs, Lifetime Metrics & RFC 4180 CSV Export Engine
- **Primary Source Files:** `database/models.py` (`SystemLogModel`), `routes/control_panel_routes.py`, `core/admin_cli.py`
- Tracks `AUTH_LOGIN`, `AUTH_LOGOUT`, `MITIGATION_EXECUTE`, `SIMULATION_TRIGGER`, `SESSION_TERMINATE`, `ANALYST_CREATE`, `ANALYST_DELETE`, and `CREDENTIAL_UPDATE`.
- Displays the lifetime `COUNT(*)` KPI in the top card while rendering the latest 150 events in the desktop table, with RFC 4180 CSV exports for `24h`, `7d`, and `all`.

---

## 4. Master Tour of Every Tab, Screen, and Endpoint

### 4.1 Desktop Operations Control Panel (`MLBasedNids.exe`)
- **Header & KPI Strip:** Start/Stop Server button, Open Web Portal button, Host Status Badge (`HOST ONLINE` / `HOST OFFLINE`), LAN IP card, Active Sessions card, Analyst Accounts card (`X / 5`), and Lifetime System Audit Logs card.
- **Tab 1 — Server Console Logs:** Monospace live stdout/stderr stream with Auto-Scroll toggle and Clear Console button.
- **Tab 2 — Active Logged-In Sessions:** Live session table with toggle-row selection, `Refresh`, `Terminate Selected` (disabled until selected), and `Terminate All` (30-second lockout).
- **Tab 3 — Analyst Accounts:** 5-slot usage indicator, `Add Analyst Account` form (3–30 char username, 6+ char password, Show Password toggle), and `Delete Selected Analyst` (protects `admin`).
- **Tab 4 — System Audit Logs:** Action-type filter dropdown, `Refresh`, and `Export CSV` dropdown (`24h`, `7d`, `Whole Time`).

### 4.2 Web Security Operations Center (Web Portal — 30 Routes)

The Flask application exposes **30 routes** (**9 web/form views** + **21 `/api/*` REST endpoints**):

- **Web / Form Views (9):** `/`, `/login` (`GET`, `POST`), `/logout`, `/dashboard`, `/traffic`, `/mitigation`, `/profile`, `/profile/change-username` (`POST`), `/profile/change-password` (`POST`).
- **Core API (`routes/api_routes.py`, 9):** `GET /api/stats`, `GET /api/preprocessing/stats`, `GET /api/sniffer/interfaces`, `POST /api/sniffer/start`, `POST /api/sniffer/stop`, `POST /api/simulate`, `GET /api/incidents`, `GET /api/incidents/<int:incident_id>`, `POST /api/incidents/<int:incident_id>/status`.
- **Auth API (`routes/auth_routes.py`, 3):** `GET /api/auth/status`, `POST /api/user/change-username`, `POST /api/user/change-password`.
- **Mitigation API (`routes/mitigation_routes.py`, 2):** `POST /api/mitigate/execute`, `GET /api/mitigate/history`.
- **Control Panel API (`routes/control_panel_routes.py`, 7):** `GET /api/control/status`, `GET /api/control/analysts`, `POST /api/control/analysts/add`, `POST /api/control/analysts/remove`, `POST /api/control/terminate-session`, `GET /api/control/logs`, `GET /api/control/logs/export`.

#### Key Web Pages
1. **`/login`:** PBKDF2-SHA256 authentication, quick demo credential buttons (`admin`/`admin123`, `analyst`/`analyst123`), single-session conflict banner, and 30-second lockout countdown.
2. **`/dashboard` (Feature D):** Live KPI cards (Flows Inspected, Active Alerts, Critical Alerts, Mean/P95 Latency), Traffic Throughput line chart, Attack Category doughnut chart (including `Uncategorized`), Severity Breakdown bar chart, Sniffer status card, 6 Holdout Demo Replay quick-launch buttons, and filterable live alert feed (Severity, Category, IP search).
3. **`/traffic` (Features A & B):** Host Npcap interface selector & Start/Stop controls, custom burst holdout replay workbench, **Feature A 4-card Preprocessing & Queue Telemetry Strip**, **Interactive 25-Feature Raw vs. Z-Score Vector Inspector**, and live packet/flow tables.
4. **`/mitigation` (Feature E):** Active vs. logged summary counters, incident table (`Inspect Plan` / `Log Advisory Action`), Defense-in-Depth Rule Matrix (including `Uncategorized Malicious Flow`), interactive Advisory Mitigation Modal (`Copy Syntax` + `Log Advisory Action` -> `status = "Logged"`), and Mitigation Audit Trail table.
5. **`/profile` (Feature F):** Account metadata card plus verified Change Username and Change Password forms.

---

## 5. Complete Master Reference of Buttons, Controls, and Modals

| Control / Button | Location | Required Role | Behavior |
| :--- | :--- | :--- | :--- |
| **`Start / Stop Server`** | Control Panel Header | Local Operator | Spawns/terminates `python -u app.py` on Port 5000 |
| **`Open Web Portal`** | Control Panel Header | Local Operator | Opens `http://<LAN_IP>:5000` in default browser (enabled only when running) |
| **`Terminate Selected` / `Terminate All`** | Control Panel Sessions Tab | Local Operator | Calls `/api/control/terminate-session` and enforces 30s login lockout |
| **`Add` / `Delete Selected Analyst`** | Control Panel Analysts Tab | Local Operator | Adds/removes analyst accounts in SQLite (5-account cap; protects `admin`) |
| **`Export CSV (24h / 7d / All)`** | Control Panel Logs Tab | Local Operator | Exports RFC 4180 CSV via `/api/control/logs/export` or `core/admin_cli.py` |
| **`Start / Stop Live Sniffer`** | `/dashboard` & `/traffic` | **Admin** | Starts/stops Scapy `AsyncSniffer` on selected Npcap interface (`POST /api/sniffer/start|stop`) |
| **6 Quick-Launch Replay Buttons / `Inject & Analyze Flows`** | `/dashboard` & `/traffic` | Authenticated | Replays unseen 20% CNS2022 holdout flows (`data/demo_test_samples.json`) via `POST /api/simulate` |
| **Severity / Category / IP Filters** | `/dashboard` Alert Feed | Authenticated | Dynamically filters displayed incidents in real time |
| **25-Feature Vector Selector** | `/traffic` Preprocessing Inspector | Authenticated | Switches between recent classified flows to compare raw vs. `StandardScaler` Z-score values |
| **`Inspect & Mitigate` / `Inspect Plan`** | `/dashboard` & `/mitigation` | Authenticated | Opens Advisory Mitigation Modal with CWE diagnostics, playbook steps & CLI templates |
| **`Copy Syntax`** | Advisory Mitigation Modal | Authenticated | Copies selected `netsh` / `iptables` / `nftables` / Cisco IOS command to clipboard |
| **`Log Advisory Action`** | Advisory Mitigation Modal & `/mitigation` | **Admin** | Calls `POST /api/mitigate/execute` to record `status = "Logged"` in SQLite (no OS firewall execution) |
| **`Update Username` / `Update Password`** | `/profile` | Authenticated | Verifies current password and commits updated username or PBKDF2-SHA256 hash |

---

## 6. Dataset Governance, Benchmarks & Attack Taxonomy (Strategy A)

### 6.1 CNS2022 Improved CICIDS2017 (Production Pipeline — `data/evaluation_benchmarks.json`)
- **Source:** `data/raw/cicids2017/CICIDS2017_improved.zip` (`2,099,976` raw rows across Monday–Friday, generated by `GintsEngelen/CICFlowMeter` pinned at `4dd5319ad36457010d7a406505790b17a5828108`).
- **Deterministic Cleaning Audit:** Dropped `1,510` `Protocol == 0` rows, `593` negative header-length wraparound rows, `49` conflicting-label rows, and `272,451` exact duplicate rows; zeroed `±inf` on `5` zero-duration benign rows (`10` rate cells); held out `11,979` `Attempted` rows under **Policy 1** -> **`1,813,394` clean rows** (`1,450,715` train / `362,679` test, `25` features).
- **Primary Stratified 80/20 Benchmarks:**
  - **Random Forest (Production):** Binary Acc `0.9999`, Prec `0.9998`, Rec `0.9998`, F1 `0.9998`, ROC-AUC `1.0000` (`82.88 s`); 6-Class Acc `0.9999`, Macro-F1 `0.9951`, Weighted-F1 `0.9999`.
  - **Decision Tree Baseline:** Binary Acc `0.9998`, F1 `0.9995`, ROC-AUC `0.9997` (`50.15 s`).
  - **Extra Trees Baseline:** Binary Acc `0.9960`, F1 `0.9911`, ROC-AUC `1.0000` (`58.58 s`).
- **Secondary Chronological 80/20 Leakage Audit:** Binary Acc `0.9995`, F1 `0.9989`, AUC `1.0000`; 6-Class Acc `0.9995`, Macro-F1 `0.9147` (`Web Attack` recall drops `95.24%` -> `33.33%` due to sequential BF -> XSS -> SQLi ordering).
- **Policy-1 `Attempted` Diagnostic Holdout (`11,979` rows):** `DoS`, `Web Attack`, and `SSH-Patator` Attempted flows score `0.0%` malicious (`Normal`), while `Botnet - Attempted` (`4,067`) flags `95.72%` as `PortScan` (failed SYN->RST attempts to offline C2) and `Infiltration - Attempted` (`45`) flags `86.67%` as `PortScan`.

### 6.2 Independent UNSW-NB15 Evaluation (`data/unsw_nb15_evaluation.json`)
- **Source:** Official `175,341` train / `82,332` test partitions (`evaluate_unsw_nb15.py`), enforcing strict exclusion of `id`, `attack_cat`, `label` from `X` and train-only `OneHotEncoder(handle_unknown="ignore")` (`42` raw -> `194` encoded features, handling unseen test states `ACC` & `CLO`).
- **Results:** Binary RF Acc `0.9037`, Prec `0.8682`, Rec `0.9728`, F1 `0.9175`, ROC-AUC `0.9849` (DT F1 `0.9116`; ET F1 `0.8757`; deduplicated test sensitivity `53,946` rows: RF Acc `0.8684`, F1 `0.8403`, AUC `0.9697`). Native 10-Class RF Acc `0.6808`, Weighted-F1 `0.7328`, Macro-F1 `0.4831`.

### 6.3 Production Attack Taxonomy (CNS2022)
1. **`DoS / DDoS`:** `DoS Hulk`, `DDoS`, `DoS GoldenEye`, `DoS Slowloris`, `DoS Slowhttptest`
2. **`PortScan`:** `Portscan` + Thursday `Infiltration - Portscan` (`71,767` Nmap flows)
3. **`Brute Force`:** `FTP-Patator`, `SSH-Patator`
4. **`Web Attack`:** `Web Attack - Brute Force`, `Web Attack - XSS`, `Web Attack - SQL Injection`
5. **`Botnet`:** `Botnet` (Ares C2 flows)
6. **`Uncategorized Malicious Flow`:** High-confidence binary fallback (`malicious_prob >= 0.75`) capturing rare binary-only attacks (`Heartbleed`, `Infiltration`) and ambiguous anomalies

---

## 7. Deployment, Driver Prerequisites, Testing & Limitations

### 7.1 Prerequisites & Startup
- **Python 3.10+** (`pip install -r requirements.txt`) and **.NET Desktop Runtime** (for `installer/MLBasedNids.exe`).
- **Windows Packet Capture Driver:** **Npcap** with *"Install Npcap in WinPcap API-compatible Mode"* enabled (`conf.use_pcap = True`).
- **Launch Options:** Run `.\installer\MLBasedNids.exe`, `.\run_nids.bat`, or `python app.py`.

### 7.2 Automated Verification Suite
```bash
python -m unittest discover -s tests -v
```
Executes **33 automated tests** across 8 test modules verifying `FlowExtractor` CNS2022 math, `IncidentWriter` bounded queue behavior, `AsyncSniffer` lifecycle, `MLEngine` two-stage inference & fallback, holdout demo replay, `/api/preprocessing/stats`, mitigation `"Logged"` behavior, RBAC credentials, and Control Panel routes.

### 7.3 Documented Operational Limitations
- **Host-NIC Visibility:** Observes traffic visible to the host interface; LAN-wide visibility requires external SPAN/TAP port mirroring.
- **Pending Raw PCAP Replay Gate:** Live-vs.-CSV parity on raw multi-gigabyte CICIDS2017 PCAPs has not yet been executed; [`scripts/validate_pcap_replay.py`](scripts/validate_pcap_replay.py) is provided for future lab validation.
- **Flow Timeout Trade-Off:** Live `FlowExtractor` uses a `2.0-second idle timeout` (`FLOW_TIMEOUT_SECONDS`) vs. CICFlowMeter's `120-second flow timeout` (`flowTimeOut`) and `5-second activity timeout` (`flowActivityTimeOut`, internal Active/Idle boundary only).
- **Zero Single-Packet Flows in CNS2022:** Upstream CNS2022 `CICFlowMeter` filters out 1-packet flows (`packetCount() > 1`).
- **Advisory Mitigation Only:** No automatic OS firewall modifications are executed.
