# ML-Based Network Intrusion Detection System (ML-NIDS)
## Comprehensive System Reference Manual & Technical Documentation

---

### Table of Contents
1. [Executive Summary & Problem Statement](#1-executive-summary--problem-statement)
   - 1.1 [The Cybersecurity Problem](#11-the-cybersecurity-problem)
   - 1.2 [The ML-NIDS Solution](#12-the-ml-nids-solution)
2. [End-to-End System Architecture & Data Flow](#2-end-to-end-system-architecture--data-flow)
   - 2.1 [Functional Architectural Tiers](#21-functional-architectural-tiers)
   - 2.2 [Data Flow Pipeline & State Synchronization](#22-data-flow-pipeline--state-synchronization)
3. [Core Processing Engines & Pipelines](#3-core-processing-engines--pipelines)
   - 3.1 [Live Packet Capture Engine (Scapy / Kernel Driver Pipeline)](#31-live-packet-capture-engine-scapy--kernel-driver-pipeline)
   - 3.2 [Bidirectional Flow Extractor (26 Statistical Feature Vectors)](#32-bidirectional-flow-extractor-26-statistical-feature-vectors)
   - 3.3 [Lightweight Machine Learning Inference Engine](#33-lightweight-machine-learning-inference-engine)
   - 3.4 [Defense-in-Depth Mitigation & Multi-Platform Firewall Generator](#34-defense-in-depth-mitigation--multi-platform-firewall-generator)
   - 3.5 [Session Security, Single-Session Enforcement & 30-Second Lockout Engine](#35-session-security-single-session-enforcement--30-second-lockout-engine)
   - 3.6 [Desktop Operations Control Panel (Host Process Supervisor)](#36-desktop-operations-control-panel-host-process-supervisor)
   - 3.7 [System Audit Logs, Lifetime Metrics & RFC 4180 CSV Export Engine](#37-system-audit-logs-lifetime-metrics--rfc-4180-csv-export-engine)
4. [Master Tour of Every Tab, Screen, and Content Offering](#4-master-tour-of-every-tab-screen-and-content-offering)
   - 4.1 [Desktop Operations Control Panel (`MLBasedNids.exe`)](#41-desktop-operations-control-panel-mlbasednidsexe)
     - 4.1.1 [Shell, Window Controls & Top Supervisor Action Bar](#411-shell-window-controls--top-supervisor-action-bar)
     - 4.1.2 [Live Top KPI Metric Stat Cards](#412-live-top-kpi-metric-stat-cards)
     - 4.1.3 [Tab 1: Server Console Logs (`>_ Server Console Logs`)](#413-tab-1-server-console-logs--_server-console-logs)
     - 4.1.4 [Tab 2: Active Logged-In Sessions (`👥 Active Logged-In Sessions`)](#414-tab-2-active-logged-in-sessions--active-logged-in-sessions)
     - 4.1.5 [Tab 3: Analyst Accounts Supervisor (`🛡 Analyst Accounts`)](#415-tab-3-analyst-accounts-supervisor--analyst-accounts)
     - 4.1.6 [Tab 4: System Operations & Audit Trail (`📄 System Audit Logs`)](#416-tab-4-system-operations--audit-trail--system-audit-logs)
   - 4.2 [Web Security Operations Center (Web Portal)](#42-web-security-operations-center-web-portal)
     - 4.2.1 [Authentication Gateway & Security Cooldown Portal (`/login`)](#421-authentication-gateway--security-cooldown-portal-login)
     - 4.2.2 [Global Shell, Brand Header & Quick Navigation (`base.html`)](#422-global-shell-brand-header--quick-navigation-basehtml)
     - 4.2.3 [SOC Operational Command Dashboard (`/dashboard`)](#423-soc-operational-command-dashboard-dashboard)
     - 4.2.4 [Traffic Monitor & Deep Flow Inspector (`/traffic`)](#424-traffic-monitor--deep-flow-inspector-traffic)
     - 4.2.5 [Mitigation & Defense Orchestration Console (`/mitigation`)](#425-mitigation--defense-orchestration-console-mitigation)
     - 4.2.6 [Incident Containment & Firewall Execution Modal](#426-incident-containment--firewall-execution-modal)
     - 4.2.7 [Machine Learning Benchmarks & Model Evaluation (`/evaluation`)](#427-machine-learning-benchmarks--model-evaluation-evaluation)
     - 4.2.8 [ISO/IEC 25010:2023 Software Quality Evaluation (`/iso25010`)](#428-isoiec-250102023-software-quality-evaluation-iso25010)
     - 4.2.9 [Operator Profile & Credential Management (`/profile`)](#429-operator-profile--credential-management-profile)
5. [Complete Master Reference of Every Button, Control, and Modal](#5-complete-master-reference-of-every-button-control-and-modal)
6. [Attack Taxonomy & Public Benchmark Dataset Mapping](#6-attack-taxonomy--public-benchmark-dataset-mapping)
7. [Deployment, Driver Prerequisites & Operational Workflows](#7-deployment-driver-prerequisites--operational-workflows)

---

## 1. Executive Summary & Problem Statement

### 1.1 The Cybersecurity Problem
Modern enterprise infrastructures face an unprecedented volume of polymorphic and zero-day cyber attacks. Traditional Network Intrusion Detection Systems (NIDS) rely overwhelmingly on **static signature databases** (e.g., Snort, Suricata rules). While effective against previously cataloged exploits, signature engines suffer from critical, systemic limitations:
- **Zero-Day Vulnerability Blindness:** Any attack utilizing altered shellcode, polymorphic packers, obfuscated arguments, or randomized high ports evades static signature patterns entirely.
- **High Operational Overhead & Latency Lag:** Signatures require constant manual updates by SOC engineers, introducing a dangerous vulnerability gap between vulnerability disclosure and signature rollout.
- **Payload Encryption Blindness:** The rapid adoption of end-to-end TLS 1.3 and SSH traffic makes deep packet payload inspection increasingly infeasible without intrusive SSL/TLS interception proxies.
- **Resource Heaviness in Modern Deep Learning:** Contemporary research frequently proposes Deep Learning (CNN, LSTM, Transformer) architectures for anomaly detection. While exhibiting high theoretical accuracy, these models require dedicated GPUs, consume hundreds of megabytes of RAM, and introduce inference latencies of 20–100 milliseconds per connection—rendering them completely impractical for line-rate monitoring on edge firewalls, branch office routers, or commodity SOC workstations.

### 1.2 The ML-NIDS Solution
**ML-Based NIDS** resolves these challenges by fusing **real-time statistical flow extraction** with an ultra-lightweight **Random Forest Classifier**:
1. **Payload-Agnostic Flow Analysis:** Instead of reading plaintext packet payloads, the engine classifies connections exclusively through **bidirectional statistical metrics** (packet rates, byte volume ratios, inter-arrival time jitter, TCP flag distributions, and window dynamics). This ensures high-accuracy threat detection even on encrypted channels.
2. **Sub-Millisecond Inference Speed:** Achieves an inference latency of **~0.04 ms per flow** (~25,000 flows/sec per CPU core), guaranteeing zero buffering bottlenecks during gigabit traffic bursts.
3. **Ultra-Low Memory Footprint:** Operates under **< 25 MB RAM**, enabling full SOC supervisor deployment on modest hardware without GPU accelerators.
4. **Actionable Containment Automation:** Beyond passive alerting, the system maps detections to standardized Common Weakness Enumeration (**CWE**) profiles and generates copy-and-paste or one-click automated firewall containment rules for **Windows Defender Firewall (`netsh`)**, **Linux `iptables`/`nftables`**, and **Cisco IOS ACLs**.

---

## 2. End-to-End System Architecture & Data Flow

### 2.1 Functional Architectural Tiers
The system architecture decouples network capture, stream reconstruction, ML inference, database persistence, and presentation into four distinct, asynchronous layers:

```
[ PHYSICAL / VIRTUAL NETWORK INTERFACES (Ethernet / Wi-Fi / Loopback) ]
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 1. KERNEL PACKET CAPTURE & DISSECTION TIER (Scapy / Npcap / WinPcap)        │
│ - Operates in promiscuous mode to intercept raw Ethernet/IP/TCP/UDP frames  │
│ - Thread-safe ring buffer: collections.deque(maxlen=1000)                   │
│ - Completely decouples network line capture from disk and ML processing     │
└─────────────────────────────────────┬───────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 2. BIDIRECTIONAL FLOW EXTRACTION & FEATURE ENGINE (core/flow_extractor.py)  │
│ - Reconstructs packets into bidirectional 5-tuple conversations             │
│ - Extracts 26 standardized statistical metrics (UNSW-NB15 & CICIDS2017)     │
│ - Flushes flows on FIN/RST termination, packet counts (500), or idle (2.0s) │
└─────────────────────────────────────┬───────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│ 3. ML INFERENCE, MITIGATION & PERSISTENCE TIER (core/ml_engine.py, DB)      │
│ - Vectorization & Standard Scaling (scikit-learn pipeline)                  │
│ - Parallel Random Forest Classification (~0.04 ms latency)                  │
│ - Severity scoring & multi-platform firewall syntax generator               │
│ - SQLite3 ACID persistence: system_logs, incident_logs, mitigation_actions  │
└─────────────────────────────────────┬───────────────────────────────────────┘
                                      │
                         ┌────────────┴────────────┐
                         ▼                         ▼
┌──────────────────────────────────┐ ┌────────────────────────────────────────┐
│ 4A. DESKTOP OPERATIONS PANEL     │ │ 4B. WEB SOC INTERFACE & REST API       │
│ - WinForms MLBasedNids.exe (C#)  │ │ - Flask WSGI Application (Python 3.11) │
│ - Host supervisor & LAN IP badge │ │ - Live Chart.js throughput streams     │
│ - Session supervisor & 30s lock  │ │ - Real-time threat containment modal   │
│ - Analyst account cap (max 5)    │ │ - Model benchmark & evaluation suite   │
│ - Audit log CSV export engine    │ │ - ISO/IEC 25010 radar review dashboard │
└──────────────────────────────────┘ └────────────────────────────────────────┘
```

### 2.2 Data Flow Pipeline & State Synchronization
1. **Network Ingestion:** `core/sniffer.py` captures frames from the data link layer and deposits raw descriptors into an in-memory queue.
2. **Session Aggregation:** `core/flow_extractor.py` matches forward and backward frames using a normalized 5-tuple key:
   $$\text{Key} = (\min(\text{IP}_1, \text{IP}_2), \max(\text{IP}_1, \text{IP}_2), \min(\text{Port}_1, \text{Port}_2), \max(\text{Port}_1, \text{Port}_2), \text{Protocol})$$
3. **Vector Transformation:** Upon flow termination, 26 flow attributes are calculated and normalized using pre-trained mean ($\mu$) and standard deviation ($\sigma$) parameters stored in `models/scaler.joblib`.
4. **Ensemble Classification:** The scaled vector is passed to `models/random_forest_nids.joblib`. If classified as malicious, an incident record is logged in SQLite (`incident_logs`), an audit event is registered in `system_logs`, and real-time alerts are dispatched to the web interface and desktop controller.

---

## 3. Core Processing Engines & Pipelines

### 3.1 Live Packet Capture Engine (Scapy / Kernel Driver Pipeline)
- **Primary Source File:** `core/sniffer.py`
- **What It Does:** Captures live Ethernet frames crossing physical or virtual network interfaces in real time.
- **What It Is For:** Provides the raw sensory input that allows the intrusion detection system to observe real network activity without relying on synthetic replayed PCAP files.
- **Problem It Solves:** Eliminates packet-loss during sudden traffic spikes by separating packet capture from machine learning inference.
- **How It Works:**
  - Employs a dedicated background thread running `scapy.all.sniff()`.
  - Interfaces directly with the Windows kernel via **Npcap** or **WinPcap** API drivers (`wpcap.dll`).
  - Implements an asynchronous ring buffer using Python's `collections.deque(maxlen=1000)`. If ML processing slows down momentarily, raw packets remain buffered without crashing the application.
  - Exposes programmatic control through `SnifferManager.start()` and `SnifferManager.stop()`, returning the active interface name and live packet counters.

### 3.2 Bidirectional Flow Extractor (26 Statistical Feature Vectors)
- **Primary Source File:** `core/flow_extractor.py`
- **What It Does:** Aggregates individual, disjointed packets into coherent, two-way communication sessions (flows) and computes 26 behavioral features.
- **What It Is For:** Transforms low-level raw network packets into mathematical feature vectors compatible with machine learning classification algorithms.
- **Problem It Solves:** Eliminates dependence on unencrypted packet payloads, allowing detection of encrypted attacks (TLS/SSH) while massively reducing the volume of data that the ML model must evaluate.
- **How It Works:**
  - Maintains an in-memory hash table of active flows keyed by the canonical 5-tuple.
  - Automatically identifies flow direction (forward source-to-destination vs reverse destination-to-source).
  - Emits completed flows to the inference engine upon meeting any of three conditions:
    1. **Handshake Termination:** Arrival of a TCP `FIN` or `RST` flag.
    2. **Buffer Capacity:** Flow packet count reaches `FLOW_MAX_PACKETS` (default: 500).
    3. **Inactivity Timeout:** Flow idle duration exceeds `FLOW_TIMEOUT_SECONDS` (default: 2.0s).
  - **The 26 Extracted Features:**
    1. `dur`: Flow duration in seconds.
    2. `proto`: Protocol numerical identifier (TCP=6, UDP=17, ICMP=1).
    3. `sbytes`: Total payload bytes sent by the source.
    4. `dbytes`: Total payload bytes sent by the destination.
    5. `sttl`: Time-To-Live value of source packets.
    6. `dttl`: Time-To-Live value of destination packets.
    7. `sloss`: Source packets dropped or retransmitted.
    8. `dloss`: Destination packets dropped or retransmitted.
    9. `Sload`: Source bits per second.
    10. `Dload`: Destination bits per second.
    11. `Spkts`: Total count of forward packets.
    12. `Dpkts`: Total count of backward packets.
    13. `swin`: Source TCP advertisement window size.
    14. `dwin`: Destination TCP advertisement window size.
    15. `stcpb`: Source TCP base sequence number.
    16. `dtcpb`: Destination TCP base sequence number.
    17. `smeansz`: Mean packet size transmitted by source.
    18. `dmeansz`: Mean packet size transmitted by destination.
    19. `trans_depth`: Pipelined HTTP transaction depth.
    20. `res_bdy_len`: HTTP response content body length.
    21. `Sjit`: Source inter-arrival time jitter in milliseconds.
    22. `Djit`: Destination inter-arrival time jitter in milliseconds.
    23. `Stime`: Flow start Unix timestamp.
    24. `Ltime`: Flow last-packet Unix timestamp.
    25. `tcprtt`: TCP round-trip time ($SYN \rightarrow SYN\text{-}ACK \rightarrow ACK$).
    26. `synack`: Elapsed duration between $SYN$ and $SYN\text{-}ACK$.

### 3.3 Lightweight Machine Learning Inference Engine
- **Primary Source Files:** `core/ml_engine.py`, `models/random_forest_nids.joblib`, `models/scaler.joblib`
- **What It Does:** Executes real-time statistical inference on completed flows to classify them as either `Normal` or one of five critical attack categories: `DoS / DDoS`, `PortScan`, `Brute Force`, `Web Attack`, or `Botnet`.
- **What It Is For:** Provides intelligent, adaptive anomaly detection capable of flagging zero-day variants and non-signature attack patterns at wire speed.
- **Problem It Solves:** Replaces slow, resource-heavy deep learning architectures (which require GPUs and exhibit high latency) with an ultra-fast ensemble model that runs smoothly on low-power host CPUs.
- **How It Works:**
  - Loads an optimized `RandomForestClassifier` (100 estimators, max depth 15) pre-trained on pooled records from **UNSW-NB15** and **CICIDS2017**.
  - Vectorizes the 26 features into a 64-bit floating point array and scales them via standard Z-score normalization ($z = \frac{x - \mu}{\sigma}$).
  - Executes parallel decision tree voting to produce a class label, confidence probability ($0.0 - 1.0$), and execution latency.
  - Typical inference latency is **~0.04 ms per flow** (~25,000 flows/second per CPU core) with memory consumption under **25 MB RAM**.

### 3.4 Defense-in-Depth Mitigation & Multi-Platform Firewall Generator
- **Primary Source File:** `core/mitigation_engine.py`
- **What It Does:** Translates identified threat classifications into standardized risk assessments, Common Weakness Enumeration (CWE) mappings, and vendor-neutral firewall containment syntax.
- **What It Is For:** Bridges the operational gap between detection and remediation, equipping SOC operators with immediate, ready-to-deploy containment rules.
- **Problem It Solves:** Prevents manual copy-paste errors and delay during active cyber attacks by automatically generating exact syntax for Windows, Linux, and enterprise routing gear.
- **How It Works:**
  - Evaluates the detected attack category against a defense-in-depth rule matrix:
    - **DoS / DDoS (CWE-400, Risk 9.0/10):** Generates rate-limiting commands and drops offending source IPs.
    - **PortScan (CWE-200, Risk 6.5/10):** Blocks IP across all ports and throttles ICMP sweeps.
    - **Brute Force (CWE-307, Risk 8.5/10):** Restricts inbound access on authentication ports (SSH: 22, RDP: 3389).
    - **Web Attack (CWE-89/79, Risk 9.5/10):** Blocks web access targeting ports 80, 443, and 8080.
    - **Botnet C2 (CWE-829, Risk 9.8/10):** Isolates the compromised local host and terminates outbound egress to C2 nodes.
  - Synthesizes exact commands for:
    - **Windows Defender Firewall:** `netsh advfirewall firewall add rule name="ML-NIDS Block [IP]" dir=in action=block remoteip=[IP]`
    - **Linux iptables:** `iptables -I INPUT -s [IP] -j DROP`
    - **Cisco IOS ACL:** `access-list 100 deny ip host [IP] any`
  - In Windows environments, administrators can execute the `netsh` rule directly with a single click from the SOC dashboard.

### 3.5 Session Security, Single-Session Enforcement & 30-Second Lockout Engine
- **Primary Source Files:** `core/session_manager.py`, `routes/auth_routes.py`, `app.py`, `config.py`
- **What It Does:** Enforces strict cryptographic session boundaries, single-active-session per account across different devices, and an automated 30-second security cooldown timeout when sessions are administrative terminated.
- **What It Is For:** Prevents credential sharing, hijacked sessions, and brute-force re-authentication attacks following an administrative eviction.
- **Problem It Solves:**
  - In shared SOC environments, multiple analysts often attempt to log in using the same master account simultaneously, creating accountability blind spots.
  - When an admin forcibly terminates a compromised session, the attacker would normally be able to immediately re-enter credentials and regain access.
- **How It Works:**
  - **Ephemeral Server Instance ID:** On every server startup, `config.py` generates a cryptographically random `SERVER_INSTANCE_ID = secrets.token_hex(16)`. If the local server restarts, all legacy session cookies are rejected, cleanly redirecting browsers to `/login?reason=restarted`.
  - **Single Device per Account (`ActiveSessionManager`):**
    - The `admin` and `analyst` accounts can be logged in concurrently from different workstations.
    - However, attempting to log in with an account that is already active on a different device IP is strictly **blocked**, returning a descriptive error showing the currently active IP.
    - Re-authenticating on the *same device IP* is permitted and seamlessly updates the session token.
    - Clicking **Log Out** immediately clears the active session record (0-second delay).
  - **30-Second Administrative Lockout:**
    - When a session is evicted via the Desktop Control Panel, `ActiveSessionManager.terminate_session()` flags the account and sets an expiration timestamp: `_terminated_timeouts[username] = time.time() + 30`.
    - The evicted user's browser is redirected to `/login?reason=terminated&u=[username]`, displaying:
      > *"Session terminated by the admin. A 30-second security timeout is in effect — please wait X second(s) before logging in again."*
    - If the user attempts to submit credentials on `/login` during the 30-second lockout:
      > *"Login Prohibited: Account '[user]' was terminated by the administrator. A 30-second security timeout is in effect. You cannot log in for X more second(s). Please wait."*
    - A client-side JavaScript countdown timer ticks down the remaining seconds live in the browser. When it reaches 0, the notice updates to allow login.

### 3.6 Desktop Operations Control Panel (Host Process Supervisor)
- **Primary Source Files:** `installer/Launcher.cs`, `installer/MLBasedNids.exe`, `routes/control_panel_routes.py`, `core/admin_cli.py`
- **What It Does:** Serves as the central host controller and desktop supervisory console for the ML-NIDS platform, managing background server processes, active logins, analyst accounts, and audit exports.
- **What It Is For:** Provides a native, zero-dependency Windows desktop GUI (similar to the XAMPP Control Panel) that allows system administrators to operate the backend without typing terminal commands.
- **Problem It Solves:** Eliminates accidental console closures, provides visual feedback on host server health, prevents duplicate process conflicts, and allows full system administration even when the web server is offline.
- **How It Works:**
  - Compiled directly from C# source via .NET Framework 4.0 `csc.exe` (`/target:winexe`) with custom manifest, high-DPI scaling, and dark-theme window attributes.
  - **Process Supervision:** Manages the Flask application as an asynchronous child subprocess (`python -u app.py`), capturing standard output and error streams in real time.
  - **Single-Instance Mutex:** Creates a named global Windows Mutex (`Global\MLBasedNids_ControlPanel_SingleInstance_Mutex`). If a second instance is launched, it brings the existing window to the foreground and exits.
  - **Shutdown Interception:** Intercepts `FormClosing`. If the local web server is still actively hosting, it blocks window closure with a warning: *"The ML-Based NIDS server is currently running. Please stop the local server before closing."*
  - **LAN IP Detection:** Automatically detects the machine's primary local network IP (e.g. `192.168.1.100`) via UDP socket interrogation (`8.8.8.8:80`) and surfaces it in the title card and web portal links instead of generic `127.0.0.1`.
  - **Dual-Mode Operation:** When the server is online, it communicates via local REST endpoints (`/api/control/*`). If the server is stopped, it seamlessly executes direct database commands through `core/admin_cli.py`.

### 3.7 System Audit Logs, Lifetime Metrics & RFC 4180 CSV Export Engine
- **Primary Source Files:** `database/models.py` (`SystemLogModel`), `routes/control_panel_routes.py`, `core/admin_cli.py`
- **What It Does:** Immutably records all operator actions, maintains lifetime event counters, and generates RFC 4180-compliant CSV exports across selectable time windows.
- **What It Is For:** Provides enterprise-grade non-repudiation, regulatory compliance auditing, and offline forensic analysis.
- **Problem It Solves:** Solves the challenge of WinForms memory bloat by displaying the latest 150 events in the desktop grid while tracking the true lifetime count in the KPI card, and enables operators to dump forensic audit logs on demand.
- **How It Works:**
  - Every security-critical action triggers `SystemLogModel.log(username, role, action_type, description, client_ip)`.
  - Action categories include: `AUTH_LOGIN`, `AUTH_LOGOUT`, `MITIGATION_EXECUTE`, `SIMULATION_TRIGGER`, `SESSION_TERMINATE`, `ANALYST_CREATE`, `ANALYST_DELETE`, and `CREDENTIAL_UPDATE`.
  - **Lifetime KPI vs Fast Table Display (Option A):**
    - The top KPI card queries `SELECT COUNT(*) FROM system_logs` to display the exact lifetime count (e.g. `446`, `1,842`).
    - The DataGridView displays the 150 most recent records (`LIMIT 150`), ensuring zero latency or sluggishness during scrolling.
  - **CSV Export Engine:**
    - Supports three distinct timeframes:
      1. `24h`: `WHERE datetime(timestamp) >= datetime('now', '-24 hours')`
      2. `7d`: `WHERE datetime(timestamp) >= datetime('now', '-7 days')`
      3. `all`: Complete lifetime database records.
    - Generates standard CSV with headers: `ID,Timestamp (UTC),Username,Role,Action Type,Description,Client IP`.
    - Integrated with a desktop dropdown menu and Windows `SaveFileDialog`. Works online via `/api/control/logs/export` or offline via `core/admin_cli.py export-logs`.

---

## 4. Master Tour of Every Tab, Screen, and Content Offering

### 4.1 Desktop Operations Control Panel (`MLBasedNids.exe`)

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│ 🛡️ ML-BASED NIDS Lightweight Real-Time Operations Controller                     [ — ]   [ ✕ ] │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│ [ Server Host IP ]  [ Active Sessions ]  [ Analyst Accounts ]  [ System Audit Logs ]  [ HOST ON ]│
│   192.168.1.100 ●           2                   2 / 5                 446             Port: 5000 │
│                                                                                       [ STOP ]   │
├──────────────┬───────────────────────────────────────────────────────────────────────────────────┤
│ >_ Console   │  [ >_ Terminal Output Stream ]                           [● Auto-Scroll] [Clear]  │
│ 👥 Sessions  │  -------------------------------------------------------------------------------- │
│ 🛡️ Analysts  │  [*] Starting ML-Based NIDS Server on http://127.0.0.1:5000                       │
│ 📄 Logs      │  [*] Npcap packet capture driver loaded successfully.                             │
│              │  127.0.0.1 - - [12/Nov/2026 00:15:22] "GET /api/stats HTTP/1.1" 200 -             │
└──────────────┴───────────────────────────────────────────────────────────────────────────────────┘
```

#### 4.1.1 Shell, Window Controls & Top Supervisor Action Bar
- **Custom Frameless Title Bar:** Dark theme title header with branded shield icon and subtitle. Allows dragging the window smoothly across desktop screens via Windows `WM_NCLBUTTONDOWN`.
- **Minimize Button (`—`):** Minimizes the Control Panel window to the Windows taskbar.
- **Close Button (`✕`):**
  - **What It Does:** Safely terminates the supervisory application.
  - **Safety Check:** If the background web server is still actively running, it intercepts the close event and alerts the operator to stop the server first, preventing orphaned Python background processes on Port 5000.
- **Start / Stop Server Button (`btnToggleServer`):**
  - **What It Does:** Spawns or terminates the backend Flask web server process (`app.py`).
  - **Color State:**
    - **Stopped:** Rendered in **Emerald Green** (`#22c55e`) labeled `▶  Start Server`.
    - **Running:** Rendered in **Danger Red** (`#dc2626`) labeled `■  Stop Server`.
  - **How It Works:** On launch, invokes `python -u app.py`. On stop, dispatches standard process tree termination, ensuring Port 5000 is cleanly freed.
- **Open Web Portal Button (`btnOpenPortal`):**
  - **What It Does:** Launches the default web browser to the server's home dashboard (`http://<LAN_IP>:5000`).
  - **Enabled State:** Disabled (greyed out) when the server is stopped; automatically enables when the server is running.
- **Host Status Badge (`pnlHostStatusBadge`):**
  - Displays a live pulsing status indicator: Green (`HOST ONLINE`) with Port 5000 and operating PID when active; Grey (`HOST OFFLINE`) when stopped.

#### 4.1.2 Live Top KPI Metric Stat Cards
Located directly below the title bar, these four stat cards provide high-level host telemetry at a glance:
1. **Server Console Logs Card (`card1`):** Displays the detected LAN IP address of the host machine (e.g., `192.168.1.100 ●`) with a live status indicator dot.
2. **Active Sessions Card (`card2`):** Displays the total number of currently authenticated web sessions. Updates every 1.0s via periodic background polling.
3. **Analysis Accounts Card (`card3`):** Displays the current number of provisioned analyst accounts against the hard ceiling (e.g. `2 / 5`).
4. **System Audit Logs Card (`card4`):** Displays the **total lifetime audit events count** stored in the SQLite database (e.g. `446`), formatted with digit grouping.

#### 4.1.3 Tab 1: Server Console Logs (`>_ Server Console Logs`)
- **What It Does:** Displays real-time stdout and stderr log streams directly from the running Python process in a dark monospace terminal box.
- **What It Is For:** Enables operators to inspect incoming HTTP requests, packet sniffer events, database operations, and error traces without needing an external command prompt.
- **Controls & Buttons:**
  - **Terminal Output Stream:** Monospace `RichTextBox` styled with Consolas font and dark background.
  - **Auto-Scroll Toggle Switch (`chkAutoScroll`):** A custom sliding switch. When enabled (green), the terminal automatically snaps to the newest log entries. When disabled (grey), scrolling is paused so operators can read past log entries.
  - **Clear Console Button (`btnClearConsole`):** Clears the active text buffer in the terminal view.

#### 4.1.4 Tab 2: Active Logged-In Sessions (`👥 Active Logged-In Sessions`)
- **What It Does:** Provides real-time visibility into every user authenticated to the web portal across local and remote devices, with instant termination controls.
- **What It Is For:** Allows administrators to detect duplicate logins, monitor analyst activity, and immediately evict unauthorized or compromised accounts.
- **Header Controls & Buttons:**
  - **Title & Description:** Displays `Active Authenticated Sessions (Single-Session Enforcement)` with an explanation of multi-device session policies.
  - **`⟳ Refresh` Button (`btnRefreshSessions`):** Manually queries `/api/control/status` to immediately synchronize active sessions.
  - **`✕ Terminate Selected` Button (`btnTerminateSelected`):**
    - **What It Does:** Forcibly terminates the highlighted session and places that user account on a 30-second security lockout.
    - **Dynamic State:** Automatically **greys out** (`#64748b` on dark slate) when nothing is selected. Activates in solid red with a hand cursor as soon as an active session row is selected.
  - **`⚠ Terminate All` Button (`btnTerminateAll`):**
    - **What It Does:** Forcibly evicts all active sessions across all devices in a single click, placing all terminated users on a 30-second security cooldown.
- **DataGridView Table Features:**
  - **Columns:** Checkbox (`colCheck`), Username (`colUsername`), Role (`colRole`), Client IP (`colIp`), Browser / Device (`colUa`), Login Timestamp (`colLoginTime`), and Last Heartbeat (`colLastActive`).
  - **Interactive Toggle-Selection & Deselection:** Clicking an unselected row or its checkbox selects it and displays `[✓]`. Clicking the already selected row again toggles it off and unchecks it. Clicking empty space below the rows also cleanly deselects the current row.
  - **Placeholder Safety:** Non-interactive rows like `"(No Active Sessions)"` or `"Server Stopped"` cannot be selected.

#### 4.1.5 Tab 3: Analyst Accounts Supervisor (`🛡 Analyst Accounts`)
- **What It Does:** Manages analyst user accounts, enforces the 5-analyst ceiling, and provisions credentials.
- **What It Is For:** Allows SOC administrators to delegate read-only access to analysts while preventing account sprawl.
- **Header Controls & Buttons:**
  - **Slot Usage Counter (`lblAnalystSlotCount`):** Displays text such as `Current Analyst Accounts: 2 of 5 Slots Used`.
  - **Visual Slot Badges (`pnlSlotBadges`):** Five visual pill badges indicating slot allocation (green for used slots, dark outline for available slots).
  - **`🗑 Delete Selected Analyst` Button (`btnDeleteAnalyst`):**
    - **What It Does:** Deletes the highlighted analyst account from the SQLite database and terminates their active session if logged in.
    - **Dynamic State:** Automatically **greys out** when nothing is selected or when the protected `admin` account is selected. Activates in red only when a valid analyst account is highlighted.
- **Provisioning Panel (Bottom Bar):**
  - **Username Field (`txtNewAnalystUser`):** Textbox for entering a new analyst username (enforces 3–30 characters).
  - **Password Field (`txtNewAnalystPass`):** Masked textbox for entering credentials (minimum 6 characters).
  - **Show Checkbox (`chkShowPassword`):** Toggles password masking to verify typed characters.
  - **`+ Add Analyst Account` Button (`btnAddAnalyst`):** Submits the new account to the database via API or direct CLI, updating the visual slot badges.
- **DataGridView Table:**
  - Columns: Checkbox (`colCheck`), User ID (`colId`), Username (`colUsername`), Role (`colRole`), and Created Date (`colCreated`). Features toggle-selection and deselecting on empty space.

#### 4.1.6 Tab 4: System Operations & Audit Trail (`📄 System Audit Logs`)
- **What It Does:** Displays a chronological audit log of all security events, mitigations, logins, and administrative operations.
- **What It Is For:** Provides compliance reporting, incident tracing, and forensic verification.
- **Header Controls & Buttons:**
  - **`Filter Action` Dropdown (`cmbLogFilter`):** Filters the displayed table by event type (`ALL ACTIONS`, `AUTH_LOGIN`, `AUTH_LOGOUT`, `MITIGATION_EXECUTE`, `SIMULATION_TRIGGER`, `SESSION_TERMINATE`, `ANALYST_CREATE`, `ANALYST_DELETE`, `CREDENTIAL_UPDATE`).
  - **`⟳ Refresh` Button (`btnRefreshLogs`):** Re-fetches the latest 150 audit entries and updates the lifetime KPI card.
  - **`📥 Export CSV ▾` Dropdown Button (`btnExportLogs`):**
    - **What It Does:** Opens a dark-themed popup menu allowing one-click export of system audit trails to RFC 4180 CSV files.
    - **Menu Options:**
      - 🕒 **Last 24 Hours (.csv)**: Exports all events logged in the last 24 hours (`audit_logs_24h_YYYYMMDD_HHMMSS.csv`).
      - 📅 **Last Week / 7 Days (.csv)**: Exports all events logged in the last 7 days (`audit_logs_7d_YYYYMMDD_HHMMSS.csv`).
      - 📁 **Whole Time Logs (.csv)**: Dumps the entire lifetime database table (`audit_logs_all_YYYYMMDD_HHMMSS.csv`).
    - Opens a standard Windows `SaveFileDialog` with prefilled filenames and shows a completion summary dialog upon saving.
- **DataGridView Table:**
  - Columns: Event ID, Timestamp (UTC), Username, Role, Action Type (color-coded badge), Audit Event Description, and Client IP. Auto-sized to fit the window with zero horizontal scrollbars.

---

### 4.2 Web Security Operations Center (Web Portal)

#### 4.2.1 Authentication Gateway & Security Cooldown Portal (`/login`)
- **What It Does:** Authenticates users, issues cryptographically signed session tokens, enforces single-device session policies, and manages administrative lockout timers.
- **What It Is For:** Protects the SOC portal from unauthorized network access.
- **Elements & Buttons:**
  - **Username & Password Inputs:** Autofocused username field and masked password input.
  - **Sign In Button:** Submits credentials via HTTP POST to `/login`.
  - **Quick Demo Credentials Buttons:**
    - `Admin (Full Control)`: Instantly fills `admin` / `admin123`.
    - `Analyst (Read Only)`: Instantly fills `analyst` / `analyst123`.
  - **Single Active Session Conflict Notice:** If an account is already logged in on another device, displays an alert with the active device IP and blocks sign-in.
  - **30-Second Security Lockout Banner & Live Countdown:**
    - When redirected after an administrative eviction, displays a warning banner indicating that a 30-second security cooldown is in effect.
    - If a user tries to sign in before the timer expires, displays an error prohibiting login and showing remaining seconds.
    - A client-side JavaScript countdown timer ticks down the seconds live in the browser, alerting the user when the timeout has expired.

#### 4.2.2 Global Shell, Brand Header & Quick Navigation (`base.html`)
- **What It Does:** Renders the persistent navigation bar across all authenticated web pages.
- **Elements & Controls:**
  - **Brand Logo & Title:** Shield radar logo with link to `/dashboard`.
  - **Mobile Hamburger Toggle (`#mobile-nav-toggle`):** Expands or collapses the navigation menu on mobile viewports ($\le 992\text{px}$).
  - **Navigation Links:** Direct links to `Dashboard`, `Traffic Monitor`, `Mitigation`, `Evaluation`, and `ISO 25010 Review`.
  - **Live Sniffer Indicator (`#live-indicator-container`):** Displays a pulsing green dot when live sniffing is active, a static dot when idle, and a warning if offline.
  - **User Profile Pill (`.user-profile-btn`):** Displays username and role badge (`ADMIN` or `ANALYST`) and links to `/profile`.
  - **Log Out Button (`.user-logout-btn`):** Red button that clears the session cookie and immediately releases the user's active session slot.

#### 4.2.3 SOC Operational Command Dashboard (`/dashboard`)
- **What It Does:** Acts as the primary executive monitoring cockpit, displaying real-time traffic statistics, throughput charts, active alerts, and sniffer controls.
- **Top Metric Cards:**
  - **Packets Sniffed:** Real-time count of captured packets and current packets-per-second (PPS).
  - **Bidirectional Flows:** Number of reconstructed 5-tuple conversations and active buffer count.
  - **Threat Incidents:** Total malicious flows classified by the ML engine.
  - **Model Latency:** Inference speed per flow in milliseconds (~0.04 ms).
- **Attack Simulation Matrix (6 Quick-Launch Buttons):**
  - `Benign HTTP/DNS`: Injects 5 normal web/DNS flows for baseline testing.
  - `DoS SYN Flood`: Injects high-rate TCP SYN packets without ACK handshakes.
  - `PortScan Sweep`: Injects rapid sequential port reconnaissance packets.
  - `SSH Brute Force`: Injects dictionary authentication attempts on port 22.
  - `SQLi / Web Exploit`: Injects malicious HTTP SQL injection and XSS payloads.
  - `Botnet C2 Beacon`: Injects periodic command-and-control beacon packets.
- **Visual Charts & Feed Tables:**
  - **Traffic Throughput Chart:** Live dual-axis Chart.js spline graph displaying Packets/sec and Kilobytes/sec over time.
  - **Threat Distribution Doughnut Chart:** Real-time percentage breakdown of detected threat categories vs benign flows.
  - **Sniffer Control Card:** Displays monitored interface and status. Includes the unified `Start Live Sniffer` / `Stop Sniffer` toggle button (Admin only).
  - **Live High-Severity Alert Table:** Real-time stream of incoming threat detections with timestamps, attacker IPs, severity ratings, and an **`Inspect & Mitigate`** button.

#### 4.2.4 Traffic Monitor & Deep Flow Inspector (`/traffic`)
- **What It Does:** Provides granular, packet-by-packet and flow-by-flow network protocol inspection.
- **Components & Controls:**
  - **Traffic Simulation Workbench:** Dropdown to select any attack scenario, numeric input for burst count (1–25), and an **`Inject & Analyze Flows`** button.
  - **Raw Intercepted Packets Feed Table:** Displays incoming raw packets with timestamp, protocol, source IP:Port, destination IP:Port, and byte length.
  - **Extracted Bidirectional Flows Table:** Displays completed 5-tuple conversations with duration, packet counts, byte counts, and ML classification badges.
  - **26-Feature Deep Inspection Drawer:** Clicking any flow expands a comprehensive drawer showing all 26 extracted statistical features (`dur`, `sbytes`, `dbytes`, `sttl`, `dttl`, `Sjit`, `Djit`, `tcprtt`, `synack`, etc.).

#### 4.2.5 Mitigation & Defense Orchestration Console (`/mitigation`)
- **What It Does:** Serves as the SOC containment center for reviewing threat playbooks, tracking incident remediation, and executing firewall blocks.
- **Components & Controls:**
  - **Summary Metric Counters:** Active Threats, Mitigated Incidents, Mitigation Rules, and Supported Platforms.
  - **Security Incidents Table:** Lists all logged incidents with severity ratings, timestamps, and target IPs. Features **`Inspect Plan`** and **`Block IP`** action buttons.
  - **Defense-in-Depth Rule Matrix:** Visual cards detailing CWE IDs, risk scores, containment objectives, and formatted firewall syntax for every attack category.
  - **Mitigation Execution Audit Trail Table:** Immutable log of past firewall block executions, showing timestamp, incident ID, target IP, executed syntax, operator username, and status.

#### 4.2.6 Incident Containment & Firewall Execution Modal
- **What It Does:** An interactive containment pop-up modal triggered by clicking **`Inspect & Mitigate`** or **`Inspect Plan`**.
- **Content:**
  - **Attack Diagnostics:** Attack category, severity badge, ML confidence percentage, CWE identifier, and 5-tuple conversation details.
  - **Step-by-Step Response Playbook:** Prescribed incident handling instructions tailored to the attack type.
  - **Multi-Platform Firewall Syntax:** Pre-generated commands for Windows Netsh, Linux iptables, and Cisco IOS ACL.
  - **`Copy Syntax` Button:** Copies the active firewall command directly to the operating system clipboard.
  - **`Execute Firewall Block Rule` Button (Admin Only):** Directly executes the `netsh` rule on the local host firewall, marks the incident as `Mitigated`, and logs the containment to the audit trail.
  - **`Close (✕)` Button:** Dismisses the modal overlay.

#### 4.2.7 Machine Learning Benchmarks & Model Evaluation (`/evaluation`)
- **What It Does:** Provides empirical benchmarking, algorithmic validation, and model retraining controls.
- **Components & Controls:**
  - **Top Metric Cards:** Random Forest Accuracy (~99.8%), Precision/Recall/F1-Score, Inference Latency (~0.04 ms), and ROC-AUC Score.
  - **Algorithm Benchmark Comparison Table:** Benchmarks Random Forest against Decision Tree (CART) and Extra Trees across accuracy, latency, training time, and memory usage.
  - **`Retrain & Re-evaluate` Button (Admin Only):** Triggers an automated retraining pipeline on `data/unsw_nb15_sample.csv` and `data/cicids2017_sample.csv`, serializes new `joblib` artifacts, and refreshes metrics.
  - **Binary Confusion Matrix:** 2x2 visual heatmap detailing True Positives (TP), True Negatives (TN), False Positives (FP), and False Negatives (FN).
  - **ROC & Precision-Recall Curves:** Visualizations demonstrating class separability and precision-recall trade-offs.

#### 4.2.8 ISO/IEC 25010:2023 Software Quality Evaluation (`/iso25010`)
- **What It Does:** Implements a standardized software product quality evaluation based on the international standard **ISO/IEC 25010:2023**.
- **The 9 Evaluated Quality Characteristics:**
  1. **Functional Suitability:** Completeness, correctness, and appropriateness of intrusion detection functions.
  2. **Performance Efficiency:** Sub-millisecond latency, line-rate throughput, and minimal CPU/memory utilization.
  3. **Compatibility:** Coexistence with host firewalls and cross-platform rule generation.
  4. **Interaction Capability:** Usability, aesthetics, clarity of dashboards, and accessibility of controls.
  5. **Reliability:** Fault tolerance, sniffer ring buffer stability, and graceful exception handling.
  6. **Security:** Role-based access control, PBKDF2 hashing, single-device session locking, and 30-second lockout enforcement.
  7. **Maintainability:** Modularity of decoupled capture, flow, and ML inference components.
  8. **Flexibility:** Adaptability to different network topologies and dataset retraining.
  9. **Safety:** Prevention of unauthorized firewall modifications and graceful shutdown checks.
- **Controls & Features:**
  - **Expert Evaluator Form:** Numeric rating inputs (1.0 to 5.0) and feedback commentary field.
  - **`Submit ISO Evaluation` Button:** Validates and commits the evaluation to the SQLite `iso25010_evaluations` database.
  - **Interactive Radar Chart:** Real-time Chart.js radar polygon chart displaying aggregated mean scores across all submissions.

#### 4.2.9 Operator Profile & Credential Management (`/profile`)
- **What It Does:** Allows operators to inspect their account metadata and securely update their username and password.
- **Components & Buttons:**
  - **Account Profile Card:** Displays User ID, Username, Role badge, and Creation Timestamp.
  - **Change Username Form:** Input for New Username, Current Password verification input, and **`Update Username`** button.
  - **Change Password Form:** Current Password input, New Password input (min 6 chars), Confirm New Password input, and **`Update Password`** button.

---

## 5. Complete Master Reference of Every Button, Control, and Modal

The following exhaustive master table details every button, interactive control, switch, and modal action across the entire ML-NIDS ecosystem:

| Button / Control Name | Exact Location | Required Role | What Problem It Solves | What Happens When Clicked (Underlying Logic) | Enabled / Disabled State Behavior |
|---|---|---|---|---|---|
| **`▶ Start Server`** | Desktop Control Panel Header | Local Operator | Eliminates manual console command execution to launch the server | Spawns `python -u app.py` background process, binds Port 5000, generates instance ID, transforms button into red *"Stop Server"* | Enabled when server is stopped; disabled during state transition |
| **`■ Stop Server`** | Desktop Control Panel Header | Local Operator | Prevents orphaned background server processes when halting operations | Gracefully terminates Python process tree, frees Port 5000, transforms button into green *"Start Server"* | Enabled when server is running; disabled during state transition |
| **`Open Web Portal`** | Desktop Control Panel Header | Local Operator | Prevents mistyping host URLs in browser | Launches default browser directly to `http://<LAN_IP>:5000` | Enabled when server is running; **greyed out** when stopped |
| **`Minimize (—)`** | Desktop Control Panel Title Bar | Local Operator | Allows keeping supervisor running in background | Minimizes window to Windows taskbar via `Form.WindowState` | Always enabled |
| **`Close (✕)`** | Desktop Control Panel Title Bar | Local Operator | Prevents leaving background servers running accidentally on desktop exit | Checks server status; if running, blocks exit with prompt to stop server first. If stopped, exits application | Always enabled (intercepts closure if server active) |
| **`Auto-Scroll Toggle`** | Control Panel Console Tab | Local Operator | Allows pausing terminal to read past log entries without console jumping | Toggles auto-scroll boolean; when true, snaps `RichTextBox` to latest line on new log event | Toggle switch (Green = Active, Grey = Paused) |
| **`Clear Console`** | Control Panel Console Tab | Local Operator | Cleans terminal view during extended monitoring sessions | Clears text buffer of `txtConsole` | Always enabled |
| **`⟳ Refresh Sessions`** | Control Panel Sessions Tab | Local Operator | Allows immediate manual synchronization of active logins | Queries `/api/control/status` and updates DataGridView rows and session KPI | Always enabled |
| **`✕ Terminate Selected`** | Control Panel Sessions Tab | Local Operator | Allows evicting rogue, unauthorized, or duplicate user logins | Calls `/api/control/terminate-session` for highlighted user, applies 30s lockout, updates table | **Greyed out** when nothing selected; **active red** when row selected |
| **`⚠ Terminate All`** | Control Panel Sessions Tab | Local Operator | Immediate emergency eviction of all connected users across all devices | Calls `/api/control/terminate-session` with `all: true`, applies 30s lockout to all accounts | Always enabled |
| **`Session Row / Checkbox`**| Control Panel Sessions Tab | Local Operator | Selects or deselects session for termination | Toggles selection: clicking unselected row selects it; clicking selected row or empty space deselects it | Placeholder rows (`(No Active Sessions)`) cannot be selected |
| **`+ Add Analyst Account`**| Control Panel Analysts Tab | Local Operator | Provisions new analyst accounts without editing databases directly | Validates inputs (3-30 char username, 6+ char pass, 5-analyst cap), commits to SQLite via API or CLI | Always enabled (validates on click) |
| **`Show Password`** | Control Panel Analysts Tab | Local Operator | Prevents typing errors when setting analyst passwords | Toggles `UseSystemPasswordChar` on password input | Always enabled checkbox |
| **`🗑 Delete Selected`** | Control Panel Analysts Tab | Local Operator | De-provisions analyst accounts and terminates their active sessions | Calls `/api/control/analysts/remove` for selected user; blocks deletion if user is `admin` | **Greyed out** when nothing selected or when `admin` selected; **red** when analyst selected |
| **`Analyst Row / Checkbox`**| Control Panel Analysts Tab | Local Operator | Selects or deselects analyst account for deletion | Toggles selection: clicking unselected row selects it; clicking selected row or empty space deselects it | Always selectable |
| **`Filter Action Dropdown`** | Control Panel Audit Logs Tab | Local Operator | Filters hundreds of audit logs by event category | Filters in-memory rows or passes `action_type` query parameter to backend | Always enabled dropdown |
| **`⟳ Refresh Logs`** | Control Panel Audit Logs Tab | Local Operator | Re-fetches latest audit events from database | Queries `/api/control/logs?limit=150` and updates table and total lifetime KPI | Always enabled |
| **`📥 Export CSV ▾`** | Control Panel Audit Logs Tab | Local Operator | Dumps compliance audit logs to disk without SQL queries | Opens context dropdown menu with 24h, 7d, and All-Time export options | Always enabled |
| **`🕒 Last 24 Hours (.csv)`**| Control Panel Export Menu | Local Operator | Exports daily forensic audit trail to RFC 4180 CSV | Queries 24h window, prompts `SaveFileDialog`, writes CSV to chosen path | Always enabled |
| **`📅 Last Week (.csv)`** | Control Panel Export Menu | Local Operator | Exports weekly audit report to RFC 4180 CSV | Queries 7d window, prompts `SaveFileDialog`, writes CSV to chosen path | Always enabled |
| **`📁 Whole Time (.csv)`** | Control Panel Export Menu | Local Operator | Dumps entire lifetime audit database to RFC 4180 CSV | Queries all rows, prompts `SaveFileDialog`, writes complete CSV to chosen path | Always enabled |
| **`Sign In`** | Web Portal `/login` | Public | Authenticates credentials and issues session token | Validates password hash via PBKDF2, checks single-session lock and 30s lockout, redirects to `/dashboard` | Always enabled |
| **`Admin (Quick Fill)`** | Web Portal `/login` | Public | Fast testing access without manually typing credentials | Injects `admin` and `admin123` into form fields via JavaScript | Always enabled |
| **`Analyst (Quick Fill)`** | Web Portal `/login` | Public | Fast testing access without manually typing credentials | Injects `analyst` and `analyst123` into form fields via JavaScript | Always enabled |
| **`Mobile Nav Toggle`** | Web Global Header | Any | Enables navigation on mobile devices and narrow windows | Toggles `.main-nav` class and backdrop overlay on viewports $\le 992\text{px}$ | Visible only on mobile screens |
| **`User Profile Button`** | Web Global Header | Any | Accesses self-service account settings | Navigates to `/profile` | Always enabled |
| **`Log Out Button`** | Web Global Header | Any | Closes session and immediately releases single-device lock | Clears session cookie via `/logout`, deletes active session in `ActiveSessionManager` | Always enabled |
| **`Benign HTTP/DNS`** | Web Dashboard Quick Sim | Any | Tests normal pipeline throughput without false alarms | Injects 5 synthetic normal web flows via `POST /api/simulate` | Always enabled |
| **`DoS SYN Flood`** | Web Dashboard Quick Sim | Any | Validates DoS detection and threshold alarms | Injects DoS SYN burst via `POST /api/simulate` | Always enabled |
| **`PortScan Sweep`** | Web Dashboard Quick Sim | Any | Validates reconnaissance detection | Injects sequential port scan burst via `POST /api/simulate` | Always enabled |
| **`SSH Brute Force`** | Web Dashboard Quick Sim | Any | Validates authentication attack detection | Injects dictionary authentication attempts on port 22 via `POST /api/simulate` | Always enabled |
| **`SQLi / Web Exploit`** | Web Dashboard Quick Sim | Any | Validates application-layer exploit detection | Injects SQLi/XSS HTTP payload burst via `POST /api/simulate` | Always enabled |
| **`Botnet C2 Beacon`** | Web Dashboard Quick Sim | Any | Validates command-and-control beacon detection | Injects periodic beaconing flows via `POST /api/simulate` | Always enabled |
| **`Start Live Sniffer`** | Web Dashboard Sniffer Card | **Admin** | Initiates real-time packet capture on host network adapter | Disables button, launches Scapy background thread via `POST /api/sniffer/start`, turns into red *"Stop Sniffer"* | Admin only; disabled during state transition |
| **`Stop Sniffer`** | Web Dashboard Sniffer Card | **Admin** | Halts live packet capture to conserve host resources | Disables button, halts Scapy sniffer thread via `POST /api/sniffer/stop`, turns into green *"Start Live Sniffer"* | Admin only; disabled during state transition |
| **`Inspect & Mitigate`** | Web Dashboard Alert Stream | Any | Investigates specific attack and inspects defense syntax | Opens Incident Containment Modal (`#incident-modal`) for selected alert | Always enabled on each alert row |
| **`Inspect Plan`** | Web Mitigation Incidents | Any | Reviews containment playbook for logged incident | Opens Incident Containment Modal for selected incident record | Always enabled on each incident row |
| **`Block IP`** | Web Mitigation Incidents | **Admin** | Immediate one-click host firewall containment | Directly executes host firewall rule against attacker IP via `POST /api/mitigate` | Admin only; active on unmitigated rows |
| **`Copy (Syntax)`** | Incident Containment Modal | Any | Prevents syntax errors when copying firewall commands | Copies selected firewall command (Netsh/Iptables/Cisco) to OS clipboard | Always enabled inside modal |
| **`Execute Block Rule`** | Incident Containment Modal | **Admin** | Executes firewall containment directly on local operating system | Runs `netsh advfirewall` command on host, marks incident as Mitigated, logs to audit trail | Admin only |
| **`Close Modal (✕)`** | Incident Containment Modal | Any | Dismisses incident detail view | Hides modal overlay via JavaScript | Always enabled |
| **`Inject & Analyze Flows`**| Web Traffic Workbench | Any | Injects custom burst counts and scenario combinations | Dispatches custom simulation parameters to `/api/simulate` and updates tables | Always enabled |
| **`Retrain & Re-evaluate`** | Web Evaluation Page | **Admin** | Retrains ML model when new dataset samples are added | Triggers backend model retraining pipeline, updates serialized `joblib` models, updates benchmarks | Admin only |
| **`Submit ISO Review`** | Web ISO 25010 Page | Any | Commits formal software quality evaluation | Validates numeric scores (1-5), saves evaluation to SQLite, updates radar chart | Always enabled |
| **`Update Username`** | Web Profile Page | Any | Allows operator to change their display handle | Verifies current password, updates username in database, refreshes session | Always enabled |
| **`Update Password`** | Web Profile Page | Any | Enforces password rotation and credential updates | Verifies current password, checks minimum 6 chars, re-hashes with PBKDF2/SHA-256 | Always enabled |

---

## 6. Attack Taxonomy & Public Benchmark Dataset Mapping

The ML-NIDS model is trained and benchmarked against standardized attack profiles from **UNSW-NB15** and **CICIDS2017**:

### 1. Denial of Service (DoS / DDoS)
- **Dataset Signatures:** `DoS GoldenEye`, `DoS Slowloris`, `DoS Hulk`, `DDoS LOIC`, `UNSW-NB15 DoS`
- **Flow Characteristics:** Extremely high packets-per-second, minimal backward payload bytes, high forward packet counts, repeated SYN flags with zero data exchange.

### 2. PortScan & Reconnaissance
- **Dataset Signatures:** `PortScan (CICIDS2017)`, `Reconnaissance (UNSW-NB15)`
- **Flow Characteristics:** Rapid connection attempts across sequentially incrementing destination ports, short flow durations (< 0.01s), small packet sizes (40–60 bytes), elevated TCP RST/ACK frequencies.

### 3. Brute Force Authentication
- **Dataset Signatures:** `FTP-Patator`, `SSH-Patator`
- **Flow Characteristics:** Repeated connection attempts targeting specific authentication ports (21, 22, 3389), consistent inter-arrival times, standardized payload lengths during handshake exchanges.

### 4. Web Application Attacks
- **Dataset Signatures:** `Web Attack - SQL Injection`, `Web Attack - Cross-Site Scripting (XSS)`, `Web Attack - Brute Force`
- **Flow Characteristics:** Standard HTTP/HTTPS ports (80, 443, 8080), anomalous payload sizes, altered TCP window sizes, high trans_depth pipelining.

### 5. Botnet & Command-and-Control (C2)
- **Dataset Signatures:** `Botnet Ares`, `Infiltration`
- **Flow Characteristics:** Periodic inter-arrival times (heartbeat intervals), low volume but persistent session durations, non-standard high ports.

---

## 7. Deployment, Driver Prerequisites & Operational Workflows

### 7.1 Driver Prerequisites
For real-time promiscuous network sniffing on Windows, the operating system requires kernel packet capture drivers:
- **Npcap (Recommended):** Npcap 1.70+ with *"WinPcap API-compatible mode"* enabled.
- **WinPcap:** WinPcap 4.1.3 legacy driver.
- Both drivers are pre-bundled in the `drivers/` folder and installer payload. The installer automatically checks for `wpcap.dll` and prompts installation if missing.

### 7.2 Execution Methods

#### Method A: Standalone Certified Installer (`Setup_MLBasedNIDS.exe`)
1. Run `Setup_MLBasedNIDS.exe`.
2. The Inno Setup wizard verifies Python 3.10+ and WinPcap/Npcap driver presence.
3. Automatically creates desktop and start menu shortcuts for **ML-Based NIDS Operations Console**.
4. Double-click the desktop shortcut to launch the operations controller.

#### Method B: Desktop Operations Control Panel (`MLBasedNids.exe`)
- Native Windows 64-bit launcher executable (`installer/MLBasedNids.exe`) compiled with embedded manifest, custom application icon, and PE version headers.
- Automatically locates Python on the system PATH or local AppData directory.
- Features one-click Start/Stop hosting, dynamic LAN IP detection, live session monitoring, and audit log exports.
- Enforces single-instance execution and prohibits accidental closure while hosting is active.

#### Method C: Developer Batch Scripts
- **`run_nids.bat`:** Launches the application directly in a terminal window.
- **`Setup.bat`:** Installs required Python dependencies (`pip install -r requirements.txt`).
- **`Run_Installer.bat`:** Triggers the automated compilation script.

---
*Documentation compiled & verified for ML-Based NIDS v1.0.0 (2026).*
