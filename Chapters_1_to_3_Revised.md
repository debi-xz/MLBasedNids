# A MACHINE LEARNING-BASED NETWORK INTRUSION DETECTION SYSTEM USING PUBLIC TRAFFIC DATASETS

**A Capstone Project**  
**Presented to the Faculty of the**  
**College of Information Technology and Computer Studies (CITCS)**  
**Pamantasan ng Lungsod ng Muntinlupa**  
**City of Muntinlupa**

**In Partial Fulfillment of the Requirements for the Degree of**  
**Bachelor of Science in Information Technology**

**Proponents:**
- Lucero, Dave John M.
- Batingal, Ma. Jhocel B.
- Dizon, Marc Emmanuel A.

---

> **Document Scope & Revision Alignment Note:**  
> This revised manuscript covers **Chapters 1, 2, and 3** together with the verified **IEEE References (`[1]`–`[24]`)**. It supersedes earlier draft contradictions by aligning all technical, architectural, and methodological statements 1-to-1 with the implemented system codebase while preserving the original defended capstone document unchanged. Key revisions incorporate Panel Comment #17 (dedicated literature coverage of the Rapid Application Development model and Random Forest algorithm), Panel Comment #23 (granular, measurable Specific Objectives separating all six functional modules A–F), full 1-to-1 IEEE citation verification, correction of legacy resource/latency/mitigation descriptions, adoption of the corrected CNS2022 Improved CICIDS2017 benchmark paired with independent native-schema UNSW-NB15 evaluation (Strategy A), and replacement of obsolete manual CSV-upload workflows with the actual live packet-capture, preprocessing inspection, and test-split replay architecture. Formal experimental results tables, confusion matrices, and ISO/IEC 25010:2023 survey outcomes are intentionally outside the scope of this Chapters 1–3 manuscript.

---

## Table of Contents

- **Chapter 1: Introduction**
  - 1.1 Introduction
  - 1.2 Project Context
  - 1.3 Purpose and Description
  - 1.4 Beneficiaries of the Study
  - 1.5 Objectives of the Study
  - 1.6 Scope and Limitations
- **Chapter 2: Review of Related Literature and Studies**
  - 2.1 Technical Background
  - 2.2 Related Literature
    - 2.2.1 Evolution of Network Intrusion Detection Systems
    - 2.2.2 Machine Learning and Anomaly-Based Detection
    - 2.2.3 Random Forest Algorithm in Intrusion Detection
    - 2.2.4 Benchmark Datasets and CICIDS2017 Data Quality Remediation
    - 2.2.5 Explainability, Visualization, and Advisory Incident Response
    - 2.2.6 Rapid Application Development (RAD) Software Methodology
  - 2.3 Related Studies
  - 2.4 Synthesis and Comparative Analysis (Table 1)
  - 2.5 Definition of Terms (Operational and Technical)
- **Chapter 3: Methodology**
  - 3.1 Requirement Analysis (Context Diagram and Table 2)
  - 3.2 Requirement Documentation
    - 3.2.1 Functional Decomposition and Operational Workflow (Table 3)
    - 3.2.2 Functional Module Specifications (Modules A–F)
    - 3.2.3 Web Route and Internal REST API Architecture (Table 4)
    - 3.2.4 Dataset Strategy, Cleaning Protocol, and Leakage Audit Methodology (Table 5)
    - 3.2.5 Live Flow Extraction Parity and PCAP Replay Validation Gate
    - 3.2.6 Traditional Signature-Based IDS vs. Proposed ML-NIDS (Table 6)
  - 3.3 System Design
    - 3.3.1 Conceptual Framework (Input–Process–Output)
    - 3.3.2 System Architecture
    - 3.3.3 Relational Database Schema
  - 3.4 Development and Testing
    - 3.4.1 Rapid Application Development (RAD) Lifecycle
    - 3.4.2 Alpha Testing, Automated Verification, and Beta Testing
    - 3.4.3 Functional Test Plan Matrix (Table 7)
    - 3.4.4 Evaluation Design, Sampling Technique, and ISO/IEC 25010:2023 Criteria (Table 8)
  - 3.5 Implementation Plan (Table 9)
- **References (`[1]`–`[24]`)**

---

# CHAPTER 1: INTRODUCTION

## 1.1 Introduction

Modern organizational, academic, and enterprise networks rely on continuous digital connectivity to deliver web applications, cloud services, internal databases, and remote collaboration tools. As network traffic volumes and protocol complexity increase, cyber threats have evolved beyond static, single-signature exploits toward high-velocity Denial-of-Service (DoS) and Distributed Denial-of-Service (DDoS) floods, automated reconnaissance port scans, credential brute-force attacks, web application injections, and stealthy botnet command-and-control (C2) channels [1], [2]. Traditional perimeter firewalls and signature-based Network Intrusion Detection Systems (NIDS) remain effective against previously cataloged byte patterns, yet they struggle when attackers slightly mutate payloads, randomize transmission timing, or launch novel zero-day variants [3], [4].

Machine Learning (ML) provides a data-driven complement to signature matching by learning statistical patterns across packet-length distributions, inter-arrival timings, transport header characteristics, and TCP control-flag frequencies [5], [6]. However, deploying ML-based intrusion detection in small-to-medium IT environments and academic security laboratories introduces practical engineering challenges: public datasets often contain feature-extractor artifacts and duplicate records that inflate offline accuracy [23], [24]; deep learning architectures frequently demand specialized GPU hardware and opaque black-box diagnostics [11], [18]; and many academic prototypes operate only on offline CSV files without live packet capture, persistent incident logging, role-based access control, or actionable analyst workflows [3], [7].

This capstone study presents the design and development of **A Machine Learning-Based Network Intrusion Detection System Using Public Traffic Datasets**—a lightweight, local-network security monitoring application powered by a two-stage Random Forest inference pipeline trained on the corrected **CNS2022 Improved CICIDS2017** dataset [12], [23], [24], complemented by an independent native-schema evaluation on the **UNSW-NB15** benchmark [20]. The system integrates live host-interface packet capture via Scapy and Npcap, deterministic 25-feature bidirectional flow extraction, real-time preprocessing inspection, interactive web-based monitoring and advisory mitigation logging, role-based authentication, and a dedicated native Windows desktop Control Panel.

## 1.2 Project Context

### Problem Statement

Small-to-medium enterprises (SMEs), campus network laboratories, and entry-level Security Operations Center (SOC) teams commonly face four interrelated operational gaps:

1. **Limitations of Signature-Only Detection:** Rule-based NIDS engines require constant signature updates and fail to flag behavioral anomalies such as slow-rate DoS attacks, credential stuffing, or uncataloged reconnaissance probes that do not match static payload rules [2], [4].
2. **Dataset Integrity and Feature Mismatch in Academic Prototypes:** Many published ML-NIDS prototypes train directly on the original 2017 `MachineLearningCVE` CSV release of CICIDS2017, which subsequent peer-reviewed audits proved to suffer from CICFlowMeter bugs (including single-flag binary clamping, packet-length mean double-counting, mislabeled failed `Attempted` attacks, and duplicate rows) [23], [24]. Moreover, models trained on offline CSV columns that cannot be reproduced identically during live packet sniffing suffer from severe training–serving skew [3].
3. **Lack of End-to-End Operational Visibility and Governance:** Standalone Jupyter notebooks or command-line scripts lack a real-time monitoring dashboard, inspectable preprocessing pipeline, persistent incident database, operator audit trail, and role-based administrative control.
4. **Unsafe Claims of Automated Blocking:** Unverified automated firewall blocking in an academic or SME prototype risks severe denial-of-service self-infliction when false positives occur on legitimate production hosts [3].

### Rationale and Proposed Solution

To address these gaps rigorously, the proponents engineered a modular, end-to-end ML-NIDS grounded in verifiable dataset engineering and conservative operational safety:

- **Corrected Public Dataset Foundation (Strategy A):** Rather than relying on the unpatched 2017 CSVs or fabricating synthetic cross-dataset mappings, the production classifier is trained on the corrected **CNS2022 Improved CICIDS2017** release (`1,813,394` cleaned flows across **25 live-compatible bidirectional flow features**, excluding ephemeral source ports while retaining transport protocol) [23], [24], with `11,979` `Attempted` records held out under Policy 1 for diagnostic evaluation. Separately, an independent native-schema evaluation is performed on the official **UNSW-NB15** training (`175,341` rows) and testing (`82,332` rows) partitions across its native 42 features (expanded to 194 via train-only one-hot encoding) without making unsubstantiated cross-dataset transfer claims [20].
- **Two-Stage Random Forest Inference with Uncategorized Fallback:** A leak-free `StandardScaler` (fitted strictly on the 80% training split) feeds a Binary Random Forest detector (`60` trees, `max_depth=18`) followed by a 6-Class Multiclass Random Forest classifier (`Normal`, `DoS / DDoS`, `PortScan`, `Brute Force`, `Web Attack`, `Botnet`). Rare binary-positive attacks (`Heartbleed` and `Infiltration`) are retained in binary training and handled at inference time through an `"Uncategorized Malicious Flow"` fallback (`malicious_prob >= 0.75`) so rare threats are not silently discarded. On standard CPU hardware, compressed model artifacts occupy `2.87 MB` on disk and execute live single-flow classification in approximately `5.81 ms` (benign) to `11.47 ms` (malicious), while non-blocking SQLite persistence enqueues alerts in `4.8 μs` mean latency.
- **Asynchronous Capture and Full-Stack Analyst Interface:** Live traffic is captured on Windows network interfaces via Scapy's `AsyncSniffer` over Npcap (`conf.use_pcap=True`), aggregated into bidirectional flows aligned to CNS2022 feature definitions, and persisted through a bounded asynchronous SQLite Write-Ahead Logging (WAL) queue (`capacity=1000`). Analysts interact with a Flask web application exposing 30 routes (9 web/form pages and 21 internal `/api/*` endpoints), including live 25-feature preprocessing inspection, interactive incident filtering and visualization, advisory-only mitigation playbooks (`"Logged"` audit trail with copyable CLI commands—never automatic firewall execution), role-based access control, and a companion C# Windows Desktop Control Panel (`MLBasedNids.exe`).

## 1.3 Purpose and Description

The primary purpose of this study is to design, implement, and verify an accessible, transparent, and operationally realistic Machine Learning-Based Network Intrusion Detection System suitable for local-network security monitoring and academic cybersecurity instruction.

The system operates as a unified, locally hosted platform composed of six integrated functional modules:

1. **Module A — Data Preprocessing & Analysis:** Displays dataset cleaning provenance, live capture/queue telemetry, and an interactive **25-Feature Vector Inspector** showing raw extracted flow values side-by-side with `StandardScaler` Z-score transformed values for each classified flow.
2. **Module B — Live Traffic Monitoring & Flow Extraction:** Captures packets asynchronously from host physical or loopback interfaces via Scapy `AsyncSniffer` and Npcap, tracks active bidirectional 5-tuple flows, and supports controlled demonstrations using genuine unseen flows sampled strictly from the 20% CNS2022 holdout split (`data/demo_test_samples.json`).
3. **Module C — Automated Threat Detection & Classification:** Executes two-stage Random Forest inference (Binary anomaly gating plus 6-class attack categorization with `"Uncategorized Malicious Flow"` fallback), assigns severity tiers (`Critical`, `High`, `Medium`, `Low`), and persists alerts asynchronously to SQLite WAL.
4. **Module D — Interactive Data Visualization & Monitoring:** Provides real-time KPI cards (flows inspected, active threats, critical alert count, mean/P95 inference latency), live Chart.js visualizations (attack category doughnut chart, severity breakdown bar chart, traffic volume time-series), and multi-criteria alert filtering (severity, category, IP search).
5. **Module E — Advisory Mitigation Guidance & Incident Response:** Generates deterministic, category-specific incident response playbooks with copyable firewall/ACL CLI templates (`netsh`, `iptables`, Cisco IOS) and records analyst-reviewed decisions with `"Logged"` status in a persistent mitigation audit trail—strictly without executing automated host-level firewall modifications.
6. **Module F — Role-Based Access Control (RBAC) & Desktop Control Panel:** Protects web operations with Werkzeug PBKDF2-SHA256 password hashing, session-based authentication (`admin` and `analyst` roles), self-service credential updates, and a native C# Windows Forms administrative utility (`MLBasedNids.exe`) for server lifecycle orchestration, analyst account management, session termination, and CSV/text audit log export.

## 1.4 Beneficiaries of the Study

This project is designed to benefit five primary stakeholder groups:

1. **Network Administrators and Junior SOC Analysts:** Provides a lightweight, CPU-friendly local monitoring console that highlights suspicious bidirectional flows, surfaces feature-level preprocessing context, and supplies structured advisory CLI remediation commands without requiring commercial SIEM licensing.
2. **Small and Medium Enterprises (SMEs):** Demonstrates a cost-effective, open-source Python/Flask and SQLite architecture that operates on commodity Windows workstations without dedicated GPU servers.
3. **Cybersecurity Educators and IT Students:** Serves as an inspectable educational workbench illustrating end-to-end NIDS engineering—from raw packet sniffing and bidirectional flow feature math to leak-free scikit-learn model training, real-time classification, and advisory incident logging.
4. **Academic Researchers:** Contributes a transparent, reproducible implementation grounded in the peer-reviewed CNS2022 Improved CICIDS2017 corrections [23], [24], complete with explicit chronological leakage auditing, Policy-1 `Attempted` holdout evaluation, and an independent native-schema UNSW-NB15 benchmark script.
5. **Future Capstone Proponents:** Establishes a modular, unit-tested codebase and documented PCAP replay validation gate (`scripts/validate_pcap_replay.py`) that future teams can extend with raw PCAP parity validation, additional ensemble architectures, or SPAN/TAP multi-host sensor deployments.

## 1.5 Objectives of the Study

### General Objective

To design, develop, and evaluate a Machine Learning-Based Network Intrusion Detection System using public traffic datasets that integrates corrected bidirectional flow feature engineering, two-stage Random Forest classification, real-time packet monitoring, interactive visualization, advisory incident mitigation logging, and role-based system administration.

### Specific Objectives

1. **To design and develop a six-module web and desktop NIDS platform encompassing the following functional capabilities:**
   - **1a. Data Preprocessing & Analysis Module (Feature A):** Provide live visibility into dataset cleaning metadata, bounded persistence queue telemetry, and side-by-side raw versus `StandardScaler` Z-score inspection across all 25 live-compatible flow features.
   - **1b. Live Packet Capture & Bidirectional Flow Extraction Module (Feature B):** Implement asynchronous packet capture on Windows network interfaces via Scapy `AsyncSniffer` and Npcap with deterministic bidirectional flow aggregation aligned to CNS2022 feature formulas, supplemented by a holdout-split traffic replay simulator for controlled demonstrations.
   - **1c. Two-Stage Machine Learning Threat Detection Module (Feature C):** Train and deploy leak-free Binary and 6-Class Random Forest classifiers (`Normal`, `DoS / DDoS`, `PortScan`, `Brute Force`, `Web Attack`, `Botnet`) with an `"Uncategorized Malicious Flow"` fallback for high-confidence binary anomalies and rare attack types.
   - **1d. Interactive Data Visualization & Monitoring Dashboard (Feature D):** Deliver real-time KPI metrics (flows inspected, active alerts, critical alerts, mean/P95 inference latency), interactive category/severity/traffic charts, and multi-criteria incident feed filtering.
   - **1e. Advisory Mitigation Guidance & Audit Logging Module (Feature E):** Generate threat-specific incident response playbooks containing copyable firewall/ACL CLI syntax and persist analyst-acknowledged mitigation actions under a transparent `"Logged"` audit status without modifying host firewall rules automatically.
   - **1f. Role-Based Authentication & Windows Desktop Control Panel (Feature F):** Enforce PBKDF2-SHA256 authentication and role-based access control (`admin` vs. `analyst`) across web endpoints, paired with a native C# desktop application (`MLBasedNids.exe`) for server control, analyst provisioning, session termination, and audit log export.
2. **To construct a leak-free dataset cleaning, training, and benchmarking pipeline (Strategy A):** Clean the CNS2022 Improved CICIDS2017 dataset (removing protocol-0 artifacts, negative wraparound headers, conflicting labels, and exact duplicates; holding out `Attempted` records under Policy 1), benchmark Random Forest against Decision Tree and Extra Trees baselines on identical stratified 80/20 splits, audit temporal leakage via a per-class chronological 80/20 split, and conduct an independent native-schema evaluation on official UNSW-NB15 partitions.
3. **To ensure non-blocking real-time runtime reliability:** Decouple live packet capture from SQLite persistence using WAL mode and a bounded background writer queue so continuous capture and single-flow Random Forest inference remain responsive on commodity CPU hardware.
4. **To verify functional correctness and regression stability:** Validate flow feature calculations, ML inference behavior, asynchronous sniffer lifecycle, bounded persistence queue integrity, preprocessing telemetry, and role-based access controls through an automated unit and integration test suite.
5. **To evaluate system quality and user acceptability:** Assess the completed application through structured evaluation using the **ISO/IEC 25010:2023** software product quality characteristics (Functional Suitability, Performance Efficiency, Compatibility, Interaction Capability, Reliability, Security, Maintainability, Flexibility, and Safety) with IT experts and target end users.

## 1.6 Scope and Limitations

### Scope

- **Network Capture Domain:** Monitors IPv4 TCP, UDP, and ICMP traffic visible on a locally selected Windows host network interface (physical NIC or Npcap loopback interface) via Scapy `AsyncSniffer` (`conf.use_pcap=True`).
- **Feature Schema and Attack Taxonomy:** Extracts 25 live-compatible bidirectional flow features matching CNS2022 Improved CICIDS2017 definitions (excluding ephemeral `src_port` to reduce source-port overfitting while retaining `protocol`). Binary detection covers all attack types in the cleaned CNS2022 dataset (including rare `Heartbleed` and `Infiltration`), while 6-class categorization covers `Normal`, `DoS / DDoS`, `PortScan` (grouping `Portscan` and `Infiltration - Portscan`), `Brute Force`, `Web Attack`, and `Botnet`, plus an `"Uncategorized Malicious Flow"` fallback when `malicious_prob >= 0.75`.
- **Benchmarking Scope (Strategy A):** Production models are trained and benchmarked on CNS2022 Improved CICIDS2017 (`1,813,394` cleaned rows + `11,979` Policy-1 `Attempted` holdout rows) with Decision Tree and Extra Trees baselines and a chronological leakage audit. UNSW-NB15 (`175,341` train / `82,332` test across native 42 raw / 194 encoded features) is evaluated independently as a secondary benchmark.
- **Application Interfaces:** Includes the Flask web application (30 total routes: 9 web/form views and 21 internal `/api/*` endpoints), SQLite WAL persistence (5 tables), and the native Windows C# Control Panel (`MLBasedNids.exe`).

### Limitations

1. **Host-NIC Visibility Only:** Because the sniffer captures packets from the host's local Npcap interface, network-wide visibility across switched LAN segments requires external switch port mirroring (SPAN) or a network TAP, which is outside the hardware scope of this standalone host prototype.
2. **Pending Live PCAP Replay Parity Validation:** Although the live `FlowExtractor` is aligned to CNS2022 mathematical definitions (L4 transport payload length, L4-only header length, microsecond duration/IAT, sample standard deviation `ddof=1`, mutual-FIN/RST teardown) and a dedicated PCAP replay gate script (`scripts/validate_pcap_replay.py`) has been implemented, formal live-vs.-CSV feature and detection parity has **not yet been validated** on the raw multi-gigabyte CICIDS2017 PCAP archives. Accordingly, this study does not claim validated live-traffic detection parity until that replay gate is executed on raw PCAP captures.
3. **Flow Timeout Trade-Off (`2.0 s` Idle vs. `120 s` Flow Lifetime):** To deliver prompt real-time alerts during live monitoring, the live `FlowExtractor` evicts inactive flows after a `2.0-second idle timeout` (`FLOW_TIMEOUT_SECONDS`), whereas `GintsEngelen/CICFlowMeter` enforces a `120-second flow timeout` (`flowTimeOut`, maximum total flow lifetime) and a `5-second activity timeout` (`flowActivityTimeOut`, which only partitions internal Active/Idle sub-period metrics without terminating the flow). Long-lived slow-rate connections (such as Slowloris) may therefore be segmented into shorter flow windows during live capture.
4. **Zero Single-Packet Flows in CNS2022 Training Data:** The upstream CNS2022 `CICFlowMeter` discards single-packet flows (`packetCount() > 1`), meaning the training distribution contains zero 1-packet flows; single-packet probes captured live are classified outside the exact multi-packet support of the training set.
5. **No Cross-Dataset Generalization Claim:** Because CNS2022 Improved CICIDS2017 and UNSW-NB15 differ fundamentally in packet-capture tooling (CICFlowMeter vs. Argus/Bro-IDS), feature semantics, and attack taxonomies, Strategy A evaluates them independently and makes no claim of zero-shot cross-dataset transferability.
6. **Advisory-Only Mitigation (No Automated Firewall Blocking):** Mitigation commands displayed in the web console are strictly advisory (`"Logged"` in SQLite upon analyst confirmation). The application intentionally does not invoke `netsh`, `iptables`, or router APIs automatically to eliminate the risk of accidental self-lockout or false-positive service disruption.
7. **Observed Runtime Memory Footprint:** While serialized model files occupy only `2.87 MB` on disk (`1,361.9 KB` binary RF, `1,511.8 KB` multiclass RF, `1.1 KB` scaler), the complete running Python/Flask/scikit-learn/Scapy backend process consumes approximately `225.92 MB` to `236.89 MB` of operating system Resident Set Size (RSS) memory—well within standard workstation capacities, though higher than standalone C/C++ appliances.
8. **Encrypted Payload Inspection:** Detection operates strictly on bidirectional packet-header and flow-statistical metadata; the system does not perform TLS/SSL decryption or Deep Packet Inspection (DPI) of encrypted application payloads.
9. **External Evaluation Dependency:** Live ISO/IEC 25010:2023 quality ratings and user acceptability measurements depend on structured evaluation sessions with external IT experts and end-user respondents conducted separately from automated unit verification.

---

# CHAPTER 2: REVIEW OF RELATED LITERATURE AND STUDIES

## 2.1 Technical Background

The implemented Machine Learning-Based Network Intrusion Detection System is built on an integrated, open-source Python backend coupled with a modern browser interface and a native Windows desktop administration utility. Unlike earlier conceptual drafts that assumed stateless CSV-only operation without relational storage or live packet capture, the actual engineering architecture operates as a stateful, real-time local security monitoring platform:

- **Packet Capture and Flow Aggregation Layer:** Live network traffic is acquired using **Scapy** (`AsyncSniffer`) operating over the Windows **Npcap** packet capture driver (`conf.use_pcap=True`), with a startup verification callback (`started_callback`) that detects driver or privilege failures immediately. Incoming IPv4 TCP, UDP, and ICMP packets are normalized into canonical bidirectional 5-tuple keys (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`) by `core/flow_extractor.py`. Feature calculations follow the empirically audited **CNS2022 `GintsEngelen/CICFlowMeter`** formulas: Layer-4 transport payload lengths (excluding Ethernet frame padding via IP total length), Layer-4-only header lengths (TCP `dataofs * 4`, UDP `8` bytes, ICMP `0` bytes), microsecond flow durations and inter-arrival times derived from capture timestamps (`pkt.time`), sample standard deviations (`ddof=1`), full multi-packet TCP flag counts, unified `0.0` zero-duration rate sanitization, and mutual-FIN or RST flow teardown alongside a `2.0-second` idle eviction threshold.
- **Machine Learning and Feature Standardization Layer:** Offline training (`train_models.py` and `core/ml_engine.py`) and online inference rely on **scikit-learn**, **NumPy**, **pandas**, and **Joblib**. All 25 numeric features are standardized via a `StandardScaler` fitted strictly on the 80% training partition (`models/feature_scaler.joblib`, `1.1 KB`) to prevent data leakage. Classification employs a two-stage **Random Forest** architecture: a Binary Random Forest (`models/random_forest_nids.joblib`, `1,361.9 KB`) for anomaly gating and a 6-Class Multiclass Random Forest (`models/random_forest_multi_nids.joblib`, `1,511.8 KB`) for threat categorization, both configured with `n_estimators=60`, `max_depth=18`, `min_samples_leaf=2`, `max_features="sqrt"`, and `class_weight="balanced_subsample"`.
- **Relational Persistence and Asynchronous Write Queue:** Persistent storage is provided by an embedded **SQLite 3** relational database (`database/nids.db`) configured with **Write-Ahead Logging (`PRAGMA journal_mode = WAL`)**, foreign-key enforcement (`PRAGMA foreign_keys = ON`), and a `5,000 ms` busy timeout (`database/db.py`). Five normalized tables (`users`, `incident_logs`, `mitigation_actions`, `iso25010_evaluations`, and `system_logs`) store authentication credentials, detected alerts, advisory mitigation records, quality assessments, and operator audit trails. To prevent disk I/O contention from stalling live packet sniffing, `core/incident_writer.py` buffers alert writes through a bounded background queue (`capacity=1000`, `overflow_policy="drop_newest"`), achieving `4.8 μs` mean enqueue latency while backfilling generated database IDs into the live in-memory feed.
- **Web Application and Visualization Layer:** The **Flask** backend (`app.py`) organizes **30 HTTP routes**—**9 web/form views** and **21 internal `/api/*` REST endpoints**—across modular blueprints (`routes/web_routes.py`, `routes/api_routes.py`, `routes/auth_routes.py`, `routes/mitigation_routes.py`, and `routes/control_panel_routes.py`). The frontend uses **HTML5**, **CSS3**, **Vanilla JavaScript**, and **Chart.js** to render real-time KPI telemetry, live doughnut/bar/time-series visualizations, multi-criteria alert filters, the 25-feature preprocessing inspector, and copyable advisory mitigation playbooks.
- **Native Administrative Control Panel:** A companion **C# / .NET Windows Forms** desktop application (`ControlPanel/MLBasedNids.exe`) communicates with the local Flask control endpoints to start and stop the NIDS service, manage analyst accounts, terminate active web sessions, and export structured operator audit logs.

## 2.2 Related Literature

### 2.2.1 Evolution of Network Intrusion Detection Systems

The foundational paradigm of automated intrusion detection was articulated by Denning [1], who introduced a real-time anomaly detection model grounded in the premise that security violations produce statistically observable deviations from normal system activity profiles. Building on this conceptual foundation, Liao et al. [2] presented a comprehensive taxonomy of Intrusion Detection Systems (IDS), classifying architectures across deployment scope (host-based versus network-based) and analytical methodology (signature-based misuse detection, anomaly-based detection, and stateful protocol analysis). While signature-based engines achieve low false-positive rates against documented exploits, Liao et al. [2] emphasized their fundamental blindness to polymorphic payloads and zero-day attacks.

Subsequent surveys by Patcha and Park [5] and Garcia-Teodoro et al. [4] examined anomaly-based network intrusion detection across statistical, knowledge-based, and machine learning paradigms. Both studies highlighted that although anomaly detectors can flag previously unseen attack behaviors, operational deployment requires careful feature engineering, realistic traffic baselines, and mechanisms to control alert fatigue caused by high false-alarm rates. Ahmed, Mahmood, and Hu [7] further categorized network anomaly detection techniques—including classification, clustering, statistical, and information-theoretic methods—concluding that publicly available datasets and practical evaluation metrics remain decisive bottlenecks in bridging laboratory detection rates with operational network security.

### 2.2.2 Machine Learning and Anomaly-Based Detection

Buczak and Guven [6] conducted an extensive survey of data mining and machine learning algorithms applied to cybersecurity intrusion detection, evaluating decision trees, random forests, support vector machines, naive Bayes, artificial neural networks, and clustering methods across training complexity, interpretability, and real-time classification throughput. Their review underscored that tree-based ensembles consistently deliver strong predictive accuracy on tabular network flow features while maintaining substantially lower computational overhead than kernel methods or deep neural architectures.

Critically, Sommer and Paxson [3] examined why machine learning succeeds far more readily in controlled academic benchmarks than in live operational networks. They identified five core challenges—the high cost of false positives, immense variability of benign enterprise traffic, semantic gaps between statistical alerts and actionable security context, difficulty in obtaining clean labeled training data, and susceptibility to adversarial evasion. Sommer and Paxson [3] argued that effective ML-NIDS systems must narrow their detection scope to well-defined attack families, prioritize interpretability and semantic context for human analysts, and avoid overclaiming generalizable live performance without rigorous evaluation. These principles directly motivate this project's transparent 25-feature vector inspector, advisory-only `"Logged"` mitigation workflow, and explicit PCAP replay validation gate.

### 2.2.3 Random Forest Algorithm in Intrusion Detection

Ensemble tree methods—particularly the **Random Forest** classifier—occupy a prominent position in network intrusion detection literature due to their robustness against noisy tabular features, resistance to overfitting via bootstrap aggregation (bagging) and random feature subspacing, and high inference speed on standard CPUs [6], [8]. Farnaaz and Jabbar [8] modeled a Random Forest NIDS for multi-class intrusion detection and demonstrated that ensemble tree voting significantly outperforms single decision trees by reducing variance across imbalanced attack classes while maintaining low false-alarm rates.

Similarly, Ahmad et al. [9] compared Support Vector Machines (SVM), Random Forest, and Extreme Learning Machines (ELM) for intrusion detection, demonstrating that Random Forest offers an advantageous balance of detection accuracy, precision, recall, and computational scalability across high-dimensional traffic records without requiring costly kernel matrix evaluations. In the context of resource-constrained environments, Ferrag et al. [13] demonstrated with RDTIDS (Rules and Decision Tree-based IDS) that hierarchical tree-based classifiers achieve competitive detection accuracy on modern benchmark datasets (including CICIDS2017) with markedly lower training and testing times than deep neural networks.

Complementing classifier selection, feature selection and preprocessing play a vital role in tree-ensemble performance. Singh and Silakari [10] investigated ensemble feature selection approaches for cyber-attack datasets, showing that pruning redundant or noisy attributes improves classification efficiency while preserving discriminative power. In the present capstone system, dropping the ephemeral source port (`src_port`) while retaining 25 live-compatible bidirectional flow attributes—and pairing Random Forest with `class_weight="balanced_subsample"` and a bounded depth (`max_depth=18`)—directly reflects these findings to maintain compact serialized artifacts (`2.87 MB` total) and low-millisecond single-flow CPU inference.

### 2.2.4 Benchmark Datasets and CICIDS2017 Data Quality Remediation

The credibility of any ML-based NIDS depends directly on the quality and realism of its benchmark datasets. Earlier corpora such as KDD Cup 99 and NSL-KDD suffered from outdated 1998 DARPA traffic distributions and severe duplicate records [6], [7]. To provide modern attack profiles, Moustafa and Slay [20] created the **UNSW-NB15** dataset using the IXIA PerfectStorm generator alongside Argus and Bro-IDS flow extractors, capturing nine contemporary attack families (Fuzzers, Analysis, Backdoors, DoS, Exploits, Generic, Reconnaissance, Shellcode, and Worms) across 49 labeled attributes and official training (`175,341` records) and testing (`82,332` records) partitions.

Subsequently, Sharafaldin, Lashkari, and Ghorbani [12] introduced **CICIDS2017**, a five-day realistic network capture encompassing benign background traffic alongside Brute Force (FTP/SSH-Patator), Heartbleed, Botnet, DoS/DDoS (Hulk, GoldenEye, Slowloris, Slowhttptest, LOIC), Web Attacks (Brute Force, XSS, SQL Injection), Infiltration, and PortScan scenarios, processed into flow-level CSVs via CICFlowMeter.

However, landmark peer-reviewed audits revealed critical engineering defects in the original 2017 CICIDS2017 CSV distribution. Engelen, Rimmer, and Joosen [23] audited `ahlashkari/CICFlowMeter` and the original CICIDS2017 dataset, uncovering severe flow-construction and feature-extraction flaws: premature TCP flow termination on single FIN packets, duplicated first-packet accounting in `Packet Length Mean`, corrupted TCP flag counters, mislabeled failed attack attempts, and duplicate flow records that caused over-optimistic accuracy in published studies. Expanding this investigation across both CIC-IDS-2017 and CSE-CIC-IDS-2018, Liu, Engelen, Lynar, Essam, and Joosen [24] quantified dataset error prevalence and released the corrected **CNS2022 Improved CICIDS2017** dataset generated with the patched `GintsEngelen/CICFlowMeter`, explicitly tagging failed or incomplete attack traces via an `Attempted Category` column. Adopting the CNS2022 Improved CICIDS2017 dataset—rather than the flawed 2017 CSVs—and evaluating UNSW-NB15 independently on its native schema ensures that this capstone project adheres to modern peer-reviewed NIDS dataset standards.

### 2.2.5 Explainability, Visualization, and Advisory Incident Response

Even highly accurate intrusion detectors lose operational utility when security analysts cannot understand *why* a flow triggered an alert. Doshi-Velez and Kim [18] established a formal taxonomy for interpretable machine learning, arguing that high-stakes decision domains require transparent intermediate representations to support human verification and trust. Ribeiro, Singh, and Guestrin [19] similarly demonstrated with LIME that exposing feature-level evidence behind individual model predictions enables practitioners to audit classifier reasoning and diagnose spurious correlations before acting on automated outputs.

In alignment with these explainability principles and Sommer and Paxson's [3] caution against blind automated blocking, this system incorporates a live **25-Feature Preprocessing Vector Inspector** (showing exact raw packet/flow statistics alongside standardized Z-scores for every inspected flow), interactive dashboard visualizations, and an **advisory-only mitigation module** that generates operator-reviewable firewall/ACL command templates and logs analyst decisions rather than modifying host network controls autonomously.

### 2.2.6 Rapid Application Development (RAD) Software Methodology

In response to the iterative nature of capstone software engineering—where packet-capture constraints, dataset cleaning audits, machine learning pipelines, and analyst UI requirements evolve tightly together—this project adopts the **Rapid Application Development (RAD)** methodology. Originally formalized by Martin [21], RAD emphasizes iterative prototyping, modular component construction, rapid feedback loops with stakeholders, and time-boxed delivery over rigid sequential waterfall phases. Martin [21] structured RAD around four core phases: Requirements Planning, User Design (interactive prototyping), Construction (iterative engineering and testing), and Cutover (deployment and verification).

Beynon-Davies, Carne, Mackay, and Tudhope [22] conducted an empirical review of RAD implementations across real-world information systems projects, confirming that RAD excels in small, focused development teams building interactive, data-intensive user interfaces where requirements are refined through tangible working prototypes. At the same time, Beynon-Davies et al. [22] cautioned that successful RAD execution requires disciplined version control, explicit scope boundaries, and structured verification testing to prevent prototype drift. In this study, RAD enabled the proponents to iteratively harden the asynchronous packet sniffer, audit and migrate the ML pipeline to CNS2022 Improved CICIDS2017, verify preprocessing and dashboard modules against automated unit tests, and align the desktop Control Panel without disrupting core functionality.

## 2.3 Related Studies

Several empirical studies inform the algorithmic choices and architectural trade-offs of this capstone project:

- **Deep Learning vs. Classical Ensembles in NIDS:** Javaid et al. [17] applied Self-Taught Learning (STL) combining sparse autoencoders and softmax regression on NSL-KDD, demonstrating promising anomaly representation learning at the expense of multi-stage neural training complexity. Yin et al. [15] proposed a Recurrent Neural Network (RNN-IDS) for binary and multiclass intrusion detection, achieving strong benchmark accuracy while noting high sensitivity to learning rate tuning and sequence training overhead. Shone et al. [16] introduced Nonsymmetric Deep Autoencoders (NDAE) stacked with a Random Forest classifier, confirming that pairing representation extraction with a Random Forest decision layer improves accuracy and reduces training time relative to pure deep belief networks. Vinayakumar et al. [11] conducted a large-scale evaluation of Deep Neural Networks (DNNs) across KDD Cup 99, NSL-KDD, UNSW-NB15, WSN-DS, and CICIDS2017; while DNNs performed competitively on large labeled benchmarks, their memory footprint, GPU training requirements, and limited feature-level transparency make them less practical for lightweight CPU-only local monitoring consoles.
- **Hybrid and Tree-Based Classifiers:** Wang et al. [14] proposed FC-ANN, combining fuzzy clustering with artificial neural networks to improve detection of low-frequency attack classes (such as R2L and U2R), highlighting the persistent difficulty of rare-class recall in imbalanced intrusion datasets. Farnaaz and Jabbar [8] and Ahmad et al. [9] demonstrated that Random Forest achieves consistently high detection accuracy and low false-positive rates on tabular flow datasets with fast CPU inference. Ferrag et al. [13] further validated hierarchical tree/rule ensembles (RDTIDS) on CICIDS2017 and Bot-IoT, underscoring the efficiency of tree-based models for practical deployment.
- **Dataset Auditing and Feature-Extractor Fidelity:** Engelen et al. [23] and Liu et al. [24] demonstrated that re-evaluating classifiers on the corrected CNS2022 Improved CICIDS2017 dataset reveals substantial behavioral differences compared to the flawed 2017 CSVs—especially regarding `Attempted` attack records, duplicate rows, and TCP flag semantics—establishing that empirical ML-NIDS studies must document cleaning protocols, deduplication, and temporal split diagnostics explicitly.

## 2.4 Synthesis and Comparative Analysis

Table 1 synthesizes key related studies and contrasts their datasets, algorithms, operational capabilities, and limitations against the proposed ML-NIDS.

**Table 1. Comparative Analysis of Related Studies and the Proposed ML-NIDS**

| Study / Reference | Primary Algorithm(s) | Dataset(s) Used | Live Capture & Web UI | Dataset Audit & Leakage Controls | Key Limitation Addressed by This Study |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Farnaaz & Jabbar [8] | Random Forest | NSL-KDD | Offline only | Legacy benchmark only | Outdated dataset; no live packet capture or web console |
| Javaid et al. [17] | Sparse Autoencoder + Softmax (STL) | NSL-KDD | Offline only | Legacy benchmark only | Outdated traffic profiles; lacks real-time monitoring UI |
| Yin et al. [15] | Recurrent Neural Network (RNN-IDS) | NSL-KDD | Offline only | Legacy benchmark only | High neural tuning overhead; no live deployment |
| Shone et al. [16] | Stacked NDAE + Random Forest | KDD Cup 99, NSL-KDD | Offline only | Legacy benchmark only | Evaluated only on 1998-era traffic; no incident response UI |
| Ahmad et al. [9] | SVM, Random Forest, ELM | NSL-KDD | Offline only | Legacy benchmark only | Comparative offline experiment only; no RBAC or database |
| Vinayakumar et al. [11] | Deep Neural Networks (DNN) | KDD99, NSL-KDD, UNSW-NB15, CICIDS2017 | Scalable offline framework | Original 2017 CICIDS2017 CSVs | High GPU/compute demand; opaque predictions; unpatched 2017 CSVs |
| Ferrag et al. [13] | Decision Tree / Rule Ensemble (RDTIDS) | CICIDS2017, Bot-IoT | Offline only | Original 2017 CICIDS2017 CSVs | Unpatched 2017 CSVs; no live sniffer or desktop administration |
| Wang et al. [14] | Fuzzy Clustering + ANN (FC-ANN) | KDD Cup 99 | Offline only | Legacy benchmark only | Older dataset; multi-stage ANN training overhead |
| Engelen et al. [23] & Liu et al. [24] | Dataset Audit & RF/ML Re-evaluation | Improved CICIDS2017 (CNS2022), CSE-CIC-IDS2018 | Research audit tooling | Patched CICFlowMeter, `Attempted` tagging | Research benchmark audit; not packaged as an operational web/desktop NIDS |
| **Proposed System (This Study)** | **Two-Stage Random Forest (Binary + 6-Class + Uncategorized Fallback) + DT/ET Baselines** | **CNS2022 Improved CICIDS2017 (Production) + Independent UNSW-NB15** | **Live Scapy `AsyncSniffer`/Npcap + Flask Web UI (30 routes) + C# Control Panel** | **Exact dedup, train-only scaler, chronological split audit, Policy-1 `Attempted` holdout, PCAP gate** | **Unifies peer-reviewed CNS2022 data hygiene with live CPU inference, feature inspection, advisory `"Logged"` mitigation, and RBAC** |

## 2.5 Definition of Terms

### Operational Definitions

- **Advisory Mitigation (`"Logged"` Status):** The system's incident response workflow in which threat-specific firewall/ACL CLI syntax is presented to a human analyst for review and recorded in SQLite with status `"Logged"` upon confirmation, without executing automatic firewall changes on the host OS.
- **Bidirectional Flow:** A sequence of IPv4 packets sharing the same canonical 5-tuple (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`) across both forward (initiator-to-responder) and backward (responder-to-initiator) directions, aggregated into 25 statistical features.
- **Control Panel (`MLBasedNids.exe`):** The native C# Windows Forms administrative desktop utility that starts/stops the local Flask NIDS server, manages analyst accounts, terminates active user sessions, and exports audit logs.
- **Holdout Demo Replay:** The controlled traffic simulation feature (`POST /api/simulate`) that replays genuine unseen flow records exported strictly from the 20% CNS2022 test split (`data/demo_test_samples.json`, zero training rows) through the live ML classification and alerting pipeline.
- **Policy 1 (`Attempted` Holdout):** The dataset governance rule whereby all `11,979` CNS2022 rows flagged with `Attempted Category != -1` are excluded from model training and primary test evaluation, and scored separately as a diagnostic holdout.
- **Strategy A (Dual-Dataset Architecture):** The project's dataset policy using CNS2022 Improved CICIDS2017 (`25` live-compatible features) for production Random Forest training and evaluating UNSW-NB15 independently on its native 42-feature (`194` one-hot encoded) schema without cross-dataset transfer claims.
- **Uncategorized Malicious Flow:** A fallback alert label assigned when the Binary Random Forest flags a flow with high confidence (`malicious_prob >= 0.75`) but the 6-Class Random Forest either predicts `Normal` or falls below its `0.55` confidence threshold—ensuring rare binary-only attacks (`Heartbleed`, `Infiltration`) are not silently dropped.

### Technical Definitions

- **`AsyncSniffer` (Scapy):** Scapy's non-blocking background packet capture engine bound to Windows Npcap (`conf.use_pcap=True`), supporting fail-fast `started_callback` validation and deterministic `stop(join=True)` teardown.
- **Activity Timeout (`5-second activity timeout` / `flowActivityTimeOut`):** An internal `CICFlowMeter` parameter (`5,000,000 μs`) that partitions Active vs. Idle sub-period statistics within an ongoing flow; it does **not** terminate a flow.
- **Flow Timeout (`120-second flow timeout` / `flowTimeOut`):** The maximum total lifetime (`120,000,000 μs`) permitted for a single flow in `GintsEngelen/CICFlowMeter` before forced termination.
- **Idle Timeout (`2.0-second idle timeout` / `FLOW_TIMEOUT_SECONDS`):** The inactivity eviction duration configured in this system's live `FlowExtractor` to emit completed flows promptly for real-time classification.
- **ISO/IEC 25010:2023:** The international systems and software engineering product quality model defining nine quality characteristics: Functional Suitability, Performance Efficiency, Compatibility, Interaction Capability, Reliability, Security, Maintainability, Flexibility, and Safety.
- **PBKDF2-SHA256:** Password-Based Key Derivation Function 2 with HMAC-SHA256, applied via Werkzeug to salt and hash all user credentials stored in SQLite.
- **Resident Set Size (RSS):** The portion of a process's memory held in physical RAM, measured at the OS process level (`225.92–236.89 MB` for the running Flask + scikit-learn + Scapy backend).
- **StandardScaler (Z-Score Standardization):** A preprocessing transformation $z = (x - \mu) / \sigma$ fitted exclusively on the training split to normalize feature magnitudes before inference while preventing train–test data leakage.
- **Write-Ahead Logging (WAL):** An SQLite concurrency journal mode (`PRAGMA journal_mode = WAL`) allowing simultaneous dashboard reads while the bounded background `IncidentWriter` commits incoming alert records.

---

# CHAPTER 3: METHODOLOGY

## 3.1 Requirement Analysis

Requirement analysis establishes the external actors, system boundaries, and information flows required to operate the ML-NIDS safely and transparently within a local Windows workstation or laboratory network environment. Figure 1 presents the Level-0 Context Data Flow Diagram (DFD), and Table 2 summarizes the primary external entities and their authorized interactions.

```mermaid
flowchart LR
    NIC["Host Network Interface (Npcap)"] -->|"Raw IPv4 TCP/UDP/ICMP Packets"| NIDS["ML-Based NIDS Platform (Flask + ML Engine + SQLite WAL)"]
    DATASETS["Public Datasets (CNS2022 CICIDS2017 & UNSW-NB15)"] -->|"Offline Cleaned Splits & Holdout Samples"| NIDS
    ANALYST["Security Analyst (Web Browser)"] -->|"Credentials, Sniffer Controls, Filters, Advisory Confirmations"| NIDS
    NIDS -->|"Live KPIs, 25-Feature Vector Inspector, Alerts, Advisory CLI Playbooks"| ANALYST
    ADMIN["System Administrator (Web UI & C# Control Panel)"] -->|"Server Lifecycle, Analyst CRUD, Session Termination, Log Export"| NIDS
    NIDS -->|"Health Telemetry, User Roster, Structured Audit Logs"| ADMIN
```

*Figure 1. Context Data Flow Diagram (Level 0) of the ML-Based NIDS Platform.*

**Table 2. External Entity and System Interaction Summary**

| External Entity | Access Channel | Inputs to System | Outputs from System |
| :--- | :--- | :--- | :--- |
| **Host Network Interface** | Npcap / Scapy `AsyncSniffer` | Live Ethernet/IPv4 TCP, UDP, and ICMP packet streams | Non-intrusive passive capture (read-only monitoring) |
| **Public Traffic Datasets** | Offline training & evaluation scripts | `CICIDS2017_improved.zip` (CNS2022) and official UNSW-NB15 CSVs | Trained `.joblib` models, `StandardScaler`, benchmark JSON artifacts, holdout replay samples |
| **Security Analyst** | Web Browser (`analyst` or `admin` role) | Login credentials, interface selection, start/stop capture, demo replay triggers, alert filters, advisory mitigation confirmations | Real-time dashboard KPIs & charts, 25-feature raw vs. Z-score vector inspector, incident detail drawer, advisory CLI playbooks (`"Logged"`) |
| **System Administrator** | Web UI (`admin` role) & `MLBasedNids.exe` | Server start/stop commands, analyst add/remove requests, session termination signals, audit log exports | Live server status, analyst account list, system audit logs (CSV/TXT) |

## 3.2 Requirement Documentation

### 3.2.1 Functional Decomposition and Operational Workflow

The system is decomposed into six core functional modules (Modules A–F) corresponding directly to Specific Objectives 1a–1f. Figure 2 illustrates the functional decomposition hierarchy, and Figure 3 depicts the end-to-end real-time detection and analyst response workflow (replacing obsolete manual CSV-upload concepts with the implemented live capture, holdout replay, preprocessing inspection, and advisory logging pipeline).

```mermaid
flowchart TD
    ROOT["ML-Based NIDS Platform"]
    ROOT --> MA["Module A: Data Preprocessing & Analysis"]
    ROOT --> MB["Module B: Live Packet Capture & Flow Extraction"]
    ROOT --> MC["Module C: Two-Stage ML Detection & Classification"]
    ROOT --> MD["Module D: Interactive Visualization & Monitoring"]
    ROOT --> ME["Module E: Advisory Mitigation & Incident Response"]
    ROOT --> MF["Module F: RBAC Authentication & Desktop Control Panel"]

    MA --> MA1["Cleaning Provenance & Queue Telemetry"]
    MA --> MA2["25-Feature Raw vs. Z-Score Inspector"]
    MB --> MB1["Scapy AsyncSniffer over Npcap"]
    MB --> MB2["CNS2022-Aligned Bidirectional Flow Extractor"]
    MB --> MB3["20% Holdout Test-Split Demo Replay"]
    MC --> MC1["StandardScaler + Binary RF Gate"]
    MC --> MC2["6-Class RF + Uncategorized Fallback"]
    MC --> MC3["Bounded Async SQLite WAL Writer"]
    MD --> MD1["Live KPI Cards & Latency Telemetry"]
    MD --> MD2["Category, Severity & Traffic Charts"]
    MD --> MD3["Severity, Category & IP Alert Filters"]
    ME --> ME1["Threat-Specific CLI Playbook Generator"]
    ME --> ME2["Analyst-Confirmed 'Logged' Audit Trail"]
    MF --> MF1["PBKDF2-SHA256 Auth & Role Guardrails"]
    MF --> MF2["C# Control Panel (MLBasedNids.exe)"]
```

*Figure 2. Functional Decomposition Diagram of the Six System Modules (A–F).*

```mermaid
flowchart LR
    S1["1. Authenticate (RBAC Login)"] --> S2["2. Select Host NIC or Holdout Demo Replay"]
    S2 --> S3["3. AsyncSniffer Captures Packets & Extracts 25-Feature Flows"]
    S3 --> S4["4. StandardScaler Transform & Live Vector Inspection (/traffic)"]
    S4 --> S5["5. Two-Stage RF Inference (Binary -> 6-Class / Uncategorized)"]
    S5 --> S6["6. Bounded Async SQLite WAL Queue Persistence"]
    S6 --> S7["7. Dashboard Visualization, Filtering & Alert Inspection (/dashboard)"]
    S7 --> S8["8. Review Advisory CLI Playbook & Record 'Logged' Action (/mitigation)"]
```

*Figure 3. End-to-End Operational Workflow of the Implemented ML-NIDS.*

**Table 3. Operational Workflow Stage Specification**

| Stage | Interface / Component | Input | Automated Processing | Output / Persistence |
| :--- | :--- | :--- | :--- | :--- |
| **1. Authentication** | `/login` (`routes/auth_routes.py`) | Username & password | Werkzeug PBKDF2-SHA256 hash verification; session token issuance | Authenticated `admin` or `analyst` session; `LOGIN` event in `system_logs` |
| **2. Traffic Acquisition** | `/traffic` (`core/packet_sniffer.py`) | Selected Npcap interface or demo attack category | `AsyncSniffer.start()` with `started_callback` validation, OR holdout test-split replay (`data/demo_test_samples.json`) | Live packet stream or authentic 25-feature holdout vector |
| **3. Bidirectional Flow Extraction** | `core/flow_extractor.py` | Raw IPv4 TCP/UDP/ICMP packets (`pkt.time`) | 5-tuple canonical tracking; L4 payload & header math; `ddof=1` std; mutual-FIN/RST or `2.0 s` idle eviction | Completed 25-feature raw dictionary + metadata (`src_ip`, `dst_ip`, `dst_port`, `protocol`) |
| **4. Preprocessing & Inspection** | `core/feature_transformer.py` & `/api/preprocessing/stats` | 25 raw numeric features | Clip/sanitize non-finite values; apply train-only `StandardScaler` Z-score vector; cache recent inspection records | Standardized `float32` vector + side-by-side raw vs. Z-score inspector table on `/traffic` |
| **5. Two-Stage ML Inference** | `core/ml_engine.py` | Standardized 25-feature vector | Stage 1 Binary RF (`threshold=0.50`); Stage 2 6-Class RF (`conf >= 0.55`) or `"Uncategorized Malicious Flow"` (`bin_prob >= 0.75`); severity mapping | Classification result, confidence score, severity tier, inference latency (ms) |
| **6. Asynchronous Alert Persistence** | `core/incident_writer.py` & `database/db.py` | Malicious flow record | Non-blocking enqueue (`capacity=1000`, `drop_newest`); background SQLite WAL commit; in-memory ID backfill | Persisted `incident_logs` row + live incident feed update |
| **7. Interactive Monitoring** | `/dashboard` (`static/js/app.js`, `charts.js`) | Periodic `/api/stats` & `/api/incidents` polls | Updates KPI cards (including critical count & mean/P95 latency), Doughnut/Bar/Line charts, and client-side alert filters | Real-time security situational awareness |
| **8. Advisory Mitigation Logging** | `/mitigation` (`core/mitigation_engine.py`) | Incident selection & analyst confirmation | Maps predicted label to threat playbook (`netsh`, `iptables`, Cisco IOS); writes `"Logged"` record (no OS firewall execution) | Row in `mitigation_actions` (`status='Logged'`) + `system_logs` audit entry |

### 3.2.2 Functional Module Specifications (Modules A–F)

- **Module A — Data Preprocessing & Analysis:** Exposes `GET /api/preprocessing/stats`, returning dataset cleaning provenance (`2,099,976` raw CNS2022 rows reduced to `1,813,394` clean rows + `11,979` Policy-1 `Attempted` holdout rows), `StandardScaler` parameter status (`25` features), live `IncidentWriter` queue depth/drop/error telemetry, and recent classified flow vectors containing exact raw values alongside standardized Z-scores for interactive inspection on `/traffic`.
- **Module B — Live Packet Capture & Flow Extraction:** Uses Scapy `AsyncSniffer` with thread-safe `_flow_lock` and `_state_lock` synchronization and a `threading.Event`-driven idle-cleanup loop. Startup validates socket initialization via `started_callback` and surfaces Npcap permission errors immediately. For reproducible classroom or defense demonstrations without launching live exploits, `POST /api/simulate` replays genuine unseen test-split flows exported by `scripts/export_demo_test_samples.py` (`20` unseen flows per class, `120` total, strictly `0` training rows).
- **Module C — Automated Threat Detection & Classification:** Executes single-threaded (`n_jobs=1` at inference time to eliminate thread-pool dispatch overhead on single-flow predictions) Binary and 6-Class Random Forest inference using a single `predict_proba()` call per model. Severity levels are assigned deterministically by threat class and confidence (`Critical` for high-confidence `DoS / DDoS`, `Botnet`, and `Web Attack`; `High` for `Brute Force`, `Uncategorized Malicious Flow`, and moderate-confidence severe attacks; `Medium` for `PortScan`; `Low` for lower-confidence alerts).
- **Module D — Interactive Data Visualization & Monitoring:** Renders four live KPI cards (Total Flows Inspected, Active Threat Alerts, Critical Alerts, and Mean/P95 Inference Latency), an Attack Category Distribution doughnut chart (including `Uncategorized`), a live Severity Breakdown bar chart (`Critical`, `High`, `Medium`, `Low`), a Traffic Volume over Time line chart, and interactive incident feed controls filtering by severity, attack category, and source/destination IP.
- **Module E — Advisory Mitigation Guidance & Incident Response:** Maintains deterministic remediation playbooks in `core/mitigation_engine.py` for `DoS / DDoS`, `PortScan`, `Brute Force`, `Web Attack`, `Botnet`, and `Uncategorized Malicious Flow`. When an analyst reviews an incident and confirms logging via `POST /api/mitigate/execute`, the platform stores the target IP/port, command syntax, analyst username, and timestamp in `mitigation_actions` with `status = "Logged"` and updates the incident status without executing any OS-level network command.
- **Module F — Role-Based Access Control (RBAC) & Desktop Control Panel:** Enforces authentication via `@login_required` and administrative restrictions via `@admin_required`. The companion C# desktop Control Panel (`MLBasedNids.exe`) connects locally to `/api/control/*` endpoints using a dedicated local administrative token/session to inspect server status, add or remove `analyst` accounts, terminate active web sessions, and export operator logs.

### 3.2.3 Web Route and Internal REST API Architecture

The Flask application registers **30 distinct HTTP routes**—**9 web/form views** and **21 internal `/api/*` REST endpoints**—summarized in Table 4.

**Table 4. Complete Inventory of Flask Web Views and Internal REST API Endpoints (30 Routes)**

| Blueprint / Group | Route Path | HTTP Method(s) | Access Level | Primary Function |
| :--- | :--- | :--- | :--- | :--- |
| **Web Views (9)** | `/` | `GET` | Public / Redirect | Entry redirect to `/dashboard` or `/login` |
| | `/login` | `GET`, `POST` | Public | Render login view and authenticate user session |
| | `/logout` | `GET` | Authenticated | Terminate current session and log `LOGOUT` |
| | `/dashboard` | `GET` | Authenticated | Main KPI, charts, and filterable alert feed (Module D) |
| | `/traffic` | `GET` | Authenticated | Live packet capture controls, demo replay & 25-feature inspector (Modules A & B) |
| | `/mitigation` | `GET` | Authenticated | Advisory playbooks & `"Logged"` mitigation audit table (Module E) |
| | `/profile` | `GET` | Authenticated | Account profile and credential management view (Module F) |
| | `/profile/change-username` | `POST` | Authenticated | Form handler to update current user's username |
| | `/profile/change-password` | `POST` | Authenticated | Form handler to update current user's password |
| **Core API (`api_routes`, 9)** | `/api/stats` | `GET` | Authenticated | Live flow counters, category/severity counts, latency mean/P95, sniffer status |
| | `/api/preprocessing/stats` | `GET` | Authenticated | Dataset cleaning metadata, queue telemetry, recent 25-feature raw/Z-score vectors |
| | `/api/sniffer/interfaces` | `GET` | Authenticated | Enumerate host Windows Npcap network interfaces |
| | `/api/sniffer/start` | `POST` | Authenticated | Start `AsyncSniffer` on selected interface with fail-fast validation |
| | `/api/sniffer/stop` | `POST` | Authenticated | Stop `AsyncSniffer` cleanly and flush active flows |
| | `/api/simulate` | `POST` | Authenticated | Replay unseen 20% CNS2022 holdout flows through live ML pipeline |
| | `/api/incidents` | `GET` | Authenticated | Retrieve paginated/recent malicious incident records |
| | `/api/incidents/<int:incident_id>` | `GET` | Authenticated | Retrieve full flow summary and advisory playbook for one incident |
| | `/api/incidents/<int:incident_id>/status` | `POST` | Authenticated | Update incident triage status (`Active`, `Investigating`, `Resolved`) |
| **Auth API (`auth_routes`, 3)** | `/api/auth/status` | `GET` | Public / Session | Return current authentication state, username, and role |
| | `/api/user/change-username` | `POST` | Authenticated | JSON API to update authenticated user's username |
| | `/api/user/change-password` | `POST` | Authenticated | JSON API to update authenticated user's password |
| **Mitigation API (`mitigation_routes`, 2)** | `/api/mitigate/execute` | `POST` | Authenticated | Record analyst-reviewed advisory mitigation action (`status='Logged'`) |
| | `/api/mitigate/history` | `GET` | Authenticated | Retrieve historical `"Logged"` mitigation audit records |
| **Control Panel API (`control_panel_routes`, 7)** | `/api/control/status` | `GET` | Local Admin / Control | Server health, uptime, active session count, and sniffer state |
| | `/api/control/analysts` | `GET` | Local Admin / Control | List registered analyst and administrator accounts |
| | `/api/control/analysts/add` | `POST` | Local Admin / Control | Provision a new analyst account with PBKDF2-SHA256 hash |
| | `/api/control/analysts/remove` | `POST` | Local Admin / Control | Delete an existing non-protected analyst account |
| | `/api/control/terminate-session` | `POST` | Local Admin / Control | Force-invalidate active browser sessions |
| | `/api/control/logs` | `GET` | Local Admin / Control | Query `system_logs` operator audit trail |
| | `/api/control/logs/export` | `GET` | Local Admin / Control | Export audit logs as downloadable CSV/text for compliance review |

### 3.2.4 Dataset Strategy, Cleaning Protocol, and Leakage Audit Methodology

To guarantee methodological rigor and eliminate the dataset flaws documented by Engelen et al. [23] and Liu et al. [24], the study enforces **Strategy A**:

1. **Primary Production Dataset — CNS2022 Improved CICIDS2017 (`CICIDS2017_improved.zip`):**
   - **Raw Corpus:** `2,099,976` total bidirectional flow records across five daily CSV captures (Monday through Friday), generated by `GintsEngelen/CICFlowMeter` (pinned upstream commit `4dd5319ad36457010d7a406505790b17a5828108`).
   - **Locked 25 Live-Compatible Feature Set:** All 25 attributes in Table 5 are directly computable from live packet headers and timestamps. Ephemeral `src_port` is deliberately excluded to prevent host-port memorization, while `protocol` is retained.
   - **Deterministic Cleaning Pipeline (`core/dataset_loader.py`):**
     1. *Unsupported Protocol Filtering:* Drop `1,510` rows with `Protocol == 0` (retaining TCP `6`, UDP `17`, and ICMP `1`).
     2. *Overflow Artifact Removal:* Drop `593` rows exhibiting negative 16-bit header-length wraparound or negative duration artifacts.
     3. *Zero-Duration Rate Policy:* Sanitize `±inf` / `NaN` values on `5` zero-duration benign rows (`10` rate cells) to `0.0`, matching the live `FlowExtractor` zero-duration rule.
     4. *Policy 1 for `Attempted` Records:* Exclude all `11,979` rows where `Attempted Category != -1` from training and primary testing, isolating them into a separate diagnostic holdout evaluated after model training.
     5. *Conflict Resolution and Exact Deduplication (Pre-Split):* Remove `49` rows with identical 25-feature vectors mapped to conflicting labels and deduplicate `272,451` exact duplicate rows *prior* to splitting, preventing duplicate train–test leakage.
   - **Final Cleaned Dataset:** `1,813,394` clean rows partitioned via a stratified 80/20 split (`1,450,715` train / `362,679` test, `random_state=42`). Class taxonomy maps `Infiltration - Portscan` (`71,767` Thursday Nmap scan flows) under `PortScan`, retains rare `Heartbleed` (`8` clean rows) and `Infiltration` (`31` clean rows) as Binary Malicious (`1`), and trains the 6-class classifier on `Normal`, `DoS / DDoS`, `PortScan`, `Brute Force`, `Web Attack`, and `Botnet`.
   - **Leak-Free Preprocessing and Baselines:** `StandardScaler` is fitted strictly on `X_train` only. Production Binary and 6-Class Random Forest classifiers (`n_estimators=60`, `max_depth=18`, `min_samples_leaf=2`, `max_features="sqrt"`, `class_weight="balanced_subsample"`) are benchmarked on the exact same split against genuine **Decision Tree** and **Extra Trees** baselines.
   - **Secondary Chronological Leakage Audit:** Because stratified random splitting can permit temporally adjacent flows from the same attack session to appear in both train and test sets, `MLEngine._run_chronological_leakage_audit()` executes a secondary per-class timestamp-sorted 80/20 chronological split with an independently fitted train-only scaler to measure temporal generalization sensitivity transparently.

2. **Secondary Independent Benchmark — UNSW-NB15 (`evaluate_unsw_nb15.py`):**
   - Uses the official UNSW-NB15 training (`175,341` rows) and testing (`82,332` rows) CSV partitions [20] without modifying the official split boundaries.
   - Enforces six explicit schema and leakage assertions: (a) strictly excludes identifier/target columns (`id`, `attack_cat`, `label`) from `X`; (b) fits `OneHotEncoder(handle_unknown="ignore")` strictly on training categoricals (`proto`, `service`, `state`) to safely handle unseen test states (`ACC`, `CLO`), expanding 42 raw features to 194 encoded features; (c) fits `StandardScaler` strictly on training numeric features; (d) evaluates Binary RF/DT/ET and Native 10-Class RF; (e) runs a deduplicated test sensitivity check (`53,946` unique test vectors); and (f) explicitly avoids any unvalidated cross-dataset transfer claims against CICIDS2017.

**Table 5. Locked 25 Live-Compatible CNS2022 Bidirectional Flow Features**

| # | Internal Column Name | CNS2022 Source Column | Mathematical / Live Extraction Definition |
| :-: | :--- | :--- | :--- |
| 1 | `flow_duration` | `Flow Duration` | Total elapsed flow lifetime in microseconds ($\mu\text{s}$) from first to last `pkt.time` |
| 2 | `dst_port` | `Dst Port` | Destination TCP/UDP port number (`0` for ICMP) |
| 3 | `protocol` | `Protocol` | IPv4 protocol number (`6` = TCP, `17` = UDP, `1` = ICMP) |
| 4 | `tot_fwd_pkts` | `Total Fwd Packet` | Count of packets transmitted in forward direction (initiator $\to$ responder) |
| 5 | `tot_bwd_pkts` | `Total Bwd packets` | Count of packets transmitted in backward direction (responder $\to$ initiator) |
| 6 | `tot_fwd_bytes` | `Total Length of Fwd Packet` | Sum of Layer-4 transport payload bytes across forward packets |
| 7 | `tot_bwd_bytes` | `Total Length of Bwd Packet` | Sum of Layer-4 transport payload bytes across backward packets |
| 8 | `pkt_len_min` | `Packet Length Min` | Minimum Layer-4 payload byte length observed across all flow packets |
| 9 | `pkt_len_max` | `Packet Length Max` | Maximum Layer-4 payload byte length observed across all flow packets |
| 10 | `pkt_len_mean` | `Packet Length Mean` | Arithmetic mean of Layer-4 payload lengths ($\sum L_i / N$, fixing legacy double-counting) |
| 11 | `pkt_len_std` | `Packet Length Std` | Sample standard deviation (`ddof=1`) of Layer-4 payload lengths (`0.0` if $N < 2$) |
| 12 | `flow_bytes_per_sec` | `Flow Bytes/s` | Total payload bytes divided by duration in seconds (`0.0` if duration $= 0$) |
| 13 | `flow_pkts_per_sec` | `Flow Packets/s` | Total packet count divided by duration in seconds (`0.0` if duration $= 0$) |
| 14 | `flow_iat_mean` | `Flow IAT Mean` | Mean inter-arrival time ($\mu\text{s}$) between consecutive flow packets |
| 15 | `flow_iat_std` | `Flow IAT Std` | Sample standard deviation (`ddof=1`) of inter-arrival times in $\mu\text{s}$ |
| 16 | `syn_flag_cnt` | `SYN Flag Count` | Total multi-packet count of TCP SYN flags set across the flow |
| 17 | `fin_flag_cnt` | `FIN Flag Count` | Total multi-packet count of TCP FIN flags set across the flow |
| 18 | `rst_flag_cnt` | `RST Flag Count` | Total multi-packet count of TCP RST flags set across the flow |
| 19 | `psh_flag_cnt` | `PSH Flag Count` | Total multi-packet count of TCP PSH flags set across the flow |
| 20 | `ack_flag_cnt` | `ACK Flag Count` | Total multi-packet count of TCP ACK flags set across the flow |
| 21 | `urg_flag_cnt` | `URG Flag Count` | Total multi-packet count of TCP URG flags set across the flow |
| 22 | `header_len_fwd` | `Fwd Header Length` | Cumulative Layer-4 header bytes in forward packets (TCP `dataofs*4`, UDP `8`, ICMP `0`) |
| 23 | `header_len_bwd` | `Bwd Header Length` | Cumulative Layer-4 header bytes in backward packets (TCP `dataofs*4`, UDP `8`, ICMP `0`) |
| 24 | `fwd_pkt_mean` | `Fwd Packet Length Mean` | Mean Layer-4 payload length of forward packets (`0.0` if `tot_fwd_pkts == 0`) |
| 25 | `bwd_pkt_mean` | `Bwd Packet Length Mean` | Mean Layer-4 payload length of backward packets (`0.0` if `tot_bwd_pkts == 0`) |

### 3.2.5 Live Flow Extraction Parity and PCAP Replay Validation Gate

To prevent silent training–serving skew between offline CNS2022 training vectors and live Scapy captures, `core/flow_extractor.py` was engineered directly against empirical invariants audited in `CICIDS2017_improved.zip`:

- **Layer-4 Transport Payload Extraction:** Ethernet frame trailer padding (frames padded to 60 bytes on the wire) is stripped by deriving payload size from the IP header `len` minus IP header length (`ihl * 4`) and L4 header length (`TCP dataofs * 4`, `UDP 8`, `ICMP 0`), matching the observed zero-payload TCP behavior in CNS2022 (`304,245` zero-payload TCP flows).
- **Exact Teardown and Timing Semantics:** Flows terminate immediately on TCP `RST` or mutual forward-and-backward `FIN` handshakes, or upon exceeding the `2.0-second idle timeout` (`FLOW_TIMEOUT_SECONDS`). Inter-arrival time tracking uses actual packet capture timestamps (`pkt.time`) and records each packet arrival exactly once.
- **PCAP Replay Validation Gate (`scripts/validate_pcap_replay.py`):** A standalone validation harness has been authored to replay raw CICIDS2017 PCAP captures directly through `FlowExtractor` and `MLEngine`, computing per-feature relative error and end-to-end recall/F1 parity against CNS2022 CSV ground truth. Until raw PCAP files are supplied and executed through this gate, live-detection parity is explicitly documented as *Pending* rather than assumed.

### 3.2.6 Traditional Signature-Based IDS vs. Proposed ML-NIDS

**Table 6. Architectural Comparison Between Traditional Signature-Based IDS and Proposed ML-NIDS**

| Dimension | Traditional Signature-Based IDS | Proposed ML-Based NIDS (This Study) |
| :--- | :--- | :--- |
| **Detection Basis** | Static byte-pattern and payload rule matching | Statistical 25-feature bidirectional flow classification via two-stage Random Forest |
| **Unknown / Mutated Variants** | Blind until new signature rules are published | Flags statistical anomalies via Binary RF + `"Uncategorized Malicious Flow"` fallback |
| **Encrypted Traffic Visibility** | Severely degraded without TLS termination / DPI | Preserves visibility via unencrypted L3/L4 header, timing, and packet-size metadata |
| **Feature Transparency** | Rule ID and matched string only | Side-by-side raw vs. `StandardScaler` Z-score inspection across all 25 features |
| **Incident Mitigation Safety** | Often coupled with automated IPS drops (false-positive outage risk) | Advisory-only CLI playbooks recorded under `"Logged"` audit status upon analyst review |
| **Hardware & Cost Profile** | Often requires dedicated appliance or commercial licensing | Local Windows workstation CPU (`2.87 MB` models; `~226–237 MB` backend RSS); open-source stack |

## 3.3 System Design

### 3.3.1 Conceptual Framework (Input–Process–Output)

Figure 4 illustrates the Input–Process–Output (IPO) conceptual framework linking public dataset engineering, live packet acquisition, two-stage Random Forest classification, interactive analyst operations, and ISO/IEC 25010:2023 quality evaluation.

```mermaid
flowchart LR
    subgraph INPUT["INPUT"]
        I1["Public Traffic Datasets (CNS2022 Improved CICIDS2017 & UNSW-NB15)"]
        I2["Live Host Network Packets (Scapy AsyncSniffer / Npcap)"]
        I3["Holdout Test-Split Demo Samples (data/demo_test_samples.json)"]
        I4["Analyst & Admin Controls (Web UI & C# Control Panel)"]
    end

    subgraph PROCESS["PROCESS"]
        P1["Dataset Cleaning, Deduplication & Policy-1 Attempted Isolation"]
        P2["25-Feature Bidirectional Flow Extraction & Train-Only StandardScaler"]
        P3["Two-Stage Random Forest Inference (Binary -> 6-Class / Uncategorized)"]
        P4["Bounded Async SQLite WAL Persistence & RBAC Governance"]
        P5["Automated Unit Verification (33 Tests) & ISO/IEC 25010:2023 Review"]
    end

    subgraph OUTPUT["OUTPUT"]
        O1["Real-Time Dashboard KPIs, Charts & Filterable Alert Feed"]
        O2["Live 25-Feature Raw vs. Z-Score Vector Inspector"]
        O3["Advisory Mitigation Playbooks & 'Logged' Audit Trail"]
        O4["Benchmark Artifacts & Exportable System Audit Logs"]
    end

    INPUT --> PROCESS --> OUTPUT
```

*Figure 4. Conceptual Framework (Input–Process–Output) of the ML-Based NIDS.*

### 3.3.2 System Architecture

The platform follows a four-layer decoupled architecture (Figure 5) separating network capture, machine learning inference, relational persistence, and multi-client presentation so that no single I/O bottleneck blocks real-time packet inspection.

```mermaid
flowchart TD
    subgraph L1["Layer 1: Capture & Simulation Layer"]
        N1["Windows Npcap Driver (conf.use_pcap=True)"]
        N2["Scapy AsyncSniffer (core/packet_sniffer.py)"]
        N3["20% Holdout Test-Split Replay (data/demo_test_samples.json)"]
        N4["CNS2022-Aligned FlowExtractor (core/flow_extractor.py)"]
        N1 --> N2 --> N4
        N3 --> N2
    end

    subgraph L2["Layer 2: Preprocessing & ML Inference Layer"]
        M1["FeatureTransformer (Train-Only StandardScaler, 25 Features)"]
        M2["Stage 1: Binary Random Forest (n_jobs=1, threshold=0.50)"]
        M3["Stage 2: 6-Class Random Forest + Uncategorized Fallback (>=0.75)"]
        M4["Advisory Mitigation Engine (core/mitigation_engine.py)"]
        N4 --> M1 --> M2 --> M3 --> M4
    end

    subgraph L3["Layer 3: Asynchronous Persistence & Auth Layer"]
        D1["Bounded IncidentWriter Queue (capacity=1000, drop_newest)"]
        D2["SQLite 3 WAL Database (users, incident_logs, mitigation_actions, iso25010_evaluations, system_logs)"]
        D3["RBAC & PBKDF2-SHA256 Auth Manager (routes/auth_routes.py)"]
        M3 --> D1 --> D2
        M4 --> D2
        D3 --> D2
    end

    subgraph L4["Layer 4: Application & Presentation Layer"]
        W1["Flask Blueprint Server (30 Routes: 9 Web/Form + 21 /api/*)"]
        W2["Web Analyst Console (/dashboard, /traffic, /mitigation, /profile)"]
        W3["Native C# Windows Control Panel (MLBasedNids.exe)"]
        D2 --> W1
        W1 --> W2
        W1 --> W3
    end
```

*Figure 5. Four-Layer System Architecture of the Implemented ML-Based NIDS.*

### 3.3.3 Relational Database Schema

Persistent application state is managed in SQLite 3 (`database/nids.db`) under `PRAGMA journal_mode = WAL`, `PRAGMA foreign_keys = ON`, and `PRAGMA busy_timeout = 5000` across five normalized tables:

1. **`users`:** Stores unique `username`, PBKDF2-SHA256 `password_hash`, `role` (`admin` or `analyst`), and `created_at` timestamp.
2. **`incident_logs`:** Stores classified malicious flow telemetry (`timestamp`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `predicted_label`, `is_malicious`, `confidence`, `severity`, `status`, `mitigation_applied`, and JSON `flow_summary`).
3. **`mitigation_actions`:** Stores analyst-reviewed advisory mitigation records (`incident_id` FK with `ON DELETE SET NULL`, `action_type`, `target`, `command_syntax`, `status` defaulting to `'Logged'`, `executed_by`, `timestamp`).
4. **`iso25010_evaluations`:** Stores structured evaluator ratings across all nine ISO/IEC 25010:2023 quality characteristics, computed `overall_score`, and qualitative `feedback_comments`.
5. **`system_logs`:** Stores chronological audit records of authentication, capture lifecycle, credential changes, mitigation logging, and administrative Control Panel actions (`username`, `role`, `action_type`, `description`, `client_ip`).

## 3.4 Development and Testing

### 3.4.1 Rapid Application Development (RAD) Lifecycle

Grounded in Martin [21] and Beynon-Davies et al. [22], development proceeded across four structured **Rapid Application Development (RAD)** phases (Figure 6), supported by Git feature-branch isolation (`track-2a-capture-inference-hardening`, `track-1b-2b-cns2022-model-and-extractor`, `track-3-features-a-and-d`, and documentation branches) so that every architectural refinement remained auditable and reversible:

1. **Phase 1 — Requirements Planning:** Defined capstone scope, panel feedback objectives (Panel #17 and Panel #23), Strategy A dataset governance, Npcap capture constraints, and advisory-only mitigation boundaries.
2. **Phase 2 — User Design & Prototyping:** Designed the four-page web console (`/dashboard`, `/traffic`, `/mitigation`, `/profile`), interactive 25-feature preprocessing inspector, real-time Chart.js visualizations, and the native C# Control Panel UI, refining layouts through iterative usability reviews.
3. **Phase 3 — Iterative Construction & Engineering Verification:** Built and hardened each subsystem iteratively—replacing blocking `sniff()` loops with `AsyncSniffer`, introducing the bounded WAL `IncidentWriter` queue, auditing and migrating the ML pipeline to CNS2022 Improved CICIDS2017 with independent UNSW-NB15 verification, aligning `FlowExtractor` math, exporting unseen holdout demo samples, and wiring live preprocessing and dashboard telemetry—verified continuously by a 33-test automated suite.
4. **Phase 4 — Cutover & Quality Evaluation:** Consolidated the Windows workstation runtime (`MLBasedNids.exe` + Flask server), prepared the PCAP replay validation gate (`scripts/validate_pcap_replay.py`), finalized technical documentation, and structured the ISO/IEC 25010:2023 evaluation protocol for IT experts and end users.

```mermaid
flowchart LR
    P1["Phase 1: Requirements Planning (Scope, Panel #17/#23, Strategy A)"] --> P2["Phase 2: User Design (Web UI, Feature Inspector, C# Control Panel)"]
    P2 --> P3["Phase 3: Iterative Construction (Capture, CNS2022 ML, Queue, Unit Tests)"]
    P3 -->|"Prototype Feedback Loop"| P2
    P3 --> P4["Phase 4: Cutover & Verification (Workstation Deployment, ISO/IEC 25010:2023)"]
```

*Figure 6. Four-Phase Rapid Application Development (RAD) Methodology Adapted from Martin [21] and Beynon-Davies et al. [22].*

### 3.4.2 Alpha Testing, Automated Verification, and Beta Testing

Verification is organized into three complementary tiers:

- **Automated Unit and Integration Verification:** A deterministic Python `unittest` suite (`python -m unittest discover -s tests -v`) executing **33 automated tests** across `FlowExtractor` math (L4 payload/header calculation, microsecond IAT, `ddof=1` std, mutual-FIN/RST teardown), `IncidentWriter` bounded queue drop-newest & flush guarantees, `AsyncSniffer` start/stop/error propagation, `MLEngine` two-stage inference and `"Uncategorized Malicious Flow"` fallback, holdout demo replay integrity, `/api/preprocessing/stats` vector inspection, dashboard/mitigation endpoints, and RBAC route enforcement. Hardware capture verification was also exercised against live Windows Npcap physical and loopback interfaces.
- **Alpha Testing (Internal Team Verification):** Conducted by the proponents on the target Windows workstation environment to validate end-to-end navigation across all 30 Flask routes, C# Control Panel process orchestration, SQLite WAL persistence under concurrent browser polling, and UI responsiveness.
- **Beta Testing (External Evaluator Walkthrough):** Structured hands-on testing with IT professionals, cybersecurity instructors, and BSIT/computer studies end users executing realistic monitoring, filtering, feature inspection, and advisory mitigation logging scenarios prior to completing the ISO/IEC 25010:2023 evaluation instrument.

### 3.4.3 Functional Test Plan Matrix

Table 7 provides the corrected, end-to-end functional test plan covering all six implemented modules (Modules A–F), replacing earlier draft inconsistencies.

**Table 7. Functional Verification Test Plan Across Modules A–F**

| Test ID | Module | Test Scenario | Test Steps / Inputs | Expected System Behavior |
| :-: | :--- | :--- | :--- | :--- |
| **FT-01** | Module A (Preprocessing) | Live 25-Feature Vector Inspection | Trigger live capture or holdout replay; open `/traffic` and query `GET /api/preprocessing/stats` | Displays CNS2022 cleaning counts, queue depth/drops, and side-by-side raw vs. `StandardScaler` Z-score values for all 25 features |
| **FT-02** | Module B (Live Capture) | Asynchronous Npcap Capture Lifecycle | Select valid Windows Npcap NIC on `/traffic`, click Start, observe packets, click Stop | `AsyncSniffer` starts via `started_callback` without blocking HTTP threads; captures live packets and stops cleanly (`stop(join=True)`) |
| **FT-03** | Module B (Flow Math) | CNS2022 Feature Formula Parity | Feed synthetic IPv4 TCP/UDP/ICMP flows with Ethernet trailer padding and mutual FIN/RST into `FlowExtractor` | Produces L4-only payload bytes, L4-only header lengths, microsecond duration/IAT, `ddof=1` std, and `0.0` zero-duration rates |
| **FT-04** | Module B & C (Demo Replay) | Unseen Holdout Split Replay | Trigger `POST /api/simulate` for each of the 6 categories via `/traffic` | Replays unseen 20% CNS2022 holdout flows (`0` training rows) through real `StandardScaler` + Binary/6-Class RF and logs alerts |
| **FT-05** | Module C (Inference & Queue) | Two-Stage Classification & Fallback | Score benign, known attack, and high-confidence rare binary-positive (`>=0.75`) flows; stress-test queue capacity | Benign flows pass without false alerts; known attacks map to 6 categories; rare anomalies map to `"Uncategorized Malicious Flow"`; queue enforces `drop_newest` at `1000` without blocking |
| **FT-06** | Module D (Dashboard) | Live KPIs, Charts & Alert Filtering | Open `/dashboard` during active alerts; filter by Severity, Attack Category, and IP address | Updates total flows, active threats, critical alert count, mean/P95 latency, Doughnut/Severity/Time-series charts, and filtered alert table in real time |
| **FT-07** | Module E (Mitigation) | Advisory Playbook & `"Logged"` Audit | Open incident on `/mitigation`, inspect CLI template (`netsh`/`iptables`/Cisco IOS), click Log Advisory Action | Persists record in `mitigation_actions` with `status='Logged'`; copies syntax cleanly; makes **zero** automated OS firewall changes |
| **FT-08** | Module F (RBAC Auth) | Authentication & Role Guardrails | Attempt unauthenticated `/dashboard` access; log in with invalid credentials; log in as `analyst` and attempt `/api/control/*` admin actions; update password on `/profile` | Unauthenticated requests redirect to `/login`; invalid credentials rejected; PBKDF2-SHA256 hash verified; role boundaries enforced; events logged in `system_logs` |
| **FT-09** | Module F (Control Panel) | Native C# Desktop Administration | Launch `MLBasedNids.exe`; start Flask server; add/remove test analyst account; terminate active session; export logs | Server status turns healthy; analyst CRUD reflects in SQLite `users`; active web session invalidated; CSV/TXT audit log exported |

### 3.4.4 Evaluation Design, Sampling Technique, and ISO/IEC 25010:2023 Criteria

To assess software product quality rigorously beyond automated functional testing, the study employs a descriptive evaluation design utilizing **purposive sampling** to recruit two respondent groups: (1) **IT Experts** (cybersecurity practitioners, network administrators, and IT faculty members with networking or machine learning experience) and (2) **Target End Users** (BSIT students and junior technical personnel representing entry-level SOC/campus analysts).

Respondents evaluate the running application using a structured survey instrument anchored to all nine quality characteristics of the **ISO/IEC 25010:2023** software product quality model:

1. **Functional Suitability** (completeness, correctness, appropriateness of Modules A–F)
2. **Performance Efficiency** (single-flow inference responsiveness, dashboard polling smoothness, workstation resource usage)
3. **Compatibility** (interoperability across Windows Npcap interfaces, modern web browsers, and C# Control Panel)
4. **Interaction Capability** (clarity of dashboards, 25-feature preprocessing inspector, alert filtering, and advisory playbooks)
5. **Reliability** (non-blocking capture stability, WAL queue persistence resilience, clean error handling)
6. **Security** (PBKDF2-SHA256 authentication, RBAC boundaries, session termination, audit logging)
7. **Maintainability** (modular blueprint/core architecture, 33-test automated regression suite, reproducible dataset pipeline)
8. **Flexibility** (configurability of interfaces, detection thresholds, and independent benchmark scripts)
9. **Safety** (strictly advisory `"Logged"` mitigation preventing accidental self-lockout or host-network disruption)

Responses are measured on a 5-point Likert scale and summarized using weighted arithmetic mean scores interpreted according to Table 8.

**Table 8. Five-Point Likert Scale Rating and Verbal Interpretation**

| Numerical Rating | Weighted Mean Range | Verbal Interpretation |
| :-: | :-: | :--- |
| **5** | 4.50 – 5.00 | Strongly Agree / Excellent |
| **4** | 3.50 – 4.49 | Agree / Very Good |
| **3** | 2.50 – 3.49 | Moderately Agree / Good |
| **2** | 1.50 – 2.49 | Disagree / Fair |
| **1** | 1.00 – 1.49 | Strongly Disagree / Poor |

## 3.5 Implementation Plan

Table 9 outlines the phased deployment, verification, and operational handover plan for running the ML-Based NIDS on a target Windows monitoring workstation or academic security laboratory host.

**Table 9. System Implementation and Deployment Plan**

| Phase | Activity | Target Artifacts / Components | Responsible Role | Completion Criteria |
| :--- | :--- | :--- | :--- | :--- |
| **1. Environment Preparation** | Install Python 3.x runtime, Npcap packet capture driver (WinPcap API-compatible mode), .NET Desktop Runtime, and Python dependencies (`requirements.txt`) | Host Windows workstation, Npcap service, virtual environment | Lead Systems Developer | `python` environment resolves all packages; Npcap enumerates host NICs cleanly (`conf.use_pcap=True`) |
| **2. Dataset & Model Provisioning** | Place `CICIDS2017_improved.zip` and official UNSW-NB15 CSVs in `data/raw/`; run `train_models.py`, `evaluate_unsw_nb15.py`, and `scripts/export_demo_test_samples.py` | `models/*.joblib` (`2.87 MB`), `data/evaluation_benchmarks.json`, `data/unsw_nb15_evaluation.json`, `data/demo_test_samples.json` | Machine Learning Developer | Leak-free models serialized; benchmark JSONs generated; `120` unseen holdout demo flows verified (`0` train overlap) |
| **3. Database & RBAC Initialization** | Initialize SQLite WAL schema (`database/nids.db`) via `init_db()` and configure initial `admin` and `analyst` accounts | `database/nids.db` (5 normalized tables, WAL enabled) | Backend / Security Developer | All 5 tables active with foreign keys & WAL; default credentials hardened |
| **4. Automated & Live Hardware Verification** | Execute 33-test `unittest` suite; verify live `AsyncSniffer` capture on physical/loopback NICs; run `scripts/validate_pcap_replay.py` once raw CICIDS2017 PCAPs are available | `tests/` suite (`33/33` passing), `scripts/validate_pcap_replay.py` | Quality Assurance / All Proponents | Zero test failures; clean Npcap start/stop verified; PCAP replay parity gate documented |
| **5. Application Cutover & User Orientation** | Launch Flask backend via `MLBasedNids.exe`; conduct analyst orientation on `/dashboard`, `/traffic` (Feature A inspector), `/mitigation` (advisory `"Logged"` workflow), and Control Panel log export | Running local web console (`127.0.0.1:5000`), `MLBasedNids.exe`, user guide | All Proponents & Lab Administrator | Analysts operate capture, filtering, and advisory logging independently; admin manages accounts and exports logs |
| **6. ISO/IEC 25010:2023 Evaluation** | Conduct structured evaluation sessions with purposively sampled IT Experts and End Users; collect and archive evaluation scores | `iso25010_evaluations` records and signed survey instruments | Research & Documentation Lead | Completed evaluation dataset ready for statistical synthesis |

---

# REFERENCES

[1] D. E. Denning, "An intrusion-detection model," *IEEE Transactions on Software Engineering*, vol. SE-13, no. 2, pp. 222–232, Feb. 1987.

[2] H.-J. Liao, C.-H. R. Lin, Y.-C. Lin, and K.-Y. Tung, "Intrusion detection system: A comprehensive review," *Journal of Network and Computer Applications*, vol. 36, no. 1, pp. 16–24, Jan. 2013.

[3] R. Sommer and V. Paxson, "Outside the closed world: On using machine learning for network intrusion detection," in *Proceedings of the IEEE Symposium on Security and Privacy*, Oakland, CA, USA, 2010, pp. 305–316.

[4] P. Garcia-Teodoro, J. Diaz-Verdejo, G. Macia-Fernandez, and E. Vazquez, "Anomaly-based network intrusion detection: Techniques, systems and challenges," *Computers & Security*, vol. 28, no. 1–2, pp. 18–28, Feb. 2009.

[5] A. Patcha and J. M. Park, "An overview of anomaly detection techniques: Existing solutions and latest technological trends," *Computer Networks*, vol. 51, no. 12, pp. 3448–3470, Aug. 2007.

[6] A. L. Buczak and E. Guven, "A survey of data mining and machine learning methods for cyber security intrusion detection," *IEEE Communications Surveys & Tutorials*, vol. 18, no. 2, pp. 1153–1176, 2016.

[7] M. Ahmed, A. N. Mahmood, and J. Hu, "A survey of network anomaly detection techniques," *Journal of Network and Computer Applications*, vol. 60, pp. 19–31, Jan. 2016.

[8] N. Farnaaz and M. A. Jabbar, "Random forest modeling for network intrusion detection system," *Procedia Computer Science*, vol. 89, pp. 213–217, 2016.

[9] I. Ahmad, M. Basheri, M. J. Iqbal, and A. Rahim, "Performance comparison of support vector machine, random forest, and extreme learning machine for intrusion detection," *IEEE Access*, vol. 6, pp. 33789–33795, 2018.

[10] S. Singh and S. Silakari, "An ensemble approach for feature selection of cyber attack dataset," *International Journal of Computer Science and Information Security*, vol. 6, no. 2, 2009, arXiv:0912.1014.

[11] R. Vinayakumar, M. Alazab, K. P. Soman, P. Poornachandran, A. Al-Nemrat, and S. Venkatraman, "Deep learning approach for intelligent intrusion detection system," *IEEE Access*, vol. 7, pp. 41525–41550, 2019.

[12] I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, "Toward generating a new intrusion detection dataset and intrusion traffic characterization," in *Proceedings of the 4th International Conference on Information Systems Security and Privacy (ICISSP)*, Madeira, Portugal, 2018, pp. 108–116.

[13] M. A. Ferrag, L. Maglaras, A. Ahmim, M. Derdour, and H. Janicke, "RDTIDS: Rules and decision tree-based intrusion detection system for internet-of-things networks," *Future Internet*, vol. 12, no. 3, p. 44, Mar. 2020.

[14] G. Wang, J. Hao, J. Ma, and L. Huang, "A new approach to intrusion detection using artificial neural networks and fuzzy clustering," *Expert Systems with Applications*, vol. 37, no. 9, pp. 6225–6232, Sep. 2010, doi: 10.1016/j.eswa.2010.02.102.

[15] C. Yin, Y. Zhu, J. Fei, and X. He, "A deep learning approach for intrusion detection using recurrent neural networks," *IEEE Access*, vol. 5, pp. 21954–21961, 2017.

[16] N. Shone, T. N. Ngoc, V. D. Phai, and Q. Shi, "A deep learning approach to network intrusion detection," *IEEE Transactions on Emerging Topics in Computational Intelligence*, vol. 2, no. 1, pp. 41–50, Feb. 2018.

[17] A. Javaid, Q. Niyaz, W. Sun, and M. Alam, "A deep learning approach for network intrusion detection system," in *Proceedings of the 9th EAI International Conference on Bio-inspired Information and Communications Technologies*, New York, NY, USA, 2016, pp. 21–26.

[18] F. Doshi-Velez and B. Kim, "Towards a rigorous science of interpretable machine learning," *arXiv preprint arXiv:1702.08608*, 2017.

[19] M. T. Ribeiro, S. Singh, and C. Guestrin, "'Why should I trust you?': Explaining the predictions of any classifier," in *Proceedings of the 22nd ACM SIGKDD International Conference on Knowledge Discovery and Data Mining*, San Francisco, CA, USA, 2016, pp. 1135–1144.

[20] N. Moustafa and J. Slay, "UNSW-NB15: A comprehensive data set for network intrusion detection systems," in *Proceedings of the Military Communications and Information Systems Conference (MilCIS)*, Canberra, Australia, 2015, pp. 1–6.

[21] J. Martin, *Rapid Application Development*. New York, NY, USA: Macmillan, 1991, ISBN 978-0023767753.

[22] P. Beynon-Davies, C. Carne, H. Mackay, and D. Tudhope, "Rapid application development (RAD): An empirical review," *European Journal of Information Systems*, vol. 8, no. 3, pp. 211–223, Sep. 1999, doi: 10.1057/palgrave.ejis.3000325.

[23] G. Engelen, V. Rimmer, and W. Joosen, "Troubleshooting an intrusion detection dataset: The CICIDS2017 case study," in *Proceedings of the IEEE Security and Privacy Workshops (SPW / WTMC)*, 2021, pp. 7–12, doi: 10.1109/SPW53761.2021.00009.

[24] L. Liu, G. Engelen, T. Lynar, D. Essam, and W. Joosen, "Error prevalence in NIDS datasets: A case study on CIC-IDS-2017 and CSE-CIC-IDS-2018," in *Proceedings of the IEEE Conference on Communications and Network Security (CNS)*, 2022, pp. 254–262, doi: 10.1109/CNS56114.2022.9947235.
