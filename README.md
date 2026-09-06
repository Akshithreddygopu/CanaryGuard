# CanaryGuard: AI-Powered Autonomous Ransomware Deception & Defense Platform

![CanaryGuard SOC Banner](https://images.unsplash.com/photo-1550751827-4bd374c3f58b?auto=format&fit=crop&w=1200&q=80)

[![Python](https://img.shields.io/badge/Python-3.7%2B-blue.svg)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.103-green.svg)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18-61dafb.svg)](https://react.dev)
[![Scikit-Learn](https://img.shields.io/badge/ML-RandomForest-orange.svg)](https://scikit-learn.org)
[![AES-256](https://img.shields.io/badge/Encryption-AES--256--GCM-red.svg)](https://cryptography.io)

> **"Attack → Early Canary Trigger → AI Detection → Containment → Snapshot / Recovery"**

CanaryGuard is an endpoint detection and response (EDR) platform designed to halt ransomware attacks *before* widespread encryption damages business data. By pairing **proactive deception (decoy honeyfiles)** with **continuous behavioral anomaly detection (Shannon entropy, IOPS rate, mass renaming)**, CanaryGuard achieves sub-second detection, automated rogue process quarantine, immutable AES-256 point-in-time snapshots, and one-click self-healing file recovery.

---

## 1. System Architecture

```mermaid
flowchart TD
    subgraph Endpoint ["Endpoint Agent (Python + Watchdog + psutil)"]
        FSMon["Watchdog FS Monitor"]
        CanaryMon["Decoy Honeyfiles Tracker"]
        ProcMon["Process & Telemetry Engine"]
        EntropyCalc["Shannon Entropy Analyzer"]
        FeatureAgg["Rolling Window Feature Vectorizer"]
        MLModel["RandomForest Risk Classifier"]
        Containment["Containment Engine (Kill/Suspend/ACL)"]
        Recovery["Self-Healing Recovery Engine"]
    end

    subgraph Backend ["FastAPI Management Server"]
        API["FastAPI REST Endpoints"]
        WS["WebSocket Notification Hub"]
        DB[(SQLite Tamper-Evident DB)]
        SnapEngine["AES-256 Immutable Snapshot Vault"]
    end

    subgraph Dashboard ["React SOC Analyst Dashboard"]
        UI_Gauge["Live Threat Gauge & Scorecard"]
        UI_Alerts["Real-time Incident & Alert Feed"]
        UI_Canary["Honeyfile Matrix & Status"]
        UI_Forensics["Process & File Forensics Log"]
        UI_Actions["Containment & Snapshot Restore Controls"]
        UI_Simulator["Interactive Attack / Benign Simulator Panel"]
    end

    FSMon -->|File writes, renames, deletes| FeatureAgg
    CanaryMon -->|Decoy write trigger| FeatureAgg
    EntropyCalc -->|Entropy delta| FeatureAgg
    ProcMon -->|PID, CPU, memory, parent| FeatureAgg
    FeatureAgg -->|Telemetry vector| MLModel
    MLModel -->|Risk Score & Explanations| API
    MLModel -->|Threshold > 80%| Containment
    Containment -->|Process Terminated| API
    Containment -->|Trigger Backup/Restore| SnapEngine

    API --> DB
    API --> WS
    WS --> Dashboard
    Dashboard -->|Manual Contain / Restore / Simulate| API
    API --> Containment
    API --> Recovery
```

---

## 2. Core Defense Layers

### 🍯 1. Deceptive Honeyfiles (Canaries)
Enticing decoy documents (`CONFIDENTIAL_Q4_FINANCIALS.docx`, `employee_payroll_and_passwords.xlsx`, `client_database_master_backup.sql`, `private_keys_production.pem`) are strategically planted throughout protected user directories. Because legitimate users never touch decoys, any modification or renaming triggers an instant high-confidence alarm and initiates containment.

### 📊 2. Shannon Entropy & Behavioral Anomaly Engine
Computes byte-level Shannon entropy:
$$H(X) = -\sum_{i=0}^{255} p_i \log_2(p_i)$$
- **Plaintext / Office Documents**: $2.0 \le H \le 5.5$
- **Compressed Files**: $6.0 \le H \le 7.2$
- **Ransomware Encrypted Payloads (AES/RSA)**: $7.8 \le H \le 8.0$

Spikes in entropy ($\Delta H > 1.5$) paired with rapid modifications and `.locked` extensions feed directly into the risk classifier.

### 🤖 3. Explainable Machine Learning Risk Engine
A calibrated `RandomForestClassifier` trained on behavioral indicators (inspired by RanSAP research) evaluates sliding 15-second windows to output a composite 0–100% Risk Score with factor explainability:
- `+45%`: Honeyfile Decoy Tampered
- `+25%`: Ransomware File Extension Renamed (`.locked`, `.crypto`)
- `+20%`: High-Entropy Encryption Writes ($H \ge 7.85$)
- `+15%`: Rapid Bulk File I/O Spike

### 🔒 4. Automated Process Containment
When the composite risk score exceeds the threshold ($\ge 80\%$), the rogue process PID is immediately suspended and terminated via `psutil`, cutting off further disk encryption and isolating the threat.

### 📸 5. Immutable AES-256 Snapshots & Self-Healing Rollback
- Point-in-time file states are compressed and encrypted at rest with **AES-256-GCM**.
- Snapshots are verified with SHA-256 integrity checksums.
- With one click, the platform rolls back compromised files to the clean baseline and purges `.locked` artifacts.

### 🛡️ 6. Tamper-Evident Forensic Audit Trail
All security incidents, containment actions, and snapshots are logged in an append-only SQLite ledger using SHA-256 cryptographic hash-chaining to prevent evidence tampering.

---

## 3. Project Structure

```
CanaryGuard/
├── agent/                     # Autonomous Endpoint Protection Daemon
│   ├── config.py             # Sandbox paths, canaries & risk thresholds
│   ├── honeyfiles.py         # Deception honeyfile generator & decoy manager
│   ├── monitors.py           # Watchdog FS & psutil process monitor
│   ├── entropy.py            # Shannon entropy calculation & change detector
│   ├── features.py           # Rolling window feature aggregation
│   ├── detector.py           # ML model inference & explainable scoring engine
│   ├── containment.py        # Process suspension, termination & lockdown
│   ├── snapshots.py          # AES-256 encrypted immutable snapshots & restore
│   └── canary_agent.py       # Main orchestration agent loop
│
├── backend/                   # FastAPI Server & WebSocket Hub
│   ├── main.py               # REST API endpoints & static React mounting
│   ├── models.py             # Pydantic schemas
│   ├── database.py           # Tamper-evident SQLite audit log
│   └── service.py            # State coordinator & broadcast hub
│
├── frontend/                  # Cyber SOC React Dashboard
│   ├── index.html            # SPA Entrypoint
│   ├── app.js                # React 18 SOC Dashboard with WebSockets
│   ├── styles.css            # Dark glassmorphism SOC theme
│   └── package.json          # UI metadata
│
├── simulation/                # Safe Test Harness & ML Generator
│   ├── train_model.py        # Synthetic telemetry generator & model trainer
│   ├── ransomware_simulator.py # Safe realistic ransomware demo harness
│   └── benign_simulator.py     # Safe benign office workload simulator
│
├── data/
│   ├── model.pkl             # Serialized Random Forest classifier
│   └── dataset.csv           # Benchmark training dataset
│
├── tests/                     # Test Suite
│   ├── test_agent.py         # Tests for honeyfiles, entropy, snapshots
│   ├── test_detection.py     # Tests for ML inference & explainability
│   └── test_backend.py       # Tests for FastAPI REST endpoints
│
├── sandbox/                   # Isolated test directory for simulations
├── run_demo.py               # Unified 1-Click Platform Startup Script
└── README.md
```

---

## 4. Quickstart Guide

### 1. Run the Test Suite
Verify all agent algorithms, ML models, and API routes:
```bash
python -m unittest discover tests
```

### 2. Launch CanaryGuard Platform
Start the agent, backend API, WebSocket gateway, and open the React dashboard:
```bash
python run_demo.py
```
Open your browser at **`http://localhost:8000`**.

---

## 5. Live Demonstration Workflow

1. **Baseline State**: The SOC dashboard displays `NORMAL_BENIGN` with 4 Armed Honeyfiles and Risk Score: **0%**.
2. **Simulate Benign Activity**:
   - Click **"💼 Simulate Benign Activity"** on the dashboard.
   - Normal text files are modified; entropy stays at ~3.8 bits/byte, and the risk score remains green.
3. **Simulate Ransomware Attack**:
   - Click **"🔥 Simulate Ransomware Attack"**.
   - The simulator initiates AES encryption and touches `CONFIDENTIAL_Q4_FINANCIALS.docx`.
   - **Reaction**: In $< 1$ second, the canary trips, the threat gauge flashes red (**95% CRITICAL**), and an incident alert appears with contributing factors.
4. **Automated Recovery**:
   - Click **"🛡️ Self-Healing Snapshot Rollback"**.
   - Encrypted files are decrypted and restored to their clean baseline, `.locked` files are purged, and canaries re-arm to green.

---

## 6. Judging Pitch & Highlights

> *"CanaryGuard stops ransomware by turning deception into an active weapon. Instead of trying to detect encryption after gigabytes of user data are already destroyed, CanaryGuard lures ransomware into decoy honeyfiles. The instant a decoy is touched, the AI engine correlates entropy surges, mass renames, and process telemetry to isolate the rogue process. An immutable AES-256 snapshot then restores any damaged files in seconds."*
