# PROPOSED_ARCHITECTURE.md

## CanaryGuard Proposed Architecture Design

**Version:** 2.1.0 (Post-Audit Refactor)
**Status:** Draft - Pending Security Review
**Prepared By:** Senior Cybersecurity Software Architect
**Date:** 2026-11-27

---

## 1. EXECUTIVE OVERVIEW

This document proposes a modular, cross-platform architecture for CanaryGuard that preserves the proven Python-based core while strategically migrating performance-critical and platform-specific components to Rust. The architecture maintains backward compatibility with the existing Python implementation while enabling commercial-grade deployment scenarios.

### 1.1 Design Philosophy

- **Incremental Migration**: No wholesale rewrite; features migrate component-by-component
- **Hybrid Language Runtime**: Python for orchestration, telemetry, and UI; Rust for agent performance-critical paths
- **Binary Compatibility**: Rust agent modules expose Python-compatible interfaces via `pyo3` or `cffi`
- **Security First**: All new code follows secure-by-default principles; no new attack surfaces introduced
- **Observability First**: Tracing, metrics, and logging integrated at every layer

### 1.2 High-Level Architecture

```mermaid
graph TD
    subgraph Client Host
        A[Rust Agent] -->|gRPC / ZeroMQ| B[Local Telemetry Buffer]
        B -->|Periodic Sync| C[Cloud Backend / Self-Hosted]
        D[Python Orchestrator] -->|Configuration / Updates| A
        E[Dashboard UI] <-->|HTTPS / WS| F[Backend Service]
    end

    subgraph Cloud / Self-Hosted
        F[Backend Service] -->|gRPC | G[Model Inference / AI Advisor]
        F -->|Event Store| H[ClickHouse / PostgreSQL]
        F -->|Audit Chain| I[Immutable Storage / MinIO]
    end
```

---

## 2. COMPONENT-DRIVEN ARCHITECTURE

### 2.1 Rust Endpoint Agent (NEW)

**Primary Language:** Rust 1.75+
**Target OS:** Windows (primary), Linux (secondary)

#### 2.1.1 Core Modules

| Module | Responsibility | Key Technologies |
|---|---|---|
| `event_collector.rs` | ETW subscription, file system monitoring | Windows Event Tracing for Windows (ETW), ReadDirectoryChangesW (Linux) |
| `feature_engine.rs` | Behavioral feature extraction | Sliding window, Shannon entropy, rolling hash |
| `risk_scorer.rs` | Deterministic + ML scoring | Weighted finite state, optional ONNX Runtime model |
| `honeyfile_monitor.rs` | Decoy file detection | MFT change journal, hash tracking |
| `containment.rs` | Process suspension/termination | PSAPI, psutil bindings, protected PID checks |
| `secure_buffer.rs` | Local event buffering | encrypted ring buffer, signed payloads |
| `update_manager.rs` | Agent update pipeline | Signed artifact verification, incremental download |

#### 2.1.2 ETW Integration (Windows)

```rust
// Pseudocode: ETW subscription for file create/rename/delete events
use windows::core::HRESULT;
use windows::Win32::System::ETW::{
    EnableTrace, DisableTrace, EventInstanceRegister, EventUnregister,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_SUBSCRIBE_TO_EVENTS
};
use windows::Win32::System::Threading::WAIT_RESULT;

// Subscribe to Microsoft-Windows-File-IO provider
provider = "Microsoft-Windows-File-IO";
EnableTrace(provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER, NULL, reg_handle);
register = EventInstanceRegister(reg_handle, nullptr);
// Filter for Create/Rename/Delete events with target depth \?
```

#### 2.1.2 Linux Fallback

```rust
// ReadDirectoryChangesW alternative using inotify
let fd = inotify_init(false)?;
let wd = inotify_add_watch(fd, path, IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO)?;
loop {
    let mut buf = [0u8; 4096];
    let len = read(fd, &mut buf)?;
    // Parse inotify events, extract path, filename, event type
}
```

### 2.2 Python Backend (PRESERVED)

**Status:** Fully maintained, minor optimizations only

#### 2.2.1 Unchanged Components

- `backend/database.py` - SQLite hash-chained audit ledger ✅
- `backend/auth.py` - Session tokens, API throttling ✅
- `backend/ai_advisor.py` - NVIDIA incident summarizer ✅
- `frontend/` - Zero-build dashboard ✅
- `tests/` - Pytest suite ✅

#### 2.2.2 Minor Optimizations

- `backend/service.py` - Buffer `broadcast()` queue, add `max_latency` parameter
- `backend/main.py` - Add `/api/health/detailed` endpoint with component status
- `agent/config.py` - Add `RUST_AGENT_AVAILABLE` flag, version checking

### 2.3 Cross-Platform Abstraction Layer

```python
# agent/platform abstraction (new)
from abc import ABC, abstractmethod

class PlatformAPI(ABC):
    @abstractmethod
    def get_file_events(self) -> list[FileEvent]: ...
    @abstractmethod
    def get_process_metadata(pid: int) -> ProcessMeta: ...
    @abstractmethod
    def set_containment(pid: int, action: str) -> bool: ...
    @abstractmethod
    def get_honeyfile_status() -> list[HoneyfileStatus]: ...

class WindowsPlatform(PlatformAPI):
    # Uses Rust agent via pyo3
    ...

class LinuxPlatform(PlatformAPI):
    # Uses inotify + psutil
    ...

class DemoPlatform(PlatformAPI):  # Fallback for demo mode
    # Uses existing watchdog/polling
    ...
```

---

## 3. DATA FLOW ARCHITECTURE

### 3.1 Event Pipeline

```mermaid
sequenceDiagram
    participant User
    participant RustAgent as "Rust Endpoint Agent"
    participant LocalBuf as "Local Telemetry Buffer (encrypted)"
    participant PythonBackend as "Python Backend Service"
    participant AuditChain as "SHA-256 Chained Ledger"
    participant ModelSrv as "Model Inference Service"

    User->>RustAgent: File write event
    RustAgent->>LocalBuf: Append encrypted event (signed)
    RustAgent->>ModelSrv: Feature vector (ONNX Runtime)
    RustAgent->>PythonBackend: gRPC message {event_type, features, score}
    PythonBackend->>AuditChain: append("FILE_EVENT", {...})
    PythonBackend->>ModelSrv: Batch retraining request
    PythonBackend-->>Dashboard: WS event {risk_score, canaries, incidents}
```

#### 3.1.1 Event Format (Rust → Python)

```json
{
    "event_id": "evt_7f3a9b...",
    "timestamp": 1701234567.890,
    "event_type": "file_modified",  // created, modified, deleted, renamed
    "source_path": "C:\\Users\\user\\docs\\report.xlsx",
    "target_path": null,  // for rename: target_path
    "process_id": 12345,
    "process_name": "WINWORD.EXE",
    "entropy": 7.85,
    "is_honeyfile": true,
    "features": { "canary_hit": 1.0, "high_entropy": 1.0, ... },
    "risk_score": 92.5,
    "signature": "hmac_sha256(key, payload)"  // 32 bytes
}
```

#### 3.1.2 Local Telemetry Buffer

- **Size:** 10,000 events (configurable)
- **Encryption:** AES-256-GCM with per-agent key
- **Signing:** HMAC-SHA256 with agent-specific key
- **Flush Policy:** Every 100 events OR every 30 seconds OR on containment event
- **Persistence:** Optional SQLite local cache for offline operation

### 3.2 Model Pipeline

```mermaid
graph LR
    RustAgent[Rust Agent] -->|Feature Vector| ONNXRuntime[ONNX Runtime]
    ONNXRuntime -->|Score| PythonBackend
    PythonBackend -->|Retrain Trigger| ModelSrv[Model Training Service]
    PythonBackend -->|Live Score| Dashboard
    
    style ONNXRuntime fill:#f9f,stroke:#333,stroke-width:2px
```

#### 3.2.1 Model Formats

| Format | Usage | Pros | Cons |
|---|---|---|---|
| `ONNX` | Real-time inference | Fast, cross-platform, hardware-accelerated | Requires conversion from sklearn |
| `sklearn` | Retraining only | Native Python, easy experimentation | Slow inference, not for production |
| `TorchScript` | Alternative NN | PyTorch compatibility | Overhead for simple model |

#### 3.2.2 Retraining Pipeline

```bash
# 1. Agent streams features nightly
# 2. Backend aggregates features + labels (human-verified incidents)
# 3. Training service runs: python train_model.py --features data/nightly.feather --labels data/incidents.parquet
# 4. Model converted to ONNX: python -m torchscript --export model.py ONNX/model.onnx
# 5. Agent hot-reloads new model via gRPC
# 6. Old model deprecated after 48h grace period
```

---

## 4. SECURITY CONTROLS BY LAYER

### 4.1 Rust Agent Hardening

| Control | Implementation | Status |
|---|---|---|
| Signed Agent Updates | RSA-4096 signature on artifact + SHA-256 hash verification | 🔲 Planned |
| Secure Local Buffer | AES-256-GCM encrypted ring buffer, keys derived from TPM/BCrypt | 🔲 Planned |
| Anti-Tamper | Debugger detection, integrity checks on self, module signature verification | 🔲 Planned |
| Memory Protection | VirtualAlloc with PAGE_NOACCESS, VirtualProtect for critical sections | 🔲 Planned |
| API Rate Limiting | Per-agent token bucket, enforced via gRPC interceptor | 🔲 Planned |

### 4.2 Backend Hardening

| Control | Implementation | Status |
|---|---|---|
| CSRF Protection | `SameSite=Strict` cookies, `Origin` check for cookie-auth unsafe methods | ✅ Already in `main.py` |
| Input Validation | Pydantic schemas + runtime validation on all API endpoints | ✅ Already in `models.py` |
| DoS Protection | Rate limiter (600/min per client), request size limits (900 MB max upload) | ✅ Already in `main.py` |
| Secret Management | `VAULT_MASTER_KEY` via env, never hardcoded; rotation documented | ✅ Already in `config.py` |
| Audit Chain | SHA-256 hash-chained SQLite ledger, `verify_chain()` endpoint | ✅ Already in `database.py` |
| TLS Everywhere | Bind to 127.0.0.1 by default; reverse proxy for production TLS | ✅ Documented |

### 4.3 Deception & Honeytoken Hardening

| Control | Implementation | Status |
|---|---|---|
| Decoy Surfaces | `/.env`, `/admin`, `/api/debug` + fake credentials | ✅ Already in `deception.py` |
| Honeytokens | `cg_decoy_` prefixed credentials, CRITICAL on replay | ✅ Already in `auth.py` + `deception.py` |
| Decoy Rotation | Hourly/daily rotation of decoy content, new honeytokens generated | 🔲 Planned (roadmap) |
| Decoy Effectiveness Metrics | Track `DECOY_PROBE` count, `HONEYTOKEN_USED` count, time-to-detection | 🔲 Planned (metrics endpoint) |

---

## 5. MIGRATION ROADMAP

### 5.1 Phase 1: Foundation (Weeks 1-4)

| Milestone | Deliverable | Owner |
|---|---|---|
| Rust agent skeleton | ` cargo new canaryguard_agent --bin`, basic `Cargo.toml`, ETW/Linux init | Senior Rust Engineer |
| Python-Rust FFI | `pyo3` setup, `pylike` module exports for `file_events()`, `risk_score()` | Python Backend Lead |
| Build pipeline | CI integration: `cargo build --release`, `pip install -e .` | DevOps |
| Demo mode flag | `CAN_USE_RUST_AGENT=false` env flag, graceful fallback | QA Lead |

### 5.2 Phase 2: Core Features (Weeks 5-8)

| Milestone | Deliverable | Owner |
|---|---|---|
| File event collection | ETW provider subscription + `inotify` Linux fallback | Rust Engineer |
| Feature extraction | Shannon entropy, rolling window, canary detection | Rust + Python collaboration |
| Risk scoring | Weighted + optional ONNX model inference | ML Engineer |
| Honeyfile monitoring | MFT journal tracking + hash comparison | Rust Engineer |
| Containment pipeline | `psutil` integration + protected PID checks | Security Engineer |

### 5.3 Phase 3: Cloud Backend (Weeks 9-12)

| Milestone | Deliverable | Owner |
|---|---|---|
| gRPC API | Define protobuf service, generate Python/Rust stubs | Backend Lead |
| Model inference service | ONNX Runtime server, batching, auto-scaling | ML Engineer |
| Event storage | ClickHouse table schema, retention policy, backup strategy | DBA |
| Dashboard WS improvements | Heartbeat, reconnect logic, per-client filtering | Frontend Lead |

### 5.4 Phase 4: Hardening (Weeks 13-16)

| Milestone | Deliverable | Owner |
|---|---|---|
| Signed updates | CI pipeline: `cargo sign`, `pip install --force-reinstall` | DevOps |
| Anti-tamper | Debug detection, integrity checks, module verification | Security Engineer |
| Audit chain externalization | MinIO append-only bucket, chain verification service | Security Engineer |
| Penetration testing | External firm, red team exercise | CISO |

### 5.5 Phase 5: Commercial Release (Weeks 17-20)

| Milestone | Deliverable | Owner |
|---|---|---|
| Installer | `msi` + `silent install`, system service registration | Packaging Engineer |
| Config management | Ansible/AWX playbooks, environment validation | DevOps |
| Documentation | Updated API docs, architecture diagrams, operator manual | Technical Writer |
| Security review | External firm, penetration test, SBOM generation | CISO |
| Certification | SOC 2 Type II scope, ISO 27001 alignment (if required) | CISO |

### 5.5 Rollback Strategy

- **Rust agent fail-safe**: If Rust agent crashes or fails to load, Python watchdog/polling fallback activates automatically
- **Feature flags**: All new capabilities behind `CAN_USE_RUST_AGENT` flag
- **Data compatibility**: Python backend can process events from both Rust and Python agents (same schema)
- **Schema migration**: Versioned SQLite migrations, `PRAGMA journal_mode=WAL` preserved

---

## 6. CROSS-PLATFORM CONSIDERATIONS

### 6.1 Windows-Specific Features

| Feature | Technology | Priority |
|---|---|---|
| ETW Event Subscription | `windows` crate, `pyo3` bindings | P0 (Critical for Windows monitoring) |
| MFT Journal Reading | `wmic` fallback, `fsutil` journal | P1 (Important for file move/rename) |
| Protected Process Checks | `psutil.Process()` + name + create_time validation | P0 |
| Registry Key Monitoring | `HKLM\Software\Microsoft\Windows\CurrentVersion\Run*` | P2 (Optional) |

### 6.2 Linux-Specific Features

| Feature | Technology | Priority |
|---|---|---|
| inotify Monitoring | `inotify` via `pyinotify` or Rust `libc` bindings | P0 |
| Systemd Journal Integration | `journalctl --structured` for process events | P1 |
| File Permission Tracking | `stat()` + ACL checks | P1 |
| Container Awareness | Detect docker/podman, skip non-relevant events | P2 |

### 6.3 macOS Considerations

| Feature | Technology | Priority |
|---|---|---|
| FSEvents | `FSEventStream` API | P2 (Optional, macOS-only build) |
| Launchd Event Monitoring | `launchctl` subscription | P2 |
| Keychain Integration | Store `VAULT_MASTER_KEY` in Keychain | P3 (Optional) |

---

## 7. TESTABILITY REQUIREMENTS

### 7.1 Unit Tests

| Module | Test Coverage | Framework |
|---|---|---|
| Rust Agent | 90%+ branch coverage | `cargo tarpaulin` or `criterion` |
| Python FFI | 80%+ coverage | `pytest` + `mock` |
| Feature Engine | 95%+ coverage | `hypothesis` property-based |
| Risk Scorer | 100% decision boundary tests | `pytest` parametrize |

### 7.2 Integration Tests

| Scenario | Description | Success Criteria |
|---|---|---|
| Full end-to-end | Rust agent → gRPC → Python backend → Dashboard WS | Latency < 200ms, score consistency |
| Fallback mode | Rust agent disabled → Python watchdog active | No event loss, identical scores |
| Model rotation | ONNX model v1 → v2 swap | Zero downtime, valid scores continued |
| Containment test | `ALLOW_PROCESS_TERMINATION=true` + malicious process | Process terminated, audit logged, dashboard updated |

### 7.3 Fuzz Testing

| Target | Tool | Purpose |
|---|---|---|
| Rust Agent Event Parsing | `afl++` or `honggfuzz` | Buffer overflow, format string bugs |
| Python FFI Boundary | `rudolf` or `pyfuzz` | Memory corruption, type confusion |
| gRPC Message Schema | `grpc-fuzz` | Invalid field values, boundary conditions |

### 7.4 Property-Based Testing

```python
# Example: Feature extraction invariants
from hypothesis import given, strategies as st
from agent.features import feature_dict

@given(st.lists(st.sampled_from(["create", "modify", "delete", "rename"]), min_size=1, max_size=50))
def test_feature_invariants(event_types):
    window = RollingWindow(window_seconds=15)
    for et in event_types:
        window.record(et, f"C:\\path\\to\\file_{et}.txt", entropy=7.5)
    features = window.feature_dict()
    # Invariants
    assert 0.0 <= features["canary_hit"] <= 1.0
    assert 0.0 <= features["high_entropy"] <= 1.0
    assert 0.0 <= features["mass_rename"] <= 1.0
    assert 0.0 <= features["write_burst"] <= 1.0
    assert 0.0 <= features["delete_burst"] <= 1.0
    assert 0.0 <= features["entropy_delta"] <= 1.0
    assert 0.0 <= features["suspicious_process"] <= 1.0
```

---

## 8. PERFORMANCE REQUIREMENTS

| Metric | Target | Measurement |
|---|---|---|
| Event Latency (detection → score) | < 500ms end-to-end | Instrumented timers in pipeline |
| Feature Extraction Speed | > 10,000 events/sec (Rust agent) | Benchmark suite |
| Model Inference Latency | < 100ms per vector (ONNX) | ONNX Runtime profiling |
| Dashboard Update Frequency | ≤ 2s (WebSocket push) | WS latency metrics |
| Agent Memory Footprint | < 50 MB RSS (idle), < 150 MB (active) | `valgrind --tool=massif` |
| Storage Growth Rate | < 500 MB/month audit log (typical deployment) | DB size monitoring |

---

## 9. SCALABILITY CONSIDERATIONS

### 9.1 Single-Node Deployment (SMB)

- 1 Rust agent per endpoint
- 1 Python backend instance
- 1 Dashboard instance
- Database: SQLite (local) or lightweight PostgreSQL
- Load: < 100 endpoints

### 9.2 Medium Deployment (IT Service Provider)

- 1 Rust agent per endpoint (≈ 100-500 endpoints)
- 1 Python backend with connection pool
- 1 Dashboard instance + read replicas
- Database: PostgreSQL with partitioning
- Load: Connection pooling, query optimization

### 9.3 Large Deployment (Enterprise)

- Rust agents per endpoint (≈ 1,000+ endpoints)
- Rust backend service (gRPC, stateless where possible)
- Horizontal dashboard sharding
- Database: ClickHouse + MinIO for audit artifacts
- Load balancers, circuit breakers, rate limiters

### 9.3.1 Sharding Strategy

```yaml
# audit_log sharding key: tenant_id % num_shards
# Each shard: SQLite or PostgreSQL instance
# Query routing: tenant_id → shard director
# Replication: cross-region for disaster recovery
```

---

## 10. TECHNICAL DEBT INVENTORY

### 10.1 Known Technical Debt

| Debt ID | Component | Description | Risk | Remediation | Effort |
|---|---|---|---|---|---|
| TD-001 | `agent/config.py` | No schema validation for `.env` values; silent failures on malformed env | Medium | Add Pydantic BaseModel validation, default on bad input | 2 days |
| TD-002 | `backend/main.py` | No circuit breaker for NVIDIA AI advisor; timeout only | Medium | Add `AsyncCircuitBreaker` pattern, fallback to heuristic | 3 days |
| TD-003 | `agent/detector.py` | Hardcoded WEIGHTS dict; no config-driven weights | Low | Move to `.env` or YAML config, with migration script | 2 days |
| TD-004 | `backend/service.py` | In-memory rate limits reset on restart | Low | Add Redis-backed rate limiter as optional upgrade | 3 days |
| TD-005 | `backend/database.py` | No encryption at rest for SQLite (beyond WAL); physical access exposes all | Low | Add SQLCipher integration, migration script | 5 days |
| TD-006 | `deception.py` | Decoy surfaces hardcoded; no dynamic extension | Low | Make decoy paths configurable via `.env` + database | 3 days |
| TD-007 | `frontend/app.js` | No TypeScript; runtime errors hard to debug in production | Low | Migrate to TypeScript + React, or add JSDoc + linting | 5 days |
| TD-008 | `CONFIG_SCHEMA` | Missing entirely; env var parsing via ad-hoc functions | Medium | Add Pydantic settings management (`pydantic-settings`), CI validation | 4 days |
| TD-009 | `CONTAINMENT.py` | No audit of containment actions beyond ledger; no immutable log | Low | Add append-only audit chain for containment actions | 3 days |
| TD-010 | `simulation/ransomware_simulator.py` | Real file content written to sandbox; no sandbox escape checks | Low | Add path validation, escape prevention, limited sandbox user | 3 days |

**Total Technical Debt Effort:** ~28 days (part-time, integrated with feature work)

### 10.2 Debt Prioritization Matrix

| Priority | Debt IDs | Reason |
|---|---|---|
| P0 (Must fix before production) | TD-001, TD-002, TD-008 | Direct impact on correctness, security, maintainability |
| P1 (Fix in next sprint) | TD-004, TD-005, TD-006, TD-009 | Important but not blocking current demo |
| P2 (Fix in next quarter) | TD-003, TD-007, TD-009 | Polish, developer experience |
| P3 (Nice to have) | TD-010 | Sandbox escape prevention (security but low probability) |

---

## 10. IMPLEMENTATION PRIORITIES

| Priority | Task | Owner | Target Date |
|---|---|---|---|
| P0 | Rust agent skeleton + FFI bridge | Senior Rust Engineer + Python Lead | Week 4 |
| P0 | Pydantic settings validation | Python Lead | Week 2 |
| P1 | ETW + inotify file event collection | Rust Engineer | Week 6 |
| P1 | ONNX model conversion pipeline | ML Engineer | Week 6 |
| P1 | gRPC API definition + stubs | Backend Lead | Week 8 |
| P2 | Signed agent updates pipeline | DevOps Engineer | Week 10 |
| P2 | External audit chain anchoring | Security Engineer | Week 12 |
| P3 | TypeScript migration for frontend | Frontend Lead | Week 16 |
| P3 | Penetration testing & security review | CISO / External Firm | Week 16 |

---

## 11. IMPLEMENTATION GUIDELINES

### 11.1 Code Style

- **Rust**: `rustfmt` + `clippy` on every commit
- **Python**: `black` + `isort` + `flake8` (max complexity 10) on every commit
- **Documentation**: Docstrings for all public functions/classes; docstrings follow NumPy format
- **Comments**: Explain "why", not "what"; limit to > 20% comment-to-code ratio

### 11.2 Commit Guidelines

- Conventional Commits format: `feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`
- Must include issue reference: `Closes #123`
- Must have passing tests: `pytest -q` 100% suite
- Must have Rust: `cargo test --all` 100% pass
- Documentation updates in same PR or tracked separately

### 11.3 Branch Strategy

```
main  (production-ready, tagged releases)
├── develop  (integration branch)
│   ├── feature/rust-agent  (feature branch)
│   ├── feature/pydantic-settings  (feature branch)
│   └── hotfix/security-patch  (hotfix branch)
└── release/v2.1.0  (tag)
```

### 11.3 CI/CD Pipeline

```yaml
# .github/workflows/ci.yml
name: CI/CD

on:
    push:
        branches: [main, develop]
    pull_request:
        branches: [main, develop]

jobs:
    test:
        runs-on: ubuntu-latest
        steps:
            - uses: actions/checkout@v4
            - uses: actions/setup-python@v5
            - run: pip install -r requirements-dev.txt
            - run: pytest -q
            - run: cargo test --all --release

    build:
        needs: test
        runs-on: ubuntu-latest
        if: github.ref == 'refs/heads/main'
        steps:
            - uses: actions/checkout@v4
            - run: pip install hatchling
            - run: hatch build
            - run: cargo build --release
            - run: cargo strip  # Remove debug symbols

    security:
        needs: build
        runs-on: ubuntu-latest
        if: github.ref == 'refs/heads/main'
        steps:
            - run: safety check
            - run: bandit -r agent/ backend/
            - run: detect-secrets scan
            - run: cargo vet check  # Rust supply chain security

    deploy:
        needs: security
        runs-on: self-hosted
        if: github.ref == 'refs/heads/main'
        steps:
            - run: ./deploy.sh  # Custom deployment script
```

---

## 12. OPERATIONS HANDBOOK SUMMARY

| Operation | Command | Description |
|---|---|---|
| Start Service | `python run_demo.py` | Bootstrap, model train if needed, uvicorn start |
| Check Status | `curl http://127.0.0.1:8000/api/status` | Risk, canaries, incidents, security posture |
| Sign In | `curl -X POST http://127.0.0.1:8000/api/auth/login -H "Content-Type: application/json" -d '{"token": "SECRET"}'` | Set session cookie |
| View Audit | `curl http://127.0.0.1:8000/api/audit?limit=100` | Hash-chained ledger verification |
| Trigger Simulation | `curl -X POST http://127.0.0.1:8000/api/simulate/attack` | Attack simulation, incident creation |
| Restore State | `curl -X POST http://127.0.0.1:8000/api/restore -H "X-API-Token: SECRET" -d '{"snapshot_id": null}'` | Clean restore, canary re-arm |
| Update Agent | `python -m pip install -U canaryguard --force-reinstall` | PyPI update (or `cargo install --force-reinstall` for Rust) |
| View Logs | `journalctl -u canaryguard --since "1 hour ago"` | System service logs (systemd unit) |
| Rotate Keys | `VAULT_MASTER_KEY=new-value python -c "..."` | Re-derive keys, re-encrypt snapshots (documented procedure) |

---

## 13. VERSIONING & RELEASE STRATEGY

| Version | Significance | When to Release |
|---|---|---|
| `0.x.y` | Internal development, demo-quality | Until Rust agent + FFI bridge stable |
| `1.0.0` | "Beta" - Feature-complete, Python-only, demo-quality | When all P0 technical debt resolved |
| `2.0.0` | "Production Candidate" - Rust agent in FFI, all roadmap items complete, security review passed | When external security review passed |
| `3.0.0` | "Production 1.0" - Full cross-platform, commercial EDR capabilities | When enterprise customers onboarded, SOC 2 / ISO 27001 if required |

### 12.1 Semantic Versioning Enforcement

```bash
# In CI pipeline, before merge to main:
bump2draft patch  # or minor / major as appropriate
git tag vX.Y.Z
git push origin vX.Y.Z
```

### 12.2 Release Checklist

- [ ] All P0 and P1 technical debt resolved
- [ ] All existing tests passing (100% suite)
- [ ] Rust agent FFI bridge stable (no crashes in 48h fuzz test)
- [ ] Security review completed (external or internal senior level)
- [ ] Documentation updated (API docs, operator manual, architecture)
- [ ] Installer tested on clean Windows 10/11 and Linux Ubuntu 22.04 VMs
- [ ] Installer uninstall tested (no leftover files/registry keys)
- [ ] Performance benchmarks met (event latency, memory footprint, storage growth)
- [ ] Changelog updated
- [ ] Release notes drafted

---

## 14. CROSS-REFERENCE INDEX

| Document | Location | Related Sections |
|---|---|---|
| CURRENT_STATE_AUDIT.md | Root / | All sections (baseline) |
| SECURITY_GAP_ANALYSIS.md | Root / | All security controls (analysis) |
| PROPOSED_ARCHITECTURE.md | This document | Sections 2-14 |
| DEVELOPMENT_ROADMAP.md | To be created | Roadmap alignment |
| TECHNICAL_DEBT.md | To be created | Debt inventory alignment |
| CURRENT_STATE_AUDIT.md | Root / | Baseline for comparison |
| SECURITY_GAP_ANALYSIS.md | Root / | Security controls analysis |
| requirements.txt / requirements-dev.txt | Root / | Dependencies alignment |
| pyproject.toml | Root / | Package metadata alignment |

---

## 15. APPROVAL SIGNATURES

| Role | Name | Date | Approval |
|---|---|---|---|
| Senior Software Architect | | | ☐ |
| Principal Security Engineer | | | ☐ |
| Rust Language Lead | | | ☐ |
| ML / AI Specialist | | | ☐ |
| DevOps / Release Engineer | | | ☐ |
| CISO / Security Reviewer | | | ☐ |

---

*This architecture document is a living document and will be updated as the CanaryGuard project evolves from demonstration-quality software to a commercial EDR platform. All changes must maintain backward compatibility with the Python-based demo core unless a formal migration plan is documented and approved.*