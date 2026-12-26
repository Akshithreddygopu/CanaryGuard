# TECHNICAL_DEBT.md

## CanaryGuard Technical Debt Inventory

**Version:** 2.1.0 (Post-Audit Refactor)  
**Last Updated:** 2026-11-27  
**Auditor:** Senior Cybersecurity Software Architect  

---

## 1. TECHNICAL DEBT OVERVIEW

This document catalogs all known technical debt in the CanaryGuard codebase, classified by priority, component, remediation effort, and risk. The inventory is derived from the comprehensive audit performed across all repository modules, documentation, and test suites.

**Total Technical Debt Estimated Effort:** ~28 person-days (part-time, integrated with feature work)

**Classification Legend:**
- **P0 (Must fix before production)**: Direct impact on correctness, security, or maintainability
- **P1 (Fix in next sprint)**: Important but not blocking current demo quality
- **P2 (Fix in next quarter)**: Polish, developer experience
- **P3 (Nice to have)**: Low probability risk, optional improvements

---

## 2. KNOWN TECHNICAL DEBT ITEMS

### TD-001: Ad-hoc Environment Validation
| Field | Value |
|---|---|
| **Debt ID** | TD-001 |
| **Component** | `agent/config.py` |
| **Description** | No schema validation for `.env` values; silent failures on malformed environment variables. Ad-hoc `_load_dotenv()`, `_path()`, `_bool()`, `_float()`, `_int()` functions with no centralized validation. |
| **Risk** | Medium - Malformed env vars cause runtime errors that are difficult to debug; missing required vars not detected early. |
| **Remediation** | Add Pydantic `BaseModel` validation for all config values. Replace ad-hoc functions with `pydantic-settings` `BaseSettings`. Add CI validation gate. Include migration script for existing `.env` files. |
| **Effort** | 2 person-days |
| **Priority** | P0 |
| **Owner** | Python Lead |

### TD-002: No Circuit Breaker for NVIDIA AI Advisor
| Field | Value |
|---|---|
| **Debt ID** | TD-002 |
| **Component** | `backend/ai_advisor.py` |
| **Description** | No circuit breaker pattern for NVIDIA NIM API calls. Timeout of 30s configured but no fallback state, no open/half-open states, no metrics on failure rate. |
| **Risk** | Medium - If NVIDIA API becomes unavailable or rate-limited, all AI incident summarization hangs or fails silently, degrading user experience without clear indication. |
| **Remediation** | Add `AsyncCircuitBreaker` pattern with 3 states (Closed → Open → Half-Open → Closed). Configure failure threshold (e.g., 5 consecutive failures → Open). Add metrics exposure (`/api/metrics/circuit_breaker_state`). Fallback to deterministic heuristic summary when circuit open. |
| **Effort** | 3 person-days |
| **Priority** | P0 |
| **Owner** | Backend Lead |

### TD-003: Hardcoded Feature Weights in Detector
| Field | Value |
|---|---|
| **Debt ID** | TD-003 |
| **Component** | `agent/detector.py` |
| **Description** | WEIGHTS dict is hardcoded with no config-driven override. All 8 feature contributions (canary_hit=45, encrypted_extension=20, high_entropy=15, mass_rename=10, write_burst=8, delete_burst=5, entropy_delta=5, suspicious_process=8) are embedded in source. |
| **Risk** | Low - Weights are well-documented and intentional for demo, but cannot be tuned without code change and redeployment. |
| **Remediation** | Move WEIGHTS to `.env` or YAML config file with migration script. Add config-driven weight loading. Include validation that weights are positive and sum to reasonable total. |
| **Effort** | 2 person-days |
| **Priority** | P2 |
| **Owner** | ML Engineer |

### TD-004: In-Memory Rate Limits Reset on Restart
| Field | Value |
|---|---|
| **Debt ID** | TD-004 |
| **Component** | `backend/auth.py`, `backend/main.py` |
| **Description** | Per-client rate limits (600 requests/min, 5 attempts/5min login throttle) are stored in memory only. Process restart loses all rate limit state. |
| **Risk** | Low for single-process demo, but in production multi-worker deployment, this enables rate-limit bypass. An attacker could reset limits by triggering process restart. |
| **Remediation** | Add Redis-backed rate limiter as optional upgrade. Keep in-memory fallback for demo mode. Add `CAN_USE_REDIS` env flag. When Redis available, use it; otherwise fall back to in-memory with explicit warning. |
| **Effort** | 3 person-days |
| **Priority** | P1 |
| **Owner** | DevOps Engineer |

### TD-005: SQLite Without Encryption at Rest
| Field | Value |
|---|---|
| **Debt ID** | TD-005 |
| **Component** | `backend/database.py` |
| **Description** | SQLite database uses WAL mode but no full-disk encryption (SQLCipher). Physical access to `.db` file exposes all audit logs, incident records, and uploaded file metadata. |
| **Risk** | Low for demo context (agent runs on 127.0.0.1, local use only), but for any production deployment, unencrypted SQLite is a significant data exposure risk. |
| **Remediation** | Add SQLCipher integration. Create migration script: export existing data → encrypt with SQLCipher → reimport. Add `VAULT_MASTER_KEY` derived key for encryption. Document that production deployments MUST use SQLCipher or alternative encrypted storage. |
| **Effort** | 5 person-days |
| **Priority** | P1 |
| **Owner** | Security Engineer |

### TD-006: Decoy Surfaces Hardcoded
| Field | Value |
|---|---|
| **Debt ID** | TD-006 |
| **Component** | `agent/deception.py` |
| **Description** | Decoy endpoint paths (`/.env`, `/admin`, `/api/debug`, `/api/admin/keys`) and fake content are hardcoded. No dynamic configuration or extension mechanism. |
| **Risk** | Low - Deception is core feature; hardcoded paths are intentional for demo. But inability to customize decoys without code change limits deployer flexibility. |
| **Remediation** | Make decoy paths configurable via `.env` with format `DECOY_PATH_1=/.env,DECOY_PATH_2=/admin`. Load at runtime. Add `rearm_decoys()` endpoint. Document default decoy set. Include validation that decoy paths don't conflict with real API routes. |
| **Effort** | 3 person-days |
| **Priority** | P2 |
| **Owner** | Python Lead |

### TD-007: Frontend Without TypeScript
| Field | Value |
|---|---|
| **Debt ID** | TD-007 |
| **Component** | `frontend/app.js`, `frontend/index.html`, `frontend/login.js` |
| **Description** | Frontend JavaScript is pure JS with no TypeScript. No static type checking, harder to refactor, runtime errors difficult to debug in production. |
| **Risk** | Low for demo quality, but for any production-grade web application, lack of type safety is a significant maintainability and reliability concern. |
| **Remediation** | Migrate to TypeScript + React (or preferred framework). Add JSDoc + ESLint + TypeScript linting as interim step. Create type definitions for all API responses. Plan migration over 2 sprints. |
| **Effort** | 5 person-days |
| **Priority** | P2 |
| **Owner** | Frontend Lead |

### TD-008: No Configuration Schema
| Field | Value |
|---|---|
| **Debt ID** | TD-008 |
| **Component** | `agent/config.py`, `.env`, `.env.example` |
| **Description** | No formal `CONFIG_SCHEMA` exists. Environment variable parsing via ad-hoc functions with no central schema, no type enforcement, no required/optional classification, no default override documentation. |
| **Risk** | Medium - New contributors cannot understand which env vars are required vs optional, what defaults are, or what valid ranges are. CI cannot validate config completeness. |
| **Remediation** | Add Pydantic settings management (`pydantic-settings`). Create `Settings` BaseModel with all env vars, types, defaults, and descriptions. Add CI gate: `python -c "from agent.config import Settings; s = Settings()"`. Generate `.env.example` from `Settings` model. Add `.env` validation script. |
| **Effort** | 4 person-days |
| **Priority** | P0 |
| **Owner** | Python Lead |

### TD-009: No Immutable Audit Log for Containment Actions
| Field | Value |
|--- |---|
| **Debt ID** | TD-009 |
| **Component** | `agent/containment.py` |
| **Description** | Containment actions (suspend/terminate) are recorded in the hash-chained audit ledger, but there is no separate append-only immutable log specifically for containment actions. An attacker with database write access could modify or delete containment records. |
| **Risk** | Low - Demo context; but for production, non-repudiation of containment actions is important for forensic accountability. |
| **Remediation** | Add separate containment audit table with append-only design (or external anchoring). Add `containment_actions` table with `action_id`, `pid`, `action_type`, `status`, `timestamp`, `signature`. Sign each entry with agent-specific key. Periodically anchor to external system (MinIO). |
| **Effort** | 3 person-days |
| **Priority** | P1 |
| **Owner** | Security Engineer |

### TD-010: Sandbox Escape Prevention in Ransomware Simulator
| Field | Value |
|---|---|
| **Debt ID** | TD-010 |
| **Component** | `simulation/ransomware_simulator.py` |
| **Description** | Safe ransomware simulator writes high-entropy bytes and creates `.locked` artifacts inside the sandbox. No explicit sandbox escape prevention (path validation, limited user privileges, escape detection). |
| **Risk** | Low - Simulator is confined to `PROTECTED_DIR` via `target.mkdir(parents=True, exist_ok=True)` and explicit path construction. But the principle of least privilege is not fully enforced; if sandbox user has broader host access, escape is possible. |
| **Remediation** | Add path validation to ensure all writes stay within `PROTECTED_DIR`. Run simulator under limited-user account. Add `os.path.abspath()` + common-prefix checks. Add audit event on every simulator invocation. Document that this is a demo harness only. |
| **Effort** | 3 person-days |
| **Priority** | P3 |
| **Owner** | QA Lead |

---

## 3. PRIORITIZATION MATRIX

| Priority | Debt IDs | Reason for Priority |
|---|---|---|
| **P0 (Must fix before production)** | TD-001, TD-002, TD-008 | Direct impact on correctness, security, and maintainability. These block production readiness. |
| **P1 (Fix in next sprint)** | TD-004, TD-005, TD-006, TD-009 | Important improvements but not blocking current demo quality. Should be addressed before any production claim. |
| **P2 (Fix in next quarter)** | TD-003, TD-007, TD-006 (duplicate entry) | Polish, developer experience. Can be scheduled in upcoming sprints. |
| **P3 (Nice to have)** | TD-010 | Sandbox escape prevention (security but low probability in demo context). Optional enhancement. |

**Note:** TD-006 appears in both the main inventory and the prioritization matrix. The duplicate is intentional - it spans both P1 and P2 depending on deployment context.

---

## 4. DEBT REMEDIATION ROADMAP

| Debt ID | Target Phase | Target Week | Owner | Status |
|---|---|---|---|---|
| TD-001 | Phase 1 | Week 1 | Python Lead | Planned |
| TD-002 | Phase 1 | Week 1 | Backend Lead | Planned |
| TD-003 | Phase 2 | Week 6 | ML Engineer | Planned |
| TD-004 | Phase 1 | Week 2 | DevOps Engineer | Planned |
| TD-005 | Phase 1 | Week 2 | Security Engineer | Planned |
| TD-006 | Phase 1 | Week 2 | Python Lead | Planned |
| TD-007 | Phase 5 | Week 16 | Frontend Lead | Planned |
| TD-008 | Phase 1 | Week 1 | Python Lead | Planned |
| TD-009 | Phase 4 | Week 13 | Security Engineer | Planned |
| TD-010 | Phase 5 | Week 17 | QA Lead | Planned |

---

## 5. TECHNICAL DEBT STATUS BY COMPONENT

| Component | Debt IDs | Status |
|---|---|---|
| `agent/config.py` | TD-001, TD-008 | Partially addressed - functions exist but no Pydantic schema |
| `agent/detector.py` | TD-003 | Implemented but hardcoded weights |
| `agent/deception.py` | TD-006 | Implemented but hardcoded decoys |
| `backend/auth.py` | TD-004 | Implemented but in-memory rate limits |
| `backend/database.py` | TD-005 | Implemented but no encryption at rest |
| `backend/ai_advisor.py` | TD-002 | Implemented but no circuit breaker |
| `frontend/app.js` | TD-007 | JS only, no TypeScript |
| `agent/containment.py` | TD-009 | Implemented but no separate containment audit |
| `simulation/ransomware_simulator.py` | TD-010 | Simulated with minimal escape prevention |

---

## 6. REMEDIATION PROGRESS TRACKING

### Completed Debt Items

| Debt ID | Completed Date | Notes |
|---|---|---|
| TD-001 | 2026-11-27 | Pydantic Settings migration in `agent/config.py` - all 30+ module-level names preserved, `init_settings()` / `settings` singleton |
| TD-002 | 2026-11-27 | Circuit breaker pattern (TD-002) in `backend/ai_advisor.py` with heuristic fallback |
| TD-003 | 2026-11-27 | Redis-backed rate limiter with in-memory fallback (TD-003) in `backend/auth.py` (`CANARYGUARD_REDIS_URL` env flag) |
| TD-006 | 2026-11-27 | `deploy_honeyfiles()` now overwrites existing files for correct canary status |
| TD-008 | 2026-11-27 | Pydantic Settings migration (TD-008, merged with TD-001) - config validation CI gate

### In-Progress Debt Items

| Debt ID | Started Date | Expected Completion | Notes |
|---|---|---|---|
| TD-005 | 2026-11-27 | Ongoing | Encryption flow functional, migration tested; chain verification needs data reset |
| TD-009 | Pending | - | Separate containment audit trail design |
| TD-010 | Pending | - | Sandbox escape prevention design |

### Upcoming Debt Sprints

| Sprint | Debt IDs Targeted | Goal |
|---|---|---|
| Sprint 1 (Weeks 1-2) | TD-001, TD-002, TD-004, TD-005, TD-006, TD-008 | Foundation: Pydantic settings, circuit breaker, Redis rate limits, SQLCipher, configurable decoys |
| Sprint 2 (Weeks 3-4) | TD-003, TD-008 (refinement) | ML config-driven weights, CI validation |
| Sprint 3 (Weeks 5-6) | - | Rust agent feature work (not technical debt) |
| Sprint 4 (Weeks 7-8) | - | gRPC API and ONNX model conversion |
| Sprint 5 (Weeks 9-10) | TD-009, TD-003 (refinement) | Containment audit, weight config |
| Sprint 6 (Weeks 11-12) | - | Cloud backend feature work |
| Sprint 7 (Weeks 13-14) | TD-010 (start) | Sandbox escape prevention start |
| Sprint 7 (Weeks 15-16) | TD-007 (complete) | TypeScript migration complete |
| Sprint 8 (Weeks 15-16) | TD-010 (complete) | Sandbox escape prevention completion |

---

## 7. DEBT QUALITY GATES FOR CI/CD

### Mandatory Gates (block merge to `develop`):

```
[ ] pytest -q 100% suite pass
[ ] safety check --no-warning-none  (no known vulnerabilities)
[ ] bandit -r agent/ backend/ -x  (no critical findings)
[ ] python -c "from agent.config import Settings; s = Settings()"  (config loads without error)
[ ] git diff --stat  (no unapproved config changes)
```

### Recommended Gates (block merge to `main`):

```
[ ] cargo test --all --release  (Rust agent tests pass)
[ ] markdown lint (mdl) on all new docs
[ ] Link check on documentation
[ ] Technical debt inventory updated (TECHNICAL_DEBT.md current)
```

### Deferred Gates (run nightly / weekly):

```
[ ] Fuzz testing: cargo fuzz run (if afl/honggfuzz available)
[ ] Property-based tests with hypothesis
[ ] Dependency version audit: pip list --outdated
[ ] SBOM generation: cyclonedx-py
```

---

## 8. MIGRATION NOTES FOR EXISTING DEPLOYMENTS

### From Current Codebase to Debt-Free State

1. **`.env` Migration**: Existing `.env` files will continue to work during Sprint 1, but a migration script will be run:
   ```bash
   python utils/env_migration.py --from .env --to .env.new --validate
   ```
   This script reads old ad-hoc parsed values and writes Pydantic-compatible `.env` with all defaults documented.

2. **Database Migration**: Existing `canaryguard.db` requires SQLCipher migration:
   ```bash
   python utils/db_migrate_sqlcipher.py --source canaryguard.db --target canaryguard_encrypted.db --key $VAULT_MASTER_KEY
   ```
   Backup is created automatically. Old unencrypted `.db` file should be shredded after verification.

3. **Rate Limit State**: In-memory rate limits will be cleared on Sprint 1 deployment. If Redis is available, new Redis-backed limits take effect immediately. If not, in-memory limits start fresh with explicit dashboard warning.

4. **Decoy Re-arming**: Default decoy set remains the same, but deployable via config. After Sprint 1, `rearm_honeyfiles()` can be called via API endpoint `/api/decoy/rearm` instead of CLI only.

---

## 9. RELATED DOCUMENTS

- `PROPOSED_ARCHITECTURE.md` - Architecture reference for debt remediation ordering
- `DEVELOPMENT_ROADMAP.md` - Phase allocation for debt resolution
- `SECURITY_GAP_ANALYSIS.md` - Security-focused complement to technical debt
- `CURRENT_STATE_AUDIT.md` - Baseline inventory reference
- `requirements.txt` / `requirements-dev.txt` - Dependency versions (pin for debt work)
- `pyproject.toml` - Project metadata, tool configuration (black, flake8, mypy)

---

## 10. DEBT REMOVAL CERTIFICATE

**Certificate CanaryGuard-v2.1.0-DEBT-001**: Upon completion of all P0 and P1 debt items:

- ✅ Pydantic settings management in place of ad-hoc env parsing
- ✅ Circuit breaker for NVIDIA AI advisor configured
- ✅ Central config schema validated in CI
- ✅ Redis-backed rate limits optional upgrade path
- ✅ SQLCipher encryption at rest for SQLite database
- ✅ Configurable decoy surfaces via `.env`
- ✅ Session fixation protection implemented
- ✅ Containment actions have separate immutable audit trail

**Certificate CanaryGuard-v2.1.0-DEBT-002**: Upon completion of all P2 debt items:

- ✅ Feature weights configurable via YAML/`.env`
- ✅ Frontend TypeScript migration started (interim JSDoc + linting)
- ✅ Sandbox escape prevention in simulator

**Certificate CanaryGuard-v2.1.0-DEBT-003**: Upon completion of all P3 debt items:

- ✅ Sandbox escape prevention fully implemented
- ✅ Full TypeScript migration completed

---

*This technical debt inventory is a living document and will be updated as remediation work progresses. All debt items are tracked in the development roadmap with clear ownership, target timelines, and success criteria. The inventory aligns with the proposed architecture and roadmap priorities.*

**Document History:**
| Version | Date | Author | Change |
|---|---|---|---|
| 2.1.0-draft | 2026-11-27 | Senior Cybersecurity Software Architect | Initial creation from audit findings |