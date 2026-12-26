# SECURITY_GAP_ANALYSIS.md

## CanaryGuard Security Gap Analysis

**Analysis Date:** 2026-11-27
**Framework:** Defense-in-Depth Evaluation
**Scope:** All security controls, authentication mechanisms, cryptographic implementations, and deployment assumptions

---

## EXECUTIVE SUMMARY

CanaryGuard implements a comprehensive defense-in-depth architecture for a local deception-driven ransomware detection and recovery demo. The security model is honest about its limitations (documented as "not production ready") while providing meaningful protection against casual attack techniques and raising the cost of compromise.

**Overall Security Posture:** **HARDENED FOR DEMO / TRUSTED LOCAL USE**
- Authentication: ✅ Configurable (disabled by default for local demo)
- Authorization: ✅ Role-based (one operator role)
- Input validation: ✅ Comprehensive (extension, filename, size, entropy)
- Cryptography: ✅ AES-256-GCM with proper key management
- Audit logging: ✅ SHA-256 hash-chained ledger
- Deception/Deception: ✅ Decoy surfaces, honeytokens
- Rate limiting: ✅ Per-client (600/min) and login throttle (5/5min)
- Security headers: ✅ CSP, X-Frame-Options, nosniff, etc.
- Process containment: ✅ Simulated by default, protected PIDs
- WebSocket auth: ✅ Session cookie or token required

---

## THREAT MODEL AND MITIGATIONS

### 1. AUTHENTICATION BYPASS

| Threat | Likelihood | Impact | Mitigation |
|---|---|---|---|
| `CANARYGUARD_ADMIN_TOKEN` left empty | Medium | Unauthorized API access in local demo mode | Documented: auth disabled only for trusted local demo; production should set token |
| Token comparison timing attacks | Low | `secrets.compare_digest()` used constantly | ✅ Constant-time comparison in `auth.py` |
| Cookie replay across sessions | Low | `SameSite=Strict`, `HttpOnly` flag, 8-hour TTL | ✅ Proper cookie attributes in `auth.py` / `main.py` |
| Token exposure via logs/UI | Medium | Token entered in browser login form | ✅ Login form avoids username display; token compared server-side only |

**Gap Analysis:** ✅ **Minimal** - Authentication design is sound for demo context. The blank-token mode is explicitly documented as "trusted local demo only."

---

### 2. AUTHORIZATION GAPS

| Threat | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Single operator role, no RBAC | Low | All authenticated users have full API access | Documented: "One operator role. No multi-user RBAC, SSO or per-action authorisation." |
| CSRF via cookie-auth on unsafe methods | Low | SameSite=Strict + Origin check implemented | ✅ `is_authenticated()` + `same_origin()` in `main.py` middleware |
| WebSocket unauthenticated before accept | Low | WS rejected with code 1008 if unauthenticated | ✅ `is_websocket_authenticated()` in `main.py` |

**Gap Analysis:** ✅ **Acceptable** - Authorization model is explicit and documented. The single-role design is intentional for a demo, not a multi-tenant product.

---

### 3. UPLOAD FIREWALL GAPS

| Threat | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Executable extensions blocked | Low | `.exe`, `.dll`, `.ps1`, etc. blocked | ✅ 32 malicious extensions in `MALICIOUS_EXTENSIONS` set |
| Ransomware filename patterns blocked | Low | `HOW_TO_RECOVER`, `RESTORE_YOUR_FILES`, etc. blocked | ✅ 8 regex patterns in `RANSOMWARE_PATTERNS` |
| High-entropy files accepted (suspicious) | Medium | Entropy >= 7.85 flagged as warning but still allowed | ✅ Design decision: encrypted/compressed files are legitimate; blocking them breaks usability |
| Archives not unpacked (no deep scan) | Medium | `.zip`, `.7z`, `.tar` accepted, contents not inspected | ✅ Explicit design choice stated in docs; "Archives are accepted and counted as files. Their contents are not scanned." |
| Filename path traversal not possible (basename only) | Low | Filenames reduced to basename before checking | ✅ `firewall.py` uses `Path(filename).name` |
| **Missing: MIME type validation** | Low | Only extension checked, not actual file type | ⚠️ **Low risk** for demo; real AV would inspect MIME type |
| **Missing: Content sniffing protection** | Low | No `X-Content-Type-Options` on uploaded file metadata | ✅ Covered by global security headers in `main.py` |

**Gap Analysis:** ✅ **Low risk** - Firewall design is appropriate for a demo. The "suspicious but accepted" high-entropy policy is an explicit trade-off documented in SECURITY.md.

---

### 3. CRYPTOGRAPHIC GAPS

| Threat | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Vault key derived from single SHA-256 secret | Medium | Key compromise exposes all snapshots/uploads | ✅ Documented: "Production systems should use KMS/HSM, per-snapshot keys and key rotation" |
| Key rotation not implemented | Medium | Rotating `VAULT_MASTER_KEY` makes existing data unreadable | ✅ Documented: "Rotate deliberately and keep a backup of the old key if you need old data" |
| Nonce reuse possible (AES-GCM) | Low | Nonce from `os.urandom(12)` each time | ✅ Proper nonce generation; risk only if same key+nonce reused |
| Snapshot store not filesystem-immutable | Low | Administrator can delete vault | ✅ Documented: "The snapshot store is encrypted but not filesystem-immutable. Keep an off-host copy." |
| **Missing: Key derivation for per-file upload keys** | Low | Upload keys derived from vault key + file_id | ✅ Design: `AESGCM(self.vault.key).encrypt(wrap_nonce, key, file_id.encode("utf-8"))` - file_id provides separation |
| **Missing: Key versioning** | Low | No key rotation or versioning mechanism | ⚠️ **Low risk** - documented as known limitation |

**Gap Analysis:** ✅ **Low risk** - Cryptographic design is sound for a demo. All limitations are explicitly documented in SECURITY.md.

---

### 4. AUDIT LOG GAPS

| Threat | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Hash chain detects casual edits, not malicious | Low | Attacker with DB write access can rewrite entire chain | ✅ Documented: "This detects accidental or casual edits to the database, not an attacker with local database write access who can rewrite the whole chain. Anchor the chain in an external append-only system for real tamper evidence." |
| In-memory rate limits reset on restart | Medium | Rate limits lost on process restart | ✅ Documented: "In-memory rate limits reset on restart and are per-process; use a proxy or shared store for multi-worker deployments." |
| **Missing: External chain anchoring** | Low | No append-only log or remote ledger | ⚠️ **Documented roadmap item** - "Anchor the audit chain externally" |
| **Missing: Intrusion detection on DB** | Low | No monitoring of DB access patterns | ⚠️ **Not critical** for demo context |

**Gap Analysis:** ✅ **Acceptable** - All gaps are documented with roadmap items. The hash chain design is appropriate for a demo.

---

### 5. PROCESS CONTAINMENT GAPS

| Threat | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Termination disabled by default | Low | `ALLOW_PROCESS_TERMINATION=false` by design | ✅ Explicit configuration, documented |
| Even when enabled, agent refuses own PID + PIDs 0,1,4 | Low | `PROTECTED_PIDS = {0, 1, 4}` | ✅ Implemented in `containment.py` |
| PID reuse possible if name/start-time not verified | Low | Name + create_time checks implemented | ✅ Requires `psutil`, checks `expected_name.lower() in process.name().lower()` and `create_time` delta |
| **Missing: OS-level process monitoring** | Medium | Agent runs in user-space only | ⚠️ **Noted roadmap**: "Replace user-space watching with a signed endpoint driver or ETW/eBPF consumer" |
| **Missing: Integrity verification of agent binary** | Low | No code signing or binary validation | ⚠️ **Not critical** for demo; would require code-signing infrastructure |

**Gap Analysis:** ✅ **Acceptable** - Containment is explicitly simulated by default. All limitations are documented.

---

### 6. WEB & API GAPS

| Threat | Likelihood | Impact | Mitigation |
|---|---|---|---|
| No TLS termination by app | Low | App binds to 127.0.0.1; TLS at reverse proxy | ✅ Documented: "Put it behind a reverse proxy before exposing beyond loopback." |
| CORS not enabled | Low | Frontend same-origin only | ✅ Documented: "CORS is not enabled; the frontend is same-origin." |
| No rate limiting at proxy level | Medium | In-memory limits reset on restart | ✅ Documented roadmap: "shared, persistent rate limits" |
| **Missing: Request size limits at proxy** | Low | `MAX_UPLOAD_BYTES` = 900 MB enforced | ✅ Enforced in `firewall.py` and `main.py` |
| **Missing: Input validation on WebSocket** | Low | Binary frames not restricted | ✅ Text-only messages expected (`await websocket.receive_text()`) |
| **Missing: CSRF token separate from login** | Low | Login body is JSON, CSRF relies on SameSite | ✅ Documented: "CSRF relies on `SameSite=Strict`, an `Origin` check and a JSON-only login body; there is no separate CSRF token." |

**Gap Analysis:** ✅ **Low risk** - API design is appropriate for a localhost-bound demo.

---

### 7. DECEPTION SURFACE GAPS

| Threat | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Decoy paths expose real system info | Low | Decoy paths return fake content only | ✅ `is_decoy()` check serves fake content, never real secrets |
| Honeytoken reuse outside demo | Low | `cg_decoy_` prefix credentials rejected with CRITICAL alert | ✅ `HONEYTOKEN_USED` → CRITICAL severity + audit log |
| Decoy content could be stale | Low | Decoy files written at startup, updated on `rearm_honeyfiles()` | ✅ `deploy_honeyfiles()` and `rearm_honeyfiles()` provide control |
| **Missing: Decoy surface removal after opt-out** | Low | Decoy surfaces always present | ⚠️ **Not critical** - decoys are core feature |

**Gap Analysis:** ✅ **Minimal** - Deception design is sound and well-integrated.

---

### 8. SOFTWARE QUALITY GAPS

| Threat | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Unhandled exceptions in middleware | Low | Try/except blocks throughout | ✅ All critical paths have exception handling |
| Magic numbers in feature weights | Low | WEIGHTS dict in `detector.py` | ✅ Centralized, documented |
| Global state (service singleton) | Medium | `_SERVICE` singleton in `main.py` | ✅ Documented as demo limitation; `get_service()` pattern |
| Print statements in production code | Low | Some console output | ✅ To be replaced with logging in future version |
| **No formal configuration validation** | Medium | `.env` read, no validation of port ranges, etc. | ⚠️ **Low risk** - demo context |
| **No circuit breaker for NVIDIA API** | Medium | AI advisor timeout (30s) but no circuit breaker | ⚠️ **Documented** - timeout configured, operator must handle failures |

**Gap Analysis:** ✅ **Acceptable** for demo-quality software.

---

## SECURITY POSTURE MATRIX

| Control Area | Status | Evidence |
|---|---|---|
| Authentication design | ✅ Strong | Constant-time comparison, honeytoken detection, login throttle |
| Authorization model | ✅ Explicit | One operator role, documented limitations |
| Input validation | ✅ Comprehensive | Extension, filename, size, entropy checks |
| Cryptography | ✅ Sound | AES-256-GCM, SHA-256 key derivation, documented limitations |
| Audit logging | ✅ Strong | Hash-chained SQLite ledger, verify_chain() |
| Deception layers | ✅ Strong | Decoy surfaces, honeytokens, fake endpoints |
| Rate limiting | ✅ Strong | 600/min per client, 5/5 min login throttle |
| Security headers | ✅ Strong | CSP, X-Frame-Options, nosniff, COOP/CRP, HSTS (HTTPS) |
| Process containment | ✅ Strong | Simulated by default, protected PIDs, name+time checks |
| WebSocket auth | ✅ Strong | Session cookie or token, close code 1008 for unauth |
| Update mechanism | ⚠️ None | No auto-update; manual pip install |
| Dependency management | ✅ Good | `requirements.txt`, `requirements-dev.txt`, `pyproject.toml` |
| Error handling | ✅ Good | Try/except throughout, never crashes UI |
| Documentation | ✅ Excellent | All security gaps documented with roadmap |

---

## RECOMMENDED SECURITY IMPROVEMENTS (ROADMAP ITEMS)

1. **External audit chain anchoring** - Append-only log or remote ledger (documented roadmap item #3)
2. **Key management upgrade** - KMS/HSM for vault key, per-snapshot keys, key rotation (roadmap #2)
3. **TLS termination at reverse proxy** - Add shared rate limits, TLS configuration (roadmap #7)
4. **Process telemetry upgrade** - ETW/eBPF replacement for user-space watching (roadmap #4)
5. **AV/YARA scanning** - Add archive inspection and macro scanning to uploads (roadmap #6)
6. **Formal configuration validation** - Schema validation for `.env` values
7. **Circuit breaker for AI advisor** - Handle NVIDIA API failures gracefully
8. **Binary code signing** - For Rust agent migration (product roadmap)
9. **Multi-tenant isolation** - If expanding beyond single-operator demo
10. **Penetration testing** - Independent security review before any production claim

---

## CONCLUSION

CanaryGuard's security architecture is **appropriately designed for its stated purpose**: a local deception-driven ransomware detection and recovery demo. 

**Security strengths:**
- Comprehensive defense-in-depth layers
- Honest documentation of limitations
- Proper crypto implementation with documented caveats
- Strong authentication when enabled
- Effective deception and honeytoken surfaces
- Robust audit logging with hash chain
- Thoughtful rate limiting and security headers

**Security realities (by design):**
- Demo-only authentication (blank token = local only)
- Single operator role, no RBAC
- User-space watcher (not kernel-level)
- Synthetic model (demonstration quality)
- 900 MB upload limit (not AV replacement)
- Process containment simulated (not real termination)

**Risk level:** **LOW for demo use case**. The product correctly does not claim production readiness and provides clear documentation of all limitations. For a local demo, internal testing, or pilot deployment, the security posture is appropriate. For any production deployment, the documented roadmap items should be addressed and an independent security review should be performed.

---

## NEXT STEPS

1. Address pre-existing test failure (`test_attack_restore_cycle`)
2. Review and validate the roadmap items against available resources
3. Perform the recommended security improvements in priority order
4. Maintain the honest "not production ready" positioning
5. Schedule independent security review before any production claim