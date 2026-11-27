# Security and limitations

CanaryGuard is a **local demonstration and reference implementation**. It is not
a certified EDR, antivirus or backup product, and it must not be presented as
production-ready protection.

## Safety controls in the demo

- All simulated activity is confined to `sandbox/user_documents`.
- The ransomware simulator writes high-entropy bytes; it does not execute
  malware, encrypt real user files or contact a network.
- Process termination is **off by default**. `ALLOW_PROCESS_TERMINATION=false`
  records a simulated action instead of touching a process.
- Even with termination enabled, the agent refuses its own PID and PIDs `0`, `1`
  and `4`, and checks the process name and (when supplied) start time to reduce
  PID-reuse risk.
- The API binds to `127.0.0.1` by default.
- Snapshot manifests reject absolute paths and `..` traversal.
- Uploaded filenames are reduced to their basename; the extension and filename
  are checked before encryption.
- The dashboard escapes rendered strings.

## Console hardening

The API and dashboard are treated as a security boundary, not just a demo UI.

| Control | Behaviour |
| --- | --- |
| Operator login | `POST /api/auth/login` compares the token in constant time and issues an HMAC-SHA256 signed, `HttpOnly`, `SameSite=Strict` cookie |
| Session expiry | 8 hours by default (`SESSION_TTL_SECONDS`); tampered or expired cookies are rejected |
| API clients | `X-API-Token` or `Authorization: Bearer ...` with constant-time comparison |
| Brute-force limit | 5 failed logins per client per 5 minutes, then `429` |
| Request limit | 600 requests per client per minute across the API |
| CSRF | Cookie-authenticated unsafe methods require a same-origin `Origin` |
| Headers | CSP (`default-src 'self'`), `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, COOP/CORP, no indexing |
| WebSocket | Rejected unless the session cookie or token is valid (`close` code 1008) |
| Decoy paths | `/.env`, `/admin`, `/wp-admin`, `/api/debug`, `/api/admin/keys` and similar return believable fake content and are logged as `DECOY_PROBE` |
| Honeytokens | Every decoy credential starts with `cg_decoy_`; replaying one is logged as `HONEYTOKEN_USED` with `CRITICAL` severity |
| Audit | Authentication, decoy and containment events are appended to the hash-chained ledger |

No software can guarantee that a determined attacker will never compromise a
host. The goal is to raise cost, shorten detection time and guarantee recovery:
decoys make reconnaissance noisy, the guard rails make remote abuse harder, and
the encrypted snapshot provides a clean restore path.

## Honest limitations

### Detection

- Process attribution is weak. Watcher events do not reliably identify the
  writer; the agent accepts a process label from the simulator. A real endpoint
  agent needs ETW/eBPF/kernel telemetry.
- The model is trained on synthetic data. It demonstrates the pipeline, not
  real-world accuracy.
- A canary hit is a strong signal, but legitimate administration could touch a
  decoy. Response should remain reviewable.
- A 15-second window means the score decays after activity stops. Incidents are
  persisted; the live score is not a historical risk rating.

### Prevention

- CanaryGuard cannot stop encryption before it starts. It detects decoy
  tampering and behavioural bursts, then responds.
- The watcher is user-space. It can be delayed, evaded or killed by a privileged
  attacker.
- Containment by PID is inherently racy; the PID-name/start-time checks are
  mitigations, not a guarantee.

### Upload scanning

- Checks are extension, filename, size and entropy based.
- Archives are **not** unpacked; document macros and embedded objects are not
  inspected.
- No anti-virus engine or threat-intelligence feed is integrated.
- High-entropy files are marked suspicious but still accepted.
- Any authenticated operator can upload; there is no per-user quota or approval
  workflow.
- Do not expose the API to an untrusted network without TLS and a reverse proxy.

### Cryptography and integrity

- The snapshot/upload key is derived from a single `VAULT_MASTER_KEY` with
  SHA-256. Production systems should use a KMS/HSM, per-snapshot keys and key
  rotation.
- The audit hash chain detects casual edits, not an attacker with write access
  to the database and the ability to recompute the entire chain. Anchor the
  chain in an external append-only system for real tamper evidence.
- The snapshot store is encrypted but not filesystem-immutable. An
  administrator can delete it. Keep an off-host copy for disaster recovery.
- AES-GCM nonces are generated with `os.urandom`; do not reuse a key with a
  repeated nonce.

### Web and API

- There is one operator role. There is no multi-user RBAC, SSO or per-action
  authorisation.
- CSRF relies on `SameSite=Strict`, an `Origin` check and a JSON-only login
  body; there is no separate CSRF token.
- TLS is not terminated by the app. Put it behind a reverse proxy before
  exposing it beyond loopback.
- In-memory rate limits reset on restart and are per-process; use a proxy or
  shared store for multi-worker deployments.
- The decoy responses are static. They are detection bait, not a substitute for
  removing real exposed secrets.

### AI advisor

- Incident summaries are sent to NVIDIA's hosted endpoint. Only the score,
  level, factor labels and aggregate counts leave the host; paths, filenames,
  PIDs and process names are removed first.
- The model can be wrong, incomplete or slow. Treat its output as advice, not
  an automated decision, and keep the deterministic detector authoritative.
- The API key lives in `.env`. Never commit it, and rotate it if it leaks.
- If the key is missing, the endpoint returns a clear "not configured" message
  rather than fabricating an explanation.

## Hardening roadmap

1. Add multi-user accounts, RBAC and per-actor attribution (single-token
   authentication is implemented).
2. Move the vault key to a KMS/HSM and add key rotation.
3. Anchor the audit chain externally (append-only log or remote ledger).
4. Collect process telemetry from the OS instead of a simulator label.
5. Replace user-space watching with a signed endpoint driver or ETW/eBPF
   consumer.
6. Add AV/YARA scanning and archive inspection to uploads.
7. Terminate TLS at a reverse proxy and add shared, persistent rate limits.
8. Test containment in a disposable VM with a canary process before enabling it.
9. Add retention, legal hold and restore authorisation workflows.

## Secrets

- Never commit `.env`; it is git-ignored.
- Generate values with:

  ```powershell
  python -c "import secrets; print(secrets.token_hex(32))"
  ```

- The file holds four independent values:
  - `CANARYGUARD_ADMIN_TOKEN` — operator login / API token
  - `CANARYGUARD_SESSION_SECRET` — signs session cookies
  - `VAULT_MASTER_KEY` — derives snapshot and upload keys
  - `NVIDIA_API_KEY` — optional AI advisor credential
- The default development key is public and must not protect real data.
- Rotating `VAULT_MASTER_KEY` makes existing snapshots and uploads unreadable.
  Rotate deliberately and keep a backup of the old key if you need old data.

## Reporting

This repository contains no production deployment. If you find a bug in the
demo, open an issue with reproduction steps and avoid attaching real secrets,
customer documents or live malware.
