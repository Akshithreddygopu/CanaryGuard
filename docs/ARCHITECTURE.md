# Architecture

CanaryGuard is split into a small endpoint agent, a stateful API service and a
static dashboard. Everything runs in one process for the demo, but the modules
are deliberately separated so the agent can be moved to a real endpoint later.

## Components

| Component | Responsibility |
| --- | --- |
| `agent.canary_agent` | Watches the protected folder, converts filesystem events into window records, evaluates risk and creates incidents |
| `agent.features` | Thread-safe 15-second rolling window and feature vector |
| `agent.detector` | Transparent weighted score plus optional Random Forest probability |
| `agent.honeyfiles` | Deploys four decoys and reports whether they are still armed |
| `agent.snapshots` | AES-256-GCM snapshot objects, manifests, verification and restore |
| `agent.containment` | PID validation, suspension/termination, audit-friendly action records |
| `agent.firewall` | Upload validation rules |
| `backend.ai_advisor` | Optional NVIDIA NIM incident summary over redacted data |
| `backend.auth` | Signed sessions, API tokens, login throttle, rate limiter |
| `backend.deception` | Decoy paths, fake surfaces and honeytokens |
| `backend.database` | SQLite persistence with a SHA-256 hash-chained audit log |
| `backend.service` | Owns the agent, vault, firewall, uploads, simulations and broadcasts |
| `backend.main` | FastAPI routes, HTTP guard middleware, static frontend and WebSocket hub |
| `frontend` | Dashboard, login page and generated API reference |

## HTTP guard order

Every HTTP request passes through one middleware in a deliberate order:

```text
request
  │
  ├─ per-client rate limit ──────────────▶ 429 + Retry-After
  │
  ├─ decoy path? ────────────────────────▶ fake .env / admin / API keys
  │                                         + DECOY_PROBE audit event
  │
  ├─ public path? (login, health, static) ▶ normal routing
  │
  ├─ honeytoken used? ───────────────────▶ 401 + CRITICAL audit event
  │
  ├─ valid session or API token? ────────▶ 401 / redirect to /login
  │
  ├─ cookie-auth + unsafe + cross-origin ▶ 403
  │
  └─ normal routing ─────────────────────▶ security headers + response
```

Decoys are served before authentication on purpose: an attacker receives a
believable response and the probe is recorded instead of revealing the real
guard. The WebSocket performs the same token/session check before `accept()`.

## Security telemetry

`PlatformService.record_security_event` keeps in-memory counters and a recent
event ring for the dashboard, appends important events to the audit ledger, and
broadcasts them on `/ws`. `GET /api/status` exposes the summary under
`security`:

```json
{
  "auth_required": true,
  "ai_enabled": true,
  "counts": {"DECOY_PROBE": 2, "HONEYTOKEN_USED": 1, "LOGIN_FAILED": 1},
  "recent": [{"kind": "DECOY_PROBE", "severity": "HIGH", "timestamp": 0.0}]
}
```

Incident explanations are generated on demand. The advisor receives only the
score, level, factor labels, aggregate counts and recommendation; it never sees
paths, filenames, PIDs or process names.

## Event flow

```text
filesystem event (watchdog / polling fallback)
        │
        ▼
CanaryGuardAgent.ingest_file_event
  ├─ compute entropy delta
  ├─ record write/rename/delete
  ├─ record canary hit when the path is a decoy
  └─ evaluate window
        │
        ▼
RollingWindow.feature_dict
        │
        ▼
RiskDetector.score
  ├─ weighted factors
  ├─ optional Random Forest probability
  └─ canary override (>= 95)
        │
        ├─ score >= alert threshold ──▶ incident + audit + WebSocket
        └─ score >= containment threshold ──▶ ContainmentEngine
```

The watcher runs in a background thread. The service records incidents and
schedules WebSocket broadcasts onto the FastAPI event loop.

## Feature vector

| Feature | Meaning |
| --- | --- |
| `canary_hit` | A decoy was touched in the window |
| `encrypted_extension` | A `.locked`, `.crypto`, `.encrypted`, `.enc` or `.crypt` path appeared |
| `high_entropy` | Maximum entropy >= 7.5 bits/byte |
| `mass_rename` | Rename count normalised over five events |
| `write_burst` | Writes normalised over twenty events |
| `delete_burst` | Deletes normalised over eight events |
| `entropy_delta` | Largest entropy increase normalised over 2 bits/byte |
| `suspicious_process` | Process name contains ransom/crypt/locker/wiper/malware markers |

Weighted contributions:

| Feature | Weight |
| --- | ---: |
| `canary_hit` | 45 |
| `encrypted_extension` | 20 |
| `high_entropy` | 15 |
| `mass_rename` | 10 |
| `write_burst` | 8 |
| `suspicious_process` | 8 |
| `delete_burst` | 5 |
| `entropy_delta` | 5 |

The score is clamped to 0–100. Any canary hit raises the score to at least 95,
so a model can never soften an unambiguous decoy trigger. When
`data/model.pkl` exists, the Random Forest probability is blended 70/30 with the
weighted score.

The model is trained on synthetic vectors (see `simulation/train_model.py`).
That keeps the demo reproducible and avoids shipping a dataset. It is not
evidence of real-world detection quality.

## Snapshot format

Each snapshot is a directory under `sandbox/immutable_snapshots/<UTC id>/`:

```text
<id>/
├── manifest.json
└── objects/
    └── <sha256>.enc
```

- Every object is `12-byte nonce || AES-256-GCM ciphertext`.
- The additional authenticated data is the plaintext SHA-256.
- The key is derived with SHA-256 from `VAULT_MASTER_KEY`.
- Restore decrypts, verifies the SHA-256, writes the file, and optionally purges
  `*.locked`, `*.crypto` and `*.encrypted` artifacts.
- Paths from the manifest are rejected if absolute or containing `..`.

Snapshots are encrypted but not immutable at the filesystem level. A local
administrator can delete the vault. Production deployments should add an
off-host WORM copy and a KMS/HSM-managed key.

## Audit ledger

`audit_log` rows contain `timestamp`, `action`, `details`, `prev_hash` and
`hash`. The hash is:

```text
sha256(prev_hash || json({action, details, timestamp}, sorted keys))
```

`GET /api/audit` recomputes the chain and reports the first broken entry. This
detects accidental or casual edits to the database, not an attacker with local
database write access who can rewrite the whole chain.

## Recovery semantics

Restore stops the watcher, rewrites the protected folder, re-arms decoys, clears
the rolling window and restarts the watcher. This prevents the recovery writes
from being interpreted as a second attack. The dashboard therefore returns to a
low score immediately after a successful restore.

## Extending the demo

- Replace the polling/watchdog input with ETW, eBPF or a kernel driver.
- Feed real process attribution instead of the simulator's process label.
- Move the vault to object storage with an external key.
- Add authentication and role-based access before exposing the API.
