# CanaryGuard

CanaryGuard is a local reference implementation of a deception-driven ransomware
response workflow:

> **decoys trip → behaviour is scored → the process is isolated → a clean snapshot is restored**

It is built as a small, readable demo: a Python agent watches a sandbox folder,
a FastAPI backend serves the API and dashboard, and a zero-build web UI shows
live telemetry. The console itself is hardened with session authentication,
rate limiting, strict browser headers and deception surfaces. It is **not** a
production EDR product; see [Security and limitations](docs/SECURITY.md).

## What is implemented

- **Honeyfile deception** — four decoy documents are planted in the protected
  folder. Any write, rename or delete is treated as a high-confidence signal.
- **Behavioural scoring** — a 15-second rolling window combines canary hits,
  ransomware-style extensions, Shannon entropy, bulk renames, write/deletes,
  entropy deltas and process-name suspicion. A local Random Forest is blended in
  when `data/model.pkl` exists; the transparent weighted model is the fallback.
- **Containment** — process suspension/termination with PID-reuse checks. It is
  **simulated by default**; real termination requires an explicit opt-in.
- **Encrypted snapshots** — AES-256-GCM objects with SHA-256 verification, a
  manifest, purge of `.locked` artifacts and one-click restore.
- **Upload firewall** — extension, filename-pattern, size and entropy checks
  before AES-256-GCM encryption at rest.
- **Hash-chained audit ledger** — every action is appended to SQLite with a
  SHA-256 chain and can be verified from the API/dashboard.
- **Console hardening** — operator login with an HMAC-signed HttpOnly cookie or
  constant-time API token, login throttling, per-client rate limits, same-origin
  mutation checks, CSP and strict security headers.
- **Deception surfaces** — fake `.env`, admin console and API-key endpoints log
  every probe, and every credential they issue is a honeytoken that raises a
  critical alert when replayed.
- **Incident explainer** — optional NVIDIA NIM summary of a redacted incident
  (score, level, factor labels and counts only — never paths, PIDs or hosts).
- **Safe simulators** — benign office edits and a ransomware-shaped attack that
  only writes inside the sandbox.

## Quick start

Requires Python 3.10+.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
python run_demo.py
```

Edit `.env` and set `CANARYGUARD_ADMIN_TOKEN` (and optionally
`NVIDIA_API_KEY`) before running. On Windows you can also double-click
`start.bat` or run:

```powershell
.\start.ps1
```

Open **http://127.0.0.1:8000** and sign in with the operator token from `.env`.
The API reference is at **http://127.0.0.1:8000/docs** (also behind the login).

If `CANARYGUARD_ADMIN_TOKEN` is empty, authentication is disabled and the app
opens directly. That mode is intended only for a trusted local demo; keep the
server bound to `127.0.0.1`.

## Demo walkthrough

1. **Sign in** — open the console and enter the operator token from `.env`.
2. **Baseline** — the dashboard shows four armed canaries, risk `0%` and a
   baseline snapshot.
3. **Simulate benign work** — appends normal text to sample files. Risk stays
   low and no incident is created.
4. **Simulate ransomware** — writes high-entropy bytes to sandbox copies,
   creates a `.locked` artifact and tampers with a decoy. The score jumps to
   `95%+`, an incident is recorded and containment is simulated.
5. **Ask the AI advisor** — sends only the score, level, factor labels and
   counts to the configured NVIDIA model and renders a three-bullet summary.
6. **Restore clean state** — decrypts the latest snapshot, restores the files,
   removes `.locked` artifacts and re-arms the canaries.

Try the deception surface from a terminal (no login needed, by design):

```powershell
curl.exe http://127.0.0.1:8000/.env
```

It returns a believable but fake environment file. The dashboard's
**Security posture** card records the probe, and using the fake token it contains
as a real API token raises a critical honeytoken alert.

## Project layout

```text
CanaryGuard/
├── agent/                 # Endpoint agent and detection primitives
│   ├── canary_agent.py    # Watchdog/polling loop, incident creation
│   ├── config.py          # Environment-driven paths and thresholds
│   ├── containment.py     # PID-safe, simulated-by-default containment
│   ├── detector.py        # Weighted + optional Random Forest scoring
│   ├── entropy.py         # Shannon entropy
│   ├── features.py        # Rolling-window feature vector
│   ├── firewall.py        # Upload validation rules
│   ├── honeyfiles.py      # Decoy deployment and detection
│   └── snapshots.py       # AES-256-GCM snapshot vault
├── backend/               # FastAPI app and state coordinator
│   ├── ai_advisor.py      # Optional NVIDIA NIM incident explainer
│   ├── auth.py            # Session tokens, API auth, throttling
│   ├── database.py        # SQLite ledger, uploads, firewall events
│   ├── deception.py       # Decoy endpoints and honeytokens
│   ├── main.py            # REST + WebSocket endpoints and HTTP guard
│   ├── models.py          # Request schemas
│   └── service.py         # Wires agent, vault, uploads and simulations
├── frontend/              # Zero-build dashboard, login and API reference
├── simulation/            # Model training and safe attack/benign harnesses
├── tests/                 # Pytest suite
├── docs/                  # Architecture, upload, operations, security
├── run_demo.py            # One-command launcher
├── start.bat / start.ps1  # Windows launchers
└── requirements*.txt
```

Runtime directories (`data/`, `sandbox/`) and `.env` are created locally and
ignored by git.

## API

All endpoints except `/api/health`, `/api/auth/status` and `/api/auth/login`
require a valid session cookie or `X-API-Token` header. The WebSocket accepts
`?token=...` or the session cookie.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Public liveness probe |
| GET | `/api/auth/status` | Whether login and the AI advisor are enabled |
| POST | `/api/auth/login` | `{"token": "..."}` → HttpOnly session cookie |
| POST | `/api/auth/logout` | Clear the session |
| GET | `/api/status` | Risk, canaries, incidents, uploads, security posture |
| GET | `/api/incidents` | Persisted incident history |
| GET | `/api/audit` | Audit entries + chain verification |
| GET | `/api/snapshots` | List snapshots |
| POST | `/api/snapshots?label=...` | Create a snapshot |
| GET | `/api/snapshots/{id}/verify` | Verify snapshot integrity |
| POST | `/api/restore` | Restore `{"snapshot_id": null}` or a specific id |
| POST | `/api/simulate/benign` | Run the benign workload |
| POST | `/api/simulate/attack` | Run the safe ransomware simulation |
| POST | `/api/contain` | `{"pid": 1234, "process": "name"}` |
| POST | `/api/ai/explain` | Explain `{"incident_id": null}` with NVIDIA NIM |
| POST | `/api/upload` | Multipart upload with firewall scan |
| GET | `/api/uploads/status` | Firewall/upload statistics |
| GET | `/api/uploads/{id}` | Upload metadata |
| GET | `/api/uploads/{id}/verify` | Decrypt and verify a stored upload |
| WS | `/ws` | Live status/incident events |

Script example:

```powershell
$headers = @{ "X-API-Token" = $env:CG_TOKEN }
Invoke-RestMethod http://127.0.0.1:8000/api/status -Headers $headers
```

## Tests

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The suite covers entropy, honeyfiles, scoring, snapshots, containment, upload
rules, authentication, decoys, rate limits, and the full attack/restore API
cycle.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [File upload and firewall](docs/FILE_UPLOAD.md)
- [Operations and configuration](docs/OPERATIONS.md)
- [Security and limitations](docs/SECURITY.md)

## License

MIT — see [LICENSE](LICENSE).
