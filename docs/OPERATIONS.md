# Operations

## Requirements

- Python 3.10–3.12 recommended (CI matrix)
- Windows, macOS or Linux
- No Node.js build step

## Install

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

macOS/Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
```

Then edit `.env` and set at least:

```text
CANARYGUARD_ADMIN_TOKEN=<random operator token>
CANARYGUARD_SESSION_SECRET=<random signing secret>
VAULT_MASTER_KEY=<random encryption key>
NVIDIA_API_KEY=<optional>
```

Generate values with:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

The AI advisor is optional. If `NVIDIA_API_KEY` is empty, the dashboard shows
the advisor as offline and explains how to enable it.

## Run

```powershell
python run_demo.py
```

or:

```powershell
.\start.ps1
```

`start.bat` is the double-click Windows option. All three start the same app on
**http://127.0.0.1:8000**.

### Sign in

The dashboard opens at `/login`. Paste the value of
`CANARYGUARD_ADMIN_TOKEN` from `.env`. The server sets an `HttpOnly`,
`SameSite=Strict` session cookie that lasts 8 hours; **Lock** in the top bar
clears it.

If `CANARYGUARD_ADMIN_TOKEN` is empty, authentication is disabled and the
dashboard opens directly. Use that only on a trusted machine, with the server
bound to `127.0.0.1`.

The launcher creates the model on first run, the service seeds sample files,
plants four decoys and creates a baseline snapshot. The dashboard opens
automatically after a short delay.

## Configuration

Copy `.env.example` to `.env` to override defaults. The loader is built in; no
`python-dotenv` dependency is required.

| Variable | Default | Purpose |
| --- | --- | --- |
| `BACKEND_HOST` | `127.0.0.1` | Bind address |
| `BACKEND_PORT` | `8000` | HTTP port |
| `PROTECTED_DIR` | `./sandbox/user_documents` | Watched folder |
| `SNAPSHOT_VAULT_DIR` | `./sandbox/immutable_snapshots` | Snapshot store |
| `UPLOAD_DIR` | `./data/uploads` | Encrypted uploads |
| `DB_PATH` | `./data/canaryguard.db` | SQLite database |
| `MODEL_PATH` | `./data/model.pkl` | Optional local model |
| `MAX_UPLOAD_BYTES` | `104857600` | 100 MB upload limit |
| `ALERT_THRESHOLD` | `60` | Incident threshold |
| `CONTAINMENT_THRESHOLD` | `80` | Containment threshold |
| `SAMPLING_WINDOW_SECONDS` | `15` | Rolling feature window |
| `VAULT_MASTER_KEY` | development key | Snapshot/upload key derivation |
| `ALLOW_PROCESS_TERMINATION` | `false` | Enable real PID suspension/termination |
| `CANARYGUARD_ADMIN_TOKEN` | empty (auth off) | Operator login / API token |
| `CANARYGUARD_SESSION_SECRET` | derived from vault key | Session-cookie signing |
| `SESSION_TTL_SECONDS` | `28800` | Session lifetime (8 hours) |
| `NVIDIA_API_KEY` | empty | Enable the AI incident advisor |
| `NVIDIA_BASE_URL` | `https://integrate.api.nvidia.com/v1` | OpenAI-compatible endpoint |
| `NVIDIA_MODEL` | `nvidia/nemotron-3.5-bolt-e4b` | Model used for summaries |
| `NVIDIA_TIMEOUT_SECONDS` | `30` | Advisor request timeout |

Relative paths resolve against the repository root (or `CANARYGUARD_HOME` if
set), not the current shell directory.

## Ports

| Service | URL |
| --- | --- |
| Dashboard | http://127.0.0.1:8000 (redirects to `/login`) |
| API reference | http://127.0.0.1:8000/docs |
| OpenAPI | http://127.0.0.1:8000/openapi.json |
| WebSocket | ws://127.0.0.1:8000/ws |

The dashboard is served by FastAPI; there is no separate frontend server. All
pages except `/login` require a session.

## Test

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The suite uses a temporary `CANARYGUARD_HOME`, so it does not modify your local
sandbox or database.

## Reset the demo

```powershell
Remove-Item -Recurse -Force sandbox
Remove-Item -Recurse -Force data
python run_demo.py
```

macOS/Linux:

```bash
rm -rf sandbox data
python run_demo.py
```

The model is retrained and a new baseline snapshot is created on the next start.

## Troubleshooting

**Port already in use**

```powershell
netstat -ano | findstr :8000
taskkill /PID <PID> /F
```

or change `BACKEND_PORT` in `.env`.

**PowerShell blocks start.ps1**

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\start.ps1
```

`start.bat` avoids the execution-policy issue entirely.

**Everything redirects to /login or returns 401**

Authentication is enabled because `CANARYGUARD_ADMIN_TOKEN` is set. Sign in with
that exact value. Scripts must send `X-API-Token` or
`Authorization: Bearer <token>`; the WebSocket accepts `?token=<token>`.

**Locked out after failed logins**

Five failed attempts per client per five minutes produce `429`. Wait for the
window or restart the process. Successful login clears the counter.

**Login says the token is invalid**

Remove surrounding quotes/spaces from `.env`, or regenerate the token and restart.
Tokens are compared in constant time and are case-sensitive.

**AI advisor says offline or errors**

- `offline` means `NVIDIA_API_KEY` is empty. Add it and restart.
- `HTTP 401/403` means the key is rejected.
- `HTTP 404/410` means the configured `NVIDIA_MODEL` is not available to your
  account. List models with:

  ```powershell
  $key = "<your key>"
  (Invoke-RestMethod https://integrate.api.nvidia.com/v1/models `
    -Headers @{ Authorization = "Bearer $key" }).data.id
  ```

- Timeouts: increase `NVIDIA_TIMEOUT_SECONDS` or choose a faster model.

**Security posture shows decoy probes**

That is the deception layer working. Probes from your own port scanner or from
`curl http://127.0.0.1:8000/.env` are logged by design. A `HONEYTOKEN_USED` entry
is more serious: someone replayed a fake credential against the real API.

**Dashboard is blank**

Check that `http://127.0.0.1:8000/api/health` returns `{"status":"ok"}`. Open
browser dev tools and check `/static/app.js`, the Content-Security-Policy, and
`/ws`.

**Risk stays high after a test**

The window is 15 seconds. Wait for it to expire, or click **Restore clean
state**. Restore clears the window immediately.

**Attack simulation does not create an incident**

Confirm the watcher is running (`monitoring: true`, `watch_mode` in
`/api/status`). The simulator also feeds events directly, so an incident should
appear even if the platform watcher is unavailable. Check the `Protected folder`
is writable.

**Uploads are blocked**

The response lists the matching threats. `.exe`, `.locked` and ransomware-style
names are intentionally rejected. See [FILE_UPLOAD.md](FILE_UPLOAD.md).

**A process was not terminated**

That is the default. `ALLOW_PROCESS_TERMINATION=false` produces a `SIMULATED`
containment action. Enable it only in a disposable VM. Even then the agent
refuses its own PID and PIDs `0`, `1` and `4`.

**Model training fails**

The app falls back to the weighted scorer if scikit-learn is unavailable. Run
`python simulation/train_model.py` to regenerate `data/model.pkl`.

## Demo checklist

1. Sign in with the operator token from `.env`.
2. Dashboard shows 4/4 canaries armed, risk 0% and auth `ENFORCED`.
3. **Simulate benign work** → no incident, low score.
4. **Simulate ransomware** → score ≥ 95%, incident appears, containment is
   `SIMULATED`.
5. **AI explain** → three-bullet summary (or a clear offline message).
6. **Restore clean state** → canaries re-armed, encrypted artifacts purged,
   score returns to normal.
7. **Upload a text file** → accepted and encrypted.
8. **Upload `malware.exe`** → blocked with a reason.
9. Open `/.env` in a new tab → fake file, and a decoy probe appears.
10. Audit chain remains `valid`.
