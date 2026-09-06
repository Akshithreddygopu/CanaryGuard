# CanaryGuard Terminal Commands Reference
## Quick Copy-Paste Commands

---

## SETUP & INSTALLATION

### Navigate to Project
```powershell
cd "c:\Users\rishi\.gemini\antigravity\scratch\CanaryGuard"
```

### Install Dependencies
```powershell
pip install fastapi uvicorn sqlalchemy pydantic watchdog psutil cryptography
```

### Create Directories
```powershell
mkdir data/uploads -ErrorAction SilentlyContinue
mkdir sandbox/immutable_snapshots -ErrorAction SilentlyContinue
```

---

## EASIEST WAY: USE STARTUP SCRIPT

### Option 1: PowerShell Script (Recommended)
```powershell
cd c:\Users\rishi\.gemini\antigravity\scratch\CanaryGuard
.\start.ps1
```

### Option 2: Batch Script (Double-click)
```
Navigate to: c:\Users\rishi\.gemini\antigravity\scratch\CanaryGuard
Double-click: start.bat
```

---

## MANUAL STARTUP (2 Terminals)

### Terminal 1: Start Backend
```powershell
cd c:\Users\rishi\.gemini\antigravity\scratch\CanaryGuard
python -m uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload
```

Expected output:
```
INFO:     Uvicorn running on http://127.0.0.1:8000
INFO:     Application startup complete
```

### Terminal 2: Start Frontend
```powershell
cd c:\Users\rishi\.gemini\antigravity\scratch\CanaryGuard\frontend
python -m http.server 3000
```

Expected output:
```
Serving HTTP on 0.0.0.0 port 3000
```

---

## ACCESS DASHBOARD

### Open in Browser
```
http://localhost:3000
```

### API Documentation
```
http://localhost:8000/docs
```

### OpenAPI JSON
```
http://localhost:8000/openapi.json
```

---

## TEST FILE UPLOAD

### Run Automated Tests
```powershell
cd c:\Users\rishi\.gemini\antigravity\scratch\CanaryGuard
python tests/test_file_upload.py
```

### Upload via Dashboard
1. Open http://localhost:3000
2. See upload widget at top (3 lines)
3. Select file
4. Click [🔐 SCAN & ENCRYPT]
5. Watch real-time status

---

## CHECK API ENDPOINTS

### Check Firewall Status
```powershell
curl http://localhost:8000/api/uploads/status
```

Response:
```json
{
  "total_uploads": 0,
  "firewall_stats": {
    "total_scanned": 0,
    "blocked": 0,
    "safe": 0
  },
  "protection_active": true
}
```

### Upload File via cURL
```powershell
curl -Form "file=@C:\path\to\file.pdf" http://localhost:8000/api/upload
```

### Get File Info
```powershell
curl http://localhost:8000/api/uploads/{file_id}
```

---

## DATABASE COMMANDS

### View Database
```powershell
sqlite3 data/ransomshield.db
```

### Inside SQLite Console:
```sql
-- View uploaded files
SELECT * FROM file_uploads;

-- View access logs
SELECT * FROM file_access_logs;

-- View firewall events
SELECT * FROM firewall_events;

-- View audit logs
SELECT * FROM audit_logs;

-- Exit
.exit
```

---

## TESTING FIREWALL

### Test 1: Upload Safe File
```powershell
# Create a safe file
"This is safe content" | Out-File -Encoding utf8 "safe_document.txt"

# Upload via dashboard or curl
curl -Form "file=@safe_document.txt" http://localhost:8000/api/upload
```

Expected: ✅ UPLOADED

### Test 2: Block Ransomware Name
```powershell
# Create file with ransomware name
New-Item "HOW_TO_RECOVER_YOUR_FILES.txt" -Type File

# Try to upload
curl -Form "file=@HOW_TO_RECOVER_YOUR_FILES.txt" http://localhost:8000/api/upload
```

Expected: ⛔ BLOCKED

### Test 3: Block Executable
```powershell
# Create fake executable
New-Item "malware.exe" -Type File

# Try to upload
curl -Form "file=@malware.exe" http://localhost:8000/api/upload
```

Expected: ⛔ BLOCKED

### Test 4: Block Oversized File
```powershell
# Create large file (200MB)
$file = New-Item -Name "large.bin" -Type File
$stream = [System.IO.File]::OpenWrite($file.FullName)
$stream.SetLength(200MB)
$stream.Close()

# Try to upload
curl -Form "file=@large.bin" http://localhost:8000/api/upload
```

Expected: ⛔ BLOCKED (exceeds 100MB limit)

---

## MONITORING

### Watch Backend Logs
Keep Terminal 1 open to see real-time logs:
```
Scan results
Encryption operations
Database inserts
API requests
```

### Check Upload Directory
```powershell
Get-ChildItem -Path "data/uploads" -File | Select-Object Name, Length
```

### Monitor Active Connections
```powershell
netstat -ano | findstr :8000
netstat -ano | findstr :3000
```

---

## TROUBLESHOOTING

### Port Already in Use

Find process using port 8000:
```powershell
netstat -ano | findstr :8000
```

Kill the process:
```powershell
taskkill /PID <PID_NUMBER> /F
```

### Python Package Missing

Install missing package:
```powershell
pip install <package_name>
```

Common packages:
```powershell
pip install fastapi
pip install uvicorn
pip install sqlalchemy
pip install pydantic
pip install cryptography
pip install watchdog
pip install psutil
```

### Clear Python Cache

```powershell
Remove-Item -Recurse -Force "__pycache__"
Remove-Item -Recurse -Force "*/__pycache__"
```

### Reset Database

```powershell
Remove-Item -Force "data/ransomshield.db"
```

---

## STOP SERVERS

### Graceful Shutdown
In each terminal window:
```
Press: Ctrl + C
```

### Force Kill (if stuck)

Backend:
```powershell
taskkill /F /IM python.exe /FI "WINDOWTITLE eq *Backend*"
```

Frontend:
```powershell
taskkill /F /IM python.exe /FI "WINDOWTITLE eq *Frontend*"
```

---

## USEFUL MONITORING COMMANDS

### Real-time Upload Count
```powershell
# Keep checking upload status every 5 seconds
while ($true) {
    curl http://localhost:8000/api/uploads/status | jq '.total_uploads'
    Start-Sleep -Seconds 5
}
```

### Watch Firewall Stats
```powershell
# Show updated firewall statistics
curl http://localhost:8000/api/uploads/status | jq '.firewall_stats'
```

### Check Database Size
```powershell
$dbSize = (Get-Item "data/ransomshield.db").Length / 1MB
Write-Host "Database size: $($dbSize) MB"
```

### View Recent Audit Logs
```powershell
sqlite3 data/ransomshield.db "SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 10;"
```

---

## DASHBOARD FEATURES

Once running, access these tabs:

- **Command Center** - Overview & KPIs
- **AI Defense Engine** - ML Model Details
- **Attack Timeline** - Historical Analysis
- **Defense Layers** - All 11 Protection Layers
- **Endpoints Fleet** - Connected Agents
- **Recovery Center** - Snapshot Management
- **Audit Logs** - Event History
- **Analytics & Health** - Performance Metrics

---

## QUICK START (Copy-Paste Everything)

### Step 1: Install Dependencies
```powershell
pip install fastapi uvicorn sqlalchemy pydantic watchdog psutil cryptography
```

### Step 2: Navigate & Create Dirs
```powershell
cd "c:\Users\rishi\.gemini\antigravity\scratch\CanaryGuard"
mkdir data/uploads -ErrorAction SilentlyContinue
mkdir sandbox/immutable_snapshots -ErrorAction SilentlyContinue
```

### Step 3: Start Backend (Terminal 1)
```powershell
python -m uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload
```

### Step 4: Start Frontend (Terminal 2)
```powershell
cd frontend
python -m http.server 3000
```

### Step 5: Open Browser
```
http://localhost:3000
```

### Step 6: Test Upload
Click file input → Select file → Click [🔐 SCAN & ENCRYPT]

---

## VERIFICATION CHECKLIST

- ✅ Backend running on port 8000
- ✅ Frontend running on port 3000
- ✅ Dashboard loads at http://localhost:3000
- ✅ Upload widget visible (3 lines at top)
- ✅ WebSocket connected (green indicator)
- ✅ Can upload safe files
- ✅ Firewall blocks malicious files
- ✅ Test suite passes: `python tests/test_file_upload.py`

---

## NEXT STEPS

1. ✅ Start servers (use start.ps1 or start.bat)
2. ✅ Access dashboard
3. ✅ Test file upload
4. ✅ Run automated tests
5. ✅ Monitor logs
6. ✅ Try firewall blocking
7. ✅ Review audit logs

---

**CanaryGuard v2.1 - Production Ready ✅**
Last Updated: September 3, 2026
