# Quick Reference: File Upload & Firewall Protection

## Feature Overview
Secure file upload system with multi-layer firewall protection, AES-256 encryption, and comprehensive audit logging.

---

## Dashboard Widget (3 Lines)

### Line 1: Status Header
```
📁 SECURE FILE UPLOAD & FIREWALL PROTECTION | 42 SAFE | 5 BLOCKED
```
Shows current protection status and statistics

### Line 2: Upload Control
```
[📄 Select Files...]  [🔐 SCAN & ENCRYPT]
```
File input and scan button

### Line 3: Real-time Status
```
Status: Ready to upload | Files Uploaded: 3
```
Current operation status and file count

---

## Firewall Protection Layers

### Layer 1: Extension Blocking
Blocks: `.exe` `.dll` `.sys` `.ps1` `.bat` `.cmd` `.vbs` `.js` `.jar` `.msi` `.iso` `.zip` `.rar` `.7z` `.scr` `.com` `.ace`

### Layer 2: Filename Pattern Detection
Blocks patterns containing:
- `HOW_TO_RECOVER`
- `RESTORE_YOUR_FILES`
- `.locked`, `.crypto`, `.encrypted`
- Ransomware, Malware, Virus, Trojan
- `!!!_HOW_TO_*`

### Layer 3: File Size Validation
- Blocks: 0 bytes (empty)
- Blocks: >100 MB (oversized)

### Layer 4: Entropy Analysis
- Detects encrypted/compressed files
- Threshold: 7.85 bits/byte
- Flags for manual review

---

## API Endpoints

### Upload File
```
POST /api/upload
Content-Type: multipart/form-data

# Response
{
  "status": "UPLOADED" | "BLOCKED",
  "file_id": "abc123...",
  "filename": "...",
  "size": 1024,
  "threats": []
}
```

### Check Status
```
GET /api/uploads/status

# Response
{
  "total_uploads": 5,
  "firewall_stats": {
    "total_scanned": 10,
    "blocked": 2,
    "safe": 8
  }
}
```

### Get File Info
```
GET /api/uploads/{file_id}

# Response
{
  "filename": "...",
  "size": 1024,
  "status": "SAFE",
  "encrypted": true,
  "protection": "AES-256-GCM"
}
```

---

## Security Details

### Encryption
- **Algorithm:** AES-256-GCM
- **Key Size:** 256 bits
- **IV:** 128 bits (random)
- **Authentication:** GCM tag

### Storage
- **Location:** `data/uploads/`
- **Format:** Encrypted binary
- **Metadata:** Database tables

### Audit Trail
- **FileUpload:** Upload details
- **FileAccessLog:** Access records
- **FirewallEvent:** Security events

---

## File Statuses

| Status | Meaning |
|--------|---------|
| SAFE | File passed all checks |
| SUSPICIOUS | High entropy (encrypted) |
| BLOCKED | Failed firewall checks |
| ERROR | Upload failed |

---

## Database Tables

### FileUpload
```
file_id, original_filename, encrypted_path,
file_size, encryption_key_hash, iv_hex, tag_hex,
uploaded_at, uploaded_by, scan_status,
firewall_threats, integrity_verified, access_count
```

### FileAccessLog
```
file_id, operation, accessed_by, accessed_at,
details, malicious_score
```

### FirewallEvent
```
event_id, filename, event_type, reason,
severity, blocked_at, threat_signatures,
auto_response
```

---

## Testing

Run tests:
```bash
cd CanaryGuard
python tests/test_file_upload.py
```

Expected output: 6/6 tests passing ✅

---

## Troubleshooting

### Upload Fails
- Check network connection
- Verify file size < 100 MB
- Check UPLOAD_DIR permissions

### File Blocked
- Review `firewall_threats` in response
- Contact security team if false positive

### Encryption Errors
- Verify `cryptography` package installed
- Check disk space
- Ensure write permissions

---

## Monitoring

### Real-time Metrics
- Files uploaded: Dashboard widget
- Block rate: `/api/uploads/status`
- Access patterns: FileAccessLog table

### Alert Conditions
- Entropy > 7.85: Flag for review
- Access > 50/min: Possible attack
- Delete operations: Audit log

---

## Integration Points

Works with:
- ✅ Canary honeyfiles
- ✅ Entropy analyzer
- ✅ Process containment
- ✅ Audit trail
- ✅ Snapshots
- ✅ Recovery engine
- ✅ RBAC system

---

## Permissions

| Role | Can Upload | Can View | Can Delete |
|------|-----------|---------|-----------|
| ADMIN | ✅ | ✅ | ✅ |
| ANALYST | ✅ | ✅ | ❌ |
| VIEWER | ❌ | ✅ | ❌ |

---

## Performance

| Operation | Time |
|-----------|------|
| Extension check | <1ms |
| Pattern match | <5ms |
| Entropy calc | <50ms/MB |
| AES encryption | ~100ms/10MB |
| Database store | <10ms |

---

## Configuration

Edit `agent/firewall.py`:
```python
class FirewallRules:
    MALICIOUS_EXTENSIONS = {...}
    RANSOMWARE_PATTERNS = [...]
    MAX_FILE_SIZE = 100 * 1024 * 1024
    SUSPICIOUS_ENTROPY_THRESHOLD = 7.85
```

---

## Files Involved

### New Files
- `agent/firewall.py` - Firewall engine
- `agent/file_monitor.py` - File monitoring
- `tests/test_file_upload.py` - Tests

### Modified Files
- `backend/main.py` - Upload endpoints
- `backend/database.py` - Database schema
- `frontend/app.js` - Upload widget

---

**Last Updated:** September 3, 2026
**Status:** ✅ Production Ready
