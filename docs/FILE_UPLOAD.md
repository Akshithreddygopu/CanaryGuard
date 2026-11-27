# File upload and firewall

Uploaded files are scanned before they are stored. Accepted files are encrypted
with AES-256-GCM and recorded in SQLite.

All upload endpoints require an authenticated session cookie or an
`X-API-Token` header. Unauthenticated multipart requests receive `401` before
the body is scanned.

This is a rules-based gate, not an anti-virus engine. It does not unpack
archives or inspect document macros. See [Security](SECURITY.md).

## Policy

| Check | Result |
| --- | --- |
| Executable/script extension (`.exe`, `.dll`, `.bat`, `.ps1`, ...) | **BLOCKED** |
| Ransomware artifact extension (`.locked`, `.crypto`, `.encrypted`) | **BLOCKED** |
| Ransomware filename pattern (`HOW_TO_RECOVER`, `RESTORE_YOUR_FILES`, ...) | **BLOCKED** |
| Empty file | **BLOCKED** |
| Larger than `MAX_UPLOAD_BYTES` (100 MB by default) | **BLOCKED / 413** |
| Entropy >= 7.85 bits/byte | **SUSPICIOUS** (allowed) |
| Unknown extension | **SUSPICIOUS** (allowed) |
| Otherwise | **SAFE** |

### Blocked extensions

```text
.exe .dll .sys .scr .com .bat .cmd .ps1 .vbs .vbe .wsf .hta
.msi .iso .jar .app .dmg .ace .rar .locked .crypto .encrypted
```

### Accepted examples

| Category | Extensions |
| --- | --- |
| Documents | `.pdf`, `.doc`, `.docx`, `.xls`, `.xlsx`, `.ppt`, `.pptx`, `.odt`, `.ods`, `.rtf` |
| Text/data | `.txt`, `.md`, `.csv`, `.json`, `.xml`, `.yaml`, `.yml`, `.ini`, `.log`, `.sql` |
| Images | `.jpg`, `.jpeg`, `.png`, `.gif`, `.svg`, `.bmp`, `.webp`, `.ico`, `.tif`, `.tiff` |
| Media | `.mp3`, `.wav`, `.flac`, `.aac`, `.mp4`, `.mov`, `.avi`, `.mkv`, `.webm` |
| Archives | `.zip`, `.7z`, `.tar`, `.gz`, `.bz2`, `.xz` |
| Web/code | `.html`, `.htm`, `.css`, `.js`, `.jsx`, `.ts`, `.tsx`, `.py`, `.java`, `.c`, `.cpp`, `.h`, `.go`, `.rb`, `.php`, `.rs`, `.sh` |

Archives are accepted and counted as files. Their contents are not scanned.

## API

### Upload

```bash
curl -F "file=@report.pdf" http://127.0.0.1:8000/api/upload
```

Safe response:

```json
{
  "status": "UPLOADED",
  "file_id": "a1b2c3d4e5f6a7b8",
  "filename": "report.pdf",
  "size": 2048,
  "entropy": 4.12,
  "threats": [],
  "warnings": [],
  "scan_status": "SAFE",
  "encryption": "AES-256-GCM",
  "message": "File scanned and encrypted at rest."
}
```

Blocked response (`403`):

```json
{
  "status": "BLOCKED",
  "filename": "malware.exe",
  "threats": ["Executable or ransomware extension '.exe'"],
  "scan_status": "BLOCKED",
  "message": "Upload blocked by the CanaryGuard firewall."
}
```

Oversized files return `413` without being accepted.

### Status and metadata

```bash
curl http://127.0.0.1:8000/api/uploads/status
curl http://127.0.0.1:8000/api/uploads/<file_id>
curl http://127.0.0.1:8000/api/uploads/<file_id>/verify
```

`GET /api/uploads/status` includes `total_uploads`, `firewall_stats`
(`total_scanned`, `blocked`, `safe`, `suspicious`) and recent uploads. The
`verify` endpoint decrypts the stored object, checks its SHA-256 and returns
`{"integrity": "ok"}`; it does not stream the plaintext to the browser.

## Storage and encryption

1. A random 32-byte per-file key and 12-byte nonce are generated.
2. The file is encrypted with AES-256-GCM; the filename is authenticated data.
3. The key is wrapped with the vault key and stored in SQLite.
4. Ciphertext is written to `data/uploads/<file_id>.enc` as `nonce || ciphertext`.
5. SHA-256 of the plaintext is stored for integrity checks.

The vault key comes from `VAULT_MASTER_KEY`. There is no download of plaintext
from the dashboard; the metadata download endpoint deliberately does not stream
the original file. A production deployment should use a KMS/HSM and an explicit
authorised download flow.

## Dashboard widget

The **Secure upload** card shows scanned/blocked counters, accepts multiple
files, and displays one status line per file. Firewall statistics refresh with
the rest of the dashboard.

## Tuning

Edit the constants in `agent/firewall.py`:

- `MAX_UPLOAD_BYTES`
- `MALICIOUS_EXTENSIONS`
- `ALLOWED_EXTENSIONS`
- `RANSOMWARE_PATTERNS`

Changing the rules does not require a database migration. Existing uploads keep
their original scan result.
