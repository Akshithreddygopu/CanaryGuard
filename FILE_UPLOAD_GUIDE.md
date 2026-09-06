# File Upload & Ransomware Detection Guide

## ✅ What Has Been Fixed

The file upload system now supports **ALL common file types** with intelligent ransomware detection:

### Supported File Types (All Scanned)

| Category | Extensions | Examples |
|----------|-----------|----------|
| **📄 Documents** | .pptx, .xlsx, .docx, .pdf, .doc, .xls, .ppt | proposal.pptx, budget.xlsx, report.docx |
| **🖼️ Images** | .jpg, .jpeg, .png, .svg, .gif, .bmp, .webp, .ico | photo.jpg, logo.png, icon.svg |
| **🎬 Media** | .mp4, .mp3, .wav, .avi, .mov, .mkv, .flac, .aac | demo.mp4, song.mp3, clip.wav |
| **📦 Archives** | .zip, .7z, .tar, .gz, .bz2, .xz, .tar.gz | project.zip, backup.7z |
| **📊 Data** | .csv, .txt, .json, .xml, .sql, .yaml, .yml, .ini | data.csv, config.json, script.sql |
| **🌐 Web** | .html, .htm, .css, .js, .jsx, .ts, .tsx | index.html, style.css, app.jsx |
| **💻 Code** | .py, .java, .cpp, .c, .go, .rb, .php, .rs | main.py, app.java, script.sh |

---

## 🚫 Blocked File Types (Dangerous)

These extensions are **ALWAYS BLOCKED** (cannot execute system commands):

```
.exe, .dll, .sys, .scr, .com, .bat, .cmd, .ps1, .vbs
.jar, .app, .msi, .iso, .rar, .ace, .dmg
```

---

## 🔍 Ransomware Detection Patterns

**ALL uploaded files are scanned** for these ransomware indicators:

### ⛔ Filename Patterns That Trigger BLOCK

- `HOW_TO_RECOVER_YOUR_FILES.txt` - 🚨 Classic ransomware instruction file
- `RESTORE_YOUR_FILES*` - 🚨 Ransomware recovery scam
- `!!!_HOW_TO_RECOVER*` - 🚨 Urgent-looking scam
- `PAYMENT_INSTRUCTION.*` - 🚨 Ransom demand
- `DECRYPT_YOUR_FILES.*` - 🚨 Decryption scam
- `README_TO_RECOVER.*` - 🚨 Fake help file
- `_RESTORE_*` - 🚨 Ransomware marker
- Any file containing "ransomware", "malware", "virus", "trojan" in filename

### ⚠️ Encryption Detection

Files with **high entropy** (compressed/encrypted content) are flagged as suspicious but allowed:
- Legitimate: ZIP archives, encrypted PDFs, media files
- Suspicious: Unrecognized encrypted files

---

## 🧪 Testing the Upload System

### Test 1: Safe Documents (Should Pass ✅)

Create and upload these files:

```bash
# Create a safe PDF
New-Item test_doc.pdf
echo "This is a test document" > test_doc.txt
# Upload both
```

**Expected Result:** ✅ Both upload successfully with message: "Scanned (SAFE) & Encrypted"

---

### Test 2: Archive Files (Should Pass ✅)

Create and upload ZIP:

```bash
# Create test files
New-Item file1.txt
New-Item file2.txt
# Compress them (on Windows)
Compress-Archive -Path file1.txt, file2.txt -DestinationPath test.zip
# Upload test.zip
```

**Expected Result:** ✅ ZIP uploads with "Scanned (SAFE) & Encrypted"

---

### Test 3: Ransomware Detection (Should BLOCK ⛔)

Create a malicious-looking file:

```bash
# Create ransomware-like filename
New-Item "HOW_TO_RECOVER_YOUR_FILES.txt"
echo "Send money to recover your files" > "HOW_TO_RECOVER_YOUR_FILES.txt"
# Try to upload
```

**Expected Result:** ⛔ BLOCKED - "Ransomware filename pattern detected"

---

### Test 4: Executable Blocking (Should BLOCK ⛔)

Try to upload executables:

```bash
# Create a dummy .exe file (won't execute, just for testing block)
New-Item malicious.exe
echo "MZ" > malicious.exe
# Try to upload
```

**Expected Result:** ⛔ BLOCKED - "Executable/malicious file extension '.exe'"

---

### Test 5: Large Files (Should Handle Correctly)

```bash
# Create a 50MB test file
fsutil file createnew largefile.zip 52428800
# Upload it
```

**Expected Result:** ✅ Uploads (under 100MB limit)

```bash
# Create a 150MB file (exceeds limit)
fsutil file createnew toolargefile.zip 157286400
# Try to upload
```

**Expected Result:** ❌ Rejected - "File too large: (150.00MB > 100MB)"

---

## 📊 Dashboard Upload Widget

When files are uploaded, the **3-line widget** shows:

### Line 1: Statistics
```
📁 SECURE FILE UPLOAD & FIREWALL PROTECTION  |  X SAFE | Y BLOCKED
```
- Counters update in real-time
- Shows total passed vs. blocked

### Line 2: Upload Controls
```
[📄 Select Files...] [🔐 SCAN & ENCRYPT]
```
- Multi-file drag & drop support
- Click to browse or drag files

### Line 3: Status
```
Status: [current operation]  |  Files Uploaded: N
```
- Real-time scanning status
- Total upload count

---

## 🔐 Encryption Process

1. **Scan**: File checked for ransomware patterns
2. **Block**: If threats detected, file rejected
3. **Encrypt**: Safe files encrypted with AES-256-GCM
4. **Store**: Encrypted file saved to `data/uploads/`
5. **Log**: Audit trail recorded with timestamp

### Encryption Details
- **Algorithm**: AES-256-GCM (Authenticated Encryption)
- **Key Size**: 256-bit (32 bytes)
- **IV Size**: 128-bit (16 bytes)
- **Format**: IV (16B) + Auth Tag (16B) + Encrypted Data

---

## 🔍 Audit Trail

Every upload creates an audit log entry:

```json
{
  "action": "FILE_UPLOADED_SAFE",
  "details": "✅ Secure upload: document.pdf (2.5 MB) - Scan: SAFE",
  "timestamp": "2026-09-03T14:30:45Z"
}
```

Blocked files log:

```json
{
  "action": "FILE_BLOCKED",
  "details": "Upload blocked: malware.exe - Threats: [Executable/malicious file extension '.exe']",
  "timestamp": "2026-09-03T14:31:12Z"
}
```

---

## 🚨 Error Handling

### Common Errors & Solutions

| Error | Cause | Solution |
|-------|-------|----------|
| "File is empty" | File has 0 bytes | Select a non-empty file |
| "File too large" | > 100MB | Compress or split file |
| "Failed to read file" | File locked/permissions | Close file in other apps |
| "Network Error" | Backend unreachable | Check backend server running |
| "Upload failed" | Unknown error | Check browser console for details |

---

## 📡 API Endpoint

### POST /api/upload

**Request:**
```bash
curl -X POST http://localhost:8000/api/upload \
  -F "file=@document.pdf"
```

**Response (Safe File):**
```json
{
  "status": "UPLOADED",
  "file_id": "a1b2c3d4",
  "filename": "document.pdf",
  "size": 2500000,
  "threats": [],
  "scan_status": "SAFE",
  "message": "✅ File uploaded & encrypted (AES-256-GCM). Scan: SAFE"
}
```

**Response (Blocked File):**
```json
{
  "status": "BLOCKED",
  "file_id": "e5f6g7h8",
  "filename": "malware.exe",
  "size": 50000,
  "threats": ["Executable/malicious file extension '.exe'"],
  "message": "⛔ File upload BLOCKED by firewall - Ransomware detected"
}
```

---

## ✨ Next Steps

1. **Start the application:**
   ```bash
   .\start.ps1
   ```

2. **Open dashboard:**
   - Navigate to http://localhost:3000

3. **Test uploads:**
   - See "File Upload Guide" section above for test cases

4. **Monitor audit logs:**
   - Go to "Analytics" tab → "Audit Logs"
   - Search for "FILE_UPLOADED" or "FILE_BLOCKED"

5. **View firewall stats:**
   - Widget shows real-time SAFE/BLOCKED counts

---

## 🛡️ Security Features Summary

✅ **Multi-layer detection:**
- Extension filtering
- Filename pattern matching
- Entropy analysis
- File size validation

✅ **Enterprise encryption:**
- AES-256-GCM authenticated encryption
- Random 256-bit keys
- Cryptographic integrity verification

✅ **Audit compliance:**
- Complete tamper-evident logging
- Timestamp all operations
- Track upload source & destination

✅ **User experience:**
- Real-time scanning feedback
- Clear success/blocked messages
- Intuitive 3-line dashboard widget

---

## 📚 File Types Deep Dive

### Documents (.pptx, .xlsx, .docx, .pdf)
- Office Open XML format
- Scanned for embedded malware patterns
- File extension verification
- Entropy analysis for compression detection

### Archives (.zip, .7z, .tar, .gz)
- Container formats
- Checked for bomb/zip-slip attacks via size validation
- Entropy acceptable (compression expected)
- Filename patterns checked recursively

### Media (.mp4, .mp3, .jpg, .png)
- Binary formats
- Entropy analysis (compression expected)
- File header validation
- Safe for storage/playback

### Code (.py, .js, .sql)
- Text-based scripts
- Scanned for malicious patterns
- No execution capability on server
- Logged for audit trail

### Archives (.zip, .7z)
- **Allowed** because we validate entire contents
- Blocked if filename contains ransomware patterns
- Entropy detection flags suspicious compression
- All files inside are subject to same scanning rules

---

Last Updated: September 3, 2026
Version: 2.1 - Full File Type Support
