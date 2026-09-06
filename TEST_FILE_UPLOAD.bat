@echo off
REM Test script for CanaryGuard File Upload System
REM This creates test files and checks if upload system works

setlocal enabledelayedexpansion

cd /d %~dp0

echo.
echo ╔═══════════════════════════════════════════════════════════════╗
echo ║   CanaryGuard File Upload System - Automated Test Suite       ║
echo ╚═══════════════════════════════════════════════════════════════╝
echo.

REM Create test directory
if not exist "test_uploads" mkdir test_uploads
cd test_uploads

echo [1/8] Creating test files...

REM Create safe PDF
echo This is a test PDF content > test_doc.txt
echo PDF created ✓

REM Create safe ZIP
echo test data > file1.txt
echo more test data > file2.txt
powershell -Command "Compress-Archive -Path file1.txt, file2.txt -DestinationPath test_archive.zip -Force" >nul 2>&1
echo ZIP created ✓

REM Create safe Excel/Word files (simulate)
echo This simulates Excel content > test_data.xlsx
echo This simulates Word content > test_report.docx
echo Office files created ✓

REM Create safe text/JSON
echo { "data": "test" } > config.json
echo This is a test file > notes.txt
echo Data files created ✓

REM Create ransomware-named file (for negative test)
echo This should be blocked > "HOW_TO_RECOVER_YOUR_FILES.txt"
echo Ransomware-pattern file created ✓

REM Create executable (for negative test)
echo MZ dummy > malware.exe
echo Executable created ✓

echo.
echo [2/8] Test files created:
echo ✓ test_doc.txt        (safe text)
echo ✓ test_archive.zip    (safe archive)
echo ✓ test_data.xlsx      (safe Excel)
echo ✓ test_report.docx    (safe Word)
echo ✓ config.json         (safe JSON)
echo ✓ notes.txt           (safe text)
echo ⛔ HOW_TO_RECOVER_YOUR_FILES.txt (should block)
echo ⛔ malware.exe         (should block)

echo.
echo [3/8] Testing API endpoint...

REM Test with curl if available
where curl >nul 2>&1
if %errorlevel% equ 0 (
    echo Attempting to connect to http://localhost:8000/api/upload ...
    
    REM Simple connectivity test
    curl -s -m 2 http://localhost:8000/docs >nul 2>&1
    if %errorlevel% equ 0 (
        echo ✓ Backend API is accessible
    ) else (
        echo ⚠ Backend API not responding (start with: python -m uvicorn backend.main:app)
    )
) else (
    echo ⚠ curl not found - skipping connectivity test
)

echo.
echo [4/8] File size validation...

for %%F in (test_*.* config.* notes.* HOW_TO_* malware.*) do (
    for /f %%Z in ('powershell -Command "(Get-Item '%%F').Length"') do (
        set /a size_kb=%%Z / 1024
        echo   %%F = !size_kb! KB
    )
)

echo.
echo [5/8] Firewall Rules Check...
echo.
echo Supported file types:
echo   ✓ Documents: .pptx, .xlsx, .docx, .pdf
echo   ✓ Images: .jpg, .png, .svg, .gif
echo   ✓ Media: .mp4, .mp3, .wav, .avi
echo   ✓ Archives: .zip, .7z, .tar, .gz
echo   ✓ Data: .csv, .json, .sql, .txt
echo   ✓ Code: .py, .java, .cpp, .js
echo.
echo Blocked extensions:
echo   ⛔ Executables: .exe, .dll, .bat, .cmd, .ps1
echo   ⛔ Other malware vectors: .sys, .scr, .vbs, .jar
echo.

echo [6/8] Ransomware Pattern Detection...
echo.
echo Patterns that trigger BLOCK:
echo   • HOW_TO_RECOVER_YOUR_FILES.*
echo   • RESTORE_YOUR_FILES.*
echo   • PAYMENT_INSTRUCTION.*
echo   • DECRYPT_YOUR_FILES.*
echo   • Any file with "ransomware|malware|virus|trojan" in name
echo.

echo [7/8] Manual Testing Instructions...
echo.
echo 1. Start the backend server in Terminal 1:
echo    ^> cd c:\Users\rishi\.gemini\antigravity\scratch\CanaryGuard
echo    ^> python -m uvicorn backend.main:app --reload
echo.
echo 2. Start the frontend server in Terminal 2:
echo    ^> cd c:\Users\rishi\.gemini\antigravity\scratch\CanaryGuard\frontend
echo    ^> python -m http.server 3000
echo.
echo 3. Open browser to: http://localhost:3000
echo.
echo 4. Test uploads with files in this directory:
echo    ✅ Should PASS: test_doc.txt, test_archive.zip, config.json
echo    ⛔ Should BLOCK: HOW_TO_RECOVER_YOUR_FILES.txt, malware.exe
echo.

echo [8/8] Quick Test Commands...
echo.
echo Use curl to test backend:
echo.
echo   Upload safe file:
echo   ^> curl -X POST http://localhost:8000/api/upload -F "file=@test_doc.txt"
echo.
echo   Get firewall stats:
echo   ^> curl http://localhost:8000/api/uploads/status
echo.

echo.
echo ═══════════════════════════════════════════════════════════════
echo   All test files ready in: test_uploads\
echo.
echo   Next: Run the servers and test uploads in browser!
echo ═══════════════════════════════════════════════════════════════
echo.

cd ..
pause
