# CanaryGuard launcher for Windows PowerShell.
# Run: .\start.ps1

$ErrorActionPreference = "Stop"
# Keep native command exit codes explicit; do not let PowerShell turn a
# non-zero exit into a terminating error before we can inspect $LASTEXITCODE.
$PSNativeCommandUseErrorActionPreference = $false
$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $projectRoot

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  CanaryGuard 2.0" -ForegroundColor Cyan
Write-Host "  Ransomware deception and recovery demo" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    Write-Host "Python was not found on PATH. Install Python 3.10+ first." -ForegroundColor Red
    exit 1
}

python -c "import fastapi, uvicorn, watchdog, psutil, cryptography, multipart" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Installing dependencies..." -ForegroundColor Yellow
    python -m pip install -r requirements.txt
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Dependency installation failed." -ForegroundColor Red
        exit 1
    }
}

Write-Host "Starting CanaryGuard on http://127.0.0.1:8000" -ForegroundColor Green
Write-Host "Press Ctrl+C to stop." -ForegroundColor Gray
Write-Host ""
python run_demo.py
