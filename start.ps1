# CanaryGuard Quick Start - Windows PowerShell
# Run this script to start both backend and frontend servers

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  CanaryGuard v2.1" -ForegroundColor Cyan
Write-Host "  File Upload & Firewall Protection" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $projectRoot

Write-Host "Project Root: $projectRoot" -ForegroundColor Green
Write-Host ""

Write-Host "Creating directories..." -ForegroundColor Yellow
New-Item -ItemType Directory -Path "data/uploads" -ErrorAction SilentlyContinue | Out-Null
New-Item -ItemType Directory -Path "sandbox/immutable_snapshots" -ErrorAction SilentlyContinue | Out-Null
Write-Host "Directories ready" -ForegroundColor Green

Write-Host ""
Write-Host "Checking Python installation..." -ForegroundColor Yellow
try {
    $pythonVersion = python --version 2>&1
    Write-Host "Python: $pythonVersion" -ForegroundColor Green
}
catch {
    Write-Host "Python not found. Please install Python 3.9+ and try again." -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "Checking packages..." -ForegroundColor Yellow
$packages = @("fastapi", "uvicorn", "sqlalchemy", "pydantic", "python-multipart", "watchdog", "psutil", "cryptography")
foreach ($package in $packages) {
    $importName = if ($package -eq "python-multipart") { "multipart" } else { $package }
    try {
        python -c "import $importName" 2>$null | Out-Null
        Write-Host "OK $package" -ForegroundColor Green
    }
    catch {
        Write-Host "Installing $package..." -ForegroundColor Yellow
        pip install $package | Out-Null
    }
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Starting CanaryGuard Servers" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

$backendCommand = "cd `"$projectRoot`"; Write-Host 'Backend server starting on http://localhost:8001'; python -m uvicorn backend.main:app --host 127.0.0.1 --port 8001 --reload"
Write-Host "Starting backend on port 8001..." -ForegroundColor Cyan
Start-Process powershell.exe -ArgumentList @('-NoExit', '-Command', $backendCommand)

Start-Sleep -Seconds 2

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "CanaryGuard is running!" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Dashboard: http://localhost:8001" -ForegroundColor Yellow
Write-Host "API Docs:  http://localhost:8001/docs" -ForegroundColor Yellow
Write-Host ""
Write-Host "Press Enter to close this message window. The servers will continue running." -ForegroundColor Gray
Read-Host | Out-Null
