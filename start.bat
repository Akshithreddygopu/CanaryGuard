@echo off
setlocal
cd /d "%~dp0"

echo.
echo ========================================
echo   CanaryGuard 2.0
echo   Ransomware deception and recovery demo
echo ========================================
echo.

python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python was not found on PATH.
    echo Install Python 3.10 or newer from https://www.python.org/
    pause
    exit /b 1
)

python -c "import fastapi, uvicorn, watchdog, psutil, cryptography, multipart" >nul 2>&1
if errorlevel 1 (
    echo Installing dependencies...
    python -m pip install -r requirements.txt
    if errorlevel 1 (
        echo Dependency installation failed.
        pause
        exit /b 1
    )
)

echo.
echo Starting CanaryGuard on http://127.0.0.1:8000
echo Press Ctrl+C to stop.
echo.
python run_demo.py

echo.
echo CanaryGuard stopped.
pause
