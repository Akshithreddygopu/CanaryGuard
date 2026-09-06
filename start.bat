@echo off
REM CanaryGuard Quick Start - Windows Batch
REM Simple double-click startup for Windows users

echo.
echo ========================================
echo   CanaryGuard v2.1
echo   File Upload & Firewall Protection
echo ========================================
echo.

REM Get project root
for %%i in ("%~dp0.") do set "PROJECT_ROOT=%%~fi"
cd /d "%PROJECT_ROOT%"

echo Creating directories...
if not exist "data\uploads" mkdir "data\uploads"
if not exist "sandbox\immutable_snapshots" mkdir "sandbox\immutable_snapshots"
echo OK

echo.
echo Checking Python...
python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python not found!
    echo Please install Python 3.7+ from https://www.python.org/
    pause
    exit /b 1
)
python --version

echo.
echo ========================================
echo Starting CanaryGuard Servers
echo ========================================
echo.

echo Starting Backend Server (Port 8000)...
start "CanaryGuard Backend" cmd /k "cd "%PROJECT_ROOT%" && python -m uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload"

timeout /t 2 /nobreak

echo Starting Frontend Server (Port 3000)...
start "CanaryGuard Frontend" cmd /k "cd "%PROJECT_ROOT%\frontend" && python -m http.server 3000"

echo.
echo ========================================
echo [SUCCESS] CanaryGuard is Running!
echo ========================================
echo.
echo Dashboard: http://localhost:3000
echo API Docs:  http://localhost:8000/docs
echo.
echo Close the started windows or press Ctrl+C to stop
echo.
pause
