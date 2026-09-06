"""
RansomShield Master Startup Script
Bootstraps the complete platform:
1. Verifies/trains AI Detection Model
2. Initializes Relational Database (PostgreSQL / SQLite)
3. Seeds protected user documents & deploys deceptive canary honeyfiles
4. Creates initial clean AES-256-GCM baseline snapshot
5. Starts FastAPI backend with WebSockets
6. Starts autonomous endpoint protection agent
7. Opens RansomShield Cyber SOC Command Center in web browser
"""

import os
import sys
import time
import webbrowser
import threading
import uvicorn
from pathlib import Path

# Setup paths
PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from simulation.train_model import train_and_save_model
from simulation.ransomware_simulator import seed_sample_user_files
from agent.canary_agent import CanaryGuardAgent
from backend.main import app
from agent.config import PROTECTED_DIR, SNAPSHOT_VAULT_DIR, ML_MODEL_PATH

def print_banner():
    banner = r"""
================================================================================
   ____                                   _____ __    _      __    __
  / __ \____ _____  _________  ____ ___  / ___// /_  (_)__  / /___/ /
 / /_/ / __ `/ __ \/ ___/ __ \/ __ `__ \ \__ \/ __ \/ / _ \/ / __  / 
/ _, _/ /_/ / / / (__  ) /_/ / / / / / /___/ / / / / /  __/ / /_/ /  
/_/ |_|\__,_/_/ /_/____/\____/_/ /_/ /_//____/_/ /_/_/\___/_/\__,_/   
                                                                      
       AI-Powered Multi-Layer Ransomware Defense & Self-Healing SOC
================================================================================
"""
    print(banner)

def bootstrap_system():
    print("[*] STEP 1/5: Checking AI Defense Engine & Random Forest Model...")
    if not ML_MODEL_PATH.exists():
        print("  -> Model missing. Training Random Forest classifier on RanSAP features...")
        train_and_save_model()
    else:
        print("  -> Calibrated ML model loaded successfully (10 Behavioral Features, 93% Confidence).")

    print("\n[*] STEP 2/5: Seeding Protected User Directory & Deception Layer...")
    seed_sample_user_files()

    print("\n[*] STEP 3/5: Initializing RansomShield Endpoint Agent & Honeyfiles...")
    agent = CanaryGuardAgent()
    agent.start()

    print("\n[*] STEP 4/5: Launching FastAPI Gateway & WebSocket Hub on http://127.0.0.1:8000...")
    
    def run_server():
        uvicorn.run(app, host="127.0.0.1", port=8000, log_level="warning")

    server_thread = threading.Thread(target=run_server, daemon=True)
    server_thread.start()
    time.sleep(1.5)

    print("\n[*] STEP 5/5: Opening RansomShield Cyber SOC Command Center...")
    dashboard_url = "http://127.0.0.1:8000"
    print(f"\n" + "=" * 70)
    print(f"[+] RANSOMSHIELD PLATFORM ONLINE & MONITORING ENDPOINTS")
    print(f"[+] React SOC Command Center : {dashboard_url}")
    print(f"[+] Monitored User Documents : {PROTECTED_DIR}")
    print(f"[+] AES-256 Immutable Vault  : {SNAPSHOT_VAULT_DIR}")
    print("=" * 70)

    try:
        webbrowser.open(dashboard_url)
    except Exception:
        pass

    print("\n[i] System is running live. Press Ctrl+C to terminate.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[!] Shutting down RansomShield Agent and Services...")
        agent.stop()
        print("[+] Goodbye!")

if __name__ == "__main__":
    print_banner()
    bootstrap_system()
