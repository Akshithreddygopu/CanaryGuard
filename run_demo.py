"""CanaryGuard one-command launcher."""

from __future__ import annotations

import sys
import threading
import webbrowser
from pathlib import Path

import uvicorn

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from agent.config import (  # noqa: E402
    ADMIN_TOKEN,
    HOST,
    MODEL_PATH,
    NVIDIA_API_KEY,
    NVIDIA_MODEL,
    PORT,
    PROTECTED_DIR,
    SNAPSHOT_VAULT_DIR,
    ensure_directories,
)
from simulation.train_model import train_and_save_model  # noqa: E402

BANNER = r"""
  ____                              _____                     _
 / ___|__ _ _ __   __ _ _ __ _   _ / ___|_   _  __ _ _ __ __| |
| |   / _` | '_ \ / _` | '__| | | | |  _| | | |/ _` | '__/ _` |
| |__| (_| | | | | (_| | |  | |_| | |_| | |_| | (_| | | | (_| |
 \____\__,_|_| |_|\__,_|_|   \__, |\____|\__,_|\__,_|_|  \__,_|
                             |___/
      Deception-driven ransomware detection and recovery demo
"""


def main() -> None:
    ensure_directories()
    if not MODEL_PATH.exists():
        print("[*] Training the local risk model...")
        train_and_save_model()
        print(f"[+] Model saved to {MODEL_PATH}")

    print(BANNER)
    print(f"[+] Dashboard       : http://{HOST}:{PORT}")
    print(f"[+] API reference   : http://{HOST}:{PORT}/docs")
    print(f"[+] Protected folder: {PROTECTED_DIR}")
    print(f"[+] Snapshot vault  : {SNAPSHOT_VAULT_DIR}")
    print(
        "[+] Operator login  : enabled (token in .env)"
        if ADMIN_TOKEN
        else "[!] Operator login  : DISABLED — local demo only"
    )
    print(
        f"[+] AI advisor      : {NVIDIA_MODEL}"
        if NVIDIA_API_KEY
        else "[i] AI advisor      : offline (set NVIDIA_API_KEY in .env)"
    )
    print("[i] Process termination is simulated unless ALLOW_PROCESS_TERMINATION=true.")
    print("[i] Press Ctrl+C to stop.\n")

    threading.Timer(1.5, lambda: webbrowser.open(f"http://{HOST}:{PORT}")).start()
    uvicorn.run(
        "backend.main:app",
        host=HOST,
        port=PORT,
        log_level="warning",
        reload=False,
    )


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] CanaryGuard stopped.")
