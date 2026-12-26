"""Vercel serverless entrypoint for CanaryGuard.

Redirects runtime writable paths to /tmp so FastAPI startup succeeds on
Vercel's read-only deployment filesystem.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Ensure all writable dirs (SQLite DB, honeyfiles, snapshots, uploads, model)
# use Vercel's writable /tmp directory before agent.config initializes.
os.environ.setdefault("CANARYGUARD_HOME", "/tmp/canaryguard")

from backend.main import app  # noqa: E402, F401
