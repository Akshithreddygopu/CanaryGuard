"""Shared pytest setup.

Point every writable directory at a throwaway home so tests never touch the
developer's sandbox or repository data. Authentication and the optional cloud
advisor are disabled by default so the suite is deterministic and offline.
"""

from __future__ import annotations

import os
import tempfile

TEST_HOME = tempfile.mkdtemp(prefix="canaryguard-tests-")
os.environ["CANARYGUARD_HOME"] = TEST_HOME
os.environ["ALLOW_PROCESS_TERMINATION"] = "false"
os.environ["CANARYGUARD_ADMIN_TOKEN"] = ""
os.environ["CANARYGUARD_SESSION_SECRET"] = "test-session-secret"
os.environ["VAULT_MASTER_KEY"] = "test-vault-master-key"
os.environ["NVIDIA_API_KEY"] = ""
