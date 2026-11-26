"""
pytest conftest — sets ALL env vars BEFORE any module is imported.

Python executes module-level code at import time. server/auth.py loads
_API_KEYS from ZORYNEX_API_KEYS when first imported. If the env var is not
set before the import, you get the default "dev-key:admin" only — and every
test that uses "audit-key" or "sys-key" gets 401.

This conftest is the ONLY correct place to set env vars for tests.
Never set os.environ inside the test file after imports.
"""
import os
import socket
from urllib.parse import urlparse

import pytest

# Must be first — before any server.* import happens
os.environ["ZORYNEX_API_KEYS"]       = "admin-key:admin,audit-key:auditor,sys-key:system"
os.environ["ZORYNEX_WEBHOOK_SECRET"] = "test-secret-zorynex-session2"
os.environ["ZORYNEX_DATABASE_URL"]   = "postgresql+asyncpg://zorynex:zorynex@localhost:5432/zorynex_test"
os.environ["ZORYNEX_REQUIRE_TENANT"] = "true"


# ── PostgreSQL-dependent tests ────────────────────────────────────────────────
# tests/test_phase2.py is the only module that talks to a real server. Without
# one the suite used to end in 9 connection errors, which reads as a broken
# project rather than a missing prerequisite. Check the socket only: if a
# server is listening but rejects the credentials or lacks the schema, the
# tests still fail loudly, which is the behaviour we want.

def _postgres_endpoint() -> tuple[str, int]:
    url = os.environ["ZORYNEX_DATABASE_URL"]
    parsed = urlparse(url.replace("+asyncpg", "", 1))
    return parsed.hostname or "localhost", parsed.port or 5432


def _postgres_reachable() -> bool:
    host, port = _postgres_endpoint()
    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except OSError:
        return False


def pytest_collection_modifyitems(config, items):
    if _postgres_reachable():
        return
    host, port = _postgres_endpoint()
    skip = pytest.mark.skip(
        reason=(
            f"PostgreSQL not reachable at {host}:{port} — these integration tests "
            f"need a live server matching ZORYNEX_DATABASE_URL (role, password and "
            f"database included). Everything else in the suite runs without one."
        )
    )
    for item in items:
        if item.path.name == "test_phase2.py":
            item.add_marker(skip)
