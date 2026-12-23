"""Test fixtures: boot the app with mock backends and no external dependencies.

The app is started on a real port (Playwright needs a live HTTP server, not a
TestClient). Environment is set before importing the app so ``config.py`` reads
the test values at import time:

- ``ZYXEL_ENABLED=false``  -> the background scan loop never polls a router
- ``HUE_BACKEND=mock``     -> deterministic light status, no bridge
- ``DATA_DIR`` -> a throwaway temp dir for the SQLite database
"""

from __future__ import annotations

import json
import os
import socket
import tempfile
import threading
import time
import urllib.request

import pytest


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


@pytest.fixture(scope="session")
def live_server() -> str:
    tmp = tempfile.mkdtemp(prefix="presence-scanner-test-")
    os.environ.update(
        {
            "DATA_DIR": tmp,
            "ZYXEL_ENABLED": "false",
            "ZYXEL_URL": "http://127.0.0.1:1",
            "ZYXEL_USER": "admin",
            "ZYXEL_PASS": "mock-password",
            "HUE_BACKEND": "mock",
            "HUE_MOCK_FORCE_HOUR": "14",
            "SCAN_INTERVAL": "3600",
            "DEVICES": json.dumps(
                {"example": {"name": "Example Device", "ip": "10.0.0.2", "mac": "aa:bb:cc:dd:ee:ff"}},
            ),
        },
    )

    # Import only after the environment is in place.
    import uvicorn

    from presence_scanner.app import app

    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            urllib.request.urlopen(base + "/api/health", timeout=0.5)  # noqa: S310
            break
        except OSError:
            time.sleep(0.2)
    else:
        server.should_exit = True
        pytest.fail("app did not start within 10s")

    yield base

    server.should_exit = True
    thread.join(timeout=5)
