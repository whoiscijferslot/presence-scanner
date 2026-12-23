"""End-to-end tests for the presence-scanner dashboard and API.

Run against a live app booted with mock backends (see conftest). No router,
no Hue bridge, no outbound network.
"""

from __future__ import annotations

import json
import urllib.request

from playwright.sync_api import Page, expect


def _get_json(url: str) -> object:
    with urllib.request.urlopen(url, timeout=5) as resp:  # noqa: S310
        assert resp.status == 200
        return json.loads(resp.read())


def test_health_ok(live_server: str) -> None:
    body = _get_json(live_server + "/api/health")
    assert isinstance(body, dict)


def test_status_endpoint_returns_json(live_server: str) -> None:
    # With ZYXEL_ENABLED=false there is no live presence data, but the endpoint
    # must still return a well-formed response rather than error.
    body = _get_json(live_server + "/api/status")
    assert body is not None


def test_dashboard_loads(live_server: str, page: Page) -> None:
    page.goto(live_server + "/")
    expect(page).to_have_title("Presence Scanner")
    expect(page.locator("#content")).to_be_visible()


def test_scan_button_present(live_server: str, page: Page) -> None:
    page.goto(live_server + "/")
    expect(page.locator("#scan-btn")).to_be_visible()


def test_trigger_scan_endpoint(live_server: str, page: Page) -> None:
    page.goto(live_server + "/")
    response = page.request.post(live_server + "/api/scan")
    assert response.status in (200, 202, 429)  # ok / accepted / debounced
