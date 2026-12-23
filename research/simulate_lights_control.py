#!/usr/bin/env python3
"""Simulate the automation-takeover link of the kill chain.

STATUS: SIMULATED (mock only). This has never run against a real Philips Hue
bridge. The author has no Hue hardware and did not run this against anyone
else's. It demonstrates the documented Hue local-control API *shape* against an
in-process mock, to show the point at which the "lights off" step stops being
theory and becomes a concrete request. It is NOT evidence of real-device
control.

Chain context
-------------
Once the router or the scanner host is compromised, the presence-scanner's own
Hue application key (``HUE_USERNAME``) is recoverable from its config. The Hue
local API then allows group control with that key. Being on the LAN is
necessary but not sufficient: the key is the gate. Minting a fresh key requires
physically pressing the link button on the bridge, which a remote attacker
cannot do - so the link only closes because a key was already stored and got
recovered.

This script makes that explicit by trying the control request twice: once with
no valid key (rejected, the normal case for a stranger on the LAN) and once
with the recovered key (accepted).

Run:
    uv run research/simulate_lights_control.py
    HUE_USERNAME=<recovered-key> uv run research/simulate_lights_control.py
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# The key the mock bridge trusts. In the chain this is the SAME key the scanner
# stored and the attacker recovered; here it defaults to a mock value and can be
# overridden with HUE_USERNAME to show the "recovered key" supplied by the
# attacker.
RECOVERED_KEY = os.environ.get("HUE_USERNAME") or "mock-recovered-hue-key-0000"
GROUP_ID = "1"


class _MockHueBridge(BaseHTTPRequestHandler):
    """Minimal stand-in for a Hue bridge local API. Not a real bridge."""

    state: dict[str, dict] = {GROUP_ID: {"name": "Living room", "on": True}}

    def log_message(self, *_args: object) -> None:  # silence default logging
        return

    def _send(self, code: int, body: object) -> None:
        payload = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _key_ok(self, parts: list[str]) -> bool:
        # path: /api/<key>/groups/<id>[/action]
        return len(parts) >= 2 and parts[0] == "api" and parts[1] == RECOVERED_KEY

    def do_GET(self) -> None:  # noqa: N802
        parts = self.path.strip("/").split("/")
        if not self._key_ok(parts):
            self._send(403, [{"error": {"type": 1, "description": "unauthorized user"}}])
            return
        self._send(200, type(self).state.get(GROUP_ID, {}))

    def do_PUT(self) -> None:  # noqa: N802
        parts = self.path.strip("/").split("/")
        if not self._key_ok(parts):
            self._send(403, [{"error": {"type": 1, "description": "unauthorized user"}}])
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        if "on" in body:
            type(self).state[GROUP_ID]["on"] = bool(body["on"])
        self._send(200, [{"success": {f"/groups/{GROUP_ID}/action/on": body.get("on")}}])


def _free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _put_action(base: str, key: str, on: bool) -> tuple[int, object]:
    url = f"{base}/api/{key}/groups/{GROUP_ID}/action"
    req = urllib.request.Request(  # noqa: S310  (loopback mock only)
        url,
        data=json.dumps({"on": on}).encode(),
        method="PUT",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:  # noqa: S310
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def main() -> None:
    port = _free_port()
    server = ThreadingHTTPServer(("127.0.0.1", port), _MockHueBridge)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"
    time.sleep(0.2)

    print("=" * 68)
    print("SIMULATED automation-takeover link - mock Hue bridge, no real device")
    print("=" * 68)

    log: list[dict] = []

    # 1) Stranger on the LAN, no valid key: the control attempt is refused.
    code, body = _put_action(base, "no-key-just-lan-access", on=False)
    refused = code == 403
    print(f"\n[1] LAN access, no recovered key -> HTTP {code} ({'refused' if refused else 'UNEXPECTED'})")
    log.append({"step": "no_key", "http": code, "refused": refused})

    # 2) Attacker supplies the recovered key: lights off.
    before = _MockHueBridge.state[GROUP_ID]["on"]
    code, body = _put_action(base, RECOVERED_KEY, on=False)
    after = _MockHueBridge.state[GROUP_ID]["on"]
    flipped = before is True and after is False and code == 200
    print(f"[2] recovered key supplied   -> HTTP {code}, group on: {before} -> {after}")
    print(f"\nRESULT: {'lights turned off in the mock' if flipped else 'simulation did not flip state'}")
    print("REMINDER: SIMULATED against a mock. Never run against a real Hue bridge.")
    log.append({"step": "recovered_key", "http": code, "on_before": before, "on_after": after, "flipped": flipped})

    evidence_dir = os.path.join(os.path.dirname(__file__), "evidence")
    os.makedirs(evidence_dir, exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    path = os.path.join(evidence_dir, f"sim_automation_takeover_{stamp}.public.jsonl")
    with open(path, "w", encoding="utf-8") as fh:
        for row in [{"simulated": True, "note": "mock Hue bridge; no real device"}, *log]:
            fh.write(json.dumps(row) + "\n")
    print(f"evidence (simulated): {os.path.relpath(path)}")

    server.shutdown()


if __name__ == "__main__":
    main()
