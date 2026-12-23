# presence-scanner

A home-presence monitoring service, reconstructed and documented as a case study in how cheaply a household can be surveilled from a single borrowed credential - and in how one foothold chains into disproportionate reach.

The origin matters: this is a sanitized reconstruction of a surveillance tool that was built to watch a specific person. It is published to make that capability legible and defensible, not to make it easy. All identifiers are mock values, and the research was carried out with consent on hardware the author controls.

<img width="1020" height="796" alt="POC" src="https://github.com/user-attachments/assets/ff7baa00-7be7-4837-a446-8fd7164fcc4b" />

## Overview

The repository has two halves that explain each other.

The **scanner** (`presence_scanner/`) infers who is home from the router's ARP table, and optionally derives a sleep/wake estimate from smart-light state. It is a working FastAPI service with a dashboard; it needs no packet capture and no malware, only access to a router admin panel the operator already has.

The **research** (`research/`) documents CVE-2026-6952, a post-authentication command-injection in the Zyxel EX5601-T1, and traces why router compromise is the move that matters here: the router is the single source of truth the scanner trusts, so owning it means owning the signal, not just the appliance. The full technical write-up, step-by-step chain, and an explicit statement of what was and was not validated live in [`research/REPORT.md`](research/REPORT.md).

## The chain

Each link is tagged by how far it was actually taken. `[REPRODUCED]` means run by the author against a faithful mock of the device, through the real client code path. `[REASONED]` means it follows from the prior link but was not independently executed. `[HYPOTHESIZED]` means design-level, with no configured target. `[PUBLIC]` means a vulnerability disclosed by other researchers and cited here, not re-run.

```
router admin credential (precondition)
  -> CVE-2026-6952 command injection, Zyxel LogServer path     [REPRODUCED] [PUBLIC CVE]
  -> root on the EX5601-T1                                     [REPRODUCED]
  -> poison the ARP / LAN table the scanner trusts            [REASONED]
  -> presence signal reads "nobody home"                      [REASONED]
  -> with the recovered Hue key, cut the lights / automation    [SIMULATED - mock bridge]
  -> lateral pivot to the DJ-booth network                    [HYPOTHESIZED]
  -> rekordbox / Pioneer PRO DJ Link drive exposure           [PUBLIC - DEF CON disclosure]
  -> reachable NFS export on the booth gear                   [HYPOTHESIZED - no target]
  -> mount the export -> filesystem access                    [HYPOTHESIZED - chain endpoint]
```

The author's primary evidence was lost in a full disk wipe, and the project was rebuilt from memory. What survives and is re-runnable is the mock harness in `research/` and the sanitized logs in `research/evidence/`. The reproduced links therefore rest on author attestation plus a re-runnable mock, not on device-confirmed proof. Evidence conventions are defined in [`docs/EVIDENCE.md`](docs/EVIDENCE.md).


The automation-takeover link (cutting the lights once the Hue key is recovered) is demonstrated as a SIMULATION against a mock bridge in `research/simulate_lights_control.py`. It was never run against a real Hue bridge; the author has no Hue hardware. The simulation also shows the gate: a stranger on the LAN with no recovered key is refused, which is why this link rides on key recovery, not LAN access.

### The rekordbox endpoint

The chain's far end builds on a public disclosure, not on the author's own work. At DEF CON, researchers showed that networked Pioneer CDJs running the rekordbox / PRO DJ Link ecosystem mishandle connected USB media in a way that exposes drive contents across the booth network. Coverage and discussion:

- CDM - "There's a major security hole in CDJs/rekordbox": https://cdm.link/theres-a-major-security-hole-in-cdjs-rekordbox-heres-whats-affected/
- Hacker News discussion: https://news.ycombinator.com/item?id=49247461
- r/PioneerDJ - "DEFCON/rekordbox hands your drive to the dance": https://www.reddit.com/r/PioneerDJ/comments/1yk19ez/defconrekordbox_hands_your_drive_to_the_dance/

This repository treats that disclosure as a given starting point for the booth half of the chain and does not reproduce its operational detail. Everything past the LAN pivot is design-level and clearly tagged as such.

## The scanner

A FastAPI service (uvicorn, `127.0.0.1:5031`) with a background scan loop and a static dashboard. On each interval it reads the router's live IPv4 ARP table over the admin API, matches tracked MAC addresses against the configured device list, debounces appear/disappear transitions, and persists them to SQLite. When a Hue bridge is configured, per-room light state refines a device's status into a coarse routine estimate; with no bridge, a deterministic mock backend stands in.

| Module | Responsibility |
|---|---|
| `app.py` | FastAPI app, background scan loop, routes, dashboard |
| `scanner.py` | Presence detection via the router API |
| `zyxel_client.py`, `zyxel_session.py` | Router API client; RSA+AES login, cached session |
| `hue.py` | Light-based status (live or mock backend) |
| `new_device_monitor.py` | Detection of previously-unseen MACs |
| `database.py`, `models.py` | SQLite persistence and typed models |
| `config.py` | Configuration, read entirely from the environment at startup |

HTTP surface: `GET /` (dashboard), `GET /api/health`, `GET /api/status`, `POST /api/scan`, `GET /api/new-devices`.

### Configuration and running

Configuration is environment-driven; no secret has a default in source. Copy [`.env.example`](.env.example) to `.env` and supply mock values - `ZYXEL_URL/USER/PASS` for the router API, the `HUE_*` variables for light state (an unset `HUE_USERNAME` selects the mock backend), and `DEVICES` as JSON for the MACs to track. Only track devices you are authorized to monitor.

```
uv run python -m presence_scanner.app
```

Serves the dashboard and API on `127.0.0.1:5031`. Requires Python 3.12+. Deployment files - a hardened systemd unit and an nginx location - are in [`deploy/`](deploy/).

## Testing

End-to-end tests for the dashboard use Playwright (`pytest-playwright`), driven against the app booted with the mock backends and a seeded database, so they need no router, no bridge, and no network. See [`tests/README.md`](tests/README.md).

```
uv sync --group dev
uv run playwright install chromium
uv run pytest tests/
```

## Defense

The scanner is also a defender's checklist. Treat the router admin credential as an access-control boundary: rotate it, keep administration off the WAN, and patch CVE-2026-6952 (firmware `5.70(ACDZ.6.1)C0` or later). Do not let presence state drive anything safety-critical such as locks or alarms, because it is falsifiable upstream at the router. Segment IoT and performance gear onto their own network and disable NFS and `rpcbind` where they are not needed.

## Scope and consent

The work was carried out with consent, on hardware and networks the author owns or was authorized to test. No third-party or production system was accessed. Monitoring another person's presence or behaviour without their knowledge and consent can be unlawful. This repository exists for awareness and defense; it is not a how-to, and the operational depth stops where validation stopped. Scope and disclosure posture: [`docs/DISCLOSURE.md`](docs/DISCLOSURE.md).

## Layout

```
presence_scanner/   the scanner service (FastAPI)
static/             dashboard assets
tests/              Playwright end-to-end tests
research/           CVE-2026-6952: REPORT.md, mock, PoC, sanitized evidence
deploy/             systemd unit and nginx config
docs/               evidence conventions and disclosure scope
```
