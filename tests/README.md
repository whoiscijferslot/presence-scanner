# Tests

End-to-end tests for the dashboard and API, using [Playwright](https://playwright.dev/python/) via `pytest-playwright`.

The suite boots the real FastAPI app on a local port with mock backends and a throwaway database (see `conftest.py`): `ZYXEL_ENABLED=false` so the scan loop never reaches for a router, `HUE_BACKEND=mock` for deterministic light status, and a temp `DATA_DIR`. No router, no Hue bridge, and no outbound network are required.

## Running

```
uv sync --group dev
uv run playwright install chromium
uv run pytest tests/
```

## Coverage

- `GET /api/health` returns a well-formed response.
- `GET /api/status` returns valid JSON even with presence polling disabled.
- `GET /` serves the dashboard (title and main content render).
- The scan control is present and `POST /api/scan` responds.

These are smoke-level guarantees that the service starts, serves, and answers - the baseline a reviewer or CI run should be able to trust before anything else is believed about the project.
