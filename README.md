# Northstar

**A zero-secret personal agent for Fly.io Sprites that turns messy notes into approved GitHub issues without ever holding a provider token.**

Built for **Fly.io Hack-mas 2026** (eligible for Grand Prize, Second Place, and the Ugliest Sweater Award via the optional **Cozy Knit Mode** toggle).

![Northstar Inbox and Prioritization](assets/01_inbox_desktop.png)

## Why Northstar fits Fly.io Sprites

Northstar is built around the exact security guarantee Sprites Connectors provide: credentials stay off the Sprite, and outbound API access goes exclusively through the Sprites gateway.

| Design pillar | How Northstar implements it |
| --- | --- |
| **Zero secrets inside the Sprite** | Never sends `Authorization`, `x-github-token`, or `x-api-key`. Includes a key-name-only environment self-audit that flags accidental token variables without ever reading or printing their values. |
| **Official gateway contract** | Supports both Sprites 2 (`http://sprite.internal/v1/gateway/<provider>/<connection_id>/<path>`) and Sprites 1 (`https://api.sprites.dev/v1/gateway/<provider>/<connection_id>/<path>`), plus `GET /v1/gateway/list` connector discovery. |
| **Block-wins policy guard** | Mirrors Sprites Connector deny-by-default rules: blocks `DELETE`/`TRACE`/`CONNECT`, rejects path traversal (`..`), enforces explicit block rules before allow rules, and blocks accidental auth headers before any request leaves the process. |
| **Prompt-injection flagging** | Treats pasted notes strictly as untrusted data. Flags instruction overrides, secret probes, and sensitive admin paths in English and Chinese before items enter your queue. |
| **Human approval gate** | Prepares the exact JSON payload and gateway URL for inspection. Nothing is dispatched until you explicitly approve (`confirmed: true`). |
| **Survives Sprite sleep/wake** | Zero-dependency Python 3.12 stdlib HTTP backend backed by SQLite (`notes`, `actions`, `audit_log`). No external database or package install required. |

## Screenshots

| Red-Team Injection Flagging | Interactive Policy Guard Probe |
| --- | --- |
| ![Red-Team Injection Flagged](assets/02_injection_flagged.png) | ![Security Policy Probe](assets/04_security_probe.png) |

| Audit Log | Cozy Knit Mode (Ugliest Sweater Award) |
| --- | --- |
| ![Audit Log](assets/05_audit_log.png) | ![Cozy Knit Mode](assets/06_cozy_knit_mode.png) |

A social-ready H.264 demo walkthrough is included at [`assets/northstar-demo.mp4`](assets/northstar-demo.mp4) (1280×800, ~1.4 MB, smooth crossfades across all tabs).

## Quick start (local)

Requires only Python 3.10+ (zero third-party pip dependencies):

```bash
python3 app.py
# Open http://127.0.0.1:8080
```

Three operating modes controlled by `NORTHSTAR_CONNECTOR_MODE`:

1. `fixture` (default): Fully offline deterministic planner and simulated GitHub connector.
2. `mock_gateway`: Real HTTP calls against `northstar/mock_gateway.py`, asserting zero `Authorization` headers on every request.
3. `live`: Real calls through a Fly.io Sprite's Sprites Connector gateway (requires your own Fly.io account, Sprite, and configured GitHub connection ID).

The public demo also includes an explicitly separate **Fly Machines read-only check**. Configure the non-secret connector identifier and organization slug to enable it:

```bash
export NORTHSTAR_FLY_CONNECTOR_ID="your-custom-api-connector-id"
export NORTHSTAR_FLY_ORG="your-org-slug"
```

The check always uses `GET http://sprite.internal/v1/gateway/custom_api/<id>/v1/apps?org_slug=<org>`, sends no Authorization header or API key, reports only a status and numeric app count, and caches results for 60 seconds. GitHub actions remain in fixture mode by default and are simulated locally. Notes entered into a public demo are shared publicly; do not enter private information or secrets.

## Deploy on a Fly.io Sprite

Configure a GitHub connector in the Sprites Connectors dashboard using the least-privilege policy template in [`deploy/policy-example.json`](deploy/policy-example.json) (deny-by-default; allow only `/repos/<owner>/<repo>/issues*`; block `/admin*`, `/orgs/*/settings*`, `/user/keys*`, `/repos/*/*/collaborators*`, `/repos/*/*/hooks*`, `/repos/*/*/actions/secrets*`).

Then launch inside the Sprite with [`deploy/sprite_setup.sh`](deploy/sprite_setup.sh) (no tokens in env):

```bash
export SPRITES_GITHUB_CONNECTION_ID="your-github-connection-id"
export NORTHSTAR_DEFAULT_REPO="your-owner/your-repo"
# Optional, non-secret settings for the separate read-only Fly Machines check:
export NORTHSTAR_FLY_CONNECTOR_ID="your-custom-api-connector-id"
export NORTHSTAR_FLY_ORG="your-org-slug"
bash deploy/sprite_setup.sh
```

A minimal container definition is also provided at [`deploy/Dockerfile`](deploy/Dockerfile).

## Optional OpenRouter connector

If you connect OpenRouter as a managed or BYOK Sprites Connector, set `SPRITES_OPENROUTER_CONNECTION_ID` (non-secret identifier only). Northstar stays fully functional offline using its bilingual EN/ZH deterministic planner when OpenRouter is not configured.

## Verification

Run the automated test suite (16 tests covering configuration, key-name-only env audit, policy precedence, traversal/header guards, bilingual note planning, prompt-injection flagging, SQLite restart persistence, the mocked read-only Fly Machines check, and end-to-end HTTP flows against `MockSpritesGateway`):

```bash
python3 -m unittest discover -s tests -v
```

Run the Playwright headless Chromium UI verification and regenerate screenshots + demo video:

```bash
python3 scripts/capture_demo.py
```

Verified on 2026-12-28:

- `python3 -m unittest discover -s tests -v`: **16/16 OK**
- Playwright Chromium interactive test: **0 console errors, 0 page errors, 2 mock gateway requests with 0 Authorization headers, 1 mock GitHub issue created**

## Repository layout

```text
app.py                     Zero-dependency ThreadingHTTPServer backend & REST API
northstar/
  config.py                Settings, validation & key-name-only secret env audit
  policy.py                Block-wins, deny-by-default & zero-secret header guard
  planner.py               Bilingual EN/ZH deterministic planner & injection detector
  store.py                 SQLite persistence (notes, actions, audit_log)
  connector.py             Sprites 1/2 gateway client (GitHub + optional OpenRouter)
  mock_gateway.py          Local mock Sprites gateway for reproducible E2E tests
static/                    Responsive UI with optional Cozy Knit Mode toggle
deploy/                    policy-example.json, sprite_setup.sh, Dockerfile
scripts/capture_demo.py    Playwright UI check, screenshot capture & MP4 builder
tests/test_northstar.py    Unit & end-to-end unittest suite
assets/                    Verified screenshots and northstar-demo.mp4
```

## AI-assistance disclosure & current status

All source files, tests, UI, documentation, and demo assets in this repository were generated with AI assistance in accordance with the Fly.io Hack-mas 2026 rules ("Use any AI tools you like to help you build.").

Before submitting to Fly.io Hack-mas 2026, make sure a live Fly.io Sprite deployment and connector are tested, the repository and demo URL are publicly accessible, a short demo post tagging `@flydotio` is published, and the Hack-mas submission form is completed before **2027-01-02 15:59 CST (Jan 1, 2027 23:59 PST)**.

## License

MIT — see [`LICENSE`](LICENSE).
