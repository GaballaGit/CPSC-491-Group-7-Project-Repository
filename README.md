# CPSC-491 Group 7 — AI IDS

A Python desktop app (Tkinter) with a local Flask + SQLite backend. Originally
built by Group 7; Group 9 continued it in Sprint 6.

## What works today

| Area | Status |
| --- | --- |
| Login / registration | **Real.** Uses the backend (`/api/auth/register`, `/login`, `/me`). Required to open the dashboard. |
| Capture Analysis | **Real detection** on saved `.pcap`/`.pcapng` files using two signature rules: TCP port 23 (Telnet) and TCP port 21 (FTP). Flagged packets are added to Alerts and the Dashboard for the session. Sample file: `frontend/data/sample_capture.pcap`. |
| Alerts (filter, details, review, export) | Works, but the base alerts are **Mock/Synthetic** and reviews are kept in memory only. |
| Ban List (add / unblock IPv4 and IPv6) | Input validation works; the list is **mock** and in memory. No real firewall rules are created. |
| Dashboard, Log History, Settings | **Mock.** Settings are read-only. |

### Known limitations

- No AI/ML model is included; detection is signature-based only.
- No live packet capture in the app (`capture/packet_capture.py` is a separate
  command-line script and is not connected to the UI).
- No alert, logging or firewall APIs on the backend; only auth and `/health`.
- Mock data, reviews, bans and capture alerts reset when the app restarts.
- After 5 failed logins an account is locked, and there is no unlock feature.

## Quick start

Install [uv](https://docs.astral.sh/uv/getting-started/installation/), then run
these commands from the repository root (macOS or Windows):

```sh
uv sync --locked
```

**1. Start the backend** (terminal 1). It listens on http://127.0.0.1:5001.

```sh
uv run ai-ids-backend
```

**2. Start the desktop app** (terminal 2), then choose **Create account** and
sign in.

```sh
uv run ai-ids
```

If the app says it cannot reach the backend, make sure step 1 is still running.
Port 5001 is used to avoid macOS AirPlay on port 5000. To use another port,
start the backend with `PORT=8000` and the app with
`AIIDS_BACKEND_URL=http://127.0.0.1:8000`.

Set your own `SECRET_KEY` environment variable for the backend; the built-in
default is for local development only. Do not commit secrets or put passwords
in screenshots.

**Offline demo (no backend):** start the app with `AIIDS_ALLOW_OFFLINE_DEMO=1`
and pick **Offline demo** on the login screen. It shows mock data only and is
clearly labelled as not authenticated.

uv installs Python 3.12 and manages the virtual environment automatically. A
desktop session and Tkinter are required for the UI. See
[development setup](docs/development_setup.md) for platform prerequisites and
[frontend/AUTHENTICATION.md](frontend/AUTHENTICATION.md) for login details.

## Commands

```sh
uv run ai-ids-backend            # Backend API at http://127.0.0.1:5001
uv run ai-ids                    # Desktop app
uv run ai-ids --check-demo       # Validate mock data and Tkinter without a window
uv run python -m pytest          # All tests
uv run flake8 backend            # Backend lint
```

The backend creates its SQLite database automatically. Check
http://127.0.0.1:5001/health for a proof-of-life response. These launch
commands are for local development only.

Dependencies are declared in `pyproject.toml` and locked in `uv.lock`, replacing
the former requirements files. Use `uv add` (or `uv add --dev`) to change them
and commit both files. `uv sync --locked` verifies the lockfile is current.

## CI/CD

GitHub Actions runs on pushes and pull requests to `main`. It installs the
locked uv environment, lints the backend, checks the demo entry point, runs
root/frontend and backend tests (with backend coverage), and verifies Flask
application creation.

`VERSION` is the package version source, following `major.sprint.patch`
(e.g. `0.2.0` for Sprint 2). Bump the middle number each sprint and refresh
`uv.lock` with `uv lock`. GitHub Actions also provides a build number per run.

## Resetting the local database

The backend uses `db.create_all()`, which creates missing tables but does not
add columns to existing tables. If model changes cause a "no such column"
error, stop the backend and remove its old SQLite database under
`backend/instance` (or the installed application's instance directory), then
restart. **This deletes local data.** Tests use temporary databases.
