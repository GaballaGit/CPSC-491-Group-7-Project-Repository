# CPSC-491 Group 7 — AI IDS

A Python desktop demo (Tkinter) and a separate local Flask API. The desktop
currently uses **mock/synthetic data**; it does not connect to the backend or
perform live detection or firewall blocking.

## Quick start

Install [uv](https://docs.astral.sh/uv/getting-started/installation/), then run
these commands from the repository root (macOS or Windows):

```sh
uv sync --locked
uv run ai-ids
```

uv installs Python 3.12 and manages the virtual environment automatically. No
manual environment activation is needed. A desktop session and Tkinter are
required for the UI. See [development setup](docs/development_setup.md) for
platform prerequisites and troubleshooting.

## Commands

```sh
uv run ai-ids --check-demo       # Validate mock data and Tkinter without a window
uv run ai-ids-backend            # Separate API at http://127.0.0.1:5000
uv run python -m pytest          # All tests
uv run flake8 backend           # Backend lint
```

The backend creates its SQLite database automatically. Check
http://127.0.0.1:5000/health for a proof-of-life response. It is not required
for the desktop demo. These launch commands are for local development only.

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
