# AI-IDS development setup

## Prerequisites

- Git and [uv](https://docs.astral.sh/uv/getting-started/installation/).
- A desktop session for the Tkinter UI.
- Python 3.12 (uv downloads it automatically if needed).

Install uv on macOS with Homebrew:

```sh
brew install uv
```

On Windows, in PowerShell:

```powershell
winget install --id astral-sh.uv -e
```

Restart the terminal if uv is not yet on PATH.

## Set up and launch

From the cloned repository root, on either platform:

```sh
uv sync --locked
uv run ai-ids --check-demo
uv run ai-ids
```

No manual virtual environment activation or pip installation is needed.
The preflight checks bundled demo data and Tkinter imports, not whether a
window can actually open. The UI shows synthetic alerts and does not require
the backend. It does not capture traffic or change firewall rules.

Optional local environment configuration: copy `.env.example` to `.env`
(`cp .env.example .env` on macOS or `Copy-Item .env.example .env` in PowerShell).
The default demo and API need no environment overrides.

## Tkinter troubleshooting

Tkinter is a Python/system component, not a pip dependency. Recent uv-managed
Python builds include Tcl/Tk. Check your interpreter with:

```sh
uv run python -m tkinter
```

If Tkinter is unavailable:

- **macOS:** install `python@3.12` and `python-tk@3.12` with Homebrew. Recreate
  the environment using `uv venv --python "$(brew --prefix python@3.12)/bin/python3.12" --clear`,
  then run `uv sync --locked`.
- **Windows:** install Python 3.12 from python.org with the **Tcl/Tk and IDLE**
  option enabled. Recreate the environment with
  `uv venv --python "C:\path\to\Python312\python.exe" --clear`, then run
  `uv sync --locked`.
- **Linux:** use a desktop session and a Python build with Tk support. For a
  system Python, install the matching distribution Tk package and explicitly
  select that interpreter when creating the uv environment.

Recreating `.venv` replaces only the local development environment, not source
files. A remote/headless terminal cannot display the UI without a display server.

## Backend (required for desktop login)

In another terminal at the repository root:

```sh
uv run ai-ids-backend
```

Visit http://127.0.0.1:5001/health. Set `PORT` to use another port (and point
the desktop app at it with `AIIDS_BACKEND_URL`). SQLite tables are created
automatically. Debug mode is off by default; enable it only for local development with the
`FLASK_DEBUG=1` environment variable. The server is not for production use.

## Tests and lint

```sh
uv run python -m pytest
uv run python -m pytest backend/tests/ --cov=app --cov-report=term-missing
uv run flake8 backend
uv run python scripts/verify_environment.py
```

The default sync includes development/test dependencies. CI uses
`uv sync --locked` and `uv run --locked` to prevent dependency drift.

## Updating dependencies

Use `uv add <package>` for runtime dependencies or `uv add --dev <package>`
for development tools. Commit `pyproject.toml` and `uv.lock` together.
Use `uv lock --upgrade` only when intentionally upgrading locked versions.
The old requirements files are replaced by this workflow.

## Optional packet capture prerequisites

These are **not required for the mock desktop demo**. Windows live packet
capture with Scapy needs [Npcap](https://npcap.com/). macOS/Linux capture may
require additional OS permissions. Capture only on networks you are authorized
to monitor. No privileged capture is needed to run the tests above.
