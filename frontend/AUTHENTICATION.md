# SCRUM-99: authentication and protected desktop access

## Run

Install the root and backend requirements in your virtual environment. Start the
backend in one terminal and the frontend in another, from the repository root:

```sh
python backend/run.py
```

```sh
python -m frontend
```

Both now default to `http://127.0.0.1:5001`, avoiding macOS AirPlay on port 5000.
For another port, start the backend with `PORT=8000 python backend/run.py` and the
frontend with `AIIDS_BACKEND_URL=http://127.0.0.1:8000 python -m frontend`.
If using Flask's CLI instead, explicitly pass `--port 5001`.
Variables must be exported/passed in the shell; `.env` is not loaded automatically.
Use HTTPS if connecting to a non-local backend.

On the login screen, select **Create account**, enter a username and password,
then confirm the password and submit. Passwords need at least 8 characters with
uppercase, lowercase, a number and a special character. Both password fields
are masked and cleared on submission. After success, sign in with your new
account. Duplicate usernames and invalid account details show safe messages.
Registration uses the existing `POST /api/auth/register` endpoint; it does not
automatically sign you in or change backend authentication rules. Account
unlocking is still out of scope. Do not put credentials into shell commands or
debug logs.

## Behavior and boundaries

- Startup shows only the login screen. Password entry is masked and cleared on
  submission. A worker performs the requests with a five-second timeout per request
  so the Tk event loop remains responsive.
- `POST /api/auth/login` must succeed, then `GET /api/auth/me` must validate the
  returned bearer token before any dashboard/navigation is constructed. The
  displayed username comes from `/me`.
- 401 displays an invalid-credentials/session message; 423 displays an account
  locked message; connection failures explain that the backend cannot be reached.
  Other failures show generic safe messages, never raw server bodies/exceptions.
- The token exists only in memory. No credentials are written to settings, files,
  terminal output or logs. HTTP redirects are refused so credentials cannot be
  forwarded to a different endpoint.
- Log out clears the in-memory session and destroys all dashboard views, returning
  to login. It does not revoke the backend's stateless token; existing backend
  expiry/auth rules are unchanged. Closing the process discards the session.
- **IDS dashboard data is still Mock/Synthetic**, including for authenticated users.
  This change connects authentication only, not alert/monitoring/firewall APIs.

## Offline-demo decision

The app opens to login even without a backend, but dashboard access normally
requires authentication. Teammates may explicitly enable a mock-only demo:

```sh
AIIDS_ALLOW_OFFLINE_DEMO=1 python -m frontend
```

Select **Offline demo (mock data, no authentication)** on the login screen.
The dashboard prominently shows **OFFLINE DEMO / Not authenticated**, as well as
its mock-data label. No backend request or token is involved. This is never an
automatic fallback for wrong passwords, locked accounts or network failures, and
must not be connected to protected backend operations. Log out exits demo mode.

## Automated checks (no windows or real network)

```sh
python -m pytest tests/ frontend/tests/
(cd backend && python -m pytest tests/ --cov=app --cov-report=term-missing)
python -m flake8 backend
```

Frontend tests use fake transports/widget doubles and Flask's in-memory test
client. Coverage includes login followed by identity verification, failed `/me`,
401, 423, offline backend, malformed responses, logout, masked/cleared password,
worker dispatch, protected-view gating and explicit offline mode. Registration
tests cover creation, duplicate usernames, weak passwords, confirmation mismatch,
backend failures and returning to login without granting dashboard access. The existing
CI workflow already runs these tests.

## Manual dry-run / screenshot checklist

Use a disposable demo account; do not expose actual passwords, tokens, or terminal
request bodies in screenshots. Screenshots must be captured from the real app,
not generated mockups.

1. Launch normally: capture **login screen** with empty password field.
2. Submit one incorrect password: capture **failed login** with the 401 message
   and empty password field. Avoid repeated attempts on a teammate's account.
3. Sign in correctly: capture **signed in**, showing the verified username and
   Mock/Synthetic data label.
4. Log out: verify navigation is removed and login is shown again.
   Select **Create account** and test mismatched passwords, a weak password,
   successful creation, and a duplicate username. Verify success returns to
   sign-in without opening the dashboard.
5. Stop the backend, submit login: verify the backend-unreachable message.
6. With a disposable locked account: verify the locked-account message.
7. Opt into offline demo: verify its explicit label and logout behavior.

Screenshots, hosted CI results, teammate review and merging the PR into the fork's
`main` remain manual delivery steps; local tests do not establish those outcomes.
