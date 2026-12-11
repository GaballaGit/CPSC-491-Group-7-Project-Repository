"""Authentication transport and memory-only session state (no credential logging)."""
from __future__ import annotations

import json
import os
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

DEFAULT_BACKEND_URL = "http://127.0.0.1:5001"


class AuthError(Exception):
    """A safe, user-facing message, never a raw server response."""


class _NoRedirect(HTTPRedirectHandler):
    # Never forward credentials to a redirected endpoint.
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class AuthService:
    def __init__(self, base_url=None, transport=None):
        self.base_url = (base_url or os.environ.get(
            "AIIDS_BACKEND_URL", DEFAULT_BACKEND_URL
        )).rstrip("/")
        self._transport = transport or self._request
        self._token = None
        self.username = None
        self.offline = False

    @property
    def has_access(self):
        return self.offline or (self._token is not None and self.username is not None)

    def _request(self, method, path, data=None, token=None):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = Request(
            self.base_url + path,
            data=json.dumps(data).encode() if data is not None else None,
            headers=headers, method=method,
        )
        try:
            with build_opener(_NoRedirect()).open(request, timeout=5) as response:
                return response.status, json.load(response)
        except HTTPError as error:
            status = error.code
            error.close()
            return status, {}

    @staticmethod
    def _check(status):
        if status == 401:
            raise AuthError("Invalid username or password, or session expired. Please sign in again.")
        if status == 423:
            raise AuthError("This account is locked. Contact an administrator.")
        if status != 200:
            raise AuthError("The backend could not complete sign in. Please try again.")

    def login(self, username, password):
        self.logout()
        try:
            status, data = self._transport(
                "POST", "/api/auth/login", {"username": username.strip(), "password": password}
            )
            self._check(status)
            token = data.get("access_token")
            if not isinstance(token, str) or not token:
                raise ValueError()
            status, profile = self._transport("GET", "/api/auth/me", token=token)
            self._check(status)
            name = profile.get("username")
            if not isinstance(name, str) or not name:
                raise ValueError()
            self._token = token
            self.username = name
        except AuthError:
            raise
        except (URLError, OSError):
            raise AuthError("Cannot reach the backend. Check that it is running and the address is correct.") from None
        except Exception:
            # Raw exceptions/responses can contain credentials. Never display them.
            raise AuthError("The backend returned an invalid response. Please try again.") from None

    def register(self, username, password):
        """Create an account without establishing an authenticated session."""
        try:
            status, _ = self._transport(
                "POST", "/api/auth/register",
                {"username": username.strip(), "password": password},
            )
            if status == 409:
                raise AuthError("That username is already taken. Choose another username.")
            if status == 400:
                raise AuthError(
                    "Use a username of 1–80 characters and a password with at least "
                    "8 characters, uppercase, lowercase, a number and a special character."
                )
            if status != 201:
                raise AuthError("The backend could not create your account. Please try again.")
        except AuthError:
            raise
        except (URLError, OSError):
            raise AuthError("Cannot reach the backend. Check that it is running and the address is correct.") from None
        except Exception:
            raise AuthError("The backend returned an invalid response. Please try again.") from None

    def enter_offline(self):
        self.logout()
        self.offline = True

    def logout(self):
        self._token = None
        self.username = None
        self.offline = False
