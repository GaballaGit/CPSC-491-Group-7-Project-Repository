"""Headless auth tests: fake transport and widget doubles, no sockets or windows."""
import io
import json
from queue import Queue
from unittest.mock import Mock, patch
from urllib.error import URLError

import pytest

from frontend.app import AIIDSApp
from frontend.login import LoginFrame
from frontend.services.auth_service import AuthError, AuthService, DEFAULT_BACKEND_URL


@pytest.fixture
def transport():
    return Mock(side_effect=[
        (200, {"access_token": "secret-token"}),
        (200, {"username": "alice"}),
    ])


def test_login_verifies_identity_and_logout_clears_session(transport, capsys, caplog):
    auth = AuthService(transport=transport)
    assert not auth.has_access
    auth.login(" alice ", "secret-password")
    assert auth.has_access and auth.username == "alice"
    assert transport.call_args_list[0].args == (
        "POST", "/api/auth/login", {"username": "alice", "password": "secret-password"}
    )
    assert transport.call_args_list[1].kwargs == {"token": "secret-token"}
    assert transport.call_args_list[1].args == ("GET", "/api/auth/me")
    assert "secret-token" not in repr(auth)
    auth.logout()
    assert not auth.has_access and auth.username is None and auth._token is None
    output = capsys.readouterr()
    assert not output.out and not output.err and not caplog.text


@pytest.mark.parametrize("status,message", [(401, "Invalid username or password"), (423, "locked"), (500, "could not complete")])
def test_status_messages(status, message):
    auth = AuthService(transport=Mock(return_value=(status, {"error": "secret-token"})))
    with pytest.raises(AuthError, match=message) as error:
        auth.login("alice", "secret-password")
    assert "secret" not in str(error.value)
    assert not auth.has_access


def test_offline_backend():
    auth = AuthService(transport=Mock(side_effect=URLError("secret-password")))
    with pytest.raises(AuthError, match="Cannot reach the backend"):
        auth.login("alice", "secret-password")
    assert not auth.has_access and not auth.offline


@pytest.mark.parametrize("response", [(401, {}), (423, {}), (200, {}), (200, {"username": None})])
def test_me_failure_does_not_save_token(response):
    auth = AuthService(transport=Mock(side_effect=[(200, {"access_token": "secret"}), response]))
    with pytest.raises(AuthError):
        auth.login("alice", "password")
    assert auth._token is None and not auth.has_access


@pytest.mark.parametrize("payload", [{}, {"access_token": None}, [], "secret-password"])
def test_malformed_login_is_safe(payload):
    auth = AuthService(transport=Mock(return_value=(200, payload)))
    with pytest.raises(AuthError, match="invalid response"):
        auth.login("alice", "password")
    assert not auth.has_access


def test_http_transport_sends_json_and_bearer_header():
    auth = AuthService()
    with patch("frontend.services.auth_service.build_opener") as opener:
        response = opener.return_value.open.return_value.__enter__.return_value
        response.status = 200
        response.read.return_value = b'{"username": "alice"}'
        assert auth._request("POST", "/api/auth/login", {"password": "secret"}) == (200, {"username": "alice"})
        request = opener.return_value.open.call_args.args[0]
        assert request.full_url == DEFAULT_BACKEND_URL + "/api/auth/login"
        assert json.loads(request.data) == {"password": "secret"}
        assert opener.return_value.open.call_args.kwargs["timeout"] == 5
        auth._request("GET", "/api/auth/me", token="secret-token")
        request = opener.return_value.open.call_args.args[0]
        assert request.get_header("Authorization") == "Bearer secret-token"
        assert request.data is None


def test_http_error_body_is_not_exposed():
    from urllib.error import HTTPError
    from frontend.services.auth_service import _NoRedirect

    body = io.BytesIO(b'secret-password secret-token')
    with patch("frontend.services.auth_service.build_opener") as opener:
        opener.return_value.open.side_effect = HTTPError("http://localhost", 401, "error", {}, body)
        assert AuthService()._request("GET", "/api/auth/me") == (401, {})
        assert body.closed
    assert _NoRedirect().redirect_request(None, None, 302, "", {}, "https://other") is None


def test_config_and_explicit_offline(monkeypatch):
    monkeypatch.delenv("AIIDS_BACKEND_URL", raising=False)
    assert AuthService().base_url == DEFAULT_BACKEND_URL
    monkeypatch.setenv("AIIDS_BACKEND_URL", "http://localhost:9000/")
    auth = AuthService()
    assert auth.base_url == "http://localhost:9000"
    auth.enter_offline()
    assert auth.has_access and auth.offline and auth.username is None
    auth.logout()
    assert not auth.has_access


def test_protected_views_are_not_constructed_without_session():
    app = Mock(auth=AuthService())
    AIIDSApp.show_dashboard(app)
    AIIDSApp.show_frame(app, "Dashboard")
    app._clear_view.assert_not_called()


def test_login_masks_password_and_offline_is_opt_in():
    with patch("frontend.login.ttk.Frame.__init__", return_value=None), \
         patch("frontend.login.ttk.Label"), \
         patch("frontend.login.ttk.Entry") as entry, \
         patch("frontend.login.ttk.Button") as button:
        LoginFrame(None, AuthService(), Mock())
        assert entry.call_args_list[1].kwargs["show"] == "*"
        assert entry.call_args_list[2].kwargs["show"] == "*"
        assert button.call_count == 2


def test_submit_clears_password_and_uses_worker():
    view = Mock(pending=False, registering=False)
    view.username.get.return_value = "alice"
    view.password.get.return_value = "secret-password"
    with patch("frontend.login.Thread") as worker:
        LoginFrame.sign_in(view)
        view.password.delete.assert_called_once()
        worker.return_value.start.assert_called_once()
        assert view.pending


def test_success_opens_dashboard_and_failure_does_not():
    view = Mock(results=Queue(), offline_button=None, registering=False)
    view.results.put("Invalid username or password.")
    LoginFrame._poll(view)
    view.on_success.assert_not_called()
    view.message.configure.assert_called_once_with(text="Invalid username or password.")
    view.results.put(None)
    LoginFrame._poll(view)
    view.on_success.assert_called_once()
