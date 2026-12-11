"""Registration tests without windows or network connections."""
from queue import Queue
from unittest.mock import Mock, patch
from urllib.error import URLError

import pytest

from frontend.login import LoginFrame
from frontend.services.auth_service import AuthError, AuthService


def test_registration_posts_credentials_without_signing_in(capsys, caplog):
    transport = Mock(return_value=(201, {}))
    auth = AuthService(transport=transport)
    auth.register(" alice ", "PrivatePassword1!")
    transport.assert_called_once_with(
        "POST", "/api/auth/register",
        {"username": "alice", "password": "PrivatePassword1!"},
    )
    assert not auth.has_access and auth._token is None
    output = capsys.readouterr()
    assert not output.out and not output.err and not caplog.text


@pytest.mark.parametrize("status,message", [
    (400, "at least 8 characters"), (409, "already taken"),
    (500, "could not create"), (200, "could not create"),
])
def test_registration_errors_are_safe(status, message):
    auth = AuthService(transport=Mock(return_value=(status, {"error": "secret-password"})))
    with pytest.raises(AuthError, match=message) as error:
        auth.register("alice", "secret-password")
    assert "secret-password" not in str(error.value)
    assert not auth.has_access


def test_registration_offline():
    auth = AuthService(transport=Mock(side_effect=URLError("private details")))
    with pytest.raises(AuthError, match="Cannot reach the backend"):
        auth.register("alice", "password")


def test_mismatched_passwords_clear_fields_without_request():
    view = Mock(pending=False, registering=True)
    view.username.get.return_value = "alice"
    view.password.get.return_value = "Password1!"
    view.confirm_password.get.return_value = "different"
    with patch("frontend.login.Thread") as thread:
        LoginFrame.sign_in(view)
        thread.assert_not_called()
    view.password.delete.assert_called_once()
    view.confirm_password.delete.assert_called_once()
    assert "do not match" in view.message.configure.call_args.kwargs["text"]


def test_registration_worker_does_not_login():
    view = Mock(registering=True, results=Queue())
    LoginFrame._login(view, "alice", "Password1!")
    view.auth.register.assert_called_once_with("alice", "Password1!")
    view.auth.login.assert_not_called()
    assert view.results.get_nowait() is None


def test_registration_success_returns_to_login_not_dashboard():
    view = Mock(registering=True, results=Queue(), offline_button=None)
    view.results.put(None)
    LoginFrame._poll(view)
    view.on_success.assert_not_called()
    view.toggle_mode.assert_called_once()
    assert "Account created" in view.message.configure.call_args.kwargs["text"]


def test_cannot_switch_mode_during_request():
    view = Mock(pending=True)
    LoginFrame.toggle_mode(view)
    view.password.delete.assert_not_called()
