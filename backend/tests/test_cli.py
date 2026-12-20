from unittest.mock import Mock

from app import cli


def test_backend_entry_point_defaults_to_debug_off(monkeypatch):
    application = Mock()
    monkeypatch.setattr(cli, "create_app", lambda: application)
    monkeypatch.delenv("FLASK_DEBUG", raising=False)
    monkeypatch.delenv("PORT", raising=False)

    cli.main()

    application.run.assert_called_once_with(port=5001, debug=False)


def test_backend_entry_point_supports_explicit_debug(monkeypatch):
    application = Mock()
    monkeypatch.setattr(cli, "create_app", lambda: application)
    monkeypatch.setenv("FLASK_DEBUG", "1")
    monkeypatch.delenv("PORT", raising=False)

    cli.main()

    application.run.assert_called_once_with(port=5001, debug=True)


def test_backend_entry_point_uses_port_env_var(monkeypatch):
    application = Mock()
    monkeypatch.setattr(cli, "create_app", lambda: application)
    monkeypatch.delenv("FLASK_DEBUG", raising=False)
    monkeypatch.setenv("PORT", "8000")

    cli.main()

    application.run.assert_called_once_with(port=8000, debug=False)
