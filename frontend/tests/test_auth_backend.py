"""Exercise the real auth routes through Flask's test client only."""
import pytest

from backend.app import create_app
from backend.app.extensions import db
from frontend.services.auth_service import AuthError, AuthService


def test_real_routes_login_lockout_and_memory_only_logout():
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-only-key",
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
    })
    client = app.test_client()

    def transport(method, path, data=None, token=None):
        response = client.open(
            path, method=method, json=data,
            headers={"Authorization": f"Bearer {token}"} if token else {},
        )
        return response.status_code, response.get_json()

    try:
        auth = AuthService(transport=transport)
        with pytest.raises(AuthError, match="at least 8 characters"):
            auth.register("demo", "weak")
        auth.register("demo", "DemoPassword123!")
        assert not auth.has_access
        with pytest.raises(AuthError, match="already taken"):
            auth.register("demo", "DemoPassword123!")
        auth.login("demo", "DemoPassword123!")
        assert auth.username == "demo" and auth.has_access
        auth.logout()
        assert not auth.has_access
        for _ in range(5):
            with pytest.raises(AuthError, match="Invalid username or password"):
                auth.login("demo", "wrong")
        with pytest.raises(AuthError, match="locked"):
            auth.login("demo", "DemoPassword123!")
        assert not auth.has_access
    finally:
        with app.app_context():
            db.session.remove()
            db.engine.dispose()
