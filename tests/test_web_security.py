import re

from app import app, _login_attempts
from auth import validate_password


def csrf_from_login_page(client):
    response = client.get("/login")
    assert response.status_code == 200
    match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
    assert match
    return match.group(1).decode()


def test_login_form_has_csrf_token_and_post_requires_it():
    app.config["TESTING"] = True
    client = app.test_client()

    response = client.get("/login")
    assert response.status_code == 200
    assert b'name="csrf_token"' in response.data

    rejected = client.post("/login", data={"username": "nobody", "password": "wrong"})
    assert rejected.status_code == 400


def test_analyze_post_requires_csrf_token():
    app.config["TESTING"] = True
    client = app.test_client()
    response = client.post("/analyze", json={"language": "python", "code": "print(1)"})
    assert response.status_code == 400


def test_login_is_rate_limited_after_five_failed_attempts():
    app.config["TESTING"] = True
    client = app.test_client()
    client.environ_base["REMOTE_ADDR"] = "203.0.113.77"
    token = csrf_from_login_page(client)

    for _ in range(5):
        response = client.post(
            "/login",
            data={"csrf_token": token, "username": "unknown-user", "password": "wrong"},
        )
        assert response.status_code == 200

    limited = client.post(
        "/login",
        data={"csrf_token": token, "username": "unknown-user", "password": "wrong"},
    )
    assert limited.status_code == 429
    assert b"Too many login attempts" in limited.data

    _login_attempts.pop("203.0.113.77", None)


def test_password_policy_requires_length_and_character_groups():
    assert validate_password("shortA1!")
    assert validate_password("alllowercase2026!")
    assert validate_password("ALLUPPERCASE2026!")
    assert validate_password("NoNumberPassword!")
    assert validate_password("NoSpecialChar2026")
    assert validate_password("StrongPass2026!") is None
