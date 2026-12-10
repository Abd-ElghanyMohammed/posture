"""Accounts, sessions and the isolation between them.

These are the paths a security review cares about most: who can create an
account, how a password is stored, what happens to a session, and whether one
account can ever read another account's report.
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.models.report import Category, Finding, Report, Severity, Target
from app.services import passwords

GOOD = {"email": "sam@example.com", "name": "Sam Carter", "phone": "+201060133529", "password": "correct-horse-9"}


@pytest.fixture()
def app(tmp_path):
    settings = Settings(database_path=tmp_path / "posture.db")
    return create_app(settings)


@pytest.fixture()
def client(app):
    with TestClient(app) as test_client:
        yield test_client


def signup(client, **overrides):
    body = dict(GOOD)
    body.update(overrides)
    return client.post("/api/auth/signup", json=body)


# -- passwords ---------------------------------------------------------
def test_passwords_are_scrypt_with_a_unique_salt():
    first = passwords.hash_password("correct-horse-9")
    second = passwords.hash_password("correct-horse-9")
    assert first.startswith("scrypt$")
    assert first != second, "two hashes of the same password must differ (unique salt)"
    assert passwords.verify_password("correct-horse-9", first)
    assert not passwords.verify_password("correct-horse-8", first)


def test_a_short_password_is_refused():
    assert passwords.password_problems("short")


# -- signup ------------------------------------------------------------
def test_signup_creates_an_account_and_a_session(client):
    response = signup(client)
    assert response.status_code == 200
    assert response.json()["user"]["email"] == "sam@example.com"
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=lax" in cookie
    assert client.get("/api/auth/me").json()["user"]["email"] == "sam@example.com"


def test_the_same_email_cannot_sign_up_twice(client):
    assert signup(client).status_code == 200
    second = signup(client, password="another-long-one-3")
    assert second.status_code == 400
    assert "already has an account" in second.json()["error"].lower()


def test_a_weak_password_is_refused_with_a_reason(client):
    response = signup(client, password="short")
    assert response.status_code == 400
    assert "10 characters" in response.json()["error"]


def test_a_bad_phone_number_is_refused(client):
    assert signup(client, phone="12").status_code == 400


# -- sign in -----------------------------------------------------------
def test_signin_works_and_rotates_the_session_token(client):
    signup(client)
    before = client.cookies.get("posture_session")
    client.post("/api/auth/signout", headers={"x-csrf-token": client.cookies.get("posture_csrf")})
    response = client.post("/api/auth/signin", json={"email": GOOD["email"], "password": GOOD["password"]})
    assert response.status_code == 200
    after = response.cookies.get("posture_session")
    assert after and after != before, "a new token must be minted on sign-in (session fixation)"


def test_a_wrong_password_and_an_unknown_email_look_the_same(client):
    signup(client)
    wrong = client.post("/api/auth/signin", json={"email": GOOD["email"], "password": "wrong-password-1"})
    unknown = client.post("/api/auth/signin", json={"email": "nobody@example.com", "password": "wrong-password-1"})
    assert wrong.status_code == unknown.status_code == 400
    assert wrong.json()["error"] == unknown.json()["error"]


def test_repeated_failures_are_rate_limited(client):
    signup(client)
    for _ in range(8):
        client.post("/api/auth/signin", json={"email": GOOD["email"], "password": "wrong-password-1"})
    blocked = client.post("/api/auth/signin", json={"email": GOOD["email"], "password": GOOD["password"]})
    assert blocked.status_code == 400
    assert "too many attempts" in blocked.json()["error"].lower()


# -- sign out ----------------------------------------------------------
def test_signout_needs_the_csrf_token(client):
    signup(client)
    missing = client.post("/api/auth/signout")
    assert missing.status_code == 400
    assert "security token" in missing.json()["error"].lower()
    ok = client.post("/api/auth/signout", headers={"x-csrf-token": client.cookies.get("posture_csrf")})
    assert ok.status_code == 200
    assert client.get("/api/auth/me").json()["user"] is None


# -- isolation ---------------------------------------------------------
def _save_report(app, owner_id: str, host: str) -> Report:
    report = Report(
        target=Target.parse(f"https://{host}/"),
        findings=[Finding("HDR-010", "CSP missing", Severity.HIGH, Category.HEADERS, "s", "i", "e", "r")],
        owner_id=owner_id,
    )
    app.state.services.reports.save(report)
    return report


def test_one_account_cannot_see_another_accounts_reports(app):
    with TestClient(app) as sam:
        signup(sam)
        sam_id = sam.get("/api/auth/me").json()["user"]["id"]
    with TestClient(app) as other:
        signup(other, email="other@example.com")
        other_id = other.get("/api/auth/me").json()["user"]["id"]

    sam_report = _save_report(app, sam_id, "sam.example.com")
    _save_report(app, other_id, "other.example.com")

    sam_list = sam.get("/api/reports").json()["reports"]
    other_list = other.get("/api/reports").json()["reports"]
    assert [r["host"] for r in sam_list] == ["sam.example.com"]
    assert [r["host"] for r in other_list] == ["other.example.com"]
    assert sam_report.id not in [r["report_id"] for r in other_list]


def test_an_anonymous_visitor_gets_no_report_list(app):
    with TestClient(app) as anonymous:
        assert anonymous.get("/api/reports").status_code == 404


def test_a_report_id_from_another_account_is_not_readable(app):
    with TestClient(app) as sam:
        signup(sam)
        sam_id = sam.get("/api/auth/me").json()["user"]["id"]
    report = _save_report(app, sam_id, "sam.example.com")

    with TestClient(app) as other:
        signup(other, email="other@example.com")
        other_id = other.get("/api/auth/me").json()["user"]["id"]
        assert app.state.services.reports.owned_by(report.id, other_id) is None
        assert app.state.services.reports.owned_by(report.id, sam_id) is not None
