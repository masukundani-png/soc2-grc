"""Shared fixtures. The environment must be set BEFORE any app module is imported."""
import os
import shutil
import tempfile
from dataclasses import dataclass

_DATA = tempfile.mkdtemp(prefix="grc-test-")
os.environ["GRC_DATA_DIR"] = _DATA
os.environ["GRC_TRANSPORT"] = "tls"        # Secure cookies, as in production
os.environ["GRC_REQUIRE_MFA"] = "1"
for k in [k for k in os.environ if k.startswith("GRC_SMTP") or k in ("GRC_MAIL_FROM", "GRC_BASE_URL")]:
    del os.environ[k]

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import audit, auth, db as dbmod, main, mfa, seed  # noqa: E402

PASSWORD = "correct-horse-battery"


@dataclass
class User:
    id: int
    username: str
    role: str
    secret: str | None


def pytest_sessionfinish(session, exitstatus):
    shutil.rmtree(_DATA, ignore_errors=True)


@pytest.fixture(autouse=True)
def fresh_state():
    """Empty database + seed data for every test; reset in-memory throttles."""
    for name in ("grc.db", "grc.db-wal", "grc.db-shm"):
        (dbmod.DATA / name).unlink(missing_ok=True)
    shutil.rmtree(dbmod.EVIDENCE_DIR, ignore_errors=True)
    dbmod.init().close()
    seed.main()
    auth._FAILS.clear()
    yield


@pytest.fixture
def con():
    c = dbmod.connect()
    yield c
    c.close()


def make_user(username, role="owner", *, mfa_enrolled=True, email=None, created_at="2026-01-01 09:00:00", password=PASSWORD):
    secret = mfa.new_secret() if mfa_enrolled else None
    c = dbmod.connect()
    cur = c.execute(
        "INSERT INTO users(username,password_hash,role,email,created_at,totp_enabled,totp_secret) VALUES (?,?,?,?,?,?,?)",
        (username, auth.hash_password(password), role, email, created_at, 1 if mfa_enrolled else 0,
         mfa.encrypt(secret) if secret else None))
    c.commit(); c.close()
    return User(cur.lastrowid, username, role, secret)


def new_client():
    return TestClient(main.app, base_url="https://testserver", follow_redirects=False)


def login(user: User, password=PASSWORD) -> TestClient:
    """Real login: password step, then a current TOTP code (replay guard reset so tests can log in repeatedly)."""
    c = new_client()
    r = c.post("/login", data={"username": user.username, "password": password})
    assert r.status_code == 303, r.text
    if r.headers["location"] == "/login/mfa":
        k = dbmod.connect(); k.execute("UPDATE users SET totp_last_step=0 WHERE id=?", (user.id,)); k.commit(); k.close()
        r = c.post("/login/mfa", data={"code": mfa.code_at(user.secret)})
        assert r.status_code == 303 and r.headers["location"] == "/", r.text
    return c


def fresh_code(user: User) -> str:
    """A code the server will accept now, even right after a login used this time step."""
    k = dbmod.connect(); k.execute("UPDATE users SET totp_last_step=0 WHERE id=?", (user.id,)); k.commit(); k.close()
    return mfa.code_at(user.secret)


@pytest.fixture
def alice():
    return make_user("alice", "admin", email="alice@example.com")


@pytest.fixture
def bob():
    return make_user("bob", "owner", email="bob@example.com")


@pytest.fixture
def carol():
    return make_user("carol", "auditor")


@pytest.fixture
def admin(alice):
    return login(alice)


@pytest.fixture
def owner(bob):
    return login(bob)


@pytest.fixture
def auditor(carol):
    return login(carol)


def rows(sql, *args):
    c = dbmod.connect()
    try:
        return c.execute(sql, args).fetchall()
    finally:
        c.close()


def audit_actions():
    return [r["action"] for r in rows("SELECT action FROM audit_log ORDER BY id")]
