import pytest

from app import auth, main
from conftest import PASSWORD, User, audit_actions, login, make_user, new_client, rows

READ_PAGES = ["/", "/requirements", "/controls", "/controls/1", "/risks", "/policies", "/policies/1", "/export.csv", "/account"]


# ---------- unauthenticated ----------

@pytest.mark.parametrize("path", READ_PAGES + ["/users", "/audit", "/reminders", "/evidence/1/download"])
def test_anonymous_is_redirected_to_login(path):
    r = new_client().get(path)
    assert r.status_code == 303 and r.headers["location"] == "/login"


@pytest.mark.parametrize("path", ["/controls", "/risks", "/policies", "/users", "/requirements/1/scope", "/reminders/send"])
def test_anonymous_cannot_post(path):
    assert new_client().post(path, data={}).status_code == 303


def test_login_page_explains_empty_install():
    assert "No users exist yet" in new_client().get("/login").text


# ---------- role matrix ----------

ADMIN_ONLY_POSTS = [
    ("/controls", {"code": "Z-1", "title": "t"}),
    ("/requirements/1/scope", {}),
    ("/risks/1/status", {"status": "closed"}),
    ("/policies", {"title": "p"}),
    ("/users", {"username": "zed", "role": "owner", "password": "x" * 14}),
    ("/users/1/email", {"email": "a@example.com"}),
    ("/reminders/send", {"confirm": "1"}),
]


@pytest.mark.parametrize("path,data", ADMIN_ONLY_POSTS)
def test_non_admins_cannot_write(path, data, owner, auditor):
    assert owner.post(path, data=data).status_code == 403
    assert auditor.post(path, data=data).status_code == 403


@pytest.mark.parametrize("path", ["/users", "/reminders"])
def test_admin_pages_forbidden_to_others(path, owner, auditor):
    assert owner.get(path).status_code == 403 and auditor.get(path).status_code == 403


def test_audit_log_visible_to_admin_and_auditor_not_owner(admin, owner, auditor):
    assert admin.get("/audit").status_code == 200
    assert auditor.get("/audit").status_code == 200
    assert owner.get("/audit").status_code == 403
    assert owner.get("/audit.csv").status_code == 403


@pytest.mark.parametrize("path", READ_PAGES)
def test_every_role_can_read_core_pages(path, admin, owner, auditor):
    for c in (admin, owner, auditor):
        assert c.get(path).status_code == 200


def test_write_controls_hidden_from_read_only_roles(admin, auditor):
    assert "Add control" in admin.get("/controls").text
    assert "Add control" not in auditor.get("/controls").text


# ---------- sessions & cookies ----------

def test_session_cookie_is_hardened(alice):
    r = new_client().post("/login", data={"username": "alice", "password": PASSWORD})
    sc = r.headers["set-cookie"].lower()
    assert sc.startswith("__host-grc_session=")
    assert "httponly" in sc and "secure" in sc and "samesite=strict" in sc and "path=/" in sc and "domain" not in sc


def test_security_headers_present():
    h = new_client().get("/login").headers
    assert h["x-frame-options"] == "DENY"
    assert h["x-content-type-options"] == "nosniff"
    assert h["strict-transport-security"].startswith("max-age=")
    assert "frame-ancestors 'none'" in h["content-security-policy"]
    assert h["cache-control"] == "no-store"


def test_api_docs_are_not_exposed():
    c = new_client()
    assert all(c.get(p).status_code == 404 for p in ("/docs", "/redoc", "/openapi.json"))


def test_password_change_signs_out_other_sessions(alice):
    a, b = login(alice), login(alice)
    r = a.post("/account/password", data={"current": PASSWORD, "new": "a-brand-new-passphrase", "confirm": "a-brand-new-passphrase"})
    assert r.status_code == 200 and "Password changed" in r.text
    assert a.get("/").status_code == 200          # the session that changed it stays valid
    assert b.get("/").status_code == 303          # others are gone


def test_password_change_validates(alice):
    a = login(alice)
    assert "wrong" in a.post("/account/password", data={"current": "nope", "new": "x" * 14, "confirm": "x" * 14}).text
    assert "differ" in a.post("/account/password", data={"current": PASSWORD, "new": "x" * 14, "confirm": "y" * 14}).text
    assert "at least 12" in a.post("/account/password", data={"current": PASSWORD, "new": "short", "confirm": "short"}).text


def test_deactivated_user_loses_access_immediately(admin, bob):
    victim = login(bob)
    assert victim.get("/").status_code == 200
    assert admin.post(f"/users/{bob.id}", data={"role": "owner"}).status_code == 303   # no 'active' field = deactivate
    assert victim.get("/").status_code == 303
    assert new_client().post("/login", data={"username": "bob", "password": PASSWORD}).status_code == 200  # login refused


def test_role_change_takes_effect_on_next_request(admin, bob):
    c = login(bob)
    assert c.get("/users").status_code == 403
    admin.post(f"/users/{bob.id}", data={"role": "admin", "active": "1"})
    assert c.get("/users").status_code == 200


def test_last_admin_cannot_be_demoted_or_deactivated(admin, alice):
    r = admin.post(f"/users/{alice.id}", data={"role": "auditor", "active": "1"})
    assert "last+active+admin" in r.headers["location"]
    r = admin.post(f"/users/{alice.id}", data={"role": "admin"})
    assert "last+active+admin" in r.headers["location"]
    assert rows("SELECT role, active FROM users WHERE id=?", alice.id)[0]["role"] == "admin"


def test_logout_ends_session(admin):
    assert admin.post("/logout").status_code == 303
    assert admin.get("/").status_code == 303


# ---------- login hardening ----------

def test_wrong_and_unknown_user_look_identical(alice):
    a = new_client().post("/login", data={"username": "alice", "password": "wrong-password-1"})
    b = new_client().post("/login", data={"username": "nobody", "password": "wrong-password-1"})
    assert a.status_code == b.status_code == 200
    assert "Invalid username or password" in a.text and "Invalid username or password" in b.text


def test_login_throttle_locks_after_five_failures(alice):
    c = new_client()
    codes = [c.post("/login", data={"username": "alice", "password": "bad-password-x"}).status_code for _ in range(7)]
    assert codes == [200] * 5 + [429] * 2
    # even the right password is refused while locked
    assert c.post("/login", data={"username": "alice", "password": PASSWORD}).status_code == 429
    assert {"login_failed", "login_blocked"} <= set(audit_actions())


def test_password_hashing_and_policy():
    h = auth.hash_password("correct-horse-battery")
    assert h.startswith("scrypt$") and PASSWORD not in h
    assert auth.verify_password(PASSWORD, h) and not auth.verify_password("other", h)
    assert auth.hash_password(PASSWORD) != h                      # salted
    assert not auth.verify_password(PASSWORD, "garbage")          # malformed hash never raises
    assert auth.check_password_policy("short") and not auth.check_password_policy("x" * 12)


# ---------- CSRF ----------

def test_cross_origin_post_is_blocked(admin):
    r = admin.post("/risks/1/status", data={"status": "closed"}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    assert rows("SELECT status FROM risks WHERE id=1")[0]["status"] == "open"


def test_same_origin_post_is_allowed(admin):
    r = admin.post("/risks/1/status", data={"status": "closed"}, headers={"Origin": "https://testserver"})
    assert r.status_code == 303
    assert rows("SELECT status FROM risks WHERE id=1")[0]["status"] == "closed"


def test_cross_origin_referer_is_blocked_too(admin):
    assert admin.post("/risks/1/status", data={"status": "closed"}, headers={"Referer": "https://evil.example/x"}).status_code == 403


# ---------- user management ----------

def test_admin_creates_user_and_it_is_audited(admin):
    r = admin.post("/users", data={"username": "newbie", "role": "auditor", "password": "a-long-enough-pass"})
    assert r.status_code == 303 and "error" not in r.headers["location"]
    assert rows("SELECT role FROM users WHERE username='newbie'")[0]["role"] == "auditor"
    assert "user_create" in audit_actions()


@pytest.mark.parametrize("data,msg", [
    ({"username": "x", "role": "owner", "password": "a-long-enough-pass"}, "Username"),
    ({"username": "has space", "role": "owner", "password": "a-long-enough-pass"}, "Username"),
    ({"username": "okname", "role": "root", "password": "a-long-enough-pass"}, "Bad+role"),
    ({"username": "okname", "role": "owner", "password": "short"}, "at+least+12"),
])
def test_user_creation_validation(admin, data, msg):
    assert msg in admin.post("/users", data=data).headers["location"]
    assert not rows("SELECT 1 FROM users WHERE username IN ('x','has space','okname')")


def test_duplicate_username_rejected_case_insensitively(admin, alice):
    assert "already+exists" in admin.post("/users", data={"username": "ALICE", "role": "owner", "password": "a-long-enough-pass"}).headers["location"]
