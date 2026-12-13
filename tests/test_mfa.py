import base64
import re
import time

import pytest

from app import main, mfa
from conftest import PASSWORD, audit_actions, fresh_code, login, make_user, new_client, rows

RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()


# ---------- the TOTP primitive ----------

@pytest.mark.parametrize("t,expected", [  # RFC 6238 Appendix B (SHA-1, 8 digits)
    (59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
    (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130"),
])
def test_totp_matches_rfc6238_vectors(t, expected):
    assert mfa.code_at(RFC_SECRET, t, 8) == expected


def test_verify_window_and_replay():
    s, now = mfa.new_secret(), 1_700_000_000
    code = mfa.code_at(s, now)
    step = mfa.verify(s, code, 0, now)
    assert step == now // 30
    assert mfa.verify(s, code, step, now) is None                  # same step can't be reused
    assert mfa.verify(s, code, 0, now + 30) is not None            # one step of clock drift tolerated
    assert mfa.verify(s, code, 0, now - 30) is not None
    assert mfa.verify(s, code, 0, now + 90) is None                # more than that is not


@pytest.mark.parametrize("bad", ["", "12345", "1234567", "abcdef", "12 34", None])
def test_verify_rejects_malformed_codes(bad):
    assert mfa.verify(mfa.new_secret(), bad, 0) is None


def test_secrets_are_encrypted_and_unique():
    s = mfa.new_secret()
    assert len(s) == 32 and s != mfa.new_secret()                  # 160 bits of base32
    token = mfa.encrypt(s)
    assert s not in token and mfa.decrypt(token) == s


def test_otpauth_uri_and_qr():
    uri = mfa.otpauth_uri(RFC_SECRET, "alice")
    assert uri.startswith("otpauth://totp/Small%20GRC:alice?secret=") and "digits=6" in uri and "period=30" in uri
    assert mfa.qr_svg(uri).startswith("<svg")


def test_recovery_codes_format_and_hashing():
    codes = mfa.new_recovery_codes()
    assert len(codes) == len(set(codes)) == 10
    assert all(re.fullmatch(r"[a-z2-9]{5}-[a-z2-9]{5}", c) and mfa.looks_like_recovery(c) for c in codes)
    c = codes[0]
    assert mfa.recovery_hash(c) == mfa.recovery_hash(c.upper().replace("-", " "))   # forgiving of how people type it
    assert c.replace("-", "") not in mfa.recovery_hash(c)
    assert not mfa.looks_like_recovery("123456")


# ---------- enrolment ----------

def test_unenrolled_user_is_forced_to_enrol():
    u = make_user("eve", "admin", mfa_enrolled=False)
    c = login(u)
    for path in ("/", "/controls", "/export.csv", "/users"):
        r = c.get(path)
        assert r.status_code == 303 and r.headers["location"] == "/account/mfa", path
    assert c.get("/account/mfa").status_code == 200               # the way out stays open
    assert c.post("/logout").status_code == 303


def test_full_enrolment_flow():
    u = make_user("eve", "admin", mfa_enrolled=False)
    c = login(u)
    assert c.post("/account/mfa/start").status_code == 303
    page = c.get("/account/mfa").text
    assert "<svg" in page
    secret = mfa.decrypt(rows("SELECT totp_pending FROM users WHERE id=?", u.id)[0]["totp_pending"])
    assert secret in page                                           # manual-entry key matches
    assert "didn" in c.post("/account/mfa/confirm", data={"code": "000000"}).text   # wrong code refused
    assert rows("SELECT totp_enabled FROM users WHERE id=?", u.id)[0]["totp_enabled"] == 0
    r = c.post("/account/mfa/confirm", data={"code": mfa.code_at(secret)})
    codes = re.findall(r"<pre[^>]*>(.*?)</pre>", r.text, re.S)[0].split()
    assert r.status_code == 200 and len(codes) == 10
    assert c.get("/controls").status_code == 200                    # usable immediately
    row = rows("SELECT totp_secret, totp_pending, totp_enabled FROM users WHERE id=?", u.id)[0]
    assert row["totp_enabled"] == 1 and row["totp_pending"] is None and secret not in row["totp_secret"]
    assert len(rows("SELECT 1 FROM recovery_codes WHERE user_id=?", u.id)) == 10
    stored = " ".join(r["code_hash"] for r in rows("SELECT code_hash FROM recovery_codes"))
    assert not any(code.replace("-", "") in stored for code in codes)   # only hashes at rest
    assert "mfa_enabled" in audit_actions()


def test_cannot_start_enrolment_twice(alice):
    assert login(alice).post("/account/mfa/start").status_code == 400


# ---------- login with MFA ----------

def test_password_alone_grants_nothing(alice):
    c = new_client()
    assert c.post("/login", data={"username": "alice", "password": PASSWORD}).headers["location"] == "/login/mfa"
    for path in ("/", "/controls", "/users", "/export.csv", "/audit"):
        assert c.get(path).headers["location"] == "/login", path


def test_probing_other_pages_does_not_wipe_pending_step(alice):
    c = new_client()
    c.post("/login", data={"username": "alice", "password": PASSWORD})
    c.get("/"); c.get("/users")
    r = c.post("/login/mfa", data={"code": mfa.code_at(alice.secret)})
    assert r.status_code == 303 and r.headers["location"] == "/"


def test_wrong_code_then_right_code(alice):
    c = new_client()
    c.post("/login", data={"username": "alice", "password": PASSWORD})
    assert c.post("/login/mfa", data={"code": "000000"}).status_code == 200
    assert c.post("/login/mfa", data={"code": mfa.code_at(alice.secret)}).status_code == 303
    assert c.get("/").status_code == 200


def test_totp_code_cannot_be_replayed(alice):
    code = mfa.code_at(alice.secret)
    a = new_client(); a.post("/login", data={"username": "alice", "password": PASSWORD})
    assert a.post("/login/mfa", data={"code": code}).status_code == 303
    b = new_client(); b.post("/login", data={"username": "alice", "password": PASSWORD})
    r = b.post("/login/mfa", data={"code": code})
    assert r.status_code == 200 and b.get("/").status_code == 303


def test_recovery_code_works_once_and_case_insensitively(alice):
    code = mfa.new_recovery_codes(1)[0]
    from app import db
    k = db.connect(); k.execute("INSERT INTO recovery_codes(user_id, code_hash) VALUES (?,?)", (alice.id, mfa.recovery_hash(code))); k.commit(); k.close()
    a = new_client(); a.post("/login", data={"username": "alice", "password": PASSWORD})
    assert a.post("/login/mfa", data={"code": code.upper()}).status_code == 303
    b = new_client(); b.post("/login", data={"username": "alice", "password": PASSWORD})
    assert b.post("/login/mfa", data={"code": code}).status_code == 200
    assert "recovery_code_used" in audit_actions()
    assert '"mfa": "recovery_code"' in rows("SELECT details FROM audit_log WHERE action='login' ORDER BY id DESC LIMIT 1")[0]["details"]


def test_mfa_attempts_are_throttled_per_user(alice):
    c = new_client(); c.post("/login", data={"username": "alice", "password": PASSWORD})
    codes = [c.post("/login/mfa", data={"code": "111111"}).status_code for _ in range(7)]
    assert codes == [200] * 5 + [429] * 2
    assert c.post("/login/mfa", data={"code": mfa.code_at(alice.secret)}).status_code == 429   # even a valid code
    assert "mfa_blocked" in audit_actions()


def test_pending_mfa_step_expires(alice, monkeypatch):
    c = new_client(); c.post("/login", data={"username": "alice", "password": PASSWORD})
    monkeypatch.setattr(main, "MFA_PENDING_SECONDS", -1)
    assert c.post("/login/mfa", data={"code": mfa.code_at(alice.secret)}).headers["location"] == "/login"


def test_password_change_between_steps_invalidates_pending_login(alice):
    c = new_client(); c.post("/login", data={"username": "alice", "password": PASSWORD})
    other = login(alice)
    other.post("/account/password", data={"current": PASSWORD, "new": "a-brand-new-passphrase", "confirm": "a-brand-new-passphrase"})
    assert c.post("/login/mfa", data={"code": mfa.code_at(alice.secret)}).headers["location"] == "/login"


# ---------- managing MFA ----------

def test_cannot_disable_mfa_while_required(alice):
    c = login(alice)
    assert c.post("/account/mfa/disable", data={"password": PASSWORD, "code": fresh_code(alice)}).status_code == 403


def test_disable_when_optional_needs_password_and_code(alice, monkeypatch):
    monkeypatch.setattr(main, "REQUIRE_MFA", False)
    c, other = login(alice), login(alice)
    assert "wrong" in c.post("/account/mfa/disable", data={"password": "nope", "code": fresh_code(alice)}).text.lower()
    assert rows("SELECT totp_enabled FROM users WHERE id=?", alice.id)[0]["totp_enabled"] == 1
    r = c.post("/account/mfa/disable", data={"password": PASSWORD, "code": fresh_code(alice)})
    assert r.status_code == 303
    row = rows("SELECT totp_enabled, totp_secret FROM users WHERE id=?", alice.id)[0]
    assert row["totp_enabled"] == 0 and row["totp_secret"] is None
    assert other.get("/").status_code == 303                         # other sessions end
    assert "mfa_disabled" in audit_actions()


def test_regenerate_recovery_codes_requires_reauth(alice):
    c = login(alice)
    assert "wrong" in c.post("/account/mfa/recovery", data={"password": "nope", "code": "000000"}).text.lower()
    from app import db
    k = db.connect(); k.execute("INSERT INTO recovery_codes(user_id, code_hash) VALUES (?,?)", (alice.id, "old")); k.commit(); k.close()
    r = c.post("/account/mfa/recovery", data={"password": PASSWORD, "code": fresh_code(alice)})
    fresh = re.findall(r"<pre[^>]*>(.*?)</pre>", r.text, re.S)[0].split()
    assert len(fresh) == 10 and not rows("SELECT 1 FROM recovery_codes WHERE code_hash='old'")
    assert "recovery_codes_regenerated" in audit_actions()


def test_admin_reset_kills_sessions_and_forces_reenrolment(admin, bob):
    victim = login(bob)
    assert admin.post(f"/users/{bob.id}/mfa-reset").status_code == 303
    assert victim.get("/").status_code == 303                       # existing session ended
    again = new_client()
    assert again.post("/login", data={"username": "bob", "password": PASSWORD}).headers["location"] == "/"   # password only now
    assert again.get("/controls").headers["location"] == "/account/mfa"
    assert "mfa_reset" in audit_actions()
    assert not rows("SELECT 1 FROM recovery_codes WHERE user_id=?", bob.id)


def test_only_admins_can_reset_mfa(owner, alice):
    assert owner.post(f"/users/{alice.id}/mfa-reset").status_code == 403
    assert rows("SELECT totp_enabled FROM users WHERE id=?", alice.id)[0]["totp_enabled"] == 1


def test_no_secrets_in_audit_log(alice):
    c = login(alice)
    c.post("/account/mfa/recovery", data={"password": PASSWORD, "code": fresh_code(alice)})
    blob = " ".join(f"{r['summary']} {r['details']}" for r in rows("SELECT summary, details FROM audit_log"))
    assert alice.secret not in blob and "otpauth" not in blob and PASSWORD not in blob
