import json
import socket
import time
from datetime import date, timedelta

import pytest

from app import mailer, remind
from conftest import audit_actions, login, make_user, rows

T0 = date(2026, 12, 13)
CFG = mailer.Config({"GRC_SMTP_HOST": "127.0.0.1", "GRC_SMTP_SECURITY": "none", "GRC_MAIL_FROM": "Small GRC <grc@example.com>",
                     "GRC_BASE_URL": "https://grc.example.com"})


class Outbox:
    """Stands in for SMTP: records messages, can simulate per-message and connection failures."""
    def __init__(self):
        self.sent, self.refuse, self.down = [], set(), False

    def __call__(self, cfg, messages):
        if self.down:
            raise mailer.MailError("SMTP connection failed: ConnectionRefusedError")
        for m in messages:
            if m["To"] in self.refuse:
                yield m, "recipient refused (550)"
            else:
                self.sent.append(m)
                yield m, None

    def to(self, addr):
        return [m for m in self.sent if m["To"] == addr]


@pytest.fixture
def outbox(monkeypatch):
    o = Outbox()
    monkeypatch.setattr(mailer, "send_many", o)
    return o


@pytest.fixture
def world(alice, bob, carol):
    """alice(admin,email) bob(owner,email) carol(auditor,NO email) dave(owner,email, acknowledged); policies 1+2 overdue."""
    from app import db
    users = {"alice": alice, "bob": bob, "carol": carol, "dave": make_user("dave", "owner", email="dave@example.com")}
    c = db.connect()
    c.execute("UPDATE policies SET approved_at='2026-01-01', link='https://example.com/p.pdf' WHERE id IN (1,2)")
    for pid in (1, 2):
        c.execute("INSERT INTO policy_acks(policy_id,user_id,version,acknowledged_at,ip) VALUES (?,?,'1.0','2026-12-01T10:00:00+00:00','')", (pid, users["dave"].id))
    c.commit(); c.close()
    return users


def run(day=0, send=True):
    return remind.run(send=send, today=T0 + timedelta(days=day), cfg=CFG)


# ---------- planning ----------

def test_dry_run_sends_and_logs_nothing(world, outbox):
    s, p = run(send=False)
    assert outbox.sent == [] and rows("SELECT 1 FROM reminder_log") == []
    assert sorted(x["user"]["username"] for x in p["people"]) == ["alice", "bob", "carol"]
    assert {x["user"]["username"]: x["status"] for x in p["people"]} == {"alice": "due", "bob": "due", "carol": "no_email"}


def test_acknowledged_users_are_never_reminded(world, outbox):
    run()
    assert outbox.to("dave@example.com") == []


def test_pending_acknowledgements_are_not_reminded(world, outbox):
    from app import db
    c = db.connect(); c.execute("UPDATE users SET created_at='2026-12-10 09:00:00'"); c.commit(); c.close()   # everyone is new
    assert run()[0]["sent"] == 0 and outbox.sent == []


# ---------- content ----------

def test_one_email_per_person_listing_all_their_overdue_policies(world, outbox):
    run()
    mail = outbox.to("bob@example.com")
    assert len(mail) == 1
    body = mail[0].get_content()
    assert "Information Security Policy" in body and "Access Control Policy" in body
    assert "https://grc.example.com/policies/1" in body and "reminder 1 of up to 4" in body
    assert mail[0]["Subject"] == "Action needed: 2 overdue policy acknowledgements"
    assert mail[0]["Auto-Submitted"] == "auto-generated" and "grc@example.com" in mail[0]["From"]


def test_digest_goes_to_admins_and_flags_gaps(world, outbox):
    run()
    digest = [m for m in outbox.to("alice@example.com") if m["Subject"].startswith("Compliance digest")]
    assert len(digest) == 1
    body = digest[0].get_content()
    assert "carol" in body and "no email address on file" in body
    assert outbox.to("bob@example.com")[0]["Subject"].startswith("Action needed")     # non-admins get no digest


def test_links_are_omitted_without_a_base_url(world, outbox):
    cfg = mailer.Config({"GRC_SMTP_HOST": "127.0.0.1", "GRC_SMTP_SECURITY": "none", "GRC_MAIL_FROM": "grc@example.com"})
    remind.run(send=True, today=T0, cfg=cfg)
    assert "http" not in outbox.to("bob@example.com")[0].get_content()


# ---------- cadence ----------

def test_cadence_interval_cap_and_digest(world, outbox):
    sent = lambda d: run(d)[0]
    assert sent(0)["sent"] == 2 and sent(0)["sent"] == 0 and sent(3)["sent"] == 0            # idempotent inside the interval
    assert sent(7)["sent"] == 2 and sent(14)["sent"] == 2 and sent(21)["sent"] == 2          # reminders 2,3,4
    assert "reminder 4 of up to 4" in outbox.to("bob@example.com")[-1].get_content()
    s28 = sent(28)
    assert s28["sent"] == 0 and s28["digests"] == 1                                           # capped; digest still goes weekly
    assert sent(35)["sent"] == 0
    digest = [m for m in outbox.to("alice@example.com") if m["Subject"].startswith("Compliance")][-1].get_content()
    assert "reminders used up" in digest


def test_digest_is_weekly(world, outbox):
    d = lambda day: run(day)[0]["digests"]
    assert (d(0), d(1), d(6), d(7)) == (1, 0, 0, 1)


def test_new_version_starts_a_new_episode(world, outbox):
    from app import db
    for day in (0, 7, 14, 21):
        run(day)
    assert run(28)[0]["sent"] == 0
    c = db.connect(); c.execute("UPDATE policies SET version='2.0' WHERE id=1"); c.commit(); c.close()   # legacy row: overdue immediately, new episode
    assert run(28)[0]["sent"] == 3                                      # alice, bob, and dave (his ack was for 1.0)
    assert "reminder 1 of up to 4" in outbox.to("bob@example.com")[-1].get_content()


def test_acknowledging_stops_reminders(world, outbox):
    run(0)
    from app import db
    c = db.connect()
    for pid in (1, 2):
        c.execute("INSERT INTO policy_acks(policy_id,user_id,version,acknowledged_at,ip) VALUES (?,?,'1.0',?,'')", (pid, world['bob'].id, "2026-12-14T10:00:00+00:00"))
    c.commit(); c.close()
    c = db.connect()
    people = remind.plan(c, T0 + timedelta(days=7))["people"]
    assert [x["user"]["username"] for x in people] == ["alice", "carol"]


# ---------- failures ----------

def test_a_refused_recipient_is_logged_and_retried_without_using_the_cap(world, outbox):
    outbox.refuse = {"bob@example.com"}
    s = run(0)[0]
    assert s["failed"] == 1 and s["sent"] == 1
    assert rows("SELECT status, error FROM reminder_log WHERE user_id=? AND kind='overdue' LIMIT 1", world["bob"].id)[0]["status"] == "failed"
    outbox.refuse = set()
    assert run(0)[0]["sent"] == 1                                       # retried the same day; failure didn't count
    assert "reminder 1 of up to 4" in outbox.to("bob@example.com")[-1].get_content()


def test_connection_failure_is_recorded_and_raised(world, outbox):
    outbox.down = True
    with pytest.raises(mailer.MailError, match="connection failed"):
        run(0)
    assert {r["status"] for r in rows("SELECT status FROM reminder_log")} == {"failed"}
    outbox.down = False
    assert run(0)[0]["sent"] == 2                                       # recovers on the next run


def test_unconfigured_smtp_refuses_to_send(world):
    with pytest.raises(mailer.MailError, match="GRC_SMTP_HOST"):
        remind.run(send=True, today=T0, cfg=mailer.Config({}))


def test_concurrent_runs_are_blocked_by_the_lock(world, outbox):
    import fcntl
    from app.db import DATA
    f = open(DATA / "remind.lock", "w"); fcntl.flock(f, fcntl.LOCK_EX)
    with pytest.raises(remind.Locked):
        run(0)
    fcntl.flock(f, fcntl.LOCK_UN); f.close()
    assert run(0)[0]["sent"] == 2


# ---------- privacy ----------

def test_no_addresses_in_logs(world, outbox):
    run(0)
    blob = json.dumps([tuple(r) for r in rows("SELECT * FROM reminder_log")] + [tuple(r) for r in rows("SELECT summary, details FROM audit_log")])
    assert "@" not in blob
    assert "reminders_run" in audit_actions()
    assert rows("SELECT actor FROM audit_log WHERE action='reminders_run'")[0]["actor"] == "system:remind"


# ---------- mailer ----------

@pytest.mark.parametrize("addr,ok", [
    ("a@b.co", True), ("first.last+tag@sub.example.com", True),
    ("a@b", False), ("no-at", False), ("a b@c.com", False), ("a@b.com\nBcc: x@y.com", False), ("", False), ("x" * 250 + "@example.com", False),
])
def test_address_validation(addr, ok):
    assert mailer.valid_email(addr) is ok


def test_header_injection_is_refused():
    with pytest.raises(mailer.MailError):
        mailer.build(CFG, "a@b.com\r\nBcc: x@y.com", "s", "b")
    with pytest.raises(ValueError):
        mailer.build(CFG, "ok@example.com", "hi\nBcc: evil@x.com", "b")


@pytest.mark.parametrize("env,fragment", [
    ({}, "GRC_SMTP_HOST"),
    ({"GRC_SMTP_HOST": "mail.example.com", "GRC_SMTP_SECURITY": "none", "GRC_MAIL_FROM": "a@b.co"}, "loopback"),
    ({"GRC_SMTP_HOST": "h", "GRC_MAIL_FROM": "a@b.co", "GRC_SMTP_PASSWORD": "x"}, "GRC_SMTP_USER"),
    ({"GRC_SMTP_HOST": "h", "GRC_MAIL_FROM": "a@b.co", "GRC_SMTP_SECURITY": "plain"}, "GRC_SMTP_SECURITY"),
    ({"GRC_SMTP_HOST": "h", "GRC_MAIL_FROM": "a@b.co", "GRC_BASE_URL": "http://grc.example.com"}, "https"),
])
def test_config_problems_are_reported(env, fragment):
    assert any(fragment in p for p in mailer.Config(env).problems())


def test_password_can_come_from_a_file(tmp_path):
    f = tmp_path / "pw"; f.write_text("s3cret\n")
    assert mailer.Config({"GRC_SMTP_PASSWORD_FILE": str(f)}).password == "s3cret"


def test_real_smtp_delivery_end_to_end(world):
    """No fakes: a real SMTP conversation with a local server."""
    from aiosmtpd.controller import Controller
    got = []

    class H:
        async def handle_DATA(self, server, session, envelope):
            got.append(envelope); return "250 OK"
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    ctl = Controller(H(), hostname="127.0.0.1", port=port); ctl.start()
    try:
        cfg = mailer.Config({"GRC_SMTP_HOST": "127.0.0.1", "GRC_SMTP_PORT": str(port), "GRC_SMTP_SECURITY": "none", "GRC_MAIL_FROM": "grc@example.com"})
        s, _ = remind.run(send=True, today=T0, cfg=cfg)
        deadline = time.time() + 5
        while len(got) < 3 and time.time() < deadline:
            time.sleep(0.05)
    finally:
        ctl.stop()
    assert s["sent"] == 2 and s["digests"] == 1 and sorted(e.rcpt_tos[0] for e in got) == ["alice@example.com", "alice@example.com", "bob@example.com"]


# ---------- web UI ----------

def test_reminders_page_and_send_now(world, admin, outbox, monkeypatch):
    for k, v in {"GRC_SMTP_HOST": "127.0.0.1", "GRC_SMTP_SECURITY": "none", "GRC_MAIL_FROM": "grc@example.com"}.items():
        monkeypatch.setenv(k, v)
    page = admin.get("/reminders").text
    assert "ready" in page and "email due" in page and "no email address" in page
    assert "bob@example.com" not in page                               # usernames only
    assert "error=" in admin.post("/reminders/send").headers["location"]                         # needs confirmation
    r = admin.post("/reminders/send", data={"confirm": "1"})
    assert "sent=2" in r.headers["location"] and "digests=1" in r.headers["location"]
    assert "reminders_manual" in audit_actions()
    assert "waiting" in admin.get("/reminders").text


def test_send_now_without_smtp_config_is_a_clean_error(world, admin, monkeypatch):
    for k in ("GRC_SMTP_HOST", "GRC_MAIL_FROM"):
        monkeypatch.delenv(k, raising=False)
    page = admin.get("/reminders").text
    assert "not configured" in page and "<button disabled>" in page
    assert "GRC_SMTP_HOST" in admin.post("/reminders/send", data={"confirm": "1"}).headers["location"].replace("+", " ")


# ---------- addresses ----------

def test_email_addresses_are_validated_private_and_unlogged(admin, owner, alice, bob):
    assert admin.post(f"/users/{alice.id}/email", data={"email": "nope"}).status_code == 400
    assert admin.post(f"/users/{alice.id}/email", data={"email": "a@b.com\nBcc: evil@x.com"}).status_code == 400
    assert rows("SELECT email FROM users WHERE id=?", alice.id)[0]["email"] == "alice@example.com"          # unchanged
    owner.post("/account/email", data={"email": "bob.new@example.com"})
    assert "bob.new@example.com" in owner.get("/account").text and "alice@example.com" not in owner.get("/account").text
    assert owner.post(f"/users/{alice.id}/email", data={"email": "x@example.com"}).status_code == 403
    assert "alice@example.com" in admin.get("/users").text
    assert "@" not in " ".join(r["summary"] + r["details"] for r in rows("SELECT summary, details FROM audit_log"))
    admin.post(f"/users/{bob.id}/email", data={"email": ""})
    assert rows("SELECT email FROM users WHERE id=?", bob.id)[0]["email"] is None
