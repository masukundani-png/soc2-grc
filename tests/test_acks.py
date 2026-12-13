from datetime import date

import pytest

from app import acks, main
from conftest import audit_actions, login, make_user, new_client, rows

CREATED = "2026-01-01 09:00:00"


def approve(policy_id=1, approved="2026-01-01", version="1.0", open_at=None, required=1):
    from app import db
    c = db.connect()
    c.execute("UPDATE policies SET approved_at=?, version=?, ack_open_at=?, ack_required=?, link='https://example.com/p.pdf' WHERE id=?",
              (approved, version, open_at, required, policy_id))
    c.commit(); c.close()


def ack(user_id, policy_id=1, version="1.0", at="2026-12-01T10:00:00+00:00"):
    from app import db
    c = db.connect()
    c.execute("INSERT INTO policy_acks(policy_id,user_id,version,acknowledged_at,ip) VALUES (?,?,?,?,'')", (policy_id, user_id, version, at))
    c.commit(); c.close()


def state(user_id, today, policy_id=1):
    c = main.db()
    r = [r for r in acks.ack_rows(c, user_id, today) if r["policy"]["id"] == policy_id]
    return (r[0]["state"], r[0]["due"] or r[0]["until"]) if r else None


# ---------- the deadline arithmetic ----------

@pytest.mark.parametrize("today,expected", [
    (date(2026, 1, 15), ("pending", "2026-01-31")),
    (date(2026, 1, 31), ("pending", "2026-01-31")),       # the due date itself is still on time
    (date(2026, 2, 1), ("overdue", "2026-01-31")),
])
def test_first_acknowledgement_deadline(bob, today, expected):
    approve()
    assert state(bob.id, today) == expected


@pytest.mark.parametrize("today,expected", [
    (date(2027, 2, 1), ("acknowledged", "2027-02-01")),    # valid for 365 days: last valid day
    (date(2027, 2, 2), ("pending", "2027-03-03")),         # renewal window = expiry + 30 days
    (date(2027, 3, 3), ("pending", "2027-03-03")),
    (date(2027, 3, 4), ("overdue", "2027-03-03")),
])
def test_renewal_after_expiry(bob, today, expected):
    approve(); ack(bob.id, at="2026-02-01T08:00:00+00:00")
    assert state(bob.id, today) == expected


def test_user_who_joins_later_gets_a_fresh_window(bob):
    late = make_user("late", created_at="2026-06-01 10:00:00")
    approve()
    assert state(late.id, date(2026, 6, 20)) == ("pending", "2026-07-01")
    assert state(bob.id, date(2026, 6, 20))[0] == "overdue"


def test_only_current_version_counts_and_history_is_kept(bob):
    approve(); ack(bob.id, version="1.0")
    assert state(bob.id, date(2026, 12, 13))[0] == "acknowledged"
    approve(version="2.0", open_at="2026-12-13")
    assert state(bob.id, date(2026, 12, 13))[0] == "pending"        # v1.0 acknowledgement no longer counts
    assert len(rows("SELECT 1 FROM policy_acks")) == 1


def test_window_starts_when_acknowledgement_was_opened(bob):
    approve(approved="2026-01-01", open_at="2026-12-13")              # back-dated approval entered today
    assert state(bob.id, date(2026, 12, 14)) == ("pending", "2027-01-12")
    assert state(bob.id, date(2027, 1, 13))[0] == "overdue"


def test_unapproved_or_optional_policies_are_ignored(bob):
    approve(approved=None)
    assert state(bob.id, date(2026, 12, 13)) is None
    approve(required=0)
    assert state(bob.id, date(2026, 12, 13)) is None


def test_deactivated_users_are_not_counted(bob, admin):
    approve()
    admin.post(f"/users/{bob.id}", data={"role": "owner"})
    assert state(bob.id, date(2026, 12, 13)) is None


# ---------- admin edits ----------

POLICY = {"id": "1", "title": "Information Security Policy", "owner": "", "next_review": "", "link": "https://example.com/p.pdf", "ack_required": "1"}


def save(admin, **kw):
    return admin.post("/policies", data={**POLICY, **kw})


def test_bumping_version_opens_a_fresh_window_instead_of_making_everyone_overdue(admin, bob):
    approve(approved="2026-01-01")                                    # legacy row: overdue since January
    assert state(bob.id, date.today())[0] == "overdue"
    save(admin, version="2.0", approved_at="2026-01-01")
    assert rows("SELECT ack_open_at FROM policies WHERE id=1")[0]["ack_open_at"] == date.today().isoformat()
    assert state(bob.id, date.today())[0] == "pending"
    assert "everyone must re-acknowledge" in rows("SELECT summary FROM audit_log WHERE action='update' ORDER BY id DESC")[0]["summary"]


def test_editing_other_fields_does_not_reset_the_window(admin):
    approve(approved="2026-01-01", open_at="2026-02-02")
    save(admin, version="1.0", approved_at="2026-01-01", owner="alice")
    assert rows("SELECT ack_open_at FROM policies WHERE id=1")[0]["ack_open_at"] == "2026-02-02"


def test_first_approval_and_switching_ack_on_open_a_window(admin):
    save(admin, id="3", title="Acceptable Use Policy", version="1.0", approved_at="2026-01-01")
    assert rows("SELECT ack_open_at FROM policies WHERE id=3")[0]["ack_open_at"] == date.today().isoformat()
    approve(policy_id=2, approved="2026-01-01", required=0)
    save(admin, id="2", title="Access Control Policy", version="1.0", approved_at="2026-01-01")
    assert rows("SELECT ack_open_at FROM policies WHERE id=2")[0]["ack_open_at"] == date.today().isoformat()


def test_bad_dates_are_rejected(admin):
    assert save(admin, version="1", approved_at="31/12/2026").status_code == 400
    assert save(admin, version="1", approved_at="2026-01-01", next_review="soon").status_code == 400


# ---------- acknowledging ----------

def test_acknowledge_happy_path_and_idempotence(owner, bob):
    approve()
    r = owner.post("/policies/1/acknowledge", data={"version": "1.0", "agree": "1"})
    assert r.status_code == 303
    owner.post("/policies/1/acknowledge", data={"version": "1.0", "agree": "1"})        # double submit
    rec = rows("SELECT * FROM policy_acks")
    assert len(rec) == 1 and rec[0]["user_id"] == bob.id and rec[0]["version"] == "1.0"
    assert "policy_ack" in audit_actions()
    assert "You acknowledged v1.0" in owner.get("/policies/1").text


@pytest.mark.parametrize("data,expect", [
    ({"version": "1.0"}, "error=agree"),
    ({"version": "1.0", "agree": "0"}, "error=agree"),
    ({"version": "0.9", "agree": "1"}, "error=changed"),
    ({"agree": "1"}, "error=changed"),
])
def test_acknowledge_is_refused_without_explicit_current_consent(owner, data, expect):
    approve()
    assert expect in owner.post("/policies/1/acknowledge", data=data).headers["location"]
    assert not rows("SELECT 1 FROM policy_acks")


def test_cannot_acknowledge_unapproved_optional_or_missing_policies(owner):
    approve(approved=None)
    assert owner.post("/policies/1/acknowledge", data={"version": "1.0", "agree": "1"}).status_code == 400
    approve(required=0)
    assert owner.post("/policies/1/acknowledge", data={"version": "1.0", "agree": "1"}).status_code == 400
    assert owner.post("/policies/999/acknowledge", data={"version": "1", "agree": "1"}).status_code == 404


def test_everyone_including_admins_and_auditors_acknowledge(admin, auditor, owner):
    approve()
    for c in (admin, auditor, owner):
        assert c.post("/policies/1/acknowledge", data={"version": "1.0", "agree": "1"}).status_code == 303
    assert len(rows("SELECT DISTINCT user_id FROM policy_acks")) == 3


def test_records_are_append_only(bob):
    from app import db
    import sqlite3
    approve(); ack(bob.id)
    c = db.connect()
    for sql in ("UPDATE policy_acks SET user_id=2", "DELETE FROM policy_acks"):
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            c.execute(sql)
        c.rollback()
    c.close()


# ---------- visibility ----------

def test_owners_see_only_their_own_status(owner, auditor, admin):
    approve()
    assert "Who has acknowledged" not in owner.get("/policies/1").text
    assert "Who has acknowledged" in auditor.get("/policies/1").text
    assert owner.get("/policies/acks.csv").status_code == 403
    assert auditor.get("/policies/acks.csv").status_code == 200


def test_ack_csv_exports(admin, owner):
    approve(); owner.post("/policies/1/acknowledge", data={"version": "1.0", "agree": "1"})
    status = admin.get("/policies/acks.csv").text
    assert "bob,owner,Information Security Policy,1.0,acknowledged" in status
    assert "alice,admin,Information Security Policy,1.0,pending" in status or "alice,admin,Information Security Policy,1.0,overdue" in status
    hist = admin.get("/policies/acks.csv?view=history").text
    assert hist.splitlines()[0].startswith("ack_id,acknowledged_at_utc,username") and "bob" in hist
    assert audit_actions().count("export") == 2


def test_csv_neutralises_formula_titles(admin):
    admin.post("/policies", data={"title": "=HYPERLINK(\"http://evil\")", "approved_at": "2026-12-01", "ack_required": "1"})
    body = admin.get("/policies/acks.csv").text
    assert "'=HYPERLINK" in body and ",=HYPERLINK" not in body


def test_nav_badge_counts_pending_items(owner):
    approve()
    assert 'class="badge b-pending">1<' in owner.get("/policies").text
    owner.post("/policies/1/acknowledge", data={"version": "1.0", "agree": "1"})
    assert 'class="badge b-pending">' not in owner.get("/policies").text


def test_admin_policy_table_uses_valid_form_attributes(admin):
    html = admin.get("/policies").text
    assert "<tr><form" not in html and 'form="pf1"' in html and 'id="pf1"' in html
