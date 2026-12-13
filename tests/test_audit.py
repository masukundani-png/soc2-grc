import json
import sqlite3

import pytest

from app import audit, db as dbmod, main
from conftest import audit_actions, login, make_user, new_client, rows


def last(action):
    return rows("SELECT * FROM audit_log WHERE action=? ORDER BY id DESC LIMIT 1", action)[0]


def con():
    c = dbmod.connect()
    return c


# ---------- what gets logged ----------

def test_control_create_and_update_record_old_and_new_values(admin):
    admin.post("/controls", data={"code": "T-1", "title": "Test", "owner": "bob", "frequency_days": "30"})
    assert last("create")["summary"].startswith("Created control T-1")
    cid = rows("SELECT id FROM controls WHERE code='T-1'")[0]["id"]
    admin.post(f"/controls/{cid}", data={"title": "Test v2", "owner": "bob", "frequency_days": "30", "status": "implemented", "req": ["1", "2"]})
    ch = json.loads(last("update")["details"])["changes"]
    assert ch["title"] == ["Test", "Test v2"] and ch["status"] == ["planned", "implemented"] and ch["requirements"] == [[], ["CC1.1", "CC1.2"]]
    assert last("update")["actor"] == "alice" and last("update")["ip"]


def test_saving_without_changes_is_not_logged(admin):
    cid = rows("SELECT id FROM controls WHERE code='AC-02'")[0]["id"]
    c = rows("SELECT * FROM controls WHERE id=?", cid)[0]
    reqs = [str(r["requirement_id"]) for r in rows("SELECT requirement_id FROM control_requirements WHERE control_id=?", cid)]
    before = len(audit_actions())
    admin.post(f"/controls/{cid}", data={"title": c["title"], "description": c["description"], "owner": c["owner"],
                                         "frequency_days": str(c["frequency_days"]), "status": c["status"], "req": reqs})
    assert len(audit_actions()) == before


def test_denied_and_invalid_requests_leave_no_entry(owner, admin):
    before = len(audit_actions())
    owner.post("/controls", data={"code": "Z", "title": "z"})                                     # 403
    admin.post("/controls/1/evidence", data={"collected_at": "bad", "note": "x"})                 # 400
    admin.post("/risks/1/status", data={"status": "bogus"})                                       # 400
    assert len(audit_actions()) == before


def test_login_logout_and_failures_are_logged(alice):
    new_client().post("/login", data={"username": "alice", "password": "wrong-pass-123"})
    new_client().post("/login", data={"username": "ghost", "password": "wrong-pass-123"})
    c = login(alice); c.post("/logout")
    acts = audit_actions()
    assert acts.count("login_failed") == 2 and "login" in acts and "logout" in acts
    unknown = rows("SELECT * FROM audit_log WHERE actor='ghost'")[0]
    assert "unknown user" in unknown["summary"] and unknown["entity_id"] is None


def test_passwords_never_reach_the_log(alice):
    new_client().post("/login", data={"username": "alice", "password": "hunter2-hunter2"})
    login(alice).post("/account/password", data={"current": "correct-horse-battery", "new": "brand-new-passphrase", "confirm": "brand-new-passphrase"})
    blob = " ".join(f"{r['summary']} {r['details']}" for r in rows("SELECT summary, details FROM audit_log"))
    assert "hunter2" not in blob and "brand-new" not in blob and "correct-horse" not in blob


def test_admin_actions_on_users_are_logged(admin, bob):
    admin.post(f"/users/{bob.id}", data={"role": "auditor", "active": "1"})
    admin.post(f"/users/{bob.id}/password", data={"password": "a-fresh-long-password"})
    assert json.loads(last("user_update")["details"])["changes"]["role"] == ["owner", "auditor"]
    assert last("password_reset")["summary"] == "Admin reset password for bob"


def test_policy_and_risk_changes_are_logged(admin):
    admin.post("/policies", data={"id": "1", "title": "Information Security Policy", "version": "2.0", "approved_at": "2026-12-01", "ack_required": "1"})
    assert "version" in json.loads(last("update")["details"])["changes"]
    admin.post("/risks/1/status", data={"status": "closed"})
    assert json.loads(last("status_change")["details"])["changes"]["status"] == ["open", "closed"]


# ---------- integrity ----------

def test_chain_verifies_after_normal_use(admin):
    admin.post("/risks/1/status", data={"status": "closed"})
    ok, n, head, msg = audit.verify()
    assert ok and n >= 2 and len(head) == 64 and msg == ""


def test_empty_log_verifies():
    assert audit.verify()[:2] == (True, 0)


def test_database_refuses_edits_and_deletes(admin):
    c = con()
    for sql in ("UPDATE audit_log SET actor='mallory'", "DELETE FROM audit_log"):
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            c.execute(sql)
        c.rollback()
    c.close()


def tamper(sql_before, sql):
    c = con()
    for s in sql_before:
        c.execute(s)
    c.execute(sql); c.commit()
    try:
        return audit.verify(c)
    finally:
        c.close()


def test_edit_in_the_middle_is_detected(admin):
    admin.post("/risks/1/status", data={"status": "closed"}); admin.post("/risks/1/status", data={"status": "open"})
    ok, n, _, msg = tamper(["DROP TRIGGER audit_no_update"], "UPDATE audit_log SET actor='mallory' WHERE id=2")
    assert not ok and "entry #2 was modified" in msg


def test_deleting_a_middle_row_is_detected(admin):
    admin.post("/risks/1/status", data={"status": "closed"}); admin.post("/risks/1/status", data={"status": "open"})
    ok, _, _, msg = tamper(["DROP TRIGGER audit_no_delete"], "DELETE FROM audit_log WHERE id=2")
    assert not ok and "missing entries between #1 and #3" in msg


def test_rewriting_a_hash_is_detected(admin):
    admin.post("/risks/1/status", data={"status": "closed"})
    ok, _, _, msg = tamper(["DROP TRIGGER audit_no_update"], "UPDATE audit_log SET hash='ff' WHERE id=1")
    assert not ok


def test_truncating_the_tail_is_a_documented_blind_spot(admin):
    """Honest limit: deleting the NEWEST rows can't be seen from inside the DB; that's why /audit shows the head hash."""
    admin.post("/risks/1/status", data={"status": "closed"})
    n = rows("SELECT MAX(id) m FROM audit_log")[0]["m"]
    ok, *_ = tamper(["DROP TRIGGER audit_no_delete"], f"DELETE FROM audit_log WHERE id={n}")
    assert ok


def test_log_entry_is_atomic_with_the_change(admin, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("log write failed")
    monkeypatch.setattr(main.audit, "log", boom)
    with pytest.raises(RuntimeError):
        admin.post("/risks/1/status", data={"status": "closed"})
    assert rows("SELECT status FROM risks WHERE id=1")[0]["status"] == "open"     # change rolled back with its log entry


def test_entries_are_chained_in_order(admin):
    admin.post("/risks/1/status", data={"status": "closed"})
    r = rows("SELECT id, prev_hash, hash FROM audit_log ORDER BY id")
    assert r[0]["prev_hash"] == audit.GENESIS
    assert all(r[i]["prev_hash"] == r[i - 1]["hash"] for i in range(1, len(r)))


# ---------- the viewer ----------

def test_viewer_shows_verification_banner(admin):
    assert "Chain verified" in admin.get("/audit").text
    c = con(); c.execute("DROP TRIGGER audit_no_update"); c.execute("UPDATE audit_log SET actor='x' WHERE id=1"); c.commit(); c.close()
    assert "Integrity check FAILED" in admin.get("/audit").text


def test_filters_and_pagination_are_safe(admin, auditor):
    for _ in range(3):
        admin.post("/risks/1/status", data={"status": "closed"}); admin.post("/risks/1/status", data={"status": "open"})
    assert "status_change" in auditor.get("/audit?action=status_change").text
    for qs in ("q=%25", "q=_", "q=%27%3B--", "date_from=zzz", "date_to=2026-13-45", "page=-5", "page=999", "actor=nobody"):
        assert auditor.get(f"/audit?{qs}").status_code == 200, qs
    assert auditor.get("/audit?actor=alice").text.count("status_change") >= 1
    assert "No entries match" in auditor.get("/audit?actor=nobody").text


def test_audit_csv_export_is_logged_and_formula_safe(admin):
    admin.post("/controls", data={"code": "=1+1", "title": "x"})
    body = admin.get("/audit.csv").text
    assert body.startswith("id,ts_utc,actor") and ",=1+1" not in body
    assert last("export")["summary"].startswith("Exported audit log")


def test_html_in_logged_values_is_escaped(admin):
    admin.post("/controls", data={"code": "X-1", "title": "<script>alert(1)</script>"})
    page = admin.get("/audit").text
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page
