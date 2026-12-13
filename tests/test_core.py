from datetime import date, timedelta

import pytest

from app import main
from conftest import audit_actions, login, make_user, rows

TODAY = date(2026, 12, 13)


@pytest.fixture(autouse=True)
def fixed_today(monkeypatch):
    monkeypatch.setattr(main, "today", lambda: TODAY)


def cid(code):
    return rows("SELECT id FROM controls WHERE code=?", code)[0]["id"]


def implement(admin, code, owner="bob", reqs=None, freq=90):
    """Mark a control implemented (keeping its seeded requirement mapping unless told otherwise)."""
    c = rows("SELECT * FROM controls WHERE id=?", cid(code))[0]
    if reqs is None:
        reqs = [r["requirement_id"] for r in rows("SELECT requirement_id FROM control_requirements WHERE control_id=?", c["id"])]
    data = {"title": c["title"], "description": c["description"], "owner": owner, "frequency_days": str(freq),
            "status": "implemented", "req": [str(r) for r in reqs]}
    assert admin.post(f"/controls/{c['id']}", data=data).status_code == 303


def add_evidence(client, code, when, note="ok", **files):
    return client.post(f"/controls/{cid(code)}/evidence", data={"note": note, "collected_at": when}, **files)


# ---------- control health ----------

@pytest.mark.parametrize("status,latest,freq,state", [
    ("planned", None, 90, "planned"),
    ("planned", "2026-12-01", 90, "planned"),                 # evidence doesn't count until implemented
    ("implemented", None, 90, "no_evidence"),
    ("implemented", "2026-12-12", 90, "current"),
    ("implemented", "2026-09-14", 90, "due_soon"),            # due 2026-12-13: today is the last day
    ("implemented", "2026-09-13", 90, "stale"),               # due yesterday
    ("implemented", "2026-09-20", 90, "due_soon"),            # due 12-19: inside the 14-day window
    ("implemented", "2026-09-28", 90, "due_soon"),            # due 12-27: exactly 14 days away: still due soon
    ("implemented", "2026-09-29", 90, "current"),             # due 12-28: 15 days away: not yet
    ("implemented", "2026-10-30", 90, "current"),             # due 01-28: well outside
])
def test_control_health_states(status, latest, freq, state):
    assert main.control_health({"status": status, "frequency_days": freq}, latest)["state"] == state


# ---------- coverage ----------

def test_fresh_install_has_zero_coverage(admin):
    assert "<b>0%</b>" in admin.get("/").text


def test_requirement_becomes_covered_only_with_implemented_control_and_fresh_evidence(admin):
    implement(admin, "AC-02")
    con = main.db()
    state = lambda ref: next(r["state"] for r in main.coverage(con, main.all_controls(con)) if r["ref"] == ref)
    assert state("CC6.1") == "gap"                                          # implemented, no evidence
    add_evidence(admin, "AC-02", "2026-12-01")
    assert state("CC6.1") == "covered"
    assert state("CC6.2") == "covered" and state("CC6.3") == "covered"      # one control, three requirements
    assert state("CC1.1") == "gap"                                          # mapped control is still planned
    assert state("CC6.4") == "gap" or state("CC6.4") == "no_control"


def test_stale_evidence_flips_requirement_to_stale(admin):
    implement(admin, "AC-02")
    add_evidence(admin, "AC-02", "2026-01-01")
    con = main.db()
    assert next(r["state"] for r in main.coverage(con, main.all_controls(con)) if r["ref"] == "CC6.2") == "stale"


def test_one_current_control_covers_a_requirement_even_if_another_is_stale(admin):
    implement(admin, "AC-02"); implement(admin, "AC-03")                      # both map to CC6.2
    add_evidence(admin, "AC-02", "2026-01-01"); add_evidence(admin, "AC-03", "2026-12-10")
    con = main.db()
    assert next(r["state"] for r in main.coverage(con, main.all_controls(con)) if r["ref"] == "CC6.2") == "covered"


def test_out_of_scope_requirements_are_excluded_from_the_score(admin):
    total = lambda: int(__import__("re").search(r"(\d+) of (\d+) in-scope", admin.get("/").text).group(2))
    assert total() == 33
    a11 = rows("SELECT id FROM requirements WHERE ref='A1.1'")[0]["id"]
    admin.post(f"/requirements/{a11}/scope")
    assert total() == 34
    assert "scope_change" in audit_actions()


def test_adding_a_control_and_mapping_it(admin):
    r = admin.post("/controls", data={"code": "X-9", "title": "New control", "owner": "bob", "frequency_days": "30"})
    assert r.status_code == 303
    assert admin.post("/controls", data={"code": "X-9", "title": "dup"}).status_code == 400   # unique code
    page = admin.get(r.headers["location"])
    assert page.status_code == 200 and "New control" in page.text


def test_unowned_controls_are_flagged_on_dashboard(admin):
    assert "Controls without an owner" in admin.get("/").text


# ---------- evidence ----------

def test_owner_can_add_evidence_to_own_control_only(admin, owner, auditor):
    implement(admin, "AC-02", owner="BOB")                      # owner match is case-insensitive
    assert add_evidence(owner, "AC-02", "2026-12-01").status_code == 303
    assert add_evidence(owner, "AC-03", "2026-12-01").status_code == 403
    assert add_evidence(auditor, "AC-02", "2026-12-01").status_code == 403
    assert len(rows("SELECT 1 FROM evidence")) == 1


def test_uploader_is_taken_from_the_session_not_the_form(admin, owner):
    implement(admin, "AC-02", owner="bob")
    owner.post(f"/controls/{cid('AC-02')}/evidence", data={"note": "x", "uploaded_by": "alice", "collected_at": "2026-12-01"})
    assert rows("SELECT uploaded_by FROM evidence")[0]["uploaded_by"] == "bob"


def test_upload_is_stored_hashed_and_audited(admin, tmp_path):
    import hashlib
    payload = b"quarterly access review"
    r = add_evidence(admin, "AC-02", "2026-12-01", files={"file": ("review.pdf", payload)})
    assert r.status_code == 303
    ev = rows("SELECT * FROM evidence")[0]
    assert ev["filename"] == "review.pdf"
    d = rows("SELECT details FROM audit_log WHERE action='evidence_add'")[0]["details"]
    assert hashlib.sha256(payload).hexdigest() in d
    assert admin.get(f"/evidence/{ev['id']}/download").content == payload
    assert "evidence_download" in audit_actions()


@pytest.mark.parametrize("name", ["../../../etc/passwd", "..\\..\\x.txt", "a b;rm -rf.txt", "x" * 300 + ".pdf"])
def test_uploaded_filenames_cannot_escape_the_evidence_folder(admin, name):
    from app.db import EVIDENCE_DIR
    add_evidence(admin, "AC-02", "2026-12-01", files={"file": (name, b"x")})
    stored = rows("SELECT stored_path FROM evidence")[0]["stored_path"]
    path = (EVIDENCE_DIR / stored).resolve()
    # exactly <control id>/<file>: one directory level, directly inside the evidence folder
    assert path.is_file() and path.parent.parent == EVIDENCE_DIR.resolve() and stored.count("/") == 1
    assert len(path.name) < 120


def test_download_refuses_traversal_even_if_the_database_is_poisoned(admin):
    from app import db
    k = db.connect()
    k.execute("INSERT INTO evidence(control_id,filename,stored_path,collected_at) VALUES (1,'x','../grc.db','2026-12-01')")
    k.commit(); k.close()
    assert admin.get(f"/evidence/{rows('SELECT id FROM evidence')[0]['id']}/download").status_code == 404


def test_evidence_validation(admin):
    assert add_evidence(admin, "AC-02", "not-a-date").status_code == 400
    assert admin.post(f"/controls/{cid('AC-02')}/evidence", data={"collected_at": "2026-12-01"}).status_code == 400   # nothing supplied
    assert admin.post("/controls/9999/evidence", data={"note": "x"}).status_code == 404


def test_download_requires_login():
    from conftest import new_client
    assert new_client().get("/evidence/1/download").status_code == 303


# ---------- risks ----------

def test_risk_scoring_levels_and_heatmap(admin):
    def make(l, i):
        admin.post("/risks", data={"title": f"r{l}{i}", "likelihood": l, "impact": i, "treatment": "mitigate"})
        return next(r for r in main.risk_rows(main.db(), main.all_controls(main.db())) if r["title"] == f"r{l}{i}")
    assert (make(5, 3)["score"], make(5, 3)["level"]) == (15, "high")
    assert make(4, 2)["level"] == "medium"           # 8
    assert make(2, 3)["level"] == "low"              # 6
    assert admin.get("/risks").status_code == 200


def test_risk_status_toggle_and_validation(admin):
    assert admin.post("/risks/1/status", data={"status": "bogus"}).status_code == 400
    assert admin.post("/risks/999/status", data={"status": "closed"}).status_code == 404
    admin.post("/risks/1/status", data={"status": "closed"})
    assert rows("SELECT status FROM risks WHERE id=1")[0]["status"] == "closed"


def test_risk_counts_healthy_mitigating_controls(admin):
    implement(admin, "AC-01"); add_evidence(admin, "AC-01", "2026-12-10")
    r = next(r for r in main.risk_rows(main.db(), main.all_controls(main.db())) if r["title"].startswith("Credential"))
    assert (r["healthy"], len(r["controls"])) == (1, 2)


# ---------- export ----------

def test_export_contains_only_in_scope_requirements_and_neutralises_formulas(admin):
    admin.post("/controls", data={"code": "F-1", "title": "=SUM(A1)", "owner": "+evil", "frequency_days": "30"})
    body = admin.get("/export.csv").text
    assert body.startswith("ref,requirement,code,control")
    assert "A1.1" not in body and "CC6.1" in body
    assert ",=SUM" not in body


def test_dashboard_and_pages_render_with_data(admin, auditor):
    implement(admin, "AC-02"); add_evidence(admin, "AC-02", "2026-12-01")
    for c in (admin, auditor):
        for p in ("/", "/requirements", "/controls", f"/controls/{cid('AC-02')}", "/risks", "/policies"):
            assert c.get(p).status_code == 200, p
