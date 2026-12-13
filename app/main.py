import csv
import hashlib
import io
import json
import os
import re
import time
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from urllib.parse import urlparse

from contextlib import asynccontextmanager
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import acks, audit, auth, mailer, mfa, remind

from . import seed
from .db import EVIDENCE_DIR, connect, init

TRANSPORT = os.environ.get("GRC_TRANSPORT")  # set by `python -m app.serve`
if TRANSPORT not in ("tls", "proxy", "http-dev"):
    raise RuntimeError("Start the app with `python -m app.serve` (HTTPS). For local development over plain HTTP: "
                       "GRC_ALLOW_HTTP=1 python -m app.serve")
SECURE = TRANSPORT != "http-dev"
REQUIRE_MFA = os.environ.get("GRC_REQUIRE_MFA", "1") != "0"
MFA_PENDING_SECONDS = 300

@asynccontextmanager
async def lifespan(_app):
    init()
    seed.main()
    yield


app = FastAPI(title="Small GRC", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.add_middleware(SessionMiddleware, secret_key=auth.secret_key(),
                   session_cookie="__Host-grc_session" if SECURE else "grc_session",  # __Host- needs Secure+Path=/
                   same_site="strict", https_only=SECURE, max_age=8 * 3600)
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
DUE_SOON_DAYS = 14


def db():
    return connect()


def today() -> date:
    return date.today()



# ---------- auth ----------

class NeedLogin(Exception):
    pass


class NeedMfaSetup(Exception):
    pass


@app.exception_handler(NeedMfaSetup)
async def _need_mfa_setup(request: Request, exc: NeedMfaSetup):
    return RedirectResponse("/account/mfa", status_code=303)


@app.exception_handler(NeedLogin)
async def _need_login(request: Request, exc: NeedLogin):
    return RedirectResponse("/login", status_code=303)


@app.middleware("http")
async def same_origin_posts(request: Request, call_next):
    """CSRF defence in depth (cookie is also SameSite=strict): state-changing requests
    from a browser must come from this host."""
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        src = request.headers.get("origin") or request.headers.get("referer")
        if src and urlparse(src).netloc != request.headers.get("host"):
            return Response("Cross-origin request blocked", status_code=403)
    resp = await call_next(request)
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    resp.headers.setdefault("Content-Security-Policy",
                            "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
    resp.headers.setdefault("Cache-Control", "no-store")
    if SECURE:
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return resp


def current_user(request: Request):
    uid, pwv = request.session.get("uid"), request.session.get("pwv")
    row = db().execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone() if uid else None
    # pwv ties the session to the current password hash: changing a password logs out other sessions
    if (not row or pwv != row["password_hash"][-16:] or request.session.get("sver") != row["sess_ver"]
            or (row["totp_enabled"] and not request.session.get("mfa"))):
        if uid:  # a stale/invalid login; leave an in-progress MFA step (mfa_uid) alone so other tabs can't wipe it
            request.session.clear()
        raise NeedLogin()
    request.state.user = dict(row)
    if REQUIRE_MFA and not row["totp_enabled"] and not request.url.path.startswith("/account/mfa"):
        raise NeedMfaSetup()  # must enrol before using anything else
    return request.state.user


def admin_only(user=Depends(current_user)):
    if user["role"] != "admin":
        raise HTTPException(403, "Admin role required")
    return user


AUTH, ADMIN = Depends(current_user), Depends(admin_only)


def can_add_evidence(user, control_owner) -> bool:
    if user["role"] == "admin":
        return True
    return user["role"] == "owner" and (control_owner or "").strip().lower() == user["username"].lower()


def _start_session(request: Request, row, mfa_done: bool = False):
    request.session.clear()  # new session on login (no fixation)
    request.session["uid"] = row["id"]
    request.session["pwv"] = row["password_hash"][-16:]
    request.session["sver"] = row["sess_ver"]
    request.session["mfa"] = bool(mfa_done)


def control_snapshot(con, cid):
    r = con.execute("SELECT code,title,description,owner,frequency_days,status FROM controls WHERE id=?", (cid,)).fetchone()
    if not r:
        return None
    d = dict(r)
    d["requirements"] = [x["ref"] for x in con.execute(
        """SELECT q.ref FROM control_requirements cr JOIN requirements q ON q.id=cr.requirement_id
           WHERE cr.control_id=? ORDER BY q.id""", (cid,))]
    return d


def _audit_viewer(user=Depends(current_user)):
    if user["role"] not in ("admin", "auditor"):
        raise HTTPException(403, "Audit log is visible to admins and auditors")
    return user


AUDIT_VIEW = Depends(_audit_viewer)


# ---------- policy acknowledgements ----------

def ack_rows(con, user_id=None):
    return acks.ack_rows(con, user_id, today())


def _valid_date(v: str, field: str):
    if not v:
        return None
    try:
        date.fromisoformat(v)
    except ValueError:
        raise HTTPException(400, f"Bad date for {field}")
    return v


# ---------- domain logic ----------

def control_health(c, latest: str | None) -> dict:
    """Return {state, due, label}. States: unowned, planned, no_evidence, stale, due_soon, current."""
    if c["status"] != "implemented":
        return {"state": "planned", "due": None}
    if not latest:
        return {"state": "no_evidence", "due": None}
    due = date.fromisoformat(latest) + timedelta(days=c["frequency_days"])
    if due < today():
        return {"state": "stale", "due": due.isoformat()}
    if (due - today()).days <= DUE_SOON_DAYS:
        return {"state": "due_soon", "due": due.isoformat()}
    return {"state": "current", "due": due.isoformat()}


def all_controls(con):
    rows = con.execute(
        """SELECT c.*, (SELECT MAX(collected_at) FROM evidence e WHERE e.control_id=c.id) AS latest
           FROM controls c ORDER BY c.code""").fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d.update(control_health(r, r["latest"]))
        d["unowned"] = not (r["owner"] or "").strip()
        out.append(d)
    return out


def coverage(con, controls):
    """Per in-scope requirement: covered iff some mapped control is implemented AND (current|due_soon)."""
    by_id = {c["id"]: c for c in controls}
    reqs = con.execute("SELECT * FROM requirements ORDER BY id").fetchall()
    maps = {}
    for m in con.execute("SELECT * FROM control_requirements"):
        maps.setdefault(m["requirement_id"], []).append(m["control_id"])
    out = []
    for r in reqs:
        cs = [by_id[i] for i in maps.get(r["id"], [])]
        if not cs:
            state = "no_control"
        elif any(c["state"] in ("current", "due_soon") for c in cs):
            state = "covered"
        elif any(c["state"] == "stale" for c in cs):
            state = "stale"
        else:
            state = "gap"
        out.append({**dict(r), "controls": cs, "state": state})
    return out


def risk_rows(con, controls):
    by_id = {c["id"]: c for c in controls}
    links = {}
    for l in con.execute("SELECT * FROM risk_controls"):
        links.setdefault(l["risk_id"], []).append(by_id[l["control_id"]])
    out = []
    for r in con.execute("SELECT * FROM risks ORDER BY likelihood*impact DESC, id"):
        cs = links.get(r["id"], [])
        d = dict(r)
        d["score"] = r["likelihood"] * r["impact"]
        d["level"] = "high" if d["score"] >= 15 else "medium" if d["score"] >= 8 else "low"
        d["controls"] = cs
        d["healthy"] = sum(1 for c in cs if c["state"] in ("current", "due_soon"))
        d["overdue_review"] = bool(r["review_date"]) and r["review_date"] < today().isoformat()
        out.append(d)
    return out


def render(request, name, _status=200, **ctx):
    ctx.setdefault("today", today().isoformat())
    ctx.setdefault("user", getattr(request.state, "user", None))
    ctx.setdefault("mfa_required", REQUIRE_MFA)
    u = ctx["user"]
    ctx.setdefault("ack_todo", sum(1 for r in ack_rows(db(), u["id"]) if r["state"] != "acknowledged") if u else 0)
    return templates.TemplateResponse(request, name, ctx, status_code=_status)


def back(url):
    return RedirectResponse(url, status_code=303)


# ---------- pages ----------

@app.get("/", dependencies=[AUTH])
def dashboard(request: Request):
    con = db()
    controls = all_controls(con)
    cov = [r for r in coverage(con, controls) if r["in_scope"]]
    risks = risk_rows(con, controls)
    policies = con.execute("SELECT * FROM policies ORDER BY title").fetchall()
    counts = {k: sum(1 for c in controls if c["state"] == k)
              for k in ("planned", "no_evidence", "stale", "due_soon", "current")}
    covered = sum(1 for r in cov if r["state"] == "covered")
    cats = {}
    for r in cov:
        c = cats.setdefault(r["category"], [0, 0])
        c[1] += 1
        c[0] += r["state"] == "covered"
    policy_issues = [p for p in policies if not p["approved_at"] or (p["next_review"] and p["next_review"] < today().isoformat())]
    me = request.state.user
    all_acks = ack_rows(con) if me["role"] in ("admin", "auditor") else []
    ack_summary = {}
    for r in all_acks:
        s_ = ack_summary.setdefault(r["policy"]["id"], {"title": r["policy"]["title"], "id": r["policy"]["id"], "overdue": 0, "pending": 0, "total": 0})
        s_["total"] += 1
        if r["state"] in ("overdue", "pending"):
            s_[r["state"]] += 1
    attention = {
        "my_acks": [r for r in ack_rows(con, me["id"]) if r["state"] != "acknowledged"],
        "acks": [v for v in ack_summary.values() if v["overdue"] or v["pending"]],
        "unowned": [c for c in controls if c["unowned"]],
        "stale": [c for c in controls if c["state"] in ("stale", "no_evidence")],
        "due_soon": [c for c in controls if c["state"] == "due_soon"],
        "high_risks": [r for r in risks if r["level"] == "high" and r["status"] == "open"],
        "risk_reviews": [r for r in risks if r["overdue_review"]],
        "policies": policy_issues,
        "gaps": [r for r in cov if r["state"] in ("no_control", "gap", "stale")],
    }
    return render(request, "dashboard.html", counts=counts, covered=covered, total=len(cov),
                  pct=round(100 * covered / len(cov)) if cov else 0, cats=cats, attention=attention)


@app.get("/requirements", dependencies=[AUTH])
def requirements(request: Request):
    con = db()
    return render(request, "requirements.html", reqs=coverage(con, all_controls(con)))


@app.post("/requirements/{rid}/scope", dependencies=[ADMIN])
def toggle_scope(request: Request, rid: int):
    con = db()
    r = con.execute("SELECT ref, in_scope FROM requirements WHERE id=?", (rid,)).fetchone()
    if not r:
        raise HTTPException(404)
    con.execute("UPDATE requirements SET in_scope = 1 - in_scope WHERE id=?", (rid,))
    audit.log(con, request, "scope_change", "requirement", rid,
              f"{'Removed' if r['in_scope'] else 'Added'} {r['ref']} {'from' if r['in_scope'] else 'to'} audit scope",
              {"in_scope": [r["in_scope"], 1 - r["in_scope"]]})
    con.commit()
    return back("/requirements")


@app.get("/controls", dependencies=[AUTH])
def controls_list(request: Request):
    con = db()
    return render(request, "controls.html", controls=all_controls(con))


@app.post("/controls", dependencies=[ADMIN])
def control_create(request: Request, code: str = Form(...), title: str = Form(...), owner: str = Form(""),
                   frequency_days: int = Form(90)):
    con = db()
    try:
        cur = con.execute("INSERT INTO controls(code,title,owner,frequency_days) VALUES (?,?,?,?)",
                          (code.strip(), title.strip(), owner.strip(), frequency_days))
    except Exception:
        raise HTTPException(400, "Control code must be unique")
    audit.log(con, request, "create", "control", cur.lastrowid, f"Created control {code.strip()} \u201c{title.strip()}\u201d",
              {"owner": [None, owner.strip()], "frequency_days": [None, frequency_days]})
    con.commit()
    return back(f"/controls/{cur.lastrowid}")


@app.get("/controls/{cid}", dependencies=[AUTH])
def control_detail(request: Request, cid: int):
    con = db()
    controls = all_controls(con)
    c = next((x for x in controls if x["id"] == cid), None)
    if not c:
        raise HTTPException(404)
    mapped = {r["requirement_id"] for r in con.execute(
        "SELECT requirement_id FROM control_requirements WHERE control_id=?", (cid,))}
    reqs = con.execute("SELECT * FROM requirements ORDER BY id").fetchall()
    ev = con.execute("SELECT * FROM evidence WHERE control_id=? ORDER BY collected_at DESC, id DESC", (cid,)).fetchall()
    risks = con.execute("""SELECT r.* FROM risks r JOIN risk_controls rc ON rc.risk_id=r.id
                           WHERE rc.control_id=?""", (cid,)).fetchall()
    return render(request, "control.html", c=c, reqs=reqs, mapped=mapped, evidence=ev, risks=risks,
                  can_evidence=can_add_evidence(request.state.user, c["owner"]),
                  users=con.execute("SELECT username FROM users WHERE active=1 ORDER BY username").fetchall())


@app.post("/controls/{cid}", dependencies=[ADMIN])
async def control_update(request: Request, cid: int):
    form = await request.form()
    con = db()
    before = control_snapshot(con, cid)
    if not before:
        raise HTTPException(404)
    con.execute("""UPDATE controls SET title=?, description=?, owner=?, frequency_days=?, status=? WHERE id=?""",
                (form["title"], form.get("description", ""), form.get("owner", "").strip(),
                 int(form["frequency_days"]), form["status"], cid))
    con.execute("DELETE FROM control_requirements WHERE control_id=?", (cid,))
    con.executemany("INSERT INTO control_requirements VALUES (?,?)",
                    [(cid, int(r)) for r in form.getlist("req")])
    after = control_snapshot(con, cid)
    diff = audit.changed(before, after)
    if diff:
        audit.log(con, request, "update", "control", cid, f"Updated control {before['code']}: " + ", ".join(diff), diff)
    con.commit()
    return back(f"/controls/{cid}")


def _safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", Path(name or "file").name)[:100] or "file"


@app.post("/controls/{cid}/evidence", dependencies=[AUTH])
async def evidence_add(request: Request, cid: int, note: str = Form(""), link: str = Form(""),
                       collected_at: str = Form(""), file: UploadFile | None = File(None)):
    con = db()
    ctl = con.execute("SELECT owner FROM controls WHERE id=?", (cid,)).fetchone()
    if not ctl:
        raise HTTPException(404)
    if not can_add_evidence(request.state.user, ctl["owner"]):
        raise HTTPException(403, "Only admins or the control's owner can add evidence")
    uploaded_by = request.state.user["username"]
    when = collected_at or today().isoformat()
    try:
        date.fromisoformat(when)
    except ValueError:
        raise HTTPException(400, "Bad date")
    filename = stored = sha256 = None
    if file and file.filename:
        filename = _safe_name(file.filename)
        folder = EVIDENCE_DIR / str(cid)
        folder.mkdir(parents=True, exist_ok=True)
        stored = f"{cid}/{uuid.uuid4().hex[:8]}_{filename}"
        data = await file.read()
        sha256 = hashlib.sha256(data).hexdigest()
        (EVIDENCE_DIR / stored).write_bytes(data)
    if not (stored or link.strip() or note.strip()):
        raise HTTPException(400, "Provide a file, a link, or a note")
    cur = con.execute("""INSERT INTO evidence(control_id,filename,stored_path,link,note,collected_at,uploaded_by)
                   VALUES (?,?,?,?,?,?,?)""", (cid, filename, stored, link.strip(), note.strip(), when, uploaded_by))
    code = con.execute("SELECT code FROM controls WHERE id=?", (cid,)).fetchone()["code"]
    audit.log(con, request, "evidence_add", "evidence", cur.lastrowid,
              f"Added evidence to {code}" + (f": {filename}" if filename else ""),
              detail={"control": code, "collected_at": when, "filename": filename, "link": link.strip() or None,
                      "note": note.strip() or None, "sha256": sha256})
    con.commit()
    return back(f"/controls/{cid}")


@app.get("/evidence/{eid}/download", dependencies=[AUTH])
def evidence_download(request: Request, eid: int):
    con = db()
    row = con.execute("SELECT * FROM evidence WHERE id=?", (eid,)).fetchone()
    if not row or not row["stored_path"]:
        raise HTTPException(404)
    path = (EVIDENCE_DIR / row["stored_path"]).resolve()
    if EVIDENCE_DIR.resolve() not in path.parents or not path.exists():
        raise HTTPException(404)
    audit.log(con, request, "evidence_download", "evidence", eid, f"Downloaded evidence file {row['filename']}")
    con.commit()
    return FileResponse(path, filename=row["filename"])


@app.get("/risks", dependencies=[AUTH])
def risks_page(request: Request):
    con = db()
    controls = all_controls(con)
    risks = risk_rows(con, controls)
    grid = {(l, i): [] for l in range(1, 6) for i in range(1, 6)}
    for r in risks:
        if r["status"] == "open":
            grid[(r["likelihood"], r["impact"])].append(r)
    return render(request, "risks.html", risks=risks, controls=controls, grid=grid)


@app.post("/risks", dependencies=[ADMIN])
async def risk_create(request: Request):
    f = await request.form()
    con = db()
    cur = con.execute("""INSERT INTO risks(title,description,likelihood,impact,owner,treatment,review_date)
                         VALUES (?,?,?,?,?,?,?)""",
                      (f["title"], f.get("description", ""), int(f["likelihood"]), int(f["impact"]),
                       f.get("owner", ""), f["treatment"], f.get("review_date") or None))
    con.executemany("INSERT INTO risk_controls VALUES (?,?)", [(cur.lastrowid, int(c)) for c in f.getlist("control")])
    audit.log(con, request, "create", "risk", cur.lastrowid, f"Created risk \u201c{f['title']}\u201d",
              {"likelihood": [None, int(f["likelihood"])], "impact": [None, int(f["impact"])],
               "treatment": [None, f["treatment"]], "controls": [None, len(f.getlist("control"))]})
    con.commit()
    return back("/risks")


@app.post("/risks/{rid}/status", dependencies=[ADMIN])
def risk_status(request: Request, rid: int, status: str = Form(...)):
    if status not in ("open", "closed"):
        raise HTTPException(400)
    con = db()
    r = con.execute("SELECT title, status FROM risks WHERE id=?", (rid,)).fetchone()
    if not r:
        raise HTTPException(404)
    con.execute("UPDATE risks SET status=? WHERE id=?", (status, rid))
    if r["status"] != status:
        audit.log(con, request, "status_change", "risk", rid, f"Risk \u201c{r['title']}\u201d {r['status']} \u2192 {status}",
                  {"status": [r["status"], status]})
    con.commit()
    return back("/risks")


@app.get("/policies", dependencies=[AUTH])
def policies_page(request: Request):
    con = db()
    me = request.state.user
    rows = con.execute("SELECT * FROM policies ORDER BY title").fetchall()
    mine = {r["policy"]["id"]: r for r in ack_rows(con, me["id"])}
    progress = {}
    if me["role"] in ("admin", "auditor"):
        for r in ack_rows(con):
            p_ = progress.setdefault(r["policy"]["id"], [0, 0])
            p_[1] += 1
            p_[0] += r["state"] == "acknowledged"
    return render(request, "policies.html", policies=rows, mine=mine, progress=progress)


@app.post("/policies", dependencies=[ADMIN])
def policy_save(request: Request, id: int | None = Form(None), title: str = Form(...), owner: str = Form(""),
                version: str = Form("1.0"), approved_at: str = Form(""), next_review: str = Form(""),
                link: str = Form(""), ack_required: str = Form("")):
    con = db()
    vals = (title.strip(), owner, version.strip() or "1.0", _valid_date(approved_at, "approved"),
            _valid_date(next_review, "next review"), link, 1 if ack_required else 0)
    new = dict(zip(("title", "owner", "version", "approved_at", "next_review", "link", "ack_required"), vals))
    if id:
        old = con.execute("SELECT title,owner,version,approved_at,next_review,link,ack_required,ack_open_at FROM policies WHERE id=?", (id,)).fetchone()
        if not old:
            raise HTTPException(404)
        opens_new_window = (new["version"] != old["version"] or (not old["approved_at"] and new["approved_at"])
                            or (not old["ack_required"] and new["ack_required"]))
        open_at = today().isoformat() if opens_new_window else old["ack_open_at"]
        con.execute("UPDATE policies SET title=?,owner=?,version=?,approved_at=?,next_review=?,link=?,ack_required=?,ack_open_at=? WHERE id=?", (*vals, open_at, id))
        old = {k: old[k] for k in new}  # audit only the editable fields
        diff = audit.changed(dict(old), new)
        if diff:
            extra = " (everyone must re-acknowledge)" if "version" in diff and new["ack_required"] and new["approved_at"] else ""
            audit.log(con, request, "update", "policy", id, f"Updated policy \u201c{old['title']}\u201d: " + ", ".join(diff) + extra, diff)
    else:
        cur = con.execute("INSERT INTO policies(title,owner,version,approved_at,next_review,link,ack_required,ack_open_at) VALUES (?,?,?,?,?,?,?,?)",
                          (*vals, today().isoformat() if vals[3] and vals[6] else None))
        audit.log(con, request, "create", "policy", cur.lastrowid, f"Created policy \u201c{title}\u201d")
    con.commit()
    return back("/policies")


@app.get("/policies/acks.csv", dependencies=[AUDIT_VIEW])
def acks_csv(request: Request, view: str = "status"):
    """view=status: current state per user x policy. view=history: every acknowledgement ever recorded."""
    con = db()
    safe = lambda row: [("'" + v) if isinstance(v, str) and v and v[0] in "=+-@" else v for v in row]  # spreadsheet formula guard
    buf = io.StringIO()
    w = csv.writer(buf)
    name = "history" if view == "history" else "status"
    if view == "history":
        w.writerow(["ack_id", "acknowledged_at_utc", "username", "role", "policy", "version_acknowledged", "ip"])
        for r in con.execute("""SELECT a.id, a.acknowledged_at, u.username, u.role, p.title, a.version, a.ip FROM policy_acks a
                                JOIN users u ON u.id=a.user_id JOIN policies p ON p.id=a.policy_id ORDER BY a.id"""):
            w.writerow(safe(tuple(r)))
    else:
        w.writerow(["username", "role", "policy", "current_version", "state", "last_acknowledged", "valid_until", "due"])
        for r in ack_rows(con):
            w.writerow(safe([r["user"]["username"], r["user"]["role"], r["policy"]["title"], r["policy"]["version"],
                             r["state"], r["at"] or "", r["until"] or "", r["due"] or ""]))
    audit.log(con, request, "export", "export", None, f"Exported policy acknowledgements ({name})")
    con.commit()
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=policy-acknowledgements-{name}.csv"})


@app.get("/policies/{pid}", dependencies=[AUTH])
def policy_detail(request: Request, pid: int, error: str = ""):
    con = db()
    me = request.state.user
    p = con.execute("SELECT * FROM policies WHERE id=?", (pid,)).fetchone()
    if not p:
        raise HTTPException(404)
    mine = next((r for r in ack_rows(con, me["id"]) if r["policy"]["id"] == pid), None)
    everyone = history = None
    if me["role"] in ("admin", "auditor"):
        everyone = [r for r in ack_rows(con) if r["policy"]["id"] == pid]
        history = con.execute("""SELECT a.*, u.username FROM policy_acks a JOIN users u ON u.id=a.user_id
                                 WHERE a.policy_id=? ORDER BY a.id DESC LIMIT 100""", (pid,)).fetchall()
    msgs = {"changed": "This policy was updated while you had it open. Please review it again.",
            "agree": "Tick the box to confirm you have read and agree to the policy."}
    return render(request, "policy.html", p=p, mine=mine, everyone=everyone, history=history, error=msgs.get(error))


@app.post("/policies/{pid}/acknowledge", dependencies=[AUTH])
def policy_acknowledge(request: Request, pid: int, version: str = Form(""), agree: str = Form("")):
    me = request.state.user
    con = db()
    p = con.execute("SELECT * FROM policies WHERE id=?", (pid,)).fetchone()
    if not p:
        raise HTTPException(404)
    if not p["ack_required"] or not p["approved_at"]:
        raise HTTPException(400, "This policy does not require acknowledgement (yet)")
    if version != p["version"]:
        return back(f"/policies/{pid}?error=changed")  # you must acknowledge what you actually saw
    if agree != "1":
        return back(f"/policies/{pid}?error=agree")
    state = next((r for r in ack_rows(con, me["id"]) if r["policy"]["id"] == pid), None)
    if state and state["state"] == "acknowledged":
        return back(f"/policies/{pid}")  # already current: don't create duplicate records
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    cur = con.execute("INSERT INTO policy_acks(policy_id,user_id,version,acknowledged_at,ip) VALUES (?,?,?,?,?)",
                      (pid, me["id"], p["version"], now, request.client.host if request.client else ""))
    audit.log(con, request, "policy_ack", "policy", pid, f"Acknowledged policy \u201c{p['title']}\u201d v{p['version']}",
              detail={"version": p["version"], "ack_id": cur.lastrowid, "renewal": bool(state and state["renewal"])})
    con.commit()
    return back(f"/policies/{pid}")


@app.get("/export.csv", dependencies=[AUTH])
def export_csv(request: Request):
    """Audit package: one row per requirement x control x evidence item."""
    con = db()
    rows = con.execute("""
        SELECT r.ref, r.title AS requirement, c.code, c.title AS control, c.owner, c.status, c.frequency_days,
               e.collected_at, e.filename, e.link, e.note, e.uploaded_by
        FROM requirements r
        LEFT JOIN control_requirements cr ON cr.requirement_id=r.id
        LEFT JOIN controls c ON c.id=cr.control_id
        LEFT JOIN evidence e ON e.control_id=c.id
        WHERE r.in_scope=1 ORDER BY r.id, c.code, e.collected_at""").fetchall()
    audit.log(con, request, "export", "export", None, "Exported SOC 2 audit package (CSV)")
    con.commit()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(rows[0].keys() if rows else [])
    for r in rows:
        # neutralise spreadsheet formula injection in user-entered text
        w.writerow([("'" + v) if isinstance(v, str) and v and v[0] in "=+-@" else v for v in tuple(r)])
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": "attachment; filename=soc2-audit-export.csv"})


# ---------- login / users ----------

@app.get("/login")
def login_form(request: Request):
    n = db().execute("SELECT COUNT(*) FROM users").fetchone()[0]
    return render(request, "login.html", error=None, no_users=(n == 0))


@app.post("/login")
def login(request: Request, username: str = Form(""), password: str = Form("")):
    key = (username.strip().lower(), request.client.host if request.client else "")
    if auth.throttled(key):
        con = db(); audit.log(con, request, "login_blocked", "user", None, "Login attempt blocked by throttle", actor=username.strip()[:64] or "?"); con.commit()
        return render(request, "login.html", error="Too many attempts. Try again in a few minutes.", no_users=False, _status=429)
    row = db().execute("SELECT * FROM users WHERE username=? AND active=1", (username.strip(),)).fetchone()
    ok = auth.verify_password(password, row["password_hash"] if row else auth.DUMMY_HASH)  # constant-ish time
    if not (row and ok):
        auth.record_failure(key)
        con = db(); audit.log(con, request, "login_failed", "user", row["id"] if row else None,
                              "Failed login" + ("" if row else " (unknown user)"), actor=username.strip()[:64] or "?"); con.commit()
        return render(request, "login.html", error="Invalid username or password.", no_users=False)
    auth.clear_failures(key)
    if row["totp_enabled"]:
        # password OK, second factor still pending: a short-lived half-session that grants no access
        request.session.clear()
        request.session["mfa_uid"] = row["id"]
        request.session["mfa_pwv"] = row["password_hash"][-16:]
        request.session["mfa_ts"] = int(time.time())
        return back("/login/mfa")
    con = db(); audit.log(con, request, "login", "user", row["id"], "Logged in (no MFA enrolled)", actor=row["username"]); con.commit()
    _start_session(request, row)
    return back("/")


@app.post("/logout")
def logout(request: Request):
    uid = request.session.get("uid")
    row = db().execute("SELECT username FROM users WHERE id=?", (uid,)).fetchone() if uid else None
    if row:
        con = db(); audit.log(con, request, "logout", "user", uid, "Logged out", actor=row["username"]); con.commit()
    request.session.clear()
    return back("/login")


@app.get("/account", dependencies=[AUTH])
def account(request: Request):
    return render(request, "account.html", msg=None, error=None)


@app.post("/account/password", dependencies=[AUTH])
def account_password(request: Request, current: str = Form(...), new: str = Form(...), confirm: str = Form(...)):
    u = request.state.user
    err = None
    if not auth.verify_password(current, u["password_hash"]):
        err = "Current password is wrong."
    elif new != confirm:
        err = "New passwords differ."
    else:
        err = auth.check_password_policy(new)
    if err:
        return render(request, "account.html", msg=None, error=err)
    con = db()
    new_hash = auth.hash_password(new)
    con.execute("UPDATE users SET password_hash=? WHERE id=?", (new_hash, u["id"]))
    audit.log(con, request, "password_change", "user", u["id"], "Changed own password")
    con.commit()
    _start_session(request, {**u, "password_hash": new_hash}, mfa_done=bool(u["totp_enabled"]))
    return render(request, "account.html", msg="Password changed.", error=None)


def _active_admins(con, excluding=None):
    q, a = "SELECT COUNT(*) FROM users WHERE role='admin' AND active=1", []
    if excluding:
        q += " AND id != ?"; a.append(excluding)
    return con.execute(q, a).fetchone()[0]


@app.get("/users", dependencies=[ADMIN])
def users_page(request: Request, error: str = ""):
    rows = db().execute("SELECT id, username, role, active, created_at, totp_enabled, email FROM users ORDER BY username").fetchall()
    return render(request, "users.html", users=rows, roles=auth.ROLES, error=error)


@app.post("/users", dependencies=[ADMIN])
def user_create(request: Request, username: str = Form(...), role: str = Form(...), password: str = Form(...)):
    username = username.strip()
    err = (None if auth.USERNAME_RE.match(username) else "Username: 2-64 chars of letters, digits . _ @ -") \
        or (None if role in auth.ROLES else "Bad role") or auth.check_password_policy(password)
    if err:
        return back("/users?error=" + err.replace(" ", "+"))
    con = db()
    try:
        con.execute("INSERT INTO users(username,password_hash,role) VALUES (?,?,?)",
                    (username, auth.hash_password(password), role))
    except Exception:
        return back("/users?error=Username+already+exists")
    uid = con.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()["id"]
    audit.log(con, request, "user_create", "user", uid, f"Created user {username} ({role})", {"role": [None, role]})
    con.commit()
    return back("/users")


@app.post("/users/{uid}", dependencies=[ADMIN])
def user_update(request: Request, uid: int, role: str = Form(...), active: str = Form("")):
    if role not in auth.ROLES:
        raise HTTPException(400)
    want_active = 1 if active == "1" else 0
    con = db()
    if (role != "admin" or not want_active) and _active_admins(con, excluding=uid) == 0 \
            and con.execute("SELECT role FROM users WHERE id=?", (uid,)).fetchone()["role"] == "admin":
        return back("/users?error=Cannot+demote+or+deactivate+the+last+active+admin")
    old = con.execute("SELECT username, role, active FROM users WHERE id=?", (uid,)).fetchone()
    if not old:
        raise HTTPException(404)
    con.execute("UPDATE users SET role=?, active=? WHERE id=?", (role, want_active, uid))
    diff = audit.changed({"role": old["role"], "active": old["active"]}, {"role": role, "active": want_active})
    if diff:
        audit.log(con, request, "user_update", "user", uid, f"Updated user {old['username']}: " + ", ".join(diff), diff)
    con.commit()
    return back("/users")


@app.post("/users/{uid}/password", dependencies=[ADMIN])
def user_reset_password(request: Request, uid: int, password: str = Form(...)):
    if (err := auth.check_password_policy(password)):
        return back("/users?error=" + err.replace(" ", "+"))
    con = db()
    t = con.execute("SELECT username FROM users WHERE id=?", (uid,)).fetchone()
    if not t:
        raise HTTPException(404)
    con.execute("UPDATE users SET password_hash=? WHERE id=?", (auth.hash_password(password), uid))
    audit.log(con, request, "password_reset", "user", uid, f"Admin reset password for {t['username']}")
    con.commit()
    return back("/users")


# ---------- audit log viewer ----------

PAGE = 50


def _audit_query(f):
    where, args = [], []
    for col, key in (("actor", "actor"), ("entity_type", "etype"), ("action", "action")):
        if f.get(key):
            where.append(f"{col} = ?"); args.append(f[key])
    if f.get("q"):
        where.append("summary LIKE ? ESCAPE '\\'")
        args.append("%" + f["q"].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    if f.get("date_from"):
        where.append("ts >= ?"); args.append(f["date_from"])
    if f.get("date_to"):
        where.append("ts < ?"); args.append((date.fromisoformat(f["date_to"]) + timedelta(days=1)).isoformat())
    return (" WHERE " + " AND ".join(where)) if where else "", args


def _clean_filters(request: Request):
    q = request.query_params
    f = {k: q.get(k, "").strip() for k in ("actor", "etype", "action", "q", "date_from", "date_to")}
    for k in ("date_from", "date_to"):
        try:
            if f[k]:
                date.fromisoformat(f[k])
        except ValueError:
            f[k] = ""
    return f


@app.get("/audit", dependencies=[AUDIT_VIEW])
def audit_page(request: Request, page: int = 1):
    con = db()
    f = _clean_filters(request)
    where, args = _audit_query(f)
    total = con.execute("SELECT COUNT(*) FROM audit_log" + where, args).fetchone()[0]
    page = max(1, page)
    rows = con.execute("SELECT * FROM audit_log" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
                       [*args, PAGE, (page - 1) * PAGE]).fetchall()
    parsed = []
    for r in rows:
        d = dict(r)
        try:
            d["body"] = json.loads(r["details"]) if r["details"] else {}
        except ValueError:
            d["body"] = {}
        parsed.append(d)
    ok, n, head, msg = audit.verify(con)
    opts = {k: [x[0] for x in con.execute(f"SELECT DISTINCT {c} FROM audit_log ORDER BY 1")]
            for k, c in (("actors", "actor"), ("etypes", "entity_type"), ("actions", "action"))}
    qs = "&".join(f"{k}={v}" for k, v in f.items() if v)
    return render(request, "audit.html", rows=parsed, total=total, page=page, pages=max(1, -(-total // PAGE)),
                  f=f, opts=opts, verified=ok, checked=n, head=head, problem=msg, qs=qs)


@app.get("/audit.csv", dependencies=[AUDIT_VIEW])
def audit_csv(request: Request):
    con = db()
    where, args = _audit_query(_clean_filters(request))
    rows = con.execute("SELECT id,ts,actor,ip,action,entity_type,entity_id,summary,details,prev_hash,hash FROM audit_log"
                       + where + " ORDER BY id", args).fetchall()
    audit.log(con, request, "export", "export", None, f"Exported audit log ({len(rows)} entries)")
    con.commit()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "ts_utc", "actor", "ip", "action", "entity_type", "entity_id", "summary", "details", "prev_hash", "hash"])
    for r in rows:
        w.writerow([("'" + v) if isinstance(v, str) and v and v[0] in "=+-@" else v for v in tuple(r)])
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": "attachment; filename=audit-log.csv"})


# ---------- MFA ----------

def _consume_second_factor(con, row, code):
    """Accept a TOTP code (once per time step) or a single-use recovery code. Returns the method or None.
    Must be followed by con.commit(); the single-use guards are atomic UPDATEs."""
    if mfa.looks_like_recovery(code):
        cur = con.execute("UPDATE recovery_codes SET used_at=? WHERE user_id=? AND code_hash=? AND used_at IS NULL",
                          (datetime.now(timezone.utc).isoformat(timespec="seconds"), row["id"], mfa.recovery_hash(code)))
        return "recovery_code" if cur.rowcount else None
    if not row["totp_secret"]:
        return None
    step = mfa.verify(mfa.decrypt(row["totp_secret"]), code, row["totp_last_step"])
    if step is None:
        return None
    cur = con.execute("UPDATE users SET totp_last_step=? WHERE id=? AND totp_last_step<?", (step, row["id"], step))
    return "totp" if cur.rowcount else None


def _remaining_codes(con, uid):
    return con.execute("SELECT COUNT(*) FROM recovery_codes WHERE user_id=? AND used_at IS NULL", (uid,)).fetchone()[0]


def _issue_recovery_codes(con, uid):
    codes = mfa.new_recovery_codes()
    con.execute("DELETE FROM recovery_codes WHERE user_id=?", (uid,))
    con.executemany("INSERT INTO recovery_codes(user_id, code_hash) VALUES (?,?)", [(uid, mfa.recovery_hash(c)) for c in codes])
    return codes


@app.get("/login/mfa")
def login_mfa_form(request: Request):
    if not request.session.get("mfa_uid"):
        return back("/login")
    return render(request, "login_mfa.html", error=None)


@app.post("/login/mfa")
def login_mfa(request: Request, code: str = Form("")):
    uid, ts = request.session.get("mfa_uid"), request.session.get("mfa_ts", 0)
    if not uid or time.time() - ts > MFA_PENDING_SECONDS:
        request.session.clear()
        return back("/login")
    con = db()
    row = con.execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone()
    if not row or not row["totp_enabled"] or row["password_hash"][-16:] != request.session.get("mfa_pwv"):
        request.session.clear()
        return back("/login")
    key = ("mfa", uid)
    if auth.throttled(key):
        audit.log(con, request, "mfa_blocked", "user", uid, "MFA attempt blocked by throttle", actor=row["username"]); con.commit()
        return render(request, "login_mfa.html", error="Too many attempts. Try again in a few minutes.", _status=429)
    method = _consume_second_factor(con, row, code)
    if not method:
        auth.record_failure(key)
        audit.log(con, request, "mfa_failed", "user", uid, "Failed MFA code", actor=row["username"]); con.commit()
        return render(request, "login_mfa.html", error="That code didn't work.")
    auth.clear_failures(key)
    if method == "recovery_code":
        audit.log(con, request, "recovery_code_used", "user", uid,
                  f"Recovery code used ({_remaining_codes(con, uid)} left)", actor=row["username"])
    audit.log(con, request, "login", "user", uid, "Logged in", actor=row["username"], detail={"mfa": method})
    con.commit()
    _start_session(request, row, mfa_done=True)
    return back("/")


@app.get("/account/mfa", dependencies=[AUTH])
def mfa_page(request: Request):
    u = request.state.user
    con = db()
    ctx = {"enabled": bool(u["totp_enabled"]), "remaining": _remaining_codes(con, u["id"]), "error": None,
           "qr": None, "secret": None, "msg": None}
    if not u["totp_enabled"] and u["totp_pending"]:
        secret = mfa.decrypt(u["totp_pending"])
        ctx.update(qr=mfa.qr_svg(mfa.otpauth_uri(secret, u["username"])), secret=secret)
    return render(request, "mfa.html", **ctx)


@app.post("/account/mfa/start", dependencies=[AUTH])
def mfa_start(request: Request):
    u = request.state.user
    if u["totp_enabled"]:
        raise HTTPException(400, "MFA is already enabled")
    con = db()
    con.execute("UPDATE users SET totp_pending=? WHERE id=?", (mfa.encrypt(mfa.new_secret()), u["id"]))
    con.commit()
    return back("/account/mfa")


@app.post("/account/mfa/confirm", dependencies=[AUTH])
def mfa_confirm(request: Request, code: str = Form("")):
    u = request.state.user
    con = db()
    if u["totp_enabled"] or not u["totp_pending"]:
        return back("/account/mfa")
    key = ("mfa-enroll", u["id"])
    secret = mfa.decrypt(u["totp_pending"])
    step = None if auth.throttled(key) else mfa.verify(secret, code, 0)
    if step is None:
        auth.record_failure(key)
        return render(request, "mfa.html", enabled=False, remaining=0, qr=mfa.qr_svg(mfa.otpauth_uri(secret, u["username"])),
                      secret=secret, msg=None, error="That code didn't match. Check the time on your phone and try again.")
    con.execute("UPDATE users SET totp_secret=?, totp_pending=NULL, totp_enabled=1, totp_last_step=? WHERE id=?",
                (mfa.encrypt(secret), step, u["id"]))
    codes = _issue_recovery_codes(con, u["id"])
    audit.log(con, request, "mfa_enabled", "user", u["id"], "Enabled MFA (TOTP)")
    con.commit()
    request.session["mfa"] = True  # this session just proved possession of the factor
    auth.clear_failures(key)
    return render(request, "mfa_codes.html", codes=codes, first=True)


def _reauth(request, con, password, code):
    """Password + a current second factor, for sensitive MFA changes. Returns an error string or None."""
    u = request.state.user
    key = ("mfa", u["id"])
    if auth.throttled(key):
        return "Too many attempts. Try again in a few minutes."
    if auth.verify_password(password, u["password_hash"]) and _consume_second_factor(con, u, code):
        auth.clear_failures(key)
        return None
    auth.record_failure(key)
    audit.log(con, request, "mfa_failed", "user", u["id"], "Failed re-authentication for an MFA change")
    con.commit()
    return "Password or code was wrong."


@app.post("/account/mfa/recovery", dependencies=[AUTH])
def mfa_regenerate(request: Request, password: str = Form(""), code: str = Form("")):
    u = request.state.user
    if not u["totp_enabled"]:
        raise HTTPException(400)
    con = db()
    if (err := _reauth(request, con, password, code)):
        return render(request, "mfa.html", enabled=True, remaining=_remaining_codes(con, u["id"]), qr=None, secret=None, msg=None, error=err)
    codes = _issue_recovery_codes(con, u["id"])
    audit.log(con, request, "recovery_codes_regenerated", "user", u["id"], "Regenerated recovery codes")
    con.commit()
    return render(request, "mfa_codes.html", codes=codes, first=False)


@app.post("/account/mfa/disable", dependencies=[AUTH])
def mfa_disable(request: Request, password: str = Form(""), code: str = Form("")):
    u = request.state.user
    if REQUIRE_MFA:
        raise HTTPException(403, "MFA is required for all users on this server")
    if not u["totp_enabled"]:
        raise HTTPException(400)
    con = db()
    if (err := _reauth(request, con, password, code)):
        return render(request, "mfa.html", enabled=True, remaining=_remaining_codes(con, u["id"]), qr=None, secret=None, msg=None, error=err)
    con.execute("UPDATE users SET totp_secret=NULL, totp_pending=NULL, totp_enabled=0, totp_last_step=0, sess_ver=sess_ver+1 WHERE id=?", (u["id"],))
    con.execute("DELETE FROM recovery_codes WHERE user_id=?", (u["id"],))
    audit.log(con, request, "mfa_disabled", "user", u["id"], "Disabled MFA")
    con.commit()
    _start_session(request, {**u, "sess_ver": u["sess_ver"] + 1})
    return back("/account/mfa")


@app.post("/users/{uid}/mfa-reset", dependencies=[ADMIN])
def user_mfa_reset(request: Request, uid: int):
    con = db()
    t = con.execute("SELECT username FROM users WHERE id=?", (uid,)).fetchone()
    if not t:
        raise HTTPException(404)
    con.execute("UPDATE users SET totp_secret=NULL, totp_pending=NULL, totp_enabled=0, totp_last_step=0, sess_ver=sess_ver+1 WHERE id=?", (uid,))
    con.execute("DELETE FROM recovery_codes WHERE user_id=?", (uid,))
    audit.log(con, request, "mfa_reset", "user", uid, f"Admin reset MFA for {t['username']}")
    con.commit()
    return back("/users")


# ---------- email addresses + reminders ----------

def _clean_email(raw: str):
    raw = (raw or "").strip()
    if not raw:
        return None
    if not mailer.valid_email(raw):
        raise HTTPException(400, "That doesn't look like a valid email address")
    return raw


@app.post("/users/{uid}/email", dependencies=[ADMIN])
def user_set_email(request: Request, uid: int, email: str = Form("")):
    con = db()
    t = con.execute("SELECT username, email FROM users WHERE id=?", (uid,)).fetchone()
    if not t:
        raise HTTPException(404)
    new = _clean_email(email)
    if new != t["email"]:
        con.execute("UPDATE users SET email=? WHERE id=?", (new, uid))
        # the audit log is append-only, so addresses (personal data) are deliberately not written to it
        audit.log(con, request, "user_update", "user", uid,
                  f"{'Set' if new else 'Cleared'} email address for {t['username']} (value not logged)")
        con.commit()
    return back("/users")


@app.post("/account/email", dependencies=[AUTH])
def account_email(request: Request, email: str = Form("")):
    u = request.state.user
    con = db()
    new = _clean_email(email)
    if new != u["email"]:
        con.execute("UPDATE users SET email=? WHERE id=?", (new, u["id"]))
        audit.log(con, request, "user_update", "user", u["id"], f"{'Set' if new else 'Cleared'} own email address (value not logged)")
        con.commit()
    return back("/account")


@app.get("/reminders", dependencies=[ADMIN])
def reminders_page(request: Request, sent: int = -1, failed: int = 0, digests: int = 0, error: str = ""):
    con = db()
    cfg = mailer.Config()
    p = remind.plan(con, today())
    log = con.execute("""SELECT l.*, u.username, po.title FROM reminder_log l JOIN users u ON u.id=l.user_id
                         LEFT JOIN policies po ON po.id=l.policy_id ORDER BY l.id DESC LIMIT 40""").fetchall()
    return render(request, "reminders.html", p=p, problems=cfg.problems(), host=cfg.host, base_url=cfg.base_url, log=log,
                  every=remind.EVERY_DAYS, maxn=remind.MAX_REMINDERS, digest_days=remind.DIGEST_DAYS,
                  result=None if sent < 0 else {"sent": sent, "failed": failed, "digests": digests}, error=error[:200])


@app.post("/reminders/send", dependencies=[ADMIN])
def reminders_send(request: Request, confirm: str = Form("")):
    if confirm != "1":
        return back("/reminders?error=Tick+the+box+to+confirm")
    try:
        s, _ = remind.run(send=True)
    except remind.Locked:
        return back("/reminders?error=Another+reminder+run+is+in+progress")
    except mailer.MailError as e:
        return back("/reminders?error=" + str(e)[:150].replace(" ", "+").replace("&", "").replace("#", ""))
    con = db()
    audit.log(con, request, "reminders_manual", "reminder", None, "Admin triggered a reminder run from the web UI")
    con.commit()
    return back(f"/reminders?sent={s['sent']}&failed={s['failed']}&digests={s['digests']}")
