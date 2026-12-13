"""Email reminders for overdue policy acknowledgements.

    python -m app.remind            # dry run: print who would be emailed, send nothing
    python -m app.remind --send     # send (this is what cron should run)

Rules
  - Only *overdue* acknowledgements trigger an email (see app/acks.py).
  - One email per person per run, listing every overdue policy that is due a reminder.
  - Each (person, policy, overdue episode) is reminded at most every GRC_REMIND_EVERY_DAYS (7)
    and at most GRC_REMIND_MAX (4) times. A new policy version or a renewal starts a new episode.
  - Active admins with an email address also get a digest every GRC_DIGEST_EVERY_DAYS (7) while anything
    is overdue, including people who have no email address or have used up their reminders.
  - Failed sends are logged and retried on the next run; they don't count toward the cap.
Exit codes: 0 ok, 1 some sends failed, 2 SMTP not configured/unreachable, 3 another run holds the lock.
Email addresses are never written to the audit log or the reminder log.
"""
import argparse
import fcntl
import os
import sys
from datetime import date, datetime, time as dtime, timedelta, timezone

from . import acks, audit, mailer
from .db import DATA, init

EVERY_DAYS = int(os.environ.get("GRC_REMIND_EVERY_DAYS", "7"))
MAX_REMINDERS = int(os.environ.get("GRC_REMIND_MAX", "4"))
DIGEST_DAYS = int(os.environ.get("GRC_DIGEST_EVERY_DAYS", "7"))


class Locked(Exception):
    pass


class _lock:
    def __enter__(self):
        DATA.mkdir(exist_ok=True)
        self.f = open(DATA / "remind.lock", "w")
        try:
            fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.f.close()
            raise Locked()
        return self

    def __exit__(self, *a):
        self.f.close()


def _episode(r) -> str:
    return f"{r['policy']['version']}|{r['due']}"


def _stamp(today: date) -> str:
    return datetime.combine(today, datetime.now(timezone.utc).time(), tzinfo=timezone.utc).isoformat(timespec="seconds")


def plan(con, today: date | None = None):
    """What a run would do right now. Pure read."""
    today = today or date.today()
    users = {u["id"]: dict(u) for u in con.execute("SELECT id, username, role, email FROM users WHERE active=1")}
    overdue = [r for r in acks.ack_rows(con, today=today) if r["state"] == "overdue"]
    due_now, no_email, exhausted, waiting = {}, [], [], []
    for r in overdue:
        uid = r["user"]["id"]
        hist = con.execute("""SELECT sent_at FROM reminder_log WHERE kind='overdue' AND status='sent'
                              AND user_id=? AND policy_id=? AND episode=? ORDER BY id""",
                           (uid, r["policy"]["id"], _episode(r))).fetchall()
        r["sent_count"] = len(hist)
        r["last_sent"] = hist[-1]["sent_at"][:10] if hist else None
        if not users[uid]["email"]:
            no_email.append(r)
        elif len(hist) >= MAX_REMINDERS:
            exhausted.append(r)
        elif hist and date.fromisoformat(r["last_sent"]) + timedelta(days=EVERY_DAYS) > today:
            waiting.append(r)
        else:
            due_now.setdefault(uid, []).append(r)
    digest_to = []
    if overdue:
        for u in users.values():
            if u["role"] == "admin" and u["email"]:
                last = con.execute("SELECT sent_at FROM reminder_log WHERE kind='digest' AND status='sent' AND user_id=? ORDER BY id DESC LIMIT 1",
                                   (u["id"],)).fetchone()
                if not last or date.fromisoformat(last["sent_at"][:10]) + timedelta(days=DIGEST_DAYS) <= today:
                    digest_to.append(u)
    people = {}
    for r in overdue:
        people.setdefault(r["user"]["id"], {"user": users[r["user"]["id"]], "items": []})["items"].append(r)
    for uid, ppl in people.items():
        if not users[uid]["email"]:
            ppl["status"] = "no_email"
        elif uid in due_now:
            ppl["status"] = "due"
        elif all(i["sent_count"] >= MAX_REMINDERS for i in ppl["items"]):
            ppl["status"] = "exhausted"
        else:
            ppl["status"] = "waiting"
    return {"people": sorted(people.values(), key=lambda x: x["user"]["username"]),
            "today": today, "users": users, "overdue": overdue, "due_now": due_now, "no_email": no_email,
            "exhausted": exhausted, "waiting": waiting, "digest_to": digest_to}


def _link(cfg, path):
    return f"{cfg.base_url}{path}" if cfg.base_url else ""


def user_body(cfg, user, items) -> tuple[str, str]:
    n = max(i["sent_count"] for i in items) + 1
    lines = [f"Hello {user['username']},", "",
             f"{'This policy acknowledgement is' if len(items) == 1 else 'These policy acknowledgements are'} overdue:", ""]
    for i in sorted(items, key=lambda i: i["due"]):
        link = _link(cfg, f"/policies/{i['policy']['id']}")
        lines.append(f"  - {i['policy']['title']} (v{i['policy']['version']}), was due {i['due']}" + (f"\n    {link}" if link else ""))
    lines += ["", "Please read each policy and acknowledge it" + (f" at {_link(cfg, '/policies')}." if cfg.base_url else " in the GRC app."),
              "", f"This is reminder {n} of up to {MAX_REMINDERS}. If you think this is a mistake, reply to your compliance administrator."]
    return f"Action needed: {len(items)} overdue policy acknowledgement{'s' if len(items) != 1 else ''}", "\n".join(lines)


def digest_body(cfg, p) -> tuple[str, str]:
    by_user = {}
    for r in p["overdue"]:
        by_user.setdefault(r["user"]["username"], []).append(r)
    lines = [f"{len(p['overdue'])} overdue policy acknowledgement(s) across {len(by_user)} user(s) as of {p['today']}:", ""]
    for name, rows in sorted(by_user.items()):
        u = next(x for x in p["users"].values() if x["username"] == name)
        flags = []
        if not u["email"]:
            flags.append("no email address on file")
        if all(r["sent_count"] >= MAX_REMINDERS for r in rows) and u["email"]:
            flags.append("reminders used up")
        lines.append(f"  {name}: " + "; ".join(f"{r['policy']['title']} (due {r['due']}, {r['sent_count']} reminder{'s' if r['sent_count'] != 1 else ''})" for r in sorted(rows, key=lambda r: r['due']))
                     + (f"  [{', '.join(flags)}]" if flags else ""))
    if cfg.base_url:
        lines += ["", f"Details: {_link(cfg, '/policies')}"]
    return f"Compliance digest: {len(p['overdue'])} overdue policy acknowledgements", "\n".join(lines)


def run(send: bool = False, today: date | None = None, cfg: mailer.Config | None = None, con=None):
    """Plan, and (if send) deliver. Returns (summary dict, plan). Raises mailer.MailError / Locked."""
    today = today or date.today()
    cfg = cfg or mailer.Config()
    with _lock():
        con = con or init()
        p = plan(con, today)
        summary = {"sent": 0, "failed": 0, "digests": 0, "no_email": len({r["user"]["id"] for r in p["no_email"]}),
                   "exhausted": len({r["user"]["id"] for r in p["exhausted"]}), "recipients": []}
        if not send:
            return summary, p
        if (probs := cfg.problems()):
            raise mailer.MailError("; ".join(probs))
        jobs = []  # (message, kind, user_id, [(policy_id, episode)])
        for uid, items in p["due_now"].items():
            subj, body = user_body(cfg, p["users"][uid], items)
            jobs.append((mailer.build(cfg, p["users"][uid]["email"], subj, body), "overdue", uid,
                         [(i["policy"]["id"], _episode(i)) for i in items]))
        for admin in p["digest_to"]:
            subj, body = digest_body(cfg, p)
            jobs.append((mailer.build(cfg, admin["email"], subj, body), "digest", admin["id"], [(None, None)]))
        if not jobs:
            return summary, p
        meta = {id(m): (k, u, it) for m, k, u, it in jobs}
        stamp = _stamp(today)

        def record(m, err):
            kind, uid, items = meta[id(m)]
            for pid, ep in items:
                con.execute("INSERT INTO reminder_log(kind,user_id,policy_id,episode,sent_at,status,error) VALUES (?,?,?,?,?,?,?)",
                            (kind, uid, pid, ep, stamp, "failed" if err else "sent", err or ""))
            con.commit()
            if err:
                summary["failed"] += 1
            elif kind == "digest":
                summary["digests"] += 1
            else:
                summary["sent"] += 1
            summary["recipients"].append(p["users"][uid]["username"])

        done = set()
        try:
            for m, err in mailer.send_many(cfg, [j[0] for j in jobs]):
                record(m, err); done.add(id(m))
        except mailer.MailError as e:
            for m, *_ in jobs:           # connection-level failure: note it for every unsent message, then re-raise
                if id(m) not in done:
                    record(m, str(e))
            _audit(con, summary, today)
            raise
        _audit(con, summary, today)
        return summary, p


def _audit(con, s, today):
    if s["sent"] or s["failed"] or s["digests"]:
        audit.log(con, None, "reminders_run", "reminder", None,
                  f"Reminder run: {s['sent']} reminder(s), {s['digests']} digest(s), {s['failed']} failed; "
                  f"{s['no_email']} overdue user(s) without email, {s['exhausted']} with reminders used up",
                  actor="system:remind", detail={"sent": s["sent"], "digests": s["digests"], "failed": s["failed"], "recipients": sorted(set(s["recipients"]))})
        con.commit()


def describe(p) -> str:
    out = [f"As of {p['today']}: {len(p['overdue'])} overdue acknowledgement(s)."]
    for uid, items in p["due_now"].items():
        out.append(f"  EMAIL  {p['users'][uid]['username']}: " + ", ".join(i["policy"]["title"] for i in items))
    for u in p["digest_to"]:
        out.append(f"  DIGEST {u['username']}")
    for label, rows in (("NO EMAIL ADDRESS", p["no_email"]), ("REMINDERS USED UP", p["exhausted"]), ("waiting for next interval", p["waiting"])):
        if rows:
            out.append(f"  {label}: " + ", ".join(sorted({r['user']['username'] for r in rows})))
    if len(out) == 1:
        out.append("  nothing to send.")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(prog="python -m app.remind", description="Email reminders for overdue policy acknowledgements")
    ap.add_argument("--send", action="store_true", help="actually send (default: dry run)")
    a = ap.parse_args()
    try:
        s, p = run(send=a.send)
    except Locked:
        print("another reminder run is in progress", file=sys.stderr); sys.exit(3)
    except mailer.MailError as e:
        print(f"cannot send: {e}", file=sys.stderr); sys.exit(2)
    print(describe(p))
    if a.send:
        print(f"sent {s['sent']} reminder(s), {s['digests']} digest(s); {s['failed']} failed")
        sys.exit(1 if s["failed"] else 0)
    else:
        print("(dry run: nothing was sent; use --send)")


if __name__ == "__main__":
    main()
