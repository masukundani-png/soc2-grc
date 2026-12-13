"""Policy acknowledgement state (shared by the web app and the reminder command)."""
import os
from datetime import date, timedelta

GRACE_DAYS = int(os.environ.get("GRC_ACK_GRACE_DAYS", "30"))   # time allowed to acknowledge a new/renewed policy
VALID_DAYS = int(os.environ.get("GRC_ACK_VALID_DAYS", "365"))  # an acknowledgement lapses after this long


def _day(s: str) -> date:
    return date.fromisoformat(s[:10])


def ack_rows(con, user_id=None, today: date | None = None):
    """One row per (active user x approved, ack-required policy): acknowledged | pending | overdue.

    An acknowledgement counts only for the policy's *current version* and only for VALID_DAYS.
    The deadline is max(approved date, user created date) + grace for a first acknowledgement,
    or expiry + grace for a renewal. `ack_open_at` is set by the app whenever a version change, a first approval or
    switching acknowledgement on opens a new window.
    """
    today = today or date.today()
    users = con.execute("SELECT id, username, role, created_at FROM users WHERE active=1"
                        + (" AND id=?" if user_id else "") + " ORDER BY username", [user_id] if user_id else []).fetchall()
    pols = con.execute("SELECT * FROM policies WHERE ack_required=1 AND approved_at IS NOT NULL ORDER BY title").fetchall()
    latest = {(r["policy_id"], r["user_id"]): r["at"] for r in con.execute(
        """SELECT a.policy_id, a.user_id, MAX(a.acknowledged_at) AS at FROM policy_acks a
           JOIN policies p ON p.id=a.policy_id AND p.version=a.version GROUP BY a.policy_id, a.user_id""")}
    out = []
    for p in pols:
        for u in users:
            at = latest.get((p["id"], u["id"]))
            until = due = None
            if at and (until := _day(at) + timedelta(days=VALID_DAYS)) >= today:
                state = "acknowledged"
            else:
                # the clock starts when acknowledgement was actually requested, never earlier than the approval
                # date or the user's arrival: bumping a version or back-dating an approval must not make people overdue at once
                opened = _day(p["ack_open_at"]) if p["ack_open_at"] else _day(p["approved_at"])
                base = until if at else max(_day(p["approved_at"]), opened, _day(u["created_at"]))
                due = base + timedelta(days=GRACE_DAYS)
                state = "pending" if due >= today else "overdue"
            out.append({"policy": p, "user": u, "state": state, "at": at[:10] if at else None,
                        "until": until.isoformat() if until else None, "due": due.isoformat() if due else None,
                        "renewal": bool(at)})
    return out
