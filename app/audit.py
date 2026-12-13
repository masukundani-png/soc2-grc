"""Append-only, hash-chained audit log.

Each row's hash covers the previous row's hash, so editing a row, or deleting one from the middle,
breaks the chain and `verify()` reports where. SQLite triggers (see db.py) also reject UPDATE/DELETE.
Limits: someone with direct database access can drop the triggers and rebuild the whole chain, and
truncating the newest rows is only detectable if you recorded the head hash elsewhere (shown on /audit).

    python -m app.audit verify
"""
import hashlib
import json
import sys
from datetime import datetime, timezone

from .db import connect

GENESIS = "0" * 64


def _digest(prev, ts, actor, ip, action, etype, eid, summary, details):
    payload = json.dumps([prev, ts, actor, ip, action, etype, eid, summary, details], ensure_ascii=True)
    return hashlib.sha256(payload.encode()).hexdigest()


def changed(before: dict, after: dict) -> dict:
    """Only the fields that differ, as {field: [old, new]}."""
    return {k: [before.get(k), after.get(k)] for k in after if before.get(k) != after.get(k)}


def log(con, request, action, etype, eid, summary, changes=None, actor=None, detail=None):
    """Write one audit row. Call BEFORE con.commit() so it lands in the same transaction as the change."""
    if actor is None:
        u = getattr(getattr(request, "state", None), "user", None)
        actor = u["username"] if u else "anonymous"
    ip = request.client.host if request is not None and getattr(request, "client", None) else ""
    if not con.in_transaction:
        con.execute("BEGIN IMMEDIATE")  # take the write lock so the chain stays linear
    row = con.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev = row["hash"] if row else GENESIS
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    body = {}
    if changes:
        body["changes"] = changes
    if detail:
        body["detail"] = detail
    details = json.dumps(body, sort_keys=True, default=str, ensure_ascii=True) if body else ""
    h = _digest(prev, ts, actor[:80], ip, action, etype, eid, summary, details)
    con.execute("""INSERT INTO audit_log(ts,actor,ip,action,entity_type,entity_id,summary,details,prev_hash,hash)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""", (ts, actor[:80], ip, action, etype, eid, summary, details, prev, h))


def verify(con=None):
    """Returns (ok, rows_checked, head_hash, problem_message)."""
    con = con or connect()
    prev, n, last_id = GENESIS, 0, 0
    for r in con.execute("SELECT * FROM audit_log ORDER BY id"):
        if r["id"] != last_id + 1:
            return False, n, prev, f"missing entries between #{last_id} and #{r['id']}"
        if r["prev_hash"] != prev:
            return False, n, prev, f"chain broken at entry #{r['id']}"
        if _digest(prev, r["ts"], r["actor"], r["ip"], r["action"], r["entity_type"], r["entity_id"],
                   r["summary"], r["details"]) != r["hash"]:
            return False, n, prev, f"entry #{r['id']} was modified"
        prev, n, last_id = r["hash"], n + 1, r["id"]
    return True, n, prev, ""


if __name__ == "__main__":
    if sys.argv[1:] != ["verify"]:
        sys.exit("usage: python -m app.audit verify")
    ok, n, head, msg = verify()
    print(f"{'OK' if ok else 'TAMPERED'}: {n} entries verified; head {head}" + (f"; {msg}" if msg else ""))
    sys.exit(0 if ok else 1)
