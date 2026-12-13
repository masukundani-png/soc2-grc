"""Authentication helpers + CLI.

Create the first admin:   python -m app.auth create alice --role admin
Reset a password:         python -m app.auth passwd alice
"""
import argparse
import base64
import getpass
import hashlib
import hmac
import os
import re
import sys
import time

from . import audit
from .db import DATA, connect, init

ROLES = ("admin", "owner", "auditor")
MIN_PASSWORD = 12
USERNAME_RE = re.compile(r"^[A-Za-z0-9._@-]{2,64}$")
_N, _R, _P = 2**14, 8, 1


def hash_password(pw: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    b = lambda x: base64.b64encode(x).decode()
    return f"scrypt${_N}${_R}${_P}${b(salt)}${b(h)}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(calc, base64.b64decode(h))
    except Exception:
        return False


DUMMY_HASH = hash_password("dummy-password-for-timing")


def check_password_policy(pw: str):
    if len(pw) < MIN_PASSWORD:
        return f"Password must be at least {MIN_PASSWORD} characters."
    if len(pw) > 256:
        return "Password too long."
    return None


def secret_key() -> str:
    DATA.mkdir(exist_ok=True)
    p = DATA / "secret.key"
    if not p.exists():
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(os.urandom(32).hex())
    return p.read_text().strip()


# --- login throttling (in-memory; resets on restart) ---
_FAILS: dict = {}
LIMIT, WINDOW = 5, 600


def throttled(key) -> bool:
    now = time.time()
    _FAILS[key] = [t for t in _FAILS.get(key, []) if now - t < WINDOW]
    return len(_FAILS[key]) >= LIMIT


def record_failure(key):
    _FAILS.setdefault(key, []).append(time.time())


def clear_failures(key):
    _FAILS.pop(key, None)


def _cli():
    ap = argparse.ArgumentParser(prog="python -m app.auth")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create"); c.add_argument("username"); c.add_argument("--role", choices=ROLES, default="admin")
    s = sub.add_parser("passwd"); s.add_argument("username")
    m = sub.add_parser("mfa-reset", help="remove a user's MFA (lost phone and recovery codes)"); m.add_argument("username")
    a = ap.parse_args()
    con = init()
    if a.cmd == "mfa-reset":
        cur = con.execute("UPDATE users SET totp_secret=NULL, totp_pending=NULL, totp_enabled=0, totp_last_step=0, sess_ver=sess_ver+1 WHERE username=?", (a.username,))
        if not cur.rowcount:
            sys.exit("No such user")
        con.execute("DELETE FROM recovery_codes WHERE user_id=(SELECT id FROM users WHERE username=?)", (a.username,))
        audit.log(con, None, "mfa_reset", "user", None, f"MFA reset for {a.username} via CLI", actor="cli:" + getpass.getuser())
        con.commit()
        print("ok: the user must enrol again at next login")
        return
    if a.cmd == "create" and not USERNAME_RE.match(a.username):
        sys.exit("Username: 2-64 chars of letters, digits . _ @ -")
    pw = getpass.getpass("Password: ")
    if pw != getpass.getpass("Repeat: "):
        sys.exit("Passwords differ")
    if (e := check_password_policy(pw)):
        sys.exit(e)
    if a.cmd == "create":
        try:
            cur = con.execute("INSERT INTO users(username,password_hash,role) VALUES (?,?,?)",
                              (a.username, hash_password(pw), a.role))
        except Exception:
            sys.exit("User already exists")
        audit.log(con, None, "user_create", "user", cur.lastrowid, f"Created user {a.username} ({a.role}) via CLI",
                  actor="cli:" + getpass.getuser())
    else:
        cur = con.execute("UPDATE users SET password_hash=?, active=1 WHERE username=?", (hash_password(pw), a.username))
        if not cur.rowcount:
            sys.exit("No such user")
        audit.log(con, None, "password_reset", "user", None, f"Password reset for {a.username} via CLI (user re-activated)",
                  actor="cli:" + getpass.getuser())
    con.commit()
    print("ok")


if __name__ == "__main__":
    _cli()
