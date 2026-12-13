import os
import sqlite3
from pathlib import Path

DATA = Path(os.environ.get("GRC_DATA_DIR") or Path(__file__).resolve().parent.parent / "data")
DB_PATH = DATA / "grc.db"
EVIDENCE_DIR = DATA / "evidence"

SCHEMA = """
CREATE TABLE IF NOT EXISTS requirements (
  id INTEGER PRIMARY KEY, ref TEXT UNIQUE NOT NULL, category TEXT NOT NULL,
  title TEXT NOT NULL, in_scope INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS controls (
  id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL, title TEXT NOT NULL,
  description TEXT DEFAULT '', owner TEXT DEFAULT '',
  frequency_days INTEGER NOT NULL DEFAULT 90,
  status TEXT NOT NULL DEFAULT 'planned');           -- planned | implemented
CREATE TABLE IF NOT EXISTS control_requirements (
  control_id INTEGER NOT NULL REFERENCES controls(id) ON DELETE CASCADE,
  requirement_id INTEGER NOT NULL REFERENCES requirements(id) ON DELETE CASCADE,
  PRIMARY KEY (control_id, requirement_id));
CREATE TABLE IF NOT EXISTS evidence (
  id INTEGER PRIMARY KEY,
  control_id INTEGER NOT NULL REFERENCES controls(id) ON DELETE CASCADE,
  filename TEXT, stored_path TEXT, link TEXT, note TEXT DEFAULT '',
  collected_at TEXT NOT NULL, uploaded_by TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS risks (
  id INTEGER PRIMARY KEY, title TEXT NOT NULL, description TEXT DEFAULT '',
  likelihood INTEGER NOT NULL, impact INTEGER NOT NULL, owner TEXT DEFAULT '',
  treatment TEXT NOT NULL DEFAULT 'mitigate',        -- mitigate|accept|transfer|avoid
  status TEXT NOT NULL DEFAULT 'open', review_date TEXT);
CREATE TABLE IF NOT EXISTS risk_controls (
  risk_id INTEGER NOT NULL REFERENCES risks(id) ON DELETE CASCADE,
  control_id INTEGER NOT NULL REFERENCES controls(id) ON DELETE CASCADE,
  PRIMARY KEY (risk_id, control_id));
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL COLLATE NOCASE,
  password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('admin','owner','auditor')),
  active INTEGER NOT NULL DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  totp_secret TEXT, totp_pending TEXT, totp_enabled INTEGER NOT NULL DEFAULT 0,
  totp_last_step INTEGER NOT NULL DEFAULT 0, sess_ver INTEGER NOT NULL DEFAULT 0, email TEXT);
CREATE TABLE IF NOT EXISTS recovery_codes (
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL, used_at TEXT);
CREATE INDEX IF NOT EXISTS recovery_user ON recovery_codes(user_id);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL, ip TEXT DEFAULT '',
  action TEXT NOT NULL, entity_type TEXT NOT NULL, entity_id INTEGER, summary TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '', prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS audit_ts ON audit_log(ts);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
  BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
  BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TABLE IF NOT EXISTS reminder_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,            -- overdue | digest
  user_id INTEGER NOT NULL REFERENCES users(id), policy_id INTEGER, episode TEXT,
  sent_at TEXT NOT NULL, status TEXT NOT NULL, error TEXT DEFAULT '');   -- sent | failed (no addresses stored)
CREATE INDEX IF NOT EXISTS reminder_lookup ON reminder_log(kind, user_id, policy_id, episode);
CREATE TABLE IF NOT EXISTS policies (
  id INTEGER PRIMARY KEY, title TEXT NOT NULL, owner TEXT DEFAULT '',
  version TEXT DEFAULT '1.0', approved_at TEXT, next_review TEXT, link TEXT DEFAULT '',
  ack_required INTEGER NOT NULL DEFAULT 1, ack_open_at TEXT);
CREATE TABLE IF NOT EXISTS policy_acks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  policy_id INTEGER NOT NULL REFERENCES policies(id), user_id INTEGER NOT NULL REFERENCES users(id),
  version TEXT NOT NULL, acknowledged_at TEXT NOT NULL, ip TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS ack_lookup ON policy_acks(policy_id, user_id);
CREATE TRIGGER IF NOT EXISTS acks_no_update BEFORE UPDATE ON policy_acks
  BEGIN SELECT RAISE(ABORT, 'policy_acks is append-only'); END;
CREATE TRIGGER IF NOT EXISTS acks_no_delete BEFORE DELETE ON policy_acks
  BEGIN SELECT RAISE(ABORT, 'policy_acks is append-only'); END;
"""


def connect():
    DATA.mkdir(exist_ok=True)
    EVIDENCE_DIR.mkdir(exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


USER_COLUMNS = {
    "totp_secret": "TEXT", "totp_pending": "TEXT", "totp_enabled": "INTEGER NOT NULL DEFAULT 0",
    "totp_last_step": "INTEGER NOT NULL DEFAULT 0", "sess_ver": "INTEGER NOT NULL DEFAULT 0", "email": "TEXT",
}


POLICY_COLUMNS = {"ack_required": "INTEGER NOT NULL DEFAULT 1", "ack_open_at": "TEXT"}


def init():
    con = connect()
    con.executescript(SCHEMA)
    for table, cols in (("users", USER_COLUMNS), ("policies", POLICY_COLUMNS)):  # upgrade older databases
        have = {r["name"] for r in con.execute(f"PRAGMA table_info({table})")}
        for col, decl in cols.items():
            if col not in have:
                con.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
    con.commit()
    return con
