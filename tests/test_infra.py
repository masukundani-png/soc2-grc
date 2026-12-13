import os
import sqlite3
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography import x509

from app import acks, db as dbmod, seed, serve

ROOT = Path(__file__).resolve().parent.parent


# ---------- TLS launcher ----------

@pytest.fixture
def tls_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(serve, "TLS_DIR", tmp_path / "tls")
    return tmp_path / "tls"


def sans(cert_path):
    c = x509.load_pem_x509_certificate(cert_path.read_bytes())
    return {str(getattr(g, "value", g)) for g in c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value}


def test_self_signed_certificate_is_created_with_private_key(tls_dir):
    cert, key = serve.ensure_self_signed()
    assert {"localhost", "127.0.0.1", "::1"} <= sans(cert)
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    c = x509.load_pem_x509_certificate(cert.read_bytes())
    assert c.signature_hash_algorithm.name == "sha256"
    assert (c.not_valid_after_utc - c.not_valid_before_utc).days in (365, 366)


def test_certificate_is_reused_until_hosts_change(tls_dir):
    cert, _ = serve.ensure_self_signed()
    first = cert.read_bytes()
    assert serve.ensure_self_signed()[0].read_bytes() == first
    serve.ensure_self_signed("grc.internal,10.0.0.5")
    assert {"grc.internal", "10.0.0.5"} <= sans(cert) and cert.read_bytes() != first


def run_serve(monkeypatch, argv, **env):
    for k in ("GRC_CERT", "GRC_KEY", "GRC_BEHIND_PROXY", "GRC_ALLOW_HTTP"):
        monkeypatch.delenv(k, raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(sys, "argv", ["serve"] + argv)
    monkeypatch.delenv("GRC_TRANSPORT", raising=False)
    with pytest.raises(SystemExit) as e:
        serve.main()
    return str(e.value)


def test_proxy_mode_refuses_non_loopback_bind(monkeypatch):
    assert "loopback" in run_serve(monkeypatch, ["--host", "0.0.0.0"], GRC_BEHIND_PROXY="1")


def test_cert_and_key_must_be_given_together(monkeypatch):
    assert "both GRC_CERT and GRC_KEY" in run_serve(monkeypatch, [], GRC_CERT="/x.pem")


def test_app_refuses_to_start_without_a_transport():
    env = {**os.environ, "GRC_DATA_DIR": "/tmp/grc-guard"}
    env.pop("GRC_TRANSPORT", None)
    r = subprocess.run([sys.executable, "-c", "import app.main"], cwd=ROOT, env=env, capture_output=True, text=True)
    assert r.returncode != 0 and "python -m app.serve" in r.stderr


def test_dev_http_mode_uses_plain_cookies():
    env = {**os.environ, "GRC_DATA_DIR": "/tmp/grc-guard", "GRC_TRANSPORT": "http-dev"}
    code = "import app.main as m; print(m.SECURE)"
    assert subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True).stdout.strip() == "False"
    env["GRC_TRANSPORT"] = "tls"
    assert subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True).stdout.strip() == "True"


def test_tls_context_floor_is_1_2():
    import ssl
    assert ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).minimum_version >= ssl.TLSVersion.TLSv1_2


# ---------- seed & schema ----------

def test_seed_is_idempotent():
    n = lambda t: dbmod.connect().execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
    before = (n("requirements"), n("controls"), n("risks"), n("policies"))
    seed.main(); seed.main()
    assert (n("requirements"), n("controls"), n("risks"), n("policies")) == before == (43, 21, 4, 8)


def test_in_scope_defaults_are_security_only():
    c = dbmod.connect()
    assert c.execute("SELECT COUNT(*) FROM requirements WHERE in_scope=1 AND ref NOT LIKE 'CC%'").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM requirements WHERE in_scope=1").fetchone()[0] == 33


def test_foreign_keys_are_enforced():
    with pytest.raises(sqlite3.IntegrityError):
        c = dbmod.connect(); c.execute("INSERT INTO evidence(control_id,note,collected_at) VALUES (9999,'x','2026-01-01')")


def test_old_databases_are_upgraded_in_place(tmp_path, monkeypatch):
    p = tmp_path / "old.db"
    c = sqlite3.connect(p)
    c.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP)")
    c.execute("CREATE TABLE policies (id INTEGER PRIMARY KEY, title TEXT NOT NULL, owner TEXT DEFAULT '', version TEXT DEFAULT '1.0', approved_at TEXT, next_review TEXT, link TEXT DEFAULT '')")
    c.execute("INSERT INTO users(username,password_hash,role) VALUES ('old','x','admin')")
    c.execute("INSERT INTO policies(title,approved_at) VALUES ('Old policy','2026-01-01')")
    c.commit(); c.close()
    monkeypatch.setattr(dbmod, "DB_PATH", p)
    con = dbmod.init()
    cols = lambda t: {r["name"] for r in con.execute(f"PRAGMA table_info({t})")}
    assert {"email", "totp_secret", "totp_enabled", "sess_ver"} <= cols("users")
    assert {"ack_required", "ack_open_at"} <= cols("policies")
    assert con.execute("SELECT ack_required FROM policies").fetchone()[0] == 1          # default applied to the old row
    assert con.execute("SELECT username FROM users").fetchone()[0] == "old"
    assert {"policy_acks", "reminder_log", "recovery_codes", "audit_log"} <= {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert acks.ack_rows(con)                                                               # legacy rows still compute
    dbmod.init()                                                                            # and re-running is harmless


# ---------- demo data ----------

def test_demo_data_loads_once_and_audit_chain_verifies():
    from app import audit, demo
    demo.main()
    c = dbmod.connect()
    assert c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 6
    states = {r["state"] for r in __import__("app.main", fromlist=["x"]).all_controls(c)}
    assert {"current", "due_soon", "stale", "no_evidence", "planned"} <= states
    assert audit.verify(c)[0]
    with pytest.raises(SystemExit):
        demo.main()                                   # refuses a non-empty database
