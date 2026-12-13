"""Fill an EMPTY database with obviously fake demo data for screenshots and local exploration.

    python -m app.demo            # refuses if any user already exists

Everything is invented (example.com addresses, placeholder links). All demo accounts share one
well-known password, so never run this against a database you care about or expose it to a network.
Dates are relative to today, so the dashboard always shows a mix of current, due-soon and overdue items.
"""
import json
from datetime import date, datetime, timedelta, timezone

from . import audit, auth
from .db import init
from . import seed

PASSWORD = "demo-password-123"
USERS = [  # username, role, email
    ("avery.admin", "admin", "avery@example.com"),
    ("morgan.eng", "owner", "morgan@example.com"),
    ("riley.sec", "owner", "riley@example.com"),
    ("jordan.hr", "owner", "jordan@example.com"),
    ("quinn.ops", "owner", "quinn@example.com"),
    ("sam.auditor", "auditor", None),
]

# code -> (owner, state, note).  state: fresh | soon | stale | none (implemented, no evidence) | planned
CONTROLS = {
    "GOV-01": ("jordan.hr", "fresh", "Code of conduct acknowledged by all staff (HR system export)."),
    "GOV-02": ("avery.admin", "fresh", "Org chart and RACI reviewed with leadership."),
    "GOV-03": ("avery.admin", "soon", "Q3 security review meeting minutes."),
    "GOV-04": ("avery.admin", "fresh", "Annual policy review sign-off."),
    "HR-01": ("jordan.hr", "fresh", "Background check vendor report summary."),
    "HR-02": ("jordan.hr", "stale", "Training completion report, 96% completed."),
    "RISK-01": ("avery.admin", "fresh", "Risk register reviewed and updated."),
    "VEN-01": ("riley.sec", "none", ""),
    "AC-01": ("riley.sec", "fresh", "IdP report: MFA enforced for 100% of active users."),
    "AC-02": ("riley.sec", "stale", "Q2 user access review, two accounts removed."),
    "AC-03": ("jordan.hr", "soon", "Leaver tickets sampled; all removed within 24h."),
    "AC-04": ("quinn.ops", "fresh", "Cloud provider SOC report reviewed (physical controls)."),
    "AC-05": ("quinn.ops", "planned", ""),
    "NET-01": ("morgan.eng", "fresh", "TLS configuration scan and storage encryption settings."),
    "NET-02": ("morgan.eng", "soon", "Security group review, no open admin ports."),
    "END-01": ("quinn.ops", "fresh", "MDM compliance report: 100% disk encryption."),
    "OPS-01": ("morgan.eng", "fresh", "Monthly vulnerability scan, no open criticals."),
    "OPS-02": ("morgan.eng", "fresh", "Alert rules export and a sample alert ticket."),
    "OPS-03": ("riley.sec", "none", ""),
    "CHG-01": ("morgan.eng", "fresh", "Branch protection settings and 10 sampled pull requests."),
    "BCP-01": ("quinn.ops", "planned", ""),
}

# title -> (owner, version, approved days ago, next review in days, ack_required, who acknowledged)
POLICIES = {
    "Information Security Policy": ("avery.admin", "3.1", 95, 270, 1, ["avery.admin", "morgan.eng", "riley.sec", "jordan.hr"]),
    "Access Control Policy": ("riley.sec", "2.0", 95, 270, 1, ["avery.admin", "morgan.eng", "riley.sec", "jordan.hr", "quinn.ops"]),
    "Acceptable Use Policy": ("jordan.hr", "2.4", 120, 245, 1, ["avery.admin", "jordan.hr", "quinn.ops"]),
    "Incident Response Plan": ("riley.sec", "1.3", 12, 350, 1, ["riley.sec"]),
    "Change Management Policy": ("morgan.eng", "1.2", 200, 165, 1, ["avery.admin", "morgan.eng", "riley.sec", "jordan.hr", "quinn.ops"]),
    "Vendor Management Policy": ("riley.sec", "1.0", 60, 305, 1, ["avery.admin", "riley.sec"]),
    "Business Continuity & Disaster Recovery Plan": ("quinn.ops", "1.1", 140, 225, 1, ["avery.admin", "quinn.ops"]),
    "Data Classification & Retention Policy": ("avery.admin", "1.0", 30, 335, 0, []),
}

RISKS = {  # title -> (owner, review in days, description)
    "Credential compromise of an admin account": ("riley.sec", 60, "Phishing or reuse of an admin credential."),
    "Unpatched vulnerability in production dependency": ("morgan.eng", -10, "Review is overdue."),
    "Critical vendor outage or breach": ("riley.sec", 120, "Single-vendor dependency for payments."),
    "Lost or stolen laptop with customer data": ("quinn.ops", 200, "Residual risk accepted after MDM rollout."),
}


def main():
    con = init()
    if con.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
        raise SystemExit("Refusing: this database already has users. Demo data only goes into an empty database.")
    seed.main()
    t = date.today()
    now = datetime.now(timezone.utc)
    ts = lambda days: (now - timedelta(days=days)).isoformat(timespec="seconds")
    ph = auth.hash_password(PASSWORD)

    uid = {}
    for name, role, email in USERS:
        cur = con.execute("INSERT INTO users(username,password_hash,role,email,created_at) VALUES (?,?,?,?,?)",
                          (name, ph, role, email, (t - timedelta(days=400)).isoformat() + " 09:00:00"))
        uid[name] = cur.lastrowid
        audit.log(con, None, "user_create", "user", cur.lastrowid, f"Created user {name} ({role})", actor="avery.admin")

    for code, (owner, state, note) in CONTROLS.items():
        c = con.execute("SELECT id, frequency_days FROM controls WHERE code=?", (code,)).fetchone()
        impl = state != "planned"
        con.execute("UPDATE controls SET owner=?, status=? WHERE id=?", (owner, "implemented" if impl else "planned", c["id"]))
        audit.log(con, None, "update", "control", c["id"], f"Updated control {code}", actor="avery.admin")
        if state in ("fresh", "soon", "stale"):
            f = c["frequency_days"]
            age = {"fresh": int(f * 0.25), "soon": f - 7, "stale": f + 20}[state]
            when = (t - timedelta(days=age)).isoformat()
            cur = con.execute("INSERT INTO evidence(control_id,link,note,collected_at,uploaded_by) VALUES (?,?,?,?,?)",
                              (c["id"], f"https://example.com/evidence/{code.lower()}", note, when, owner))
            audit.log(con, None, "evidence_add", "evidence", cur.lastrowid, f"Added evidence to {code}",
                      actor=owner, detail={"control": code, "collected_at": when, "note": note})

    for title, (owner, days, desc) in RISKS.items():
        con.execute("UPDATE risks SET owner=?, review_date=?, description=? WHERE title=?",
                    (owner, (t + timedelta(days=days)).isoformat(), desc, title))

    for title, (owner, ver, ago, review, req, ackers) in POLICIES.items():
        p = con.execute("SELECT id FROM policies WHERE title=?", (title,)).fetchone()
        approved = (t - timedelta(days=ago)).isoformat()
        con.execute("""UPDATE policies SET owner=?, version=?, approved_at=?, ack_open_at=?, next_review=?, link=?, ack_required=?
                       WHERE id=?""", (owner, ver, approved, approved, (t + timedelta(days=review)).isoformat(),
                                       "https://example.com/policies/" + title.split()[0].lower(), req, p["id"]))
        audit.log(con, None, "update", "policy", p["id"], f"Updated policy {title}", actor="avery.admin")
        for i, name in enumerate(ackers):
            when = ts(max(ago - 2 - i, 1))
            con.execute("INSERT INTO policy_acks(policy_id,user_id,version,acknowledged_at,ip) VALUES (?,?,?,?,?)",
                        (p["id"], uid[name], ver, when, "203.0.113.10"))
            audit.log(con, None, "policy_ack", "policy", p["id"], f"{name} acknowledged {title} v{ver}", actor=name)
    con.commit()
    print(f"Demo data loaded. Log in as any of: {', '.join(u[0] for u in USERS)}")
    print(f"Shared demo password: {PASSWORD}   (run with GRC_REQUIRE_MFA=0 to skip MFA enrolment)")


if __name__ == "__main__":
    main()
