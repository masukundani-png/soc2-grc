"""Seed SOC 2 Trust Services Criteria (short paraphrased titles) and a starter control set.

Run: python -m app.seed   (idempotent; only seeds empty tables)
Titles are paraphrases for navigation, not the AICPA's official wording; check the
TSC document itself when preparing for an audit.
"""
from .db import init

REQS = [
 # (ref, category, title, in_scope)
 ("CC1.1","Control Environment","Integrity and ethical values",1),
 ("CC1.2","Control Environment","Board oversight of controls",1),
 ("CC1.3","Control Environment","Structure, authority and responsibility",1),
 ("CC1.4","Control Environment","Commitment to competence",1),
 ("CC1.5","Control Environment","Accountability for control duties",1),
 ("CC2.1","Communication","Quality information supports controls",1),
 ("CC2.2","Communication","Internal communication of control responsibilities",1),
 ("CC2.3","Communication","External communication",1),
 ("CC3.1","Risk Assessment","Objectives specified clearly",1),
 ("CC3.2","Risk Assessment","Risks identified and analysed",1),
 ("CC3.3","Risk Assessment","Fraud risk considered",1),
 ("CC3.4","Risk Assessment","Significant changes assessed",1),
 ("CC4.1","Monitoring","Ongoing and separate evaluations",1),
 ("CC4.2","Monitoring","Deficiencies communicated and corrected",1),
 ("CC5.1","Control Activities","Control activities mitigate risks",1),
 ("CC5.2","Control Activities","Technology general controls",1),
 ("CC5.3","Control Activities","Policies and procedures deployed",1),
 ("CC6.1","Logical & Physical Access","Logical access security",1),
 ("CC6.2","Logical & Physical Access","User registration and authorisation",1),
 ("CC6.3","Logical & Physical Access","Access changes and removal",1),
 ("CC6.4","Logical & Physical Access","Physical access restricted",1),
 ("CC6.5","Logical & Physical Access","Disposal of assets and data",1),
 ("CC6.6","Logical & Physical Access","Protection against external threats",1),
 ("CC6.7","Logical & Physical Access","Data transmission and movement restricted",1),
 ("CC6.8","Logical & Physical Access","Malicious software prevented",1),
 ("CC7.1","System Operations","Vulnerability detection",1),
 ("CC7.2","System Operations","Monitoring for anomalies",1),
 ("CC7.3","System Operations","Security events evaluated",1),
 ("CC7.4","System Operations","Incident response",1),
 ("CC7.5","System Operations","Incident recovery",1),
 ("CC8.1","Change Management","Changes authorised, tested, approved",1),
 ("CC9.1","Risk Mitigation","Business disruption risk mitigation",1),
 ("CC9.2","Risk Mitigation","Vendor and partner risk",1),
 ("A1.1","Availability","Capacity management",0),
 ("A1.2","Availability","Environmental protections and backups",0),
 ("A1.3","Availability","Recovery plan testing",0),
 ("C1.1","Confidentiality","Confidential information identified",0),
 ("C1.2","Confidentiality","Confidential information disposed of",0),
 ("PI1.1","Processing Integrity","Processing definitions",0),
 ("PI1.2","Processing Integrity","Input controls",0),
 ("PI1.3","Processing Integrity","Processing controls",0),
 ("PI1.4","Processing Integrity","Output controls",0),
 ("PI1.5","Processing Integrity","Stored data integrity",0),
]

# (code, title, description, frequency_days, [requirement refs])
CONTROLS = [
 ("GOV-01","Code of conduct acknowledged","All staff acknowledge the code of conduct at hire and annually.",365,["CC1.1","CC1.4","CC1.5"]),
 ("GOV-02","Security roles and responsibilities defined","Org chart and security RACI reviewed annually.",365,["CC1.3","CC2.2"]),
 ("GOV-03","Management reviews security posture","Quarterly security review meeting with minutes.",90,["CC1.2","CC4.1","CC4.2"]),
 ("GOV-04","Policies reviewed and approved","All policies reviewed and approved annually.",365,["CC5.3","CC2.2"]),
 ("HR-01","Background checks on hire","Background checks completed before access is granted.",365,["CC1.4","CC6.2"]),
 ("HR-02","Security awareness training","Annual training with completion tracking.",365,["CC1.4","CC2.2"]),
 ("RISK-01","Annual risk assessment","Risk register reviewed and updated at least annually.",365,["CC3.1","CC3.2","CC3.3","CC3.4","CC9.1"]),
 ("VEN-01","Vendor risk assessment","Critical vendors assessed (SOC report or questionnaire) annually.",365,["CC9.2","CC2.3"]),
 ("AC-01","SSO and MFA enforced","MFA enforced on identity provider and critical systems.",90,["CC6.1"]),
 ("AC-02","Quarterly user access review","Access to critical systems reviewed by system owners.",90,["CC6.1","CC6.2","CC6.3"]),
 ("AC-03","Joiner/mover/leaver process","Access provisioned by ticket; removed within 24h of termination.",90,["CC6.2","CC6.3"]),
 ("AC-04","Physical access / office security","Office access restricted; cloud provider physical controls relied upon.",365,["CC6.4"]),
 ("AC-05","Media and data disposal","Devices wiped and certificates retained on disposal.",365,["CC6.5"]),
 ("NET-01","Encryption in transit and at rest","TLS enforced; storage encrypted with managed keys.",180,["CC6.7","CC6.1"]),
 ("NET-02","Network boundary protection","Firewalls / security groups reviewed; no open admin ports.",90,["CC6.6"]),
 ("END-01","Endpoint protection and MDM","Managed devices with disk encryption and EDR.",90,["CC6.8","CC5.2"]),
 ("OPS-01","Vulnerability scanning","Scans run at least monthly; criticals remediated per SLA.",30,["CC7.1","CC4.1"]),
 ("OPS-02","Logging and alerting","Central logs with alerts for anomalous activity.",90,["CC7.2","CC7.3"]),
 ("OPS-03","Incident response plan tested","IR plan tested via tabletop annually; incidents tracked.",365,["CC7.3","CC7.4","CC7.5"]),
 ("CHG-01","Peer-reviewed change management","PRs require review and CI before merge to production.",90,["CC8.1","CC5.2"]),
 ("BCP-01","Backups and restore test","Backups monitored; restore tested annually.",365,["CC9.1","A1.2","A1.3"]),
]

RISKS = [
 ("Credential compromise of an admin account",3,5,"mitigate",["AC-01","AC-02"]),
 ("Unpatched vulnerability in production dependency",4,4,"mitigate",["OPS-01","CHG-01"]),
 ("Critical vendor outage or breach",2,4,"mitigate",["VEN-01"]),
 ("Lost or stolen laptop with customer data",3,3,"mitigate",["END-01","NET-01"]),
]

POLICIES = [
 "Information Security Policy","Access Control Policy","Acceptable Use Policy",
 "Incident Response Plan","Change Management Policy","Vendor Management Policy",
 "Business Continuity & Disaster Recovery Plan","Data Classification & Retention Policy",
]


def main():
    con = init()
    if con.execute("SELECT COUNT(*) FROM requirements").fetchone()[0] == 0:
        con.executemany("INSERT INTO requirements(ref,category,title,in_scope) VALUES (?,?,?,?)", REQS)
    if con.execute("SELECT COUNT(*) FROM controls").fetchone()[0] == 0:
        rid = {r["ref"]: r["id"] for r in con.execute("SELECT id, ref FROM requirements")}
        for code, title, desc, freq, refs in CONTROLS:
            cur = con.execute("INSERT INTO controls(code,title,description,frequency_days) VALUES (?,?,?,?)",
                              (code, title, desc, freq))
            con.executemany("INSERT INTO control_requirements VALUES (?,?)", [(cur.lastrowid, rid[r]) for r in refs])
    if con.execute("SELECT COUNT(*) FROM risks").fetchone()[0] == 0:
        cid = {c["code"]: c["id"] for c in con.execute("SELECT id, code FROM controls")}
        for title, l, i, treat, codes in RISKS:
            cur = con.execute("INSERT INTO risks(title,likelihood,impact,treatment) VALUES (?,?,?,?)", (title, l, i, treat))
            con.executemany("INSERT INTO risk_controls VALUES (?,?)", [(cur.lastrowid, cid[c]) for c in codes])
    if con.execute("SELECT COUNT(*) FROM policies").fetchone()[0] == 0:
        con.executemany("INSERT INTO policies(title) VALUES (?)", [(p,) for p in POLICIES])
    con.commit()
    print("seeded")


if __name__ == "__main__":
    main()
