# Small GRC: a self-hosted SOC 2 compliance tracker

I built a small governance, risk and compliance tool that maps SOC 2 Trust Services Criteria to controls and evidence, with a risk register, policy acknowledgements and email reminders. It uses FastAPI and SQLite, with no JavaScript build step. The whole app is about 2,200 lines of Python.

- **Coverage has to be earned.** A criterion counts as covered only if a mapped control is implemented and its evidence is inside its collection cadence. The dashboard percentage drops when evidence goes stale.
- **Tamper-evident audit log.** Every change is written in the same transaction and chained with SHA-256 to the previous row. SQLite triggers block edits and deletes, and a CLI command re-verifies the chain.
- **Security built in.** Role-based access (admin, owner, auditor), TOTP MFA written on the standard library and checked against the RFC 6238 vectors, TLS by default, strict cookies and CSP, and CSV export protection against formula injection.
- **Policy acknowledgements as evidence.** They are append-only and tied to a policy version, with overdue tracking and capped, idempotent email reminders.
- **Tested.** 221 tests, run by CI on every push. I also broke the code on purpose in several ways to confirm the tests catch it.

This is a portfolio project, not a certified compliance product.

Repo: https://github.com/masukundani-png/soc2-grc
