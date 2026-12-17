# Small GRC (SOC 2)

**Live demo:** https://masukundani-png.github.io/soc2-grc/  
**Portfolio:** https://masukundani-png.github.io/

> **Disclaimer.** This is a portfolio and learning project, not a certified or audited compliance product. Using it does not make an organisation SOC 2 compliant, and it is not legal, audit or security advice. The Trust Services Criteria titles in the seed data are short paraphrases for navigation, not the AICPA's official wording; consult the official criteria and your auditor. The project is not affiliated with or endorsed by the AICPA. The demo data (`python -m app.demo`) is entirely fictional and uses a publicly known password. It has had no independent security review, so run it only locally or on a trusted network. Provided "as is" under the MIT license, without warranty.

A small, self-hosted GRC tool for a SOC 2 programme: Trust Services Criteria -> controls -> evidence, plus a risk register, policies with acknowledgement tracking, and email reminders. FastAPI, server-rendered Jinja templates and SQLite, with no JavaScript build and few dependencies. It is meant to be read: the whole app is a few thousand lines.

![Dashboard](docs/screenshots/dashboard.png)

## Design decisions

- **"Covered" has to be earned.** A criterion counts as covered only when a mapped control is implemented *and* has evidence inside its collection cadence. Marking a control "done" is not enough, so the dashboard percentage goes down when evidence goes stale.
- **The audit log is tamper-evident, not just a table.** Every change writes a row in the same transaction as the change itself, chained with SHA-256 to the previous row, and SQLite triggers refuse updates and deletes. `python -m app.audit verify` re-walks the chain. Known limit: deleting the newest rows cannot be detected unless you record the head hash somewhere else.
- **Least privilege by role.** Admins manage everything, control owners can add evidence only to controls they own, and auditors get read-only access plus the audit log and exports.
- **Secure by default, not by configuration.** The app will not start without an explicit transport mode: TLS (self-signed generated for you, or your own certificate), behind a loopback-only reverse proxy, or an opt-in plain-HTTP dev mode. Cookies are `Secure`, `HttpOnly` and `SameSite=Strict`, with a strict CSP, and state-changing requests are checked against the origin.
- **MFA without a dependency.** TOTP (RFC 6238) is implemented on the standard library and tested against the RFC vectors. Codes cannot be replayed, secrets are encrypted at rest, recovery codes are single-use and stored hashed, and an admin reset ends the user's sessions. MFA is required for everyone unless you opt out.
- **Acknowledgements are evidence, so they are append-only.** An acknowledgement counts only for the policy version that was acknowledged, so bumping the version asks everyone again. The deadline clock starts when the app opens the window (or when a user joins), not at a back-dated approval date, so editing a policy can never make everyone instantly overdue.
- **Reminders are cautious.** They only cover overdue items, run as a dry run unless you pass `--send`, send at most four per overdue episode, and take a lock so two runs cannot double-send. A mail outage is logged and retried without using up the cap. Email addresses are kept out of the audit and reminder logs.
- **Boring storage.** One SQLite file plus an evidence folder under `data/`; back up that directory and you have everything. Spreadsheet exports neutralise formula injection.

## Limits

Single-instance, single-tenant, no SSO, and the login throttle is in memory (it resets on restart). It has not had an independent security review. See the disclaimer above.

## Quick start

    python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
    .venv/bin/python -m app.serve

Create the first admin (prompts for a 12+ character password), then sign in:

    .venv/bin/python -m app.auth create alice --role admin

Open https://localhost:8443 (a self-signed certificate is generated in `data/tls/`; your browser will warn until you trust it). First start creates `data/grc.db` and seeds SOC 2 criteria,
21 starter controls, 4 sample risks and 8 policies (replace or delete these).

- A control counts toward coverage only when status = implemented AND evidence is within its cadence.
- Evidence files live in `data/evidence/`. Back up `data/` (it is gitignored).

## Demo data and screenshots

```bash
python -m app.demo                                   # fills an EMPTY database with fake users, evidence and acknowledgements
GRC_ALLOW_HTTP=1 GRC_REQUIRE_MFA=0 python -m app.serve   # local exploration only
```

Log in as `avery.admin`, `morgan.eng`, `sam.auditor` and others with the shared demo password `demo-password-123`. Everything is invented (example.com addresses), dates are relative to today, and the command refuses to run if any user already exists. Never use it on a database you care about.

![Dashboard](docs/screenshots/dashboard.png)
![Policies](docs/screenshots/policies.png)
![Audit log](docs/screenshots/audit-log.png)

## HTTPS
`python -m app.serve` always serves TLS (1.2+), sets `Secure` + `__Host-` session cookies and HSTS. Running `uvicorn app.main:app`
directly is refused on purpose.

| Mode | Command |
|---|---|
| Self-signed (local / testing) | `python -m app.serve` (extra names: `GRC_HOSTS=grc.internal,10.0.0.5`) |
| Your own certificate | `GRC_CERT=fullchain.pem GRC_KEY=key.pem python -m app.serve --host 0.0.0.0 --port 443` |
| Behind nginx/Caddy/ALB | `GRC_BEHIND_PROXY=1 python -m app.serve` (loopback only; trusts `X-Forwarded-*` from 127.0.0.1; the proxy must pass the original `Host` header) |
| Development over HTTP | `GRC_ALLOW_HTTP=1 python -m app.serve` (insecure cookies) |

Self-signed certificates are for testing: anyone who clicks through the warning on a real network is exposed to a man-in-the-middle.
For real use, get a certificate from your CA, Let's Encrypt, or `mkcert` for developer machines. There is no HTTP -> HTTPS redirect listener.

## MFA
TOTP (RFC 6238) for any authenticator app, **required for every user** (`GRC_REQUIRE_MFA=0` makes it optional).

- Password login, then a 6-digit code (or a one-time recovery code). Until the code is accepted the session can't open any page.
- Users without MFA are forced to enrol at their next login. Enrolment shows a QR code and 10 recovery codes (shown once, stored hashed).
- A code works once (replay protection); 5 wrong codes per user in 10 minutes locks MFA attempts for the rest of the window.
- Secrets are encrypted at rest with a key derived from `data/secret.key`. That protects a leaked database or backup, not someone who can read all of `data/`.
- Changing recovery codes or turning MFA off (only when optional) needs password + a current code.
- Lost phone and codes: an admin clicks **Reset** on the Users page, or from a terminal `.venv/bin/python -m app.auth mfa-reset <user>`. The user's sessions end and they enrol again. Both are in the audit log.
- All MFA events are audited: enrolment, failures, throttling, recovery-code use, regeneration, resets, and which factor each login used. Secrets and codes never are.

## Policy acknowledgements
Each approved policy that is marked *Ack?* must be acknowledged by every active user (all roles, admins included).

- **Flow:** a user sees a count on the *Policies* nav item and a card on the dashboard, opens the policy, reads the linked document, ticks
  "I have read and understood" and clicks Acknowledge. The record keeps who, which version, when (UTC) and from which IP.
- **Versions:** an acknowledgement counts only for the version that was acknowledged. Bumping a policy's version means everyone must
  acknowledge again; old records stay as history. Submitting against a version that changed while the page was open is refused.
- **Deadlines:** a first acknowledgement is due 30 days after the latest of: the approval date, the user's account creation, and the day an
  admin opened acknowledgement for it in the app (a version change, first approval, or switching *Ack?* on), so bumping a version or
  back-dating an approval never makes people instantly overdue (`GRC_ACK_GRACE_DAYS`). An acknowledgement lapses after 365 days (`GRC_ACK_VALID_DAYS`) and is then due again within the grace period.
  States are *acknowledged*, *pending* and *overdue*. Nothing is blocked; overdue items show on the dashboard for admins and auditors.
- **Who sees what:** everyone sees their own status. Admins and auditors see the per-policy matrix, history and two CSV exports
  (current status, full history). Owners can't see other people's status.
- **Evidence:** records are append-only (database triggers) and each acknowledgement is also written to the hash-chained audit log.
- **Limits:** the app can't read your policy documents, so it records that someone acknowledged *version X of a linked document*, not the
  document's contents. Keep linked documents immutable per version (for example a versioned PDF or a page-history URL). There are no
  email reminders. Deactivated users drop out of the counts, and their history stays.

## Email reminders for overdue acknowledgements
Only **overdue** acknowledgements are reminded. Nothing is sent until you configure SMTP and run (or schedule) the sender.

| Variable | Meaning |
|---|---|
| `GRC_SMTP_HOST`, `GRC_SMTP_PORT` | mail server (port defaults to 587, or 465 with `ssl`) |
| `GRC_SMTP_SECURITY` | `starttls` (default), `ssl`, or `none` (only allowed for a loopback relay) |
| `GRC_SMTP_USER`, `GRC_SMTP_PASSWORD_FILE` | credentials; prefer a file containing the password over `GRC_SMTP_PASSWORD` |
| `GRC_MAIL_FROM` | e.g. `Small GRC <grc@example.com>` |
| `GRC_BASE_URL` | e.g. `https://grc.example.com`, used for links in emails |
| `GRC_REMIND_EVERY_DAYS` / `GRC_REMIND_MAX` / `GRC_DIGEST_EVERY_DAYS` | 7 / 4 / 7 |

    .venv/bin/python -m app.remind           # dry run: shows who would be emailed, sends nothing
    .venv/bin/python -m app.remind --send    # sends; this is what cron runs

Example crontab (daily; repeated runs are harmless because of the interval and cap):

    30 8 * * *  cd /path/to/grc && set -a && . ./grc.env && set +a && .venv/bin/python -m app.remind --send

- **Who gets what:** one email per person per run listing their overdue policies, at most every 7 days and 4 times per overdue item
  (a new version or a renewal starts over). Active admins with an address get a weekly digest while anything is overdue, including
  people with no address or whose reminders are used up. People who acknowledge stop being reminded.
- **Addresses:** set on the Users page (admins) or Account page (yourself); only admins see other people's. They are **not** written to the
  audit log or reminder log (both are append-only), only "address set/cleared".
- **Admin page** (*Reminders*): config status, a preview of the next run, a "send now" button, and the delivery log (failures included).
- **Failures:** TLS certificates are verified. Failed sends are logged and retried on the next run without using up a reminder.
  Exit codes: 0 ok, 1 some sends failed, 2 SMTP not configured/unreachable, 3 another run in progress. Runs are audit-logged as `system:remind`.
- **Not included:** no SMS/Slack, no per-user opt-out (these are compliance reminders), no bounce handling. Mail is plain text.

## Login and roles
| Role | Can do |
|---|---|
| admin | everything, including managing users |
| owner | read everything; add evidence to controls whose *Owner* field equals their username |
| auditor | read-only, including evidence downloads and the CSV export |

- Passwords: scrypt hashes, 12+ characters. Reset one with `python -m app.auth passwd <user>`.
- Sessions: signed cookie (HttpOnly, Secure, SameSite=Strict, 8h). Changing a password signs out other sessions;
  deactivating a user or changing a role takes effect on their next request.
- Login is throttled to 5 failures per username+IP per 10 minutes (in memory, resets on restart).
- State-changing requests from another origin are rejected. The last active admin cannot be demoted or deactivated.
- The session signing key is `data/secret.key`; keep `data/` private.

## Audit log
Every change is recorded in the same database transaction as the change itself, so a change can't be saved without its log entry.
Logged: control, risk, policy and scope changes (old -> new values), evidence uploads (with SHA-256 of the file),
evidence downloads, exports, logins, failed and blocked logins, logouts, password changes and resets, user creation and role/active changes.
CLI user creation and password resets are logged as `cli:<os user>`. Passwords and hashes are never logged. No-op saves aren't logged.

- View at `/audit` (admins and auditors), with filters and CSV export. Owners can't see it.
- Append-only: database triggers reject UPDATE and DELETE, and each entry's hash covers the previous one.
  `/audit` re-verifies the chain on every load; from a terminal: `.venv/bin/python -m app.audit verify`.
- Limits: someone with direct database access could drop the triggers and rebuild the whole chain, and deleting the
  *newest* entries can't be detected unless you copy the head hash (shown on `/audit`) somewhere else, for example
  into a ticket each month. The seed data written on first start isn't logged. Anyone can add failed-login entries by guessing usernames.

- Not included: SSO/SAML, WebAuthn/passkeys, and retention or archiving of old log entries.
- Requirement titles are paraphrases; verify against the official AICPA Trust Services Criteria.

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

The suite runs against a throwaway database (`GRC_DATA_DIR` is pointed at a temp directory), so it never touches `data/`. It covers the role matrix, session invalidation, CSRF and header hardening, TOTP (including the RFC 6238 vectors), the hash-chained audit log, acknowledgement deadlines at their exact boundaries, reminder cadence and failure handling (plus one real SMTP conversation against a local sink), the TLS launcher, and schema upgrades of old databases. CI runs it on every push.

## License

[MIT](LICENSE)
