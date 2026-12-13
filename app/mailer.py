"""SMTP sending, configured entirely from the environment.

  GRC_SMTP_HOST            required to send anything
  GRC_SMTP_PORT            default 587 (465 for ssl)
  GRC_SMTP_SECURITY        starttls (default) | ssl | none   ("none" only for a loopback relay)
  GRC_SMTP_USER            optional
  GRC_SMTP_PASSWORD        optional; or GRC_SMTP_PASSWORD_FILE=/path/to/secret (preferred, keeps it out of `ps`/env dumps)
  GRC_MAIL_FROM            required, e.g. "Small GRC <grc@example.com>"
  GRC_BASE_URL             https://grc.example.com  (used for links in emails; omitted if unset)
Certificates are verified (default TLS context). The password is never logged.
"""
import os
import re
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import parseaddr

EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def valid_email(addr: str) -> bool:
    return bool(addr) and len(addr) <= 254 and bool(EMAIL_RE.match(addr))


class MailError(Exception):
    """Raised for configuration problems and delivery failures; the text is safe to store and show."""


class Config:
    def __init__(self, env=None):
        e = os.environ if env is None else env
        self.host = e.get("GRC_SMTP_HOST", "").strip()
        self.port = int(e.get("GRC_SMTP_PORT") or (465 if e.get("GRC_SMTP_SECURITY") == "ssl" else 587))
        self.security = (e.get("GRC_SMTP_SECURITY") or "starttls").lower()
        self.user = e.get("GRC_SMTP_USER", "")
        pw_file = e.get("GRC_SMTP_PASSWORD_FILE")
        self.password = open(pw_file).read().strip() if pw_file else e.get("GRC_SMTP_PASSWORD", "")
        self.sender = e.get("GRC_MAIL_FROM", "").strip()
        self.base_url = e.get("GRC_BASE_URL", "").rstrip("/")

    def problems(self) -> list[str]:
        p = []
        if not self.host:
            p.append("GRC_SMTP_HOST is not set")
        if not valid_email(parseaddr(self.sender)[1]):
            p.append("GRC_MAIL_FROM is not set to a valid address")
        if self.security not in ("starttls", "ssl", "none"):
            p.append("GRC_SMTP_SECURITY must be starttls, ssl or none")
        if self.security == "none" and self.host and self.host not in LOOPBACK:
            p.append("GRC_SMTP_SECURITY=none is only allowed for a loopback relay (credentials and policy data would travel in clear text)")
        if self.password and not self.user:
            p.append("GRC_SMTP_PASSWORD is set without GRC_SMTP_USER")
        if self.base_url and not self.base_url.startswith("https://") and "localhost" not in self.base_url and "127.0.0.1" not in self.base_url:
            p.append("GRC_BASE_URL should be https://")
        return p

    @property
    def ready(self) -> bool:
        return not self.problems()


def build(cfg: Config, to: str, subject: str, body: str) -> EmailMessage:
    if not valid_email(to):
        raise MailError("invalid recipient address")
    m = EmailMessage()  # raises on header injection (newlines in any header value)
    m["From"], m["To"], m["Subject"] = cfg.sender, to, subject
    m["Auto-Submitted"] = "auto-generated"
    m.set_content(body)
    return m


def send_many(cfg: Config, messages):
    """Yield (message, error_or_None) for each message over ONE SMTP connection.
    A connection-level failure (can't connect / login) raises MailError."""
    if (probs := cfg.problems()):
        raise MailError("; ".join(probs))
    ctx = ssl.create_default_context()
    try:
        smtp = smtplib.SMTP_SSL(cfg.host, cfg.port, timeout=20, context=ctx) if cfg.security == "ssl" \
            else smtplib.SMTP(cfg.host, cfg.port, timeout=20)
        with smtp:
            smtp.ehlo()
            if cfg.security == "starttls":
                smtp.starttls(context=ctx)
                smtp.ehlo()
            if cfg.user:
                smtp.login(cfg.user, cfg.password)
            for m in messages:
                try:
                    smtp.send_message(m)
                    yield m, None
                except smtplib.SMTPRecipientsRefused as e:
                    yield m, f"recipient refused ({next(iter(e.recipients.values()))[0]})"
                except smtplib.SMTPException as e:
                    yield m, f"smtp error {type(e).__name__}"
    except (OSError, smtplib.SMTPException, ssl.SSLError) as e:
        raise MailError(f"SMTP connection failed: {type(e).__name__}") from None
