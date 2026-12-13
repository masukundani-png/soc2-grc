"""TOTP (RFC 6238) multi-factor auth, implemented on the standard library.

- 160-bit random secrets, SHA-1 / 6 digits / 30 s (what every authenticator app supports), +/-1 step tolerance.
- A code can only be used once: the last accepted time step is stored and must increase.
- Secrets are encrypted at rest (Fernet, key derived from data/secret.key). That protects a leaked database
  or backup; it does not protect against someone who can read the whole data/ directory.
- Recovery codes: 10 single-use codes, stored only as keyed hashes.
"""
import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from urllib.parse import quote

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import auth

STEP = 30
ISSUER = "Small GRC"
_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"


def new_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def _hotp(secret_b32: str, counter: int, digits: int = 6) -> str:
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    num = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(num).zfill(digits)


def code_at(secret_b32: str, t: float | None = None, digits: int = 6) -> str:
    return _hotp(secret_b32, int((time.time() if t is None else t) // STEP), digits)


def verify(secret_b32: str, code: str, last_step: int = 0, now: float | None = None) -> int | None:
    """Return the matched time step (to be stored as the new last_step) or None."""
    code = (code or "").strip().replace(" ", "")
    if len(code) != 6 or not code.isdigit():
        return None
    cur = int((time.time() if now is None else now) // STEP)
    hit = None
    for off in (-1, 0, 1):  # no early exit: constant work
        step = cur + off
        if hmac.compare_digest(_hotp(secret_b32, step), code) and step > last_step:
            hit = step if hit is None else max(hit, step)
    return hit


def otpauth_uri(secret_b32: str, username: str) -> str:
    return (f"otpauth://totp/{quote(ISSUER)}:{quote(username)}?secret={secret_b32}"
            f"&issuer={quote(ISSUER)}&algorithm=SHA1&digits=6&period={STEP}")


def qr_svg(uri: str) -> str:
    import segno
    return segno.make(uri, error="m").svg_inline(scale=5, border=2, dark="#000", light="#fff")


def _key_bytes() -> bytes:
    return auth.secret_key().encode()


def _fernet() -> Fernet:
    k = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"grc-totp-v1").derive(_key_bytes())
    return Fernet(base64.urlsafe_b64encode(k))


def encrypt(secret_b32: str) -> str:
    return _fernet().encrypt(secret_b32.encode()).decode()


def decrypt(token: str) -> str:
    return _fernet().decrypt(token.encode()).decode()


def new_recovery_codes(n: int = 10) -> list[str]:
    out = []
    for _ in range(n):
        raw = "".join(secrets.choice(_ALPHABET) for _ in range(10))
        out.append(f"{raw[:5]}-{raw[5:]}")
    return out


def normalize_recovery(code: str) -> str:
    return (code or "").strip().lower().replace("-", "").replace(" ", "")


def recovery_hash(code: str) -> str:
    return hmac.new(_key_bytes(), b"recovery:" + normalize_recovery(code).encode(), hashlib.sha256).hexdigest()


def looks_like_recovery(code: str) -> bool:
    c = normalize_recovery(code)
    return len(c) == 10 and all(ch in _ALPHABET for ch in c)
