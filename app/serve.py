"""Run the app over HTTPS.

    python -m app.serve                       # self-signed cert for localhost (generated in data/tls/)
    GRC_CERT=/path/fullchain.pem GRC_KEY=/path/key.pem python -m app.serve --host 0.0.0.0 --port 443
    GRC_BEHIND_PROXY=1 python -m app.serve    # plain HTTP on loopback; a reverse proxy terminates TLS

Environment
  GRC_CERT, GRC_KEY    your own certificate and key (PEM). Use these for anything beyond local testing.
  GRC_HOSTS            extra DNS names / IPs for the self-signed cert, comma separated (e.g. grc.internal,10.0.0.5)
  GRC_BEHIND_PROXY=1   no TLS here; must bind loopback; X-Forwarded-* trusted from 127.0.0.1 only
  GRC_ALLOW_HTTP=1     development only: plain HTTP, non-Secure cookies, no HSTS
  GRC_REQUIRE_MFA=0    make MFA optional (default: required for every user)
"""
import argparse
import datetime as dt
import ipaddress
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .db import DATA

TLS_DIR = DATA / "tls"
LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def _names(extra: str) -> list[str]:
    names = ["localhost", "127.0.0.1", "::1"]
    names += [h.strip() for h in extra.split(",") if h.strip()]
    return list(dict.fromkeys(names))


def _san(names):
    out = []
    for n in names:
        try:
            out.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            out.append(x509.DNSName(n))
    return out


def ensure_self_signed(extra_hosts: str = ""):
    """Create (or renew) a self-signed ECDSA P-256 certificate. Returns (cert_path, key_path)."""
    cert_p, key_p = TLS_DIR / "cert.pem", TLS_DIR / "key.pem"
    want = _san(_names(extra_hosts))
    if cert_p.exists() and key_p.exists():
        try:
            c = x509.load_pem_x509_certificate(cert_p.read_bytes())
            have = list(c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
            if {repr(x) for x in have} == {repr(x) for x in want} and \
                    c.not_valid_after_utc > dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=30):
                return cert_p, key_p
        except Exception:
            pass
    TLS_DIR.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Small GRC (self-signed)")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName(want), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    fd = os.open(key_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    cert_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_p, key_p


def main():
    ap = argparse.ArgumentParser(prog="python -m app.serve", description=__doc__.split("\n")[0])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8443)
    a = ap.parse_args()
    env = os.environ
    kw = {}
    if env.get("GRC_ALLOW_HTTP") == "1":
        transport = "http-dev"
        print("WARNING: GRC_ALLOW_HTTP=1: plain HTTP, insecure cookies. Development only.", file=sys.stderr)
    elif env.get("GRC_BEHIND_PROXY") == "1":
        transport = "proxy"
        if a.host not in LOOPBACK:
            sys.exit("Behind-proxy mode must bind a loopback address (--host 127.0.0.1), or anyone could spoof X-Forwarded-* headers.")
        kw.update(proxy_headers=True, forwarded_allow_ips="127.0.0.1")
    else:
        transport = "tls"
        if env.get("GRC_CERT") or env.get("GRC_KEY"):
            if not (env.get("GRC_CERT") and env.get("GRC_KEY")):
                sys.exit("Set both GRC_CERT and GRC_KEY.")
            cert, key = env["GRC_CERT"], env["GRC_KEY"]
        else:
            cert, key = ensure_self_signed(env.get("GRC_HOSTS", ""))
            print(f"Using self-signed certificate {cert} (browsers will warn; trust it or supply GRC_CERT/GRC_KEY).")
        kw.update(ssl_certfile=str(cert), ssl_keyfile=str(key))
    os.environ["GRC_TRANSPORT"] = transport  # read by app.main at import
    import uvicorn
    scheme = "http" if transport in ("http-dev", "proxy") else "https"
    print(f"Serving {scheme}://{a.host}:{a.port}  (transport={transport})")
    uvicorn.run("app.main:app", host=a.host, port=a.port, **kw)


if __name__ == "__main__":
    main()
