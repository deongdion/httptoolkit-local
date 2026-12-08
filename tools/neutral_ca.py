#!/usr/bin/env python3
"""Shared helpers for the local fork's stealth-CA tooling.

Both `httptoolkit_ca.py` (desktop app CA) and `android_system_ca.py` (device
system store) need to generate and inspect certificates, so they share this
module. Plain stdlib + the `openssl` CLI: nothing to install.

Why the *name* of the CA matters at all: anti-MITM SDKs in apps look for the
interception tool, and one of the things they look at is the CA subject in the
system store. On a Galaxy A51 5G (Android 13, One UI) an app raised its security
popup ~4s into a capture while the device trusted a CA named 'HTTP Toolkit CA',
and never did in 2+ minutes of the same capture with the same key reissued under
a neutral company-style name. The measurements are in tools/README.md.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from typing import Optional

DEFAULT_OPENSSL = os.environ.get("HTK_OPENSSL", "openssl")

# Names of interception tools themselves. Any of these in a CA subject is what a
# detector is looking for, so generating one silently would be a trap.
HARD_TOOL_NAME_PATTERNS = (
    "httptoolkit",
    "http toolkit",
    "http-toolkit",
    "mitmproxy",
    "mitm",
    "charles",
    "fiddler",
    "burp",
    "proxyman",
    "whistle",
    "telerik",
    "anyproxy",
    "owasp zap",
)

# Less specific, but still worth a warning: these read as a test CA rather than
# as something a device would ship with.
SOFT_TOOL_NAME_PATTERNS = re.compile(
    r"\b(proxy|proxying|test|testing|debug|dev|development|self[- ]?signed|localhost|hack|poc)\b",
    re.IGNORECASE,
)

# Neutral, plausible, and deliberately *not* the name of a real certificate
# authority: the point is to look like an ordinary vendor root, not to impersonate
# one. Override with --cn/--org/--country (or the JSON config the server reads).
DEFAULT_COUNTRY = "KR"
DEFAULT_ORG = "Hanul Systems"
DEFAULT_CN = "Hanul Systems Root CA"

# A CA key is a bearer credential for every TLS connection the trusting device
# makes, so it is written only to files the current user can read.
KEY_FILE_MODE = 0o600
CERT_FILE_MODE = 0o644


class CAError(Exception):
    """Something went wrong that the caller should report and stop on."""


def openssl_available(openssl: str = DEFAULT_OPENSSL) -> bool:
    try:
        subprocess.run(
            [openssl, "version"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return True
    except (OSError, subprocess.CalledProcessError):
        return False


def require_openssl(openssl: str = DEFAULT_OPENSSL) -> None:
    if openssl_available(openssl):
        return
    raise CAError(
        f"the '{openssl}' command was not found. It needs OpenSSL 1.1.1 or newer "
        "(on Windows, the one bundled with Git for Windows works: pass --openssl "
        r"\"C:\\Program Files\\Git\\usr\\bin\\openssl.exe\")."
    )


def run_openssl(args, openssl: str = DEFAULT_OPENSSL) -> str:
    require_openssl(openssl)
    try:
        result = subprocess.run(
            [openssl, *args],
            check=True,
            capture_output=True,
            text=True,
        )
    except subprocess.CalledProcessError as e:
        detail = (e.stderr or e.stdout or "").strip()
        raise CAError(f"openssl {args[0]} failed: {detail or e.returncode}") from e
    return result.stdout


# --- subjects ---------------------------------------------------------------


def escape_subject_value(value: str, field: str) -> str:
    if not value or not value.strip():
        raise CAError(f"{field} cannot be empty")
    bad = [c for c in "/\\,=+" if c in value]
    if bad:
        raise CAError(
            f"{field} cannot contain {''.join(bad)!r} (openssl subject syntax): {value!r}"
        )
    return value.strip()


def subject_string(
    cn: str = DEFAULT_CN,
    org: str = DEFAULT_ORG,
    country: str = DEFAULT_COUNTRY,
    extra: Optional[dict] = None,
) -> str:
    """Build an openssl -subj value, e.g. '/C=KR/O=Hanul Systems/CN=...'."""
    parts = [
        f"/C={escape_subject_value(country, 'country')}",
        f"/O={escape_subject_value(org, 'organization')}",
        f"/CN={escape_subject_value(cn, 'common name')}",
    ]
    for key, value in (extra or {}).items():
        if not re.fullmatch(r"[A-Za-z]{1,8}", key):
            raise CAError(f"unsupported subject field name: {key!r}")
        parts.append(f"/{key}={escape_subject_value(value, key)}")
    return "".join(parts)


def check_subject_risk(subject: str):
    """Return (hard_matches, soft_matches) for a subject string."""
    lowered = (subject or "").lower()
    hard = [p for p in HARD_TOOL_NAME_PATTERNS if p in lowered]
    soft = sorted({m.group(0).lower() for m in SOFT_TOOL_NAME_PATTERNS.finditer(lowered)})
    return hard, soft


# --- certificates -----------------------------------------------------------


@dataclass
class CertInfo:
    path: str
    subject: str
    issuer: str
    not_before: str
    not_after: str
    sha256_fingerprint: str
    subject_hash_old: str
    is_ca: bool

    @property
    def android_file_name(self) -> str:
        """The name Android's system store expects: <subject_hash_old>.0"""
        return f"{self.subject_hash_old}.0"


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 128), b""):
            h.update(chunk)
    return h.hexdigest()


def _field(output: str, name: str) -> str:
    for line in output.splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip()
    return ""


def cert_info(cert_path: str, openssl: str = DEFAULT_OPENSSL) -> CertInfo:
    if not os.path.isfile(cert_path):
        raise CAError(f"no such certificate: {cert_path}")

    subjects = run_openssl(
        ["x509", "-in", cert_path, "-noout", "-subject", "-issuer", "-nameopt", "RFC2253"],
        openssl,
    )
    dates = run_openssl(["x509", "-in", cert_path, "-noout", "-startdate", "-enddate"], openssl)
    fingerprint = run_openssl(
        ["x509", "-in", cert_path, "-noout", "-fingerprint", "-sha256"], openssl
    )
    hash_old = run_openssl(["x509", "-in", cert_path, "-noout", "-subject_hash_old"], openssl)
    text = run_openssl(["x509", "-in", cert_path, "-noout", "-text"], openssl)

    cert_text = text
    fingerprint_line = [l for l in fingerprint.splitlines() if "=" in l]
    sha256_fp = fingerprint_line[0].split("=", 1)[1].strip() if fingerprint_line else ""

    return CertInfo(
        path=cert_path,
        subject=_field(subjects, "subject"),
        issuer=_field(subjects, "issuer"),
        not_before=_field(dates, "notBefore"),
        not_after=_field(dates, "notAfter"),
        sha256_fingerprint=sha256_fp,
        subject_hash_old=hash_old.strip().splitlines()[0].strip() if hash_old.strip() else "",
        is_ca="CA:TRUE" in cert_text,
    )


def public_key_of_cert(cert_path: str, openssl: str = DEFAULT_OPENSSL) -> str:
    return run_openssl(["x509", "-in", cert_path, "-noout", "-pubkey"], openssl).strip()


def public_key_of_key(key_path: str, openssl: str = DEFAULT_OPENSSL) -> str:
    if not os.path.isfile(key_path):
        raise CAError(f"no such private key: {key_path}")
    try:
        return run_openssl(["pkey", "-in", key_path, "-pubout"], openssl).strip()
    except CAError as e:
        raise CAError(f"cannot read private key {key_path}: {e}") from e


def key_matches_cert(cert_path: str, key_path: str, openssl: str = DEFAULT_OPENSSL) -> bool:
    return public_key_of_cert(cert_path, openssl) == public_key_of_key(key_path, openssl)


def generate_ca(
    cert_path: str,
    key_path: str,
    subject: str,
    days: int = 3650,
    bits: int = 3072,
    openssl: str = DEFAULT_OPENSSL,
    overwrite: bool = False,
    allow_tool_name: bool = False,
) -> CertInfo:
    """Write a self-signed CA certificate + private key to the given paths."""
    require_openssl(openssl)

    hard, soft = check_subject_risk(subject)
    if hard and not allow_tool_name:
        raise CAError(
            f"subject {subject!r} contains an interception tool name ({', '.join(hard)}). "
            "That is exactly what anti-MITM SDKs match on - pick a neutral name instead "
            "(or pass --allow-tool-name if you really want it)."
        )

    for path in (cert_path, key_path):
        if os.path.exists(path) and not overwrite:
            raise CAError(f"{path} already exists (pass --force to overwrite)")

    for path in (cert_path, key_path):
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)

    run_openssl(
        [
            "req", "-x509",
            "-newkey", f"rsa:{bits}",
            "-sha256",
            "-nodes",
            "-keyout", key_path,
            "-out", cert_path,
            "-days", str(days),
            "-subj", subject,
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash",
        ],
        openssl,
    )

    os.chmod(key_path, KEY_FILE_MODE)
    os.chmod(cert_path, CERT_FILE_MODE)

    info = cert_info(cert_path, openssl)
    if not info.is_ca:
        raise CAError(f"generated certificate is not a CA: {cert_path}")
    if not key_matches_cert(cert_path, key_path, openssl):
        raise CAError(f"generated key does not match its certificate: {key_path}")

    return info


def short_path(path: str) -> str:
    """A path that reads the same on every platform, for messages."""
    try:
        rel = os.path.relpath(path)
    except ValueError:  # different drive on Windows
        return path
    return rel if not rel.startswith("..") else path


def main(argv=None) -> int:
    """`python3 neutral_ca.py <cert> [key]` - dump what a CA is, for quick checks."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(__doc__)
        print("usage: neutral_ca.py <cert.pem> [key.pem]")
        return 2

    info = cert_info(argv[0])
    hard, soft = check_subject_risk(info.subject)
    print(f"subject:     {info.subject}")
    print(f"issuer:      {info.issuer}")
    print(f"valid:       {info.not_before} -> {info.not_after}")
    print(f"sha256:      {info.sha256_fingerprint}")
    print(f"android:     {info.android_file_name}")
    print(f"is CA:       {'yes' if info.is_ca else 'NO'}")
    print(f"name risk:   {'BLOCKED: ' + ', '.join(hard) if hard else ('warn: ' + ', '.join(soft) if soft else 'none')}")
    if len(argv) > 1:
        print(f"key match:   {'yes' if key_matches_cert(argv[0], argv[1]) else 'NO'}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except CAError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
