#!/usr/bin/env python3
"""Install a neutral CA into the HTTP Toolkit desktop app (local fork).

HTTP Toolkit generates its local CA with the subject 'HTTP Toolkit CA' and signs
every intercepted connection with it. Anti-MITM SDKs look for exactly that name,
so the app is recognisable the moment a device trusts its CA.

The server patch in this fork already generates new CAs with a neutral subject
(see `local-patches/server/index.ts`, `ca-subject.json` / $HTK_CA_SUBJECT), but
an *existing* ca.pem is kept as it is - that's deliberate, since replacing it
invalidates the CA every already-configured browser and device trusts. This
script is the explicit way to do that swap:

    python3 tools/httptoolkit_ca.py generate          # make a neutral CA
    python3 tools/httptoolkit_ca.py apply             # back up & install it
    python3 tools/httptoolkit_ca.py status            # what's installed now
    python3 tools/httptoolkit_ca.py restore           # put the old CA back

Either way the device has to trust *this* CA: the certificate's Android hash and
the exact install command are printed by `generate`/`status`.

Notes that matter:
  - Quit HTTP Toolkit completely before `apply`/`restore`; it reads ca.pem and
    ca.key at server start and holds the old ones in memory.
  - Everything that trusted the previous CA (browsers, other phones, curl
    configs) no longer will. Backups are kept next to the originals as
    ca.pem.bak-<timestamp> / ca.key.bak-<timestamp>, so `restore` is complete.
  - The private key is written 0600 and never printed.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import neutral_ca  # noqa: E402

CERT_NAME = "ca.pem"
KEY_NAME = "ca.key"
STATE_NAME = "ca-swap.json"
DEFAULT_OUT_DIR = "neutral-ca"


def default_config_dir() -> Path:
    """Where the app keeps its CA: Electron's userData dir + Config."""
    override = os.environ.get("HTTPTOOLKIT_CONFIG_DIR")
    if override:
        return Path(override).expanduser()

    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "httptoolkit" / "Config"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "httptoolkit" / "Config"
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "httptoolkit" / "Config"


def atomic_write(path: Path, data: bytes, mode: int) -> None:
    """Write via a temp file in the same directory, so a failure cannot leave a
    half-written CA (which the app would then try to use)."""
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def read_state(config_dir: Path) -> dict:
    state_file = config_dir / STATE_NAME
    if not state_file.is_file():
        return {}
    try:
        return json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def write_state(config_dir: Path, state: dict) -> None:
    atomic_write(config_dir / STATE_NAME, json.dumps(state, indent=2).encode(), 0o644)


def find_backup_stamps(config_dir: Path):
    stamps = []
    for entry in config_dir.iterdir() if config_dir.is_dir() else []:
        name = entry.name
        if name.startswith(CERT_NAME + ".bak-"):
            stamps.append(name[len(CERT_NAME + ".bak-"):])
    return sorted(set(stamps))


def backup_paths(config_dir: Path, stamp: str):
    return (
        config_dir / f"{CERT_NAME}.bak-{stamp}",
        config_dir / f"{KEY_NAME}.bak-{stamp}",
    )


def describe_source(cert: Path, key: Path | None) -> str:
    info = neutral_ca.cert_info(str(cert))
    lines = [
        f"  subject:   {info.subject}",
        f"  issuer:    {info.issuer}",
        f"  valid:     {info.not_before} -> {info.not_after}",
        f"  sha256:    {info.sha256_fingerprint}",
        f"  android:   {info.android_file_name}",
        f"  is CA:     {'yes' if info.is_ca else 'NO'}",
    ]
    if key is not None:
        lines.append(
            f"  key match: {'yes' if neutral_ca.key_matches_cert(str(cert), str(key)) else 'NO'}"
        )

    hard, soft = neutral_ca.check_subject_risk(info.subject)
    if hard:
        lines.append(f"  name risk: DETECTABLE - contains {', '.join(hard)}")
    elif soft:
        lines.append(f"  name risk: looks like a test CA ({', '.join(soft)})")
    else:
        lines.append("  name risk: none")
    return "\n".join(lines)


def fail(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 1


# --- commands ---------------------------------------------------------------


def cmd_generate(args) -> int:
    out_dir = Path(args.out).expanduser()
    cert = out_dir / CERT_NAME
    key = out_dir / KEY_NAME
    subject = neutral_ca.subject_string(cn=args.cn, org=args.org, country=args.country)

    print(f"Generating a CA in {out_dir}/")
    print(f"  subject: {subject}")
    info = neutral_ca.generate_ca(
        str(cert),
        str(key),
        subject,
        days=args.days,
        bits=args.bits,
        openssl=args.openssl,
        overwrite=args.force,
        allow_tool_name=args.allow_tool_name,
    )

    print(f"  sha256:  {info.sha256_fingerprint}")
    print(f"  valid:   {info.not_before} -> {info.not_after}")
    print(f"  android: {info.android_file_name}")
    print()
    print("Next:")
    print(f"  1. python3 tools/httptoolkit_ca.py apply --cert {cert} --key {key}")
    print("  2. quit and restart HTTP Toolkit (it reads the CA at start)")
    print(
        "  3. trust this CA on the device:\n"
        f"     python3 tools/android_system_ca.py install --cert {cert}"
    )
    print()
    print(
        "Keep ca.key private: it can impersonate any TLS site to anything that\n"
        "trusts this CA. It is written 0600 and " + f"{DEFAULT_OUT_DIR}/ is gitignored."
    )
    return 0


def cmd_status(args) -> int:
    config_dir = Path(args.config_dir).expanduser() if args.config_dir else default_config_dir()
    cert = config_dir / CERT_NAME
    key = config_dir / KEY_NAME

    print(f"HTTP Toolkit config: {config_dir}")
    if not config_dir.is_dir():
        print("  (directory does not exist - start the app once, or pass --config-dir)")
        return 1

    if not cert.is_file():
        print(f"  {CERT_NAME}: missing (the app will generate one on next start)")
    else:
        print(f"  {CERT_NAME}:")
        print(describe_source(cert, key if key.is_file() else None))
        state = read_state(config_dir)
        if state:
            print(
                f"  installed by this script at {state.get('applied_at', '?')} "
                f"(backup stamp {state.get('backup_stamp', '?')})"
            )
        stamps = find_backup_stamps(config_dir)
        print(f"  backups: {', '.join(stamps) if stamps else 'none'}")

    if args.cert:
        other = Path(args.cert).expanduser()
        if not other.is_file():
            return fail(f"no such certificate: {other}")
        info = neutral_ca.cert_info(str(other), args.openssl)
        same = cert.is_file() and info.sha256_fingerprint == neutral_ca.cert_info(
            str(cert), args.openssl
        ).sha256_fingerprint
        print()
        print(f"Compared with {other}:")
        print(describe_source(other, Path(args.key).expanduser() if args.key else None))
        print(f"  same as installed: {'yes' if same else 'no'}")
    return 0


def cmd_apply(args) -> int:
    config_dir = Path(args.config_dir).expanduser() if args.config_dir else default_config_dir()
    cert = Path(args.cert).expanduser() if args.cert else Path(DEFAULT_OUT_DIR) / CERT_NAME
    key = Path(args.key).expanduser() if args.key else Path(DEFAULT_OUT_DIR) / KEY_NAME

    if not cert.is_file():
        return fail(f"no such certificate: {cert} (run `generate` first, or pass --cert)")
    if not key.is_file():
        return fail(f"no such private key: {key} (run `generate` first, or pass --key)")
    if not config_dir.is_dir():
        return fail(
            f"config directory not found: {config_dir}. Start HTTP Toolkit once so it "
            "creates the directory, or pass --config-dir."
        )

    new_info = neutral_ca.cert_info(str(cert), args.openssl)
    if not new_info.is_ca:
        return fail(f"{cert} is not a CA certificate (basicConstraints CA:TRUE is missing)")
    if not neutral_ca.key_matches_cert(str(cert), str(key), args.openssl):
        return fail(f"{key} does not match {cert} - refusing to install a broken pair")

    hard, soft = neutral_ca.check_subject_risk(new_info.subject)
    if hard and not args.allow_tool_name:
        return fail(
            f"subject contains an interception tool name ({', '.join(hard)}). "
            "Devices detect exactly this; use a neutral name, or pass --allow-tool-name."
        )
    if soft:
        print(f"note: subject looks like a test CA ({', '.join(soft)}); proceeding.")

    installed_cert = config_dir / CERT_NAME
    installed_key = config_dir / KEY_NAME
    if installed_cert.is_file():
        installed = neutral_ca.cert_info(str(installed_cert), args.openssl)
        if installed.sha256_fingerprint == new_info.sha256_fingerprint:
            print(f"Already installed: {installed_cert} has this exact certificate. Nothing to do.")
            return 0

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bak_cert, bak_key = backup_paths(config_dir, stamp)

    # Back up and *verify* before touching anything: a bad backup is worse than
    # no swap, because the old CA is the only way back for every configured client.
    originals = {}
    for original, backup in ((installed_cert, bak_cert), (installed_key, bak_key)):
        if not original.is_file():
            continue
        shutil.copy2(original, backup)
        if neutral_ca.sha256_file(str(original)) != neutral_ca.sha256_file(str(backup)):
            return fail(f"backup of {original} did not verify; nothing was changed")
        originals[original.name] = {
            "sha256": neutral_ca.sha256_file(str(original)),
            "backup": backup.name,
        }
        print(f"backed up {original.name} -> {backup.name}")

    print(f"installing {cert.name} and {key.name} into {config_dir}")
    atomic_write(
        installed_cert,
        cert.read_bytes(),
        neutral_ca.CERT_FILE_MODE,
    )
    atomic_write(
        installed_key,
        key.read_bytes(),
        neutral_ca.KEY_FILE_MODE,
    )

    # Read back through openssl, exactly as the app will.
    check = neutral_ca.cert_info(str(installed_cert), args.openssl)
    if check.sha256_fingerprint != new_info.sha256_fingerprint:
        return fail(f"read-back of {installed_cert} does not match what was written")
    if not neutral_ca.key_matches_cert(str(installed_cert), str(installed_key), args.openssl):
        return fail(f"installed {installed_key} does not match {installed_cert}")

    write_state(
        config_dir,
        {
            "applied_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "cert_sha256": check.sha256_fingerprint,
            "backup_stamp": stamp,
            "previous": originals,
        },
    )

    print()
    print("Installed:")
    print(describe_source(installed_cert, installed_key))
    print()
    print("Now:")
    print("  - quit HTTP Toolkit completely and start it again (it reads the CA at start)")
    print(
        "  - re-trust this CA wherever the old one was trusted" + (
            f" (the previous CA is {bak_cert.name})" if bak_cert.is_file()
            else " (there was no previous CA)"
        )
    )
    print(f"  - on Android: python3 tools/android_system_ca.py install --cert {cert}")
    print(f"  - to undo: python3 tools/httptoolkit_ca.py restore")
    return 0


def cmd_restore(args) -> int:
    config_dir = Path(args.config_dir).expanduser() if args.config_dir else default_config_dir()
    if not config_dir.is_dir():
        return fail(f"config directory not found: {config_dir}")

    stamps = find_backup_stamps(config_dir)
    if args.list:
        state = read_state(config_dir)
        print(f"backups in {config_dir}:")
        for stamp in stamps:
            bak_cert, bak_key = backup_paths(config_dir, stamp)
            mark = " <- installed by this script" if state.get("backup_stamp") == stamp else ""
            print(f"  {stamp}  ({bak_cert.name}: {'yes' if bak_cert.is_file() else 'missing'},"
                  f" {bak_key.name}: {'yes' if bak_key.is_file() else 'missing'}){mark}")
        if not stamps:
            print("  (none)")
        return 0

    stamp = args.backup or read_state(config_dir).get("backup_stamp")
    state = read_state(config_dir)
    if state and not state.get("previous") and not args.backup:
        return fail(
            "this swap replaced nothing - there was no CA here before it ran, so there is "
            "nothing to restore. Delete ca.pem and ca.key to let HTTP Toolkit generate a "
            "fresh CA, or pass --backup <stamp> for an older backup."
        )
    if not stamp:
        if not stamps:
            return fail(f"no CA backups found in {config_dir}; nothing to restore")
        stamp = stamps[-1]
        print(f"no swap record; using the most recent backup ({stamp})")

    bak_cert, bak_key = backup_paths(config_dir, stamp)
    if not bak_cert.is_file() or not bak_key.is_file():
        return fail(
            f"backup {stamp} is incomplete ({bak_cert.name}: "
            f"{'yes' if bak_cert.is_file() else 'missing'}, {bak_key.name}: "
            f"{'yes' if bak_key.is_file() else 'missing'}); not touching the installed CA"
        )
    if not neutral_ca.key_matches_cert(str(bak_cert), str(bak_key), args.openssl):
        return fail(f"backup {stamp} is not a matching pair; not touching the installed CA")

    installed_cert = config_dir / CERT_NAME
    installed_key = config_dir / KEY_NAME
    print(f"restoring {stamp} into {config_dir}")
    atomic_write(installed_cert, bak_cert.read_bytes(), neutral_ca.CERT_FILE_MODE)
    atomic_write(installed_key, bak_key.read_bytes(), neutral_ca.KEY_FILE_MODE)

    restored = neutral_ca.cert_info(str(installed_cert), args.openssl)
    if restored.sha256_fingerprint != neutral_ca.cert_info(str(bak_cert), args.openssl).sha256_fingerprint:
        return fail(f"read-back of {installed_cert} does not match the backup")
    if not neutral_ca.key_matches_cert(str(installed_cert), str(installed_key), args.openssl):
        return fail(f"restored {installed_key} does not match {installed_cert}")

    state_file = config_dir / STATE_NAME
    if state_file.is_file():
        state_file.unlink()

    print("Restored:")
    print(describe_source(installed_cert, installed_key))
    print("Quit and restart HTTP Toolkit to pick it up.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="httptoolkit_ca.py",
        description="Inspect, generate, install and restore HTTP Toolkit's local CA.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Notes that matter")[0],
    )
    parser.add_argument("--openssl", default=neutral_ca.DEFAULT_OPENSSL,
                        help="openssl binary to use (default: %(default)s)")
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate", help="generate a neutral CA pair")
    gen.add_argument("--out", default=DEFAULT_OUT_DIR, help="output directory (default: %(default)s)")
    gen.add_argument("--cn", default=neutral_ca.DEFAULT_CN)
    gen.add_argument("--org", default=neutral_ca.DEFAULT_ORG)
    gen.add_argument("--country", default=neutral_ca.DEFAULT_COUNTRY)
    gen.add_argument("--days", type=int, default=3650)
    gen.add_argument("--bits", type=int, default=3072)
    gen.add_argument("--force", action="store_true", help="overwrite an existing pair")
    gen.add_argument("--allow-tool-name", action="store_true",
                     help="allow a subject that contains an interception tool name")
    gen.set_defaults(func=cmd_generate)

    st = sub.add_parser("status", help="show the CA the app will use")
    st.add_argument("--config-dir")
    st.add_argument("--cert", help="also compare against this certificate")
    st.add_argument("--key", help="...and check that it matches --cert")
    st.set_defaults(func=cmd_status)

    ap = sub.add_parser("apply", help="back up the app's CA and install another one")
    ap.add_argument("--config-dir")
    ap.add_argument("--cert", help="default: neutral-ca/ca.pem")
    ap.add_argument("--key", help="default: neutral-ca/ca.key")
    ap.add_argument("--allow-tool-name", action="store_true")
    ap.set_defaults(func=cmd_apply)

    rs = sub.add_parser("restore", help="put back the CA that was replaced by apply")
    rs.add_argument("--config-dir")
    rs.add_argument("--backup", help="backup stamp, e.g. 20261208T074500Z")
    rs.add_argument("--list", action="store_true", help="list available backups")
    rs.set_defaults(func=cmd_restore)

    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except neutral_ca.CAError as e:
        return fail(str(e))
    except KeyboardInterrupt:
        return fail("interrupted")


if __name__ == "__main__":
    sys.exit(main())
