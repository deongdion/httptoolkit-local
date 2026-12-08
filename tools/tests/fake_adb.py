#!/usr/bin/env python3
"""A stand-in for `adb`, so the tests can drive tools/android_system_ca.py.

It is not a device emulator. It answers what the tool asks with canned output
from $FAKE_ADB_RESPONSES (a JSON list of {"match", "out", "err", "rc"}), records
every call in $FAKE_ADB_LOG, keeps pushed files under $FAKE_ADB_ROOT, and - with
$FAKE_ADB_EXEC=1 - actually runs shell commands locally, with the remote paths
mapped into $FAKE_ADB_ROOT. That last part is what lets the end-to-end install
test execute the real tools/no_mount_ca.sh.
"""

import json
import os
import shlex
import subprocess
import sys

LOG_PATH = os.environ["FAKE_ADB_LOG"]
RESPONSES_PATH = os.environ.get("FAKE_ADB_RESPONSES")
ROOT = os.environ.get("FAKE_ADB_ROOT", "")
EXEC = os.environ.get("FAKE_ADB_EXEC") == "1"

REMOTE_PATHS = (
    ("/data/local/tmp", "data/local/tmp"),
    ("/system/etc/security/cacerts", "system/etc/security/cacerts"),
    ("/apex/com.android.conscrypt/cacerts", "apex/com.android.conscrypt/cacerts"),
)


def log(entry):
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def responses():
    if not RESPONSES_PATH or not os.path.exists(RESPONSES_PATH):
        return []
    with open(RESPONSES_PATH, encoding="utf-8") as f:
        return json.load(f)


def find_response(command):
    for entry in responses():
        if entry["match"] in command:
            return entry
    return None


def localize(value):
    for remote, relative in REMOTE_PATHS:
        value = value.replace(remote, os.path.join(ROOT, relative))
    return value


def localize_command(command):
    # Only rewrite paths that are arguments, never the binary names.
    return localize(command)


def exec_env():
    env = dict(os.environ)
    bin_dir = os.path.join(ROOT, "bin")
    env.update({
        "HTK_CACERTS_DIR": os.path.join(ROOT, "system/etc/security/cacerts"),
        "HTK_MOUNT_POINT": "/system",
        "HTK_MOUNT_BIN": os.path.join(bin_dir, "mount"),
        "HTK_CHOWN_BIN": os.path.join(bin_dir, "chown"),
        "HTK_CHCON_BIN": os.path.join(bin_dir, "chcon"),
        "HTK_SYNC_BIN": os.path.join(bin_dir, "sync"),
    })
    return env


def strip_su(command):
    """`su -c '<inner>'` -> '<inner>'; anything else is returned unchanged."""
    for prefix in ("su -c ", "su 0 "):
        if command.startswith(prefix):
            inner = command[len(prefix):]
            try:
                parts = shlex.split(inner)
            except ValueError:
                return inner
            return parts[0] if len(parts) == 1 else inner
    return command


def main(argv):
    args = list(argv)
    serial = None
    if args[:1] == ["-s"] and len(args) >= 2:
        serial, args = args[1], args[2:]
    log({"serial": serial, "args": args})

    if not args:
        print("fake adb: no command", file=sys.stderr)
        return 1

    command = args[0]

    if command == "push":
        local, remote = args[1], args[2]
        target = localize(remote)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(local, "rb") as src, open(target, "wb") as dst:
            dst.write(src.read())
        print(f"{local}: 1 file pushed")
        return 0

    if command in ("reboot", "wait-for-device"):
        return 0

    if command == "shell":
        shell_command = args[1] if len(args) > 1 else ""
        entry = find_response(shell_command)
        if entry is not None:
            sys.stdout.write(entry.get("out", ""))
            sys.stderr.write(entry.get("err", ""))
            return entry.get("rc", 0)
        if not EXEC:
            print(f"fake adb: no canned response for: {shell_command}", file=sys.stderr)
            return 127

        inner = localize_command(strip_su(shell_command))
        completed = subprocess.run(
            ["sh", "-c", inner], capture_output=True, text=True, env=exec_env()
        )
        sys.stdout.write(completed.stdout)
        sys.stderr.write(completed.stderr)
        return completed.returncode

    print(f"fake adb: unsupported command: {args}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
