#!/usr/bin/env python3
"""Put a CA in Android's real /system store, without leaving a mount behind.

Why this exists: HTTP Toolkit's own Android certificate injection keeps working
(see local-patches/server/adb-commands.ts), but it trusts the CA by mounting a
tmpfs over /system/etc/security/cacerts. Anything that inspects /proc/mounts sees
that - the same trick as a Magisk module. Writing the certificate into the ext4
partition instead, then putting it back to read-only, leaves no mount at all and
survives reboots like a factory cert.

This is the PC-side wrapper: it refuses to write unless the device looks safe
(ext4, no dm-verity, no dedup/shared-blocks image, nothing mounted over the cert
store, no APEX-managed cacerts), pushes tools/no_mount_ca.sh, runs it as root,
and verifies what actually landed. Reboot with --reboot when you're ready for
every process to see it.

    python3 tools/android_system_ca.py precheck
    python3 tools/android_system_ca.py install --cert neutral-ca/ca.pem --reboot
    python3 tools/android_system_ca.py verify  --cert neutral-ca/ca.pem
    python3 tools/android_system_ca.py remove  --cert neutral-ca/ca.pem

Only for a device you own and can reflash: a failed write to /system is not
something this script can undo for you.
"""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import neutral_ca  # noqa: E402

CACERTS_DIR = "/system/etc/security/cacerts"
APEX_CACERTS_DIR = "/apex/com.android.conscrypt/cacerts"
REMOTE_DIR = "/data/local/tmp"
REMOTE_SCRIPT = f"{REMOTE_DIR}/htk-no-mount-ca.sh"
REMOTE_CERT = f"{REMOTE_DIR}/htk-neutral-ca.pem"
LOCAL_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "no_mount_ca.sh")

# ext4 feature bits we care about: writing into an image that shares blocks with
# other partitions (dedup builds) or one covered by verity corrupts it.
EXT4_RO_COMPAT_SHARED_BLOCKS = 0x4000
EXT4_RO_COMPAT_VERITY = 0x8000

PROPS = (
    "ro.product.device",
    "ro.product.model",
    "ro.build.version.release",
    "ro.build.version.sdk",
    "ro.boot.verifiedbootstate",
    "ro.boot.veritymode",
    "ro.boot.flash.locked",
)

CERT_FILE_MIN_FREE_KB = 8  # a cert is ~2 KiB; less than this and something else is wrong


class DeviceError(Exception):
    """The ADB side failed in a way the user has to know about."""


# --- adb --------------------------------------------------------------------


@dataclass
class Result:
    argv: List[str]
    returncode: int
    out: str
    err: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    def text(self) -> str:
        return "\n".join(part for part in (self.out.strip(), self.err.strip()) if part)


class Adb:
    def __init__(self, adb: str = "adb", serial: Optional[str] = None,
                 su_cmd: str = "su -c", dry_run: bool = False):
        self.adb = adb
        self.serial = serial or os.environ.get("ANDROID_SERIAL")
        self.su_cmd = su_cmd
        self.dry_run = dry_run

    def _base(self) -> List[str]:
        argv = [self.adb]
        if self.serial:
            argv += ["-s", self.serial]
        return argv

    def run(self, args: List[str], timeout: int = 60, dry_run: bool = False) -> Result:
        argv = self._base() + args
        if dry_run or self.dry_run:
            base = " ".join(shlex.quote(a) for a in self._base())
            # Show the device-side command as it is, not shell-quoted for a local
            # shell it will never see - it's already one argument to adb.
            suffix = f"{args[0]} {args[1]}" if args[:1] == ["shell"] and len(args) == 2 \
                else " ".join(shlex.quote(a) for a in args)
            print(f"    {base} {suffix}")
            return Result(argv, 0, "", "")
        try:
            completed = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        except FileNotFoundError:
            raise DeviceError(
                f"'{self.adb}' not found. Install Android platform-tools and put adb on PATH, "
                "or pass --adb."
            )
        except subprocess.TimeoutExpired:
            raise DeviceError(f"adb timed out after {timeout}s: {' '.join(argv)}")
        return Result(argv, completed.returncode, completed.stdout or "", completed.stderr or "")

    def shell(self, command: str, root: bool = False, timeout: int = 60,
              dry_run: bool = False) -> Result:
        if root:
            command = f"{self.su_cmd} {shlex.quote(command)}"
        return self.run(["shell", command], timeout=timeout, dry_run=dry_run)

    def push(self, local: str, remote: str, dry_run: bool = False) -> Result:
        return self.run(["push", local, remote], dry_run=dry_run)

    def reboot(self, dry_run: bool = False) -> Result:
        return self.run(["reboot"], dry_run=dry_run)

    def wait_for_boot(self, timeout: int = 180) -> None:
        print("    waiting for the device to come back...")
        self.run(["wait-for-device"], timeout=timeout)
        deadline = time.time() + timeout
        while time.time() < deadline:
            result = self.shell("getprop sys.boot_completed")
            if result.out.strip() == "1":
                print("    booted")
                return
            time.sleep(2)
        raise DeviceError(f"device did not finish booting within {timeout}s")


# --- device state -----------------------------------------------------------


def _decode_mount_path(value: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), value)


@dataclass
class Mount:
    device: str
    path: str
    fstype: str
    options: List[str]

    @property
    def read_only(self) -> bool:
        return "ro" in self.options


@dataclass
class DeviceState:
    props: dict = field(default_factory=dict)
    mounts: List[Mount] = field(default_factory=list)
    cacerts_mounts: List[Mount] = field(default_factory=list)
    cacerts_mount: Optional[Mount] = None
    cacerts_count: Optional[int] = None
    apex_present: bool = False
    free_kb: Optional[int] = None
    features: Optional[dict] = None
    features_error: str = ""
    dm_uuids: List[str] = field(default_factory=list)
    selinux_label: str = ""
    is_root: Optional[bool] = None

    @property
    def verity_dm_devices(self) -> List[str]:
        return [u for u in self.dm_uuids if "verity" in u.lower()]


def parse_mounts(text: str) -> List[Mount]:
    mounts = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        mounts.append(Mount(
            device=parts[0],
            path=_decode_mount_path(parts[1]),
            fstype=parts[2],
            options=parts[3].split(","),
        ))
    return mounts


def containing_mount(mounts: List[Mount], path: str) -> Optional[Mount]:
    best = None
    for mount in mounts:
        root = mount.path.rstrip("/") or "/"
        if path == root or path == mount.path or path.startswith(root + "/") or root == "/":
            if best is None or len(mount.path) > len(best.path):
                best = mount
    return best


def mounts_over(mounts: List[Mount], path: str) -> List[Mount]:
    """Mounts at or below `path` - i.e. layers that would hide what we write.

    A mount *above* the path (e.g. a separate /system mount) is not shadowing:
    we are writing into whatever filesystem that mount provides.
    """
    prefix = path.rstrip("/") + "/"
    return [
        mount for mount in mounts
        if mount.path.rstrip("/") == path.rstrip("/") or mount.path.startswith(prefix)
    ]


def parse_props(text: str) -> dict:
    props = {}
    for line in text.splitlines():
        match = re.match(r"^\[([^\]]+)\]: \[(.*)\]$", line.strip())
        if match:
            props[match.group(1)] = match.group(2)
    return props


def _parse_feature_bytes(hexstr: str) -> Optional[dict]:
    cleaned = re.sub(r"[^0-9a-fA-F]", "", hexstr)
    if len(cleaned) < 24:
        return None
    raw = bytes.fromhex(cleaned[:24])
    return {
        "compat": int.from_bytes(raw[0:4], "little"),
        "incompat": int.from_bytes(raw[4:8], "little"),
        "ro_compat": int.from_bytes(raw[8:12], "little"),
    }


def probe(adb: Adb) -> DeviceState:
    state = DeviceState()

    props = adb.shell("getprop", timeout=30)
    state.props = parse_props(props.out)

    mounts_out = adb.shell("cat /proc/mounts", timeout=30)
    state.mounts = parse_mounts(mounts_out.out)
    state.cacerts_mount = containing_mount(state.mounts, CACERTS_DIR)
    state.cacerts_mounts = mounts_over(state.mounts, CACERTS_DIR)

    count = adb.shell(f"ls {CACERTS_DIR} 2>/dev/null | wc -l", timeout=30)
    if count.ok and count.out.strip().isdigit():
        state.cacerts_count = int(count.out.strip())

    apex = adb.shell(f"[ -d {APEX_CACERTS_DIR} ] && echo yes || echo no", timeout=30)
    state.apex_present = apex.out.strip() == "yes"

    df = adb.shell(f"df -k {CACERTS_DIR} 2>/dev/null", timeout=30)
    for line in reversed([l for l in df.out.splitlines() if l.strip()]):
        parts = line.split()
        for candidate in (parts[-3] if len(parts) >= 6 else "", parts[3] if len(parts) >= 4 else ""):
            if candidate.isdigit():
                state.free_kb = int(candidate)
                break
        if state.free_kb is not None:
            break

    # Root is a prerequisite for writing at all, and the quickest way to find out
    # that `su -c` is not usable on this device is to ask before touching it.
    root_test = adb.shell("id", root=True, timeout=15)
    state.is_root = "uid=0" in root_test.out

    label = adb.shell(f"ls -Zd {CACERTS_DIR} 2>/dev/null", timeout=30)
    state.selinux_label = label.out.strip().split(" ", 1)[0] if label.out.strip() else ""

    dm = adb.shell(
        'for f in /sys/block/dm-*/dm/uuid; do echo "$f $(cat $f 2>/dev/null)"; done',
        timeout=30,
    )
    state.dm_uuids = [line.strip() for line in dm.out.splitlines() if line.strip()]

    if state.cacerts_mount and state.cacerts_mount.fstype == "ext4":
        device = state.cacerts_mount.device
        features = adb.shell(
            f"dd if={device} bs=1 skip=1116 count=12 2>/dev/null | od -An -tx1 | tr -d ' \\n'",
            root=True,
            timeout=30,
        )
        parsed = _parse_feature_bytes(features.out) if features.ok else None
        if parsed:
            state.features = parsed
        else:
            state.features_error = features.text() or "could not read the ext4 superblock"

    return state


# --- assessment -------------------------------------------------------------


@dataclass
class Check:
    level: str  # ok | warn | fail
    name: str
    detail: str

    @property
    def symbol(self) -> str:
        return {"ok": "OK  ", "warn": "WARN", "fail": "FAIL"}[self.level]


def assess(state: DeviceState, require_root: bool = False) -> List[Check]:
    checks: List[Check] = []

    if require_root:
        if state.is_root:
            checks.append(Check("ok", "root", "su works over ADB (uid=0)"))
        else:
            checks.append(Check(
                "fail", "root",
                "could not get root over ADB (`su -c id` did not return uid=0), so the "
                "cert store cannot be written. If the device roots differently, try "
                "--su-cmd \"su 0\".",
            ))

    if state.cacerts_mounts:
        names = ", ".join(f"{m.path} ({m.fstype})" for m in state.cacerts_mounts)
        checks.append(Check(
            "fail", "no-mount",
            f"something is mounted over the cert store: {names}. Unmount it, or disable "
            "the Magisk module that provides it and reboot, then try again - a mount here "
            "would hide the files we write.",
        ))
    else:
        checks.append(Check("ok", "no-mount", "nothing is mounted over the cert store"))

    if state.apex_present:
        checks.append(Check(
            "fail", "apex-cacerts",
            f"{APEX_CACERTS_DIR} exists, so this Android reads its system CAs from the "
            "APEX, not from /system/etc/security/cacerts - writing here would not be "
            "trusted. Use the app's own injection on this device.",
        ))
    else:
        checks.append(Check("ok", "apex-cacerts", "no APEX-managed cert store"))

    mount = state.cacerts_mount
    if mount is None:
        checks.append(Check("fail", "filesystem", f"{CACERTS_DIR} is not on any mount"))
    elif mount.fstype == "ext4":
        checks.append(Check(
            "ok", "filesystem",
            f"ext4 on {mount.device} (mounted {'ro' if mount.read_only else 'rw'})",
        ))
    elif mount.fstype == "erofs":
        checks.append(Check(
            "fail", "filesystem",
            "erofs (a read-only image filesystem): the cert store cannot be written in "
            "place. Use the app's own injection on this device.",
        ))
    else:
        checks.append(Check(
            "fail", "filesystem",
            f"{mount.fstype} is not supported by this tool (only ext4 images can be "
            "modified in place).",
        ))

    if state.features:
        ro_compat = state.features["ro_compat"]
        if ro_compat & EXT4_RO_COMPAT_SHARED_BLOCKS:
            checks.append(Check(
                "fail", "ext4-flags",
                "ext4 ro_compat has SHARED_BLOCKS set: this is a dedup image whose blocks "
                "are shared with other partitions, so writing a file can corrupt them.",
            ))
        elif ro_compat & EXT4_RO_COMPAT_VERITY:
            checks.append(Check(
                "fail", "ext4-flags",
                "ext4 ro_compat has VERITY set: the image is covered by fs-verity and the "
                "new file would fail verification.",
            ))
        else:
            checks.append(Check(
                "ok", "ext4-flags",
                f"no shared_blocks / verity flags (ro_compat=0x{ro_compat:08x}, "
                f"incompat=0x{state.features['incompat']:08x})",
            ))
    elif mount is not None and mount.fstype == "ext4":
        checks.append(Check(
            "warn", "ext4-flags",
            "could not read the ext4 superblock (no root?), so verity/shared_blocks could "
            f"not be checked: {state.features_error or 'unknown error'}",
        ))

    if state.verity_dm_devices:
        checks.append(Check(
            "fail", "dm-verity",
            "a dm-verity device is present: " + "; ".join(state.verity_dm_devices),
        ))
    elif (state.props.get("ro.boot.veritymode") or "").lower() == "enforcing":
        checks.append(Check(
            "fail", "dm-verity",
            "ro.boot.veritymode=enforcing: verity is active, and a modified /system would "
            "fail verification (or not boot).",
        ))
    else:
        checks.append(Check(
            "ok", "dm-verity",
            "no dm-verity device and veritymode is "
            f"{state.props.get('ro.boot.veritymode', 'unset')}",
        ))

    if state.free_kb is None:
        checks.append(Check("warn", "free-space", "could not read free space on the cert store"))
    elif state.free_kb < CERT_FILE_MIN_FREE_KB:
        checks.append(Check(
            "fail", "free-space",
            f"only {state.free_kb} KiB free where the cert has to go",
        ))
    else:
        checks.append(Check("ok", "free-space", f"{state.free_kb} KiB free"))

    if (state.props.get("ro.boot.verifiedbootstate") or "").lower() == "green":
        checks.append(Check(
            "warn", "bootloader",
            "verifiedbootstate=green (bootloader locked): root access is unlikely, and "
            "a modification would trip verified boot.",
        ))

    checks.append(Check(
        "ok", "cert-store",
        f"{state.cacerts_count if state.cacerts_count is not None else '?'} certificates"
        + (f"; SELinux label {state.selinux_label}" if state.selinux_label else ""),
    ))
    return checks


def print_checks(checks: List[Check]) -> None:
    for check in checks:
        print(f"  [{check.symbol}] {check.name:<12} {check.detail}")


def failed(checks: List[Check]) -> List[Check]:
    return [c for c in checks if c.level == "fail"]


def describe_device(state: DeviceState) -> str:
    props = state.props
    model = props.get("ro.product.model", "?")
    device = props.get("ro.product.device", "?")
    release = props.get("ro.build.version.release", "?")
    sdk = props.get("ro.build.version.sdk", "?")
    boot = props.get("ro.boot.verifiedbootstate", "?")
    return f"{model} ({device}), Android {release} (SDK {sdk}), verified boot: {boot}"


# --- commands ---------------------------------------------------------------


def cmd_precheck(args) -> int:
    adb = Adb(args.adb, args.serial, args.su_cmd)
    state = probe(adb)
    print(describe_device(state))
    print()
    checks = assess(state, require_root=True)
    print_checks(checks)
    print()
    fails = failed(checks)
    if fails:
        print(f"Verdict: NOT SAFE - {len(fails)} check(s) failed (install would refuse; "
              "--force overrides)")
        return 3
    print("Verdict: ready - the cert store can be written in place")
    return 0


def _push_and_run(adb: Adb, cert: str, digest: str, hash_old: str, reboot: bool,
                  dry_run: bool) -> int:
    if not os.path.isfile(LOCAL_SCRIPT):
        raise DeviceError(f"missing {LOCAL_SCRIPT} (it ships with this tool)")

    print("staging on the device")
    adb.push(cert, REMOTE_CERT, dry_run=dry_run)
    adb.push(LOCAL_SCRIPT, REMOTE_SCRIPT, dry_run=dry_run)
    adb.shell(f"chmod 644 {REMOTE_CERT} {REMOTE_SCRIPT}", dry_run=dry_run)

    print("writing the cert (root)")
    result = adb.shell(
        f"sh {REMOTE_SCRIPT} install {REMOTE_CERT} {hash_old}",
        root=True,
        timeout=120,
        dry_run=dry_run,
    )
    if dry_run:
        return 0
    print(result.text())
    if not result.ok:
        raise DeviceError(
            f"the on-device script failed (exit {result.returncode}). If this looks like "
            "'su: not found' or 'permission denied', the device is not rooted in a way "
            "ADB can use - try --su-cmd \"su 0\"."
        )

    marker = re.search(r"HTK-RESULT (installed|unchanged) path=(\S+) sha256=([0-9a-f]+)",
                       result.out)
    if not marker:
        raise DeviceError("the on-device script did not report a result - output above")
    path, written = marker.group(2), marker.group(3)
    if written != digest:
        raise DeviceError(f"on-device digest {written} does not match {digest}")

    print(f"verified: {path} now holds this certificate (sha256 {written})")

    # The write is only safe if the partition really went back to read-only.
    after = probe(adb)
    if after.cacerts_mounts:
        raise DeviceError(
            "something is now mounted over the cert store: "
            + ", ".join(m.path for m in after.cacerts_mounts)
        )
    if after.cacerts_mount and not after.cacerts_mount.read_only:
        raise DeviceError(
            "the cert store is still mounted read-write - remount it now: "
            "adb shell \"su -c 'mount -o remount,ro /'\""
        )

    if reboot:
        print("rebooting so every process trusts it")
        adb.reboot()
        adb.wait_for_boot()
        state = probe(adb)
        checks = assess(state)
        print_checks(checks)
        if failed(checks):
            raise DeviceError("post-reboot checks failed - see above")
        print("still installed after reboot")
    else:
        print("reboot when you want every process to trust it (or pass --reboot)")
    return 0


def cmd_install(args) -> int:
    cert = os.path.abspath(args.cert)
    if not os.path.isfile(cert):
        return fail(f"no such certificate: {cert}")

    info = neutral_ca.cert_info(cert, args.openssl)
    if not info.is_ca:
        return fail(f"{cert} is not a CA certificate")
    hard, soft = neutral_ca.check_subject_risk(info.subject)
    if hard and not args.allow_tool_name:
        return fail(
            f"subject contains an interception tool name ({', '.join(hard)}) - that is what "
            "gets detected. Use a neutral CA (tools/httptoolkit_ca.py generate), or pass "
            "--allow-tool-name."
        )
    if soft:
        print(f"note: subject looks like a test CA ({', '.join(soft)}); proceeding.")

    digest = neutral_ca.sha256_file(cert)
    hash_old = require_hash(args.hash or info.subject_hash_old)
    adb = Adb(args.adb, args.serial, args.su_cmd)

    print(f"CA: {info.subject}")
    print(f"    sha256 {info.sha256_fingerprint}")
    print(f"    android file {info.android_file_name}")
    print()

    if not args.skip_precheck:
        state = probe(adb)
        print(describe_device(state))
        checks = assess(state, require_root=True)
        print_checks(checks)
        fails = failed(checks)
        if fails and not args.force:
            print()
            print(f"Refusing to write: {len(fails)} check(s) failed. Nothing was changed.")
            return 3
        if fails:
            print()
            print(f"--force: continuing despite {len(fails)} failed check(s).")
        print()

    if args.dry_run:
        print("dry run - these are the commands that would run:")

    try:
        rc = _push_and_run(adb, cert, digest, hash_old, args.reboot, args.dry_run)
    finally:
        if not args.dry_run:
            adb.shell(f"rm -f {REMOTE_CERT} {REMOTE_SCRIPT}")

    if rc == 0 and not args.dry_run:
        print()
        print("Done. To undo: python3 tools/android_system_ca.py remove --hash "
              f"{hash_old}")
    return rc


def cmd_remove(args) -> int:
    hash_old = args.hash or (neutral_ca.cert_info(args.cert).subject_hash_old if args.cert else None)
    if not hash_old:
        return fail("pass --hash <subject_hash_old> or --cert <ca.pem>")
    hash_old = require_hash(hash_old)
    adb = Adb(args.adb, args.serial, args.su_cmd)

    if not os.path.isfile(LOCAL_SCRIPT):
        return fail(f"missing {LOCAL_SCRIPT}")
    adb.push(LOCAL_SCRIPT, REMOTE_SCRIPT, dry_run=args.dry_run)
    result = adb.shell(f"sh {REMOTE_SCRIPT} remove {hash_old}", root=True, timeout=120,
                       dry_run=args.dry_run)
    if args.dry_run:
        return 0
    print(result.text())
    if not result.ok:
        return fail(f"remove failed (exit {result.returncode})")

    state = probe(adb)
    if state.cacerts_mount and state.cacerts_mount.read_only is False:
        print("warning: the cert store is still mounted read-write - remount it by hand:")
        print("  adb shell \"su -c 'mount -o remount,ro /'\"")
    if args.reboot:
        adb.reboot()
        adb.wait_for_boot()
        print("rebooted")
    else:
        print("reboot when you want every process to forget it (or pass --reboot)")
    adb.shell(f"rm -f {REMOTE_SCRIPT}")
    return 0


def cmd_verify(args) -> int:
    hash_old = args.hash or (neutral_ca.cert_info(args.cert).subject_hash_old if args.cert else None)
    if not hash_old:
        return fail("pass --hash <subject_hash_old> or --cert <ca.pem>")
    hash_old = require_hash(hash_old)

    adb = Adb(args.adb, args.serial, args.su_cmd)
    state = probe(adb)
    path = f"{CACERTS_DIR}/{hash_old}.0"

    print(describe_device(state))
    checks = assess(state)
    print_checks(checks)
    print()

    digest_out = adb.shell(f"sha256sum {path} 2>/dev/null")
    on_device = digest_out.out.strip().split(" ")[0] if digest_out.out.strip() else ""

    ok = True
    if not on_device:
        print(f"[FAIL] {path} is not installed")
        ok = False
    elif args.cert:
        expected = neutral_ca.sha256_file(os.path.abspath(args.cert))
        if on_device != expected:
            print(f"[FAIL] {path} holds a different certificate")
            print(f"       device: {on_device}")
            print(f"       local:  {expected}")
            ok = False
        else:
            print(f"[OK  ] {path} holds this exact certificate")
    else:
        print(f"[OK  ] {path} is installed (sha256 {on_device})")

    if state.cacerts_mounts:
        print("[FAIL] something is mounted over the cert store - this is not a no-mount install")
        ok = False
    if state.cacerts_mount and not state.cacerts_mount.read_only:
        print("[WARN] the cert store is still mounted read-write")

    return 0 if ok else 1


def valid_hash(value: Optional[str]) -> bool:
    """The Android cert file name is <8 hex digits>.0 - nothing else is accepted,
    because it is interpolated into a root shell command on the device."""
    return bool(value and re.fullmatch(r"[0-9a-fA-F]{8}", value))


def require_hash(value: Optional[str]) -> str:
    if not valid_hash(value):
        raise DeviceError(
            f"not a valid Android certificate hash: {value!r} "
            "(expected 8 hex digits, e.g. d282ee74)"
        )
    return value or ""


def fail(message: str) -> int:
    print(f"error: {message}", file=sys.stderr)
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="android_system_ca.py",
        description="Install a CA into Android's real /system cert store without leaving a mount.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Only for a device")[0],
    )
    parser.add_argument("--adb", default=os.environ.get("ADB", "adb"),
                        help="adb binary (default: %(default)s)")
    parser.add_argument("-s", "--serial", help="device serial (default: $ANDROID_SERIAL)")
    parser.add_argument("--su-cmd", default="su -c", help="root command prefix (default: %(default)s)")
    parser.add_argument("--openssl", default=neutral_ca.DEFAULT_OPENSSL)
    parser.add_argument("--allow-tool-name", action="store_true",
                        help="allow a CA whose subject contains an interception tool name")
    sub = parser.add_subparsers(dest="command", required=True)

    pre = sub.add_parser("precheck", help="read-only: can this device take a no-mount cert?")
    pre.set_defaults(func=cmd_precheck, cert=None, hash=None)

    inst = sub.add_parser("install", help="write the cert into /system and go back to ro")
    inst.add_argument("--cert", required=True)
    inst.add_argument("--hash", help="override the cert's subject_hash_old")
    inst.add_argument("--reboot", action="store_true", help="reboot and re-check afterwards")
    inst.add_argument("--force", action="store_true", help="write even if checks failed")
    inst.add_argument("--skip-precheck", action="store_true")
    inst.add_argument("--dry-run", action="store_true", help="print the commands, change nothing")
    inst.set_defaults(func=cmd_install)

    rem = sub.add_parser("remove", help="delete the cert from /system and go back to ro")
    rem.add_argument("--cert", help="the CA to remove (for its hash)")
    rem.add_argument("--hash", help="subject_hash_old of the cert to remove")
    rem.add_argument("--reboot", action="store_true")
    rem.add_argument("--dry-run", action="store_true")
    rem.set_defaults(func=cmd_remove)

    ver = sub.add_parser("verify", help="check what is actually installed right now")
    ver.add_argument("--cert", help="the CA you expect to find")
    ver.add_argument("--hash", help="subject_hash_old, if you have no cert file")
    ver.set_defaults(func=cmd_verify)

    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except neutral_ca.CAError as e:
        return fail(str(e))
    except DeviceError as e:
        return fail(str(e))
    except KeyboardInterrupt:
        return fail("interrupted")


if __name__ == "__main__":
    sys.exit(main())
