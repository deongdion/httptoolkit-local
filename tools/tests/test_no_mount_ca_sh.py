#!/usr/bin/env python3
"""Exercise tools/no_mount_ca.sh on a normal host, against a fake /system tree.

The script only ever calls a handful of commands, and all of them can be
overridden (HTK_*_BIN). That is how this test runs the real script - not a copy
of its logic - without a phone: mount/chown/chcon/sync are stubs that record what
they were asked to do, and the cert store is a temporary directory.
"""

import os
import shutil
import stat
import subprocess
import tempfile
import unittest

REPO_TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO_TOOLS, "no_mount_ca.sh")

CERT_PEM = """-----BEGIN CERTIFICATE-----
dummy-certificate-for-script-tests
-----END CERTIFICATE-----
"""


class Sandbox:
    """A fake device: cert store, stub binaries, and a log of side effects."""

    def __init__(self, base: str):
        self.base = base
        self.bin = os.path.join(base, "bin")
        self.cacerts = os.path.join(base, "system", "etc", "security", "cacerts")
        self.mount_log = os.path.join(base, "mount.log")
        self.chown_log = os.path.join(base, "chown.log")
        self.chcon_log = os.path.join(base, "chcon.log")
        os.makedirs(self.bin)
        os.makedirs(self.cacerts)

        for name in ("chown", "chcon", "sync"):
            self._stub(name, f'echo "$@" >> "{base}/{name}.log"\nexit 0\n')

        # mount: record the call, and optionally fail the rw remount.
        self._stub(
            "mount",
            f'echo "$@" >> "{self.mount_log}"\n'
            'if [ "$1" = "-o" ] && [ "$2" = "remount,rw" ] && [ -n "${FAIL_RW:-}" ]; then\n'
            '  echo "mount: permission denied" >&2; exit 32\n'
            'fi\n'
            'exit 0\n',
        )

    def _stub(self, name, body):
        path = os.path.join(self.bin, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\n" + body)
        os.chmod(path, 0o755)

    def add_existing_certs(self, count=5):
        for i in range(count):
            with open(os.path.join(self.cacerts, f"{i:08d}.0"), "w", encoding="utf-8") as f:
                f.write(f"cert {i}\n")

    def env(self, **extra):
        env = dict(os.environ)
        env.update({
            "HTK_CACERTS_DIR": self.cacerts,
            "HTK_MOUNT_POINT": "/system",
            "HTK_MOUNT_BIN": os.path.join(self.bin, "mount"),
            "HTK_CHOWN_BIN": os.path.join(self.bin, "chown"),
            "HTK_CHCON_BIN": os.path.join(self.bin, "chcon"),
            "HTK_SYNC_BIN": os.path.join(self.bin, "sync"),
        })
        env.update({k: v for k, v in extra.items() if v is not None})
        return env

    def run(self, *args, **extra_env):
        return subprocess.run(
            ["sh", SCRIPT, *args],
            capture_output=True,
            text=True,
            env=self.env(**extra_env),
        )

    def mount_calls(self):
        if not os.path.exists(self.mount_log):
            return []
        with open(self.mount_log, encoding="utf-8") as f:
            return [line.strip() for line in f if line.strip()]

    def read_log(self, name):
        path = os.path.join(self.base, f"{name}.log")
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as f:
            return [line.strip() for line in f if line.strip()]


class NoMountCaScriptTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="nomount-ca-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.box = Sandbox(self.tmp)
        self.box.add_existing_certs(5)
        self.cert = os.path.join(self.tmp, "ca.pem")
        with open(self.cert, "w", encoding="utf-8") as f:
            f.write(CERT_PEM)
        self.hash = "d282ee74"
        self.target = os.path.join(self.box.cacerts, f"{self.hash}.0")

    def test_install_writes_cert_and_returns_to_read_only(self):
        result = self.box.run("install", self.cert, self.hash)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("HTK-RESULT installed", result.stdout)

        with open(self.target, encoding="utf-8") as f:
            self.assertEqual(f.read(), CERT_PEM)
        self.assertEqual(
            stat.S_IMODE(os.stat(self.target).st_mode), 0o644,
            "the cert store files must stay world-readable like the rest",
        )
        self.assertEqual(
            self.box.mount_calls(),
            ["-o remount,rw /system", "-o remount,ro /system"],
            "the partition must be rw only while writing, and ro again afterwards",
        )
        self.assertIn("root:root", " ".join(self.box.read_log("chown")))
        self.assertIn(
            "u:object_r:system_security_cacerts_file:s0",
            " ".join(self.box.read_log("chcon")),
            "an SELinux label change is what lets apps read the file",
        )

    def test_install_is_idempotent(self):
        first = self.box.run("install", self.cert, self.hash)
        self.assertEqual(first.returncode, 0, first.stderr)
        second = self.box.run("install", self.cert, self.hash)

        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("already installed", second.stdout)
        self.assertIn("HTK-RESULT unchanged", second.stdout)
        self.assertEqual(
            len(self.box.mount_calls()), 2,
            "a repeat install must not remount anything again",
        )

    def test_install_refuses_to_overwrite_a_different_cert(self):
        with open(self.target, "w", encoding="utf-8") as f:
            f.write("some other cert\n")

        result = self.box.run("install", self.cert, self.hash)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exists with different content", result.stderr)
        with open(self.target, encoding="utf-8") as f:
            self.assertEqual(f.read(), "some other cert\n")
        self.assertEqual(self.box.mount_calls(), [], "nothing should be remounted")

    def test_failed_write_still_returns_the_partition_to_read_only(self):
        result = self.box.run(
            "install", self.cert, self.hash, HTK_CP_BIN="/bin/false"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("copy to", result.stderr)
        self.assertEqual(
            self.box.mount_calls(),
            ["-o remount,rw /system", "-o remount,ro /system"],
            "the exit trap has to undo the rw remount after a failed write",
        )
        self.assertFalse(os.path.exists(self.target))

    def test_failed_permissions_remove_the_half_written_cert(self):
        result = self.box.run(
            "install", self.cert, self.hash, HTK_CHMOD_BIN="/bin/false"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("chmod failed", result.stderr)
        self.assertFalse(
            os.path.exists(self.target),
            "a cert that could not be configured must not stay in the store",
        )
        self.assertEqual(
            self.box.mount_calls(),
            ["-o remount,rw /system", "-o remount,ro /system"],
        )

    def test_remount_failure_aborts_before_writing(self):
        result = self.box.run(
            "install", self.cert, self.hash, FAIL_RW="1"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("remount rw failed", result.stderr)
        self.assertFalse(os.path.exists(self.target))
        self.assertEqual(self.box.mount_calls(), ["-o remount,rw /system"])

    def test_remove_deletes_cert_and_returns_to_read_only(self):
        self.box.run("install", self.cert, self.hash)
        open(self.box.mount_log, "w").close()

        result = self.box.run("remove", self.hash)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("HTK-RESULT removed", result.stdout)
        self.assertFalse(os.path.exists(self.target))
        self.assertEqual(
            self.box.mount_calls(),
            ["-o remount,rw /system", "-o remount,ro /system"],
        )

    def test_remove_of_the_absent_cert_is_a_no_op(self):
        result = self.box.run("remove", self.hash)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("HTK-RESULT absent", result.stdout)
        self.assertEqual(self.box.mount_calls(), [])

    def test_status_reports_presence(self):
        before = self.box.run("status", self.hash)
        self.assertIn("present=no", before.stdout)

        self.box.run("install", self.cert, self.hash)
        after = self.box.run("status", self.hash)
        self.assertIn("present=yes", after.stdout)

    def test_rejects_a_hash_that_is_not_8_hex_digits(self):
        for bad in ("../d282ee74", "d282ee7", "d282ee74x", ""):
            result = self.box.run("install", self.cert, bad)
            self.assertNotEqual(result.returncode, 0, f"accepted {bad!r}")
            self.assertEqual(self.box.mount_calls(), [], f"{bad!r} must not remount")

    def test_usage_errors(self):
        for args in ((), ("install", self.cert), ("remove",), ("bogus", "x")):
            result = self.box.run(*args)
            self.assertEqual(result.returncode, 2, f"{args}: {result.stdout}{result.stderr}")
            self.assertIn("usage:", result.stderr)


if __name__ == "__main__":
    unittest.main()
