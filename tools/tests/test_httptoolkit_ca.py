#!/usr/bin/env python3
"""End-to-end tests for tools/httptoolkit_ca.py, run against real openssl.

Every test uses its own temporary "config dir" shaped like the app's
(Config/ca.pem + Config/ca.key), so nothing here can touch a real install.
"""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(TOOLS, "httptoolkit_ca.py")
NEUTRAL = os.path.join(TOOLS, "neutral_ca.py")


def openssl(*args):
    return subprocess.run(
        ["openssl", *args], capture_output=True, text=True, check=True
    ).stdout


def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def subject_of(cert):
    return openssl("x509", "-in", cert, "-noout", "-subject", "-nameopt", "RFC2253").strip()


def fingerprint_of(cert):
    line = openssl("x509", "-in", cert, "-noout", "-fingerprint", "-sha256").strip()
    return line.split("=", 1)[1]


class HttptoolkitCaTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="htk-ca-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.config = os.path.join(self.tmp, "httptoolkit", "Config")
        os.makedirs(self.config)
        self.env = dict(os.environ)
        self.env.pop("HTTPTOOLKIT_CONFIG_DIR", None)

    def run_cli(self, *args, expect=0):
        result = subprocess.run(
            [sys.executable, CLI, *args], capture_output=True, text=True, env=self.env
        )
        if expect is not None:
            self.assertEqual(
                result.returncode, expect,
                f"exit {result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}",
            )
        return result

    def make_ca(self, out, *, tool_name=False, cn=None):
        args = ["generate", "--out", out]
        if tool_name:
            args += ["--cn", "HTTP Toolkit CA", "--org", "HTTP Toolkit CA",
                     "--allow-tool-name"]
        elif cn:
            args += ["--cn", cn]
        return self.run_cli(*args)

    # --- generate -----------------------------------------------------

    def test_generate_creates_a_usable_ca_pair(self):
        out = os.path.join(self.tmp, "ca")
        self.make_ca(out)
        cert, key = os.path.join(out, "ca.pem"), os.path.join(out, "ca.key")

        self.assertTrue(os.path.isfile(cert) and os.path.isfile(key))
        self.assertEqual(
            stat.S_IMODE(os.stat(key).st_mode), 0o600,
            "a CA private key must not be group/world readable",
        )
        self.assertIn("CA:TRUE", openssl("x509", "-in", cert, "-noout", "-text"))
        self.assertIn("CN=Hanul Systems Root CA", subject_of(cert))
        self.assertIn("C=KR", subject_of(cert))

        # Android's file name comes from subject_hash_old, so it has to be right.
        expected_hash = openssl("x509", "-in", cert, "-noout", "-subject_hash_old").strip()
        self.assertTrue(expected_hash)

        # ...and the private key must be the one that cert was issued for.
        cert_pub = openssl("x509", "-in", cert, "-noout", "-pubkey")
        key_pub = openssl("pkey", "-in", key, "-pubout")
        self.assertEqual(cert_pub, key_pub)

    def test_generate_refuses_a_ca_named_after_an_interception_tool(self):
        result = self.run_cli(
            "generate", "--out", os.path.join(self.tmp, "ca"),
            "--cn", "HTTP Toolkit CA", "--org", "HTTP Toolkit CA",
            expect=1,
        )
        self.assertIn("interception tool name", result.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "ca", "ca.pem")))

    def test_generate_does_not_overwrite_without_force(self):
        out = os.path.join(self.tmp, "ca")
        self.make_ca(out)
        cert = os.path.join(out, "ca.pem")
        first = fingerprint_of(cert)

        result = self.run_cli("generate", "--out", out, expect=1)
        self.assertIn("already exists", result.stderr)
        self.assertEqual(fingerprint_of(cert), first)

        self.run_cli("generate", "--out", out, "--force")
        self.assertNotEqual(fingerprint_of(cert), first, "--force really regenerates")

    # --- status -------------------------------------------------------

    def test_status_reports_missing_config_dir(self):
        result = self.run_cli("status", "--config-dir", os.path.join(self.tmp, "nope"),
                              expect=1)
        self.assertIn("does not exist", result.stdout)

    def test_status_flags_a_tool_named_ca(self):
        out = os.path.join(self.tmp, "toolca")
        self.make_ca(out, tool_name=True)
        shutil.copy(os.path.join(out, "ca.pem"), os.path.join(self.config, "ca.pem"))
        shutil.copy(os.path.join(out, "ca.key"), os.path.join(self.config, "ca.key"))

        result = self.run_cli("status", "--config-dir", self.config)
        self.assertIn("DETECTABLE", result.stdout)
        self.assertIn("httptoolkit", result.stdout)

    # --- apply / restore ---------------------------------------------

    def install_original_ca(self):
        """Stand in for the app's own 'HTTP Toolkit CA' pair, as shipped."""
        out = os.path.join(self.tmp, "original")
        self.make_ca(out, tool_name=True)
        shutil.copy(os.path.join(out, "ca.pem"), os.path.join(self.config, "ca.pem"))
        shutil.copy(os.path.join(out, "ca.key"), os.path.join(self.config, "ca.key"))
        return os.path.join(self.config, "ca.pem"), os.path.join(self.config, "ca.key")

    def test_apply_backs_up_then_installs_and_restore_puts_it_back(self):
        original_cert, original_key = self.install_original_ca()
        original_bytes = read_bytes(original_cert), read_bytes(original_key)

        neutral_out = os.path.join(self.tmp, "neutral")
        self.make_ca(neutral_out)
        new_cert = os.path.join(neutral_out, "ca.pem")

        result = self.run_cli(
            "apply", "--config-dir", self.config,
            "--cert", new_cert, "--key", os.path.join(neutral_out, "ca.key"),
        )
        self.assertIn("backed up ca.pem", result.stdout)
        self.assertIn("Hanul Systems Root CA", subject_of(os.path.join(self.config, "ca.pem")))
        backup_cert = os.path.join(self.config, "ca.pem.bak-" + self._stamp(self.config))
        self.assertIn(
            "HTTP Toolkit CA", subject_of(backup_cert),
            "the backup has to be the CA that was replaced, not the new one",
        )
        self.assertEqual(read_bytes(backup_cert), original_bytes[0])

        with open(os.path.join(self.config, "ca-swap.json"), encoding="utf-8") as f:
            state = json.load(f)
        self.assertEqual(state["cert_sha256"], fingerprint_of(new_cert))
        self.assertIn("previous", state)

        # A second identical apply is a no-op, not another backup.
        again = self.run_cli(
            "apply", "--config-dir", self.config,
            "--cert", new_cert, "--key", os.path.join(neutral_out, "ca.key"),
        )
        self.assertIn("Already installed", again.stdout)
        self.assertEqual(len(self._backup_stamps()), 1)

        restored = self.run_cli("restore", "--config-dir", self.config)
        self.assertIn("Restored", restored.stdout)
        self.assertEqual(
            (read_bytes(original_cert), read_bytes(original_key)),
            original_bytes,
            "restore must reproduce the original pair byte for byte",
        )
        self.assertFalse(os.path.exists(os.path.join(self.config, "ca-swap.json")))

    def test_apply_refuses_a_mismatched_key(self):
        self.install_original_ca()
        a = os.path.join(self.tmp, "a")
        b = os.path.join(self.tmp, "b")
        self.make_ca(a)
        self.make_ca(b, cn="Other Root CA")

        result = self.run_cli(
            "apply", "--config-dir", self.config,
            "--cert", os.path.join(a, "ca.pem"), "--key", os.path.join(b, "ca.key"),
            expect=1,
        )
        self.assertIn("does not match", result.stderr)
        self.assertEqual(self._backup_stamps(), [], "nothing was touched")

    def test_apply_refuses_a_tool_named_certificate(self):
        self.install_original_ca()
        tool = os.path.join(self.tmp, "tool")
        self.make_ca(tool, tool_name=True)

        result = self.run_cli(
            "apply", "--config-dir", self.config,
            "--cert", os.path.join(tool, "ca.pem"), "--key", os.path.join(tool, "ca.key"),
            expect=1,
        )
        self.assertIn("interception tool name", result.stderr)
        self.assertEqual(self._backup_stamps(), [])

    def test_apply_with_no_previous_ca_says_so_on_restore(self):
        neutral_out = os.path.join(self.tmp, "neutral")
        self.make_ca(neutral_out)
        self.run_cli(
            "apply", "--config-dir", self.config,
            "--cert", os.path.join(neutral_out, "ca.pem"),
            "--key", os.path.join(neutral_out, "ca.key"),
        )
        result = self.run_cli("restore", "--config-dir", self.config, expect=1)
        self.assertIn("nothing to restore", result.stderr)

    def test_restore_list_shows_the_backup(self):
        self.install_original_ca()
        neutral_out = os.path.join(self.tmp, "neutral")
        self.make_ca(neutral_out)
        self.run_cli(
            "apply", "--config-dir", self.config,
            "--cert", os.path.join(neutral_out, "ca.pem"),
            "--key", os.path.join(neutral_out, "ca.key"),
        )
        listing = self.run_cli("restore", "--config-dir", self.config, "--list")
        self.assertIn(self._backup_stamps()[0], listing.stdout)
        self.assertIn("ca.key.bak-", listing.stdout)

    # --- helpers ------------------------------------------------------

    def _backup_stamps(self):
        stamps = set()
        for name in os.listdir(self.config):
            if name.startswith("ca.pem.bak-"):
                stamps.add(name[len("ca.pem.bak-"):])
        return sorted(stamps)

    def _stamp(self, config_dir):
        return self._backup_stamps()[0]


if __name__ == "__main__":
    unittest.main()
