#!/usr/bin/env python3
"""Tests for tools/android_system_ca.py, against tools/tests/fake_adb.py.

Two layers:
  - precheck/verdict logic, driven by canned device output (no writes possible);
  - install/remove, executing the real on-device script in a fake /system tree,
    so what is asserted is the file that would land on a phone plus the mount
    sequence that puts the partition back to read-only.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, TOOLS)

import neutral_ca  # noqa: E402

CLI = os.path.join(TOOLS, "android_system_ca.py")
FAKE_ADB = os.path.join(TOOLS, "tests", "fake_adb.py")
SCRIPT = os.path.join(TOOLS, "no_mount_ca.sh")

PROPS = """[ro.product.device]: [a51x]
[ro.product.model]: [SM-A516N]
[ro.build.version.release]: [13]
[ro.build.version.sdk]: [33]
[ro.boot.verifiedbootstate]: [orange]
[ro.boot.veritymode]: [disabled]
""".strip()

MOUNTS_EXT4 = "/dev/block/dm-0 / ext4 ro,seclabel,relatime 0 0\n"
MOUNTS_WITH_CACERTS_TMPFS = MOUNTS_EXT4 + (
    "tmpfs /system/etc/security/cacerts tmpfs rw,seclabel,relatime 0 0\n"
)
MOUNTS_EROFS = "/dev/block/dm-4 /system erofs ro,seclabel,relatime 0 0\n"
MOUNTS_F2FS = "/dev/block/dm-4 /data f2fs rw,seclabel,relatime 0 0\n/dev/block/dm-0 / ext4 ro 0 0\n"

DF = """Filesystem           1K-blocks    Used Available Use% Mounted on
/dev/block/dm-0        5349760 5112040    237720  96% /
"""

LABEL = "u:object_r:system_security_cacerts_file:s0 /system/etc/security/cacerts\n"
DM_NO_VERITY = "/sys/block/dm-0/dm/uuid CRYPT-LINEAR-770fcafd-1111-2222-3333-444455556666\n"
DM_VERITY = "/sys/block/dm-0/dm/uuid CRYPT-VERITY-770fcafd-1111-2222-3333-444455556666-system\n"


def feature_hex(compat=0, incompat=0x242, ro_compat=0x7B):
    raw = (
        compat.to_bytes(4, "little")
        + incompat.to_bytes(4, "little")
        + ro_compat.to_bytes(4, "little")
    )
    return " ".join(f"{b:02x}" for b in raw) + "\n"


ROOT_OK = "uid=0(root) gid=0(root) groups=0(root)\n"


def responses(mounts=MOUNTS_EXT4, apex="no", dm=DM_NO_VERITY, ro_compat=0x7B,
              free_kb=237720, root_out=ROOT_OK):
    return [
        {"match": "su -c id", "out": root_out},
        {"match": "getprop", "out": PROPS},
        {"match": "cat /proc/mounts", "out": mounts},
        {"match": "wc -l", "out": "126\n"},
        {"match": "[ -d /apex/com.android.conscrypt/cacerts ]", "out": apex + "\n"},
        {"match": "df -k", "out": DF.replace("237720", str(free_kb))},
        {"match": "ls -Zd", "out": LABEL},
        {"match": "/sys/block/dm-*/dm/uuid", "out": dm},
        {"match": "dd if=", "out": feature_hex(ro_compat=ro_compat)},
    ]


class AndroidSystemCaTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="android-ca-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = os.path.join(self.tmp, "device")
        self.cacerts = os.path.join(self.root, "system", "etc", "security", "cacerts")
        os.makedirs(self.cacerts)
        os.makedirs(os.path.join(self.root, "data", "local", "tmp"))
        self._make_stub_bins()

        # A real CA: openssl has to parse it, and its subject hash names the
        # file on the device. 2048 bits keeps the test suite quick.
        ca_dir = os.path.join(self.tmp, "ca")
        info = neutral_ca.generate_ca(
            os.path.join(ca_dir, "ca.pem"),
            os.path.join(ca_dir, "ca.key"),
            neutral_ca.subject_string(),
            bits=2048,
        )
        self.cert = os.path.join(ca_dir, "ca.pem")
        self.hash = info.subject_hash_old
        with open(self.cert, encoding="utf-8") as f:
            self.cert_pem = f.read()

        self.log = os.path.join(self.tmp, "adb.log")
        self.responses_path = os.path.join(self.tmp, "responses.json")
        self.env = dict(os.environ)
        self.env.update({
            "FAKE_ADB_LOG": self.log,
            "FAKE_ADB_RESPONSES": self.responses_path,
            "FAKE_ADB_ROOT": self.root,
            "FAKE_ADB_EXEC": "1",
        })
        self.set_responses(responses())

    # --- setup helpers ------------------------------------------------

    def _make_stub_bins(self):
        bin_dir = os.path.join(self.root, "bin")
        os.makedirs(bin_dir)
        mount_log = os.path.join(self.tmp, "mount.log")
        for name in ("chown", "chcon", "sync"):
            path = os.path.join(bin_dir, name)
            with open(path, "w", encoding="utf-8") as f:
                f.write(f'#!/bin/sh\necho "$@" >> "{os.path.join(self.tmp, name + ".log")}"\n')
            os.chmod(path, 0o755)
        path = os.path.join(bin_dir, "mount")
        with open(path, "w", encoding="utf-8") as f:
            f.write(f'#!/bin/sh\necho "$@" >> "{mount_log}"\nexit 0\n')
        os.chmod(path, 0o755)
        self.mount_log = mount_log

    def set_responses(self, entries):
        with open(self.responses_path, "w", encoding="utf-8") as f:
            json.dump(entries, f)

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, CLI, "--adb", FAKE_ADB, *args],
            capture_output=True, text=True, env=self.env,
        )

    def adb_calls(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log, encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]

    def mount_calls(self):
        if not os.path.exists(self.mount_log):
            return []
        with open(self.mount_log, encoding="utf-8") as f:
            return [line.strip() for line in f if line.strip()]

    def target_path(self):
        return os.path.join(self.cacerts, f"{self.hash}.0")

    # --- precheck -----------------------------------------------------

    def test_precheck_says_ready_on_an_ext4_image(self):
        result = self.run_cli("precheck")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Verdict: ready", result.stdout)
        self.assertIn("SM-A516N", result.stdout)
        self.assertNotIn("[FAIL]", result.stdout)

    def test_precheck_refuses_when_something_is_mounted_over_the_store(self):
        self.set_responses(responses(mounts=MOUNTS_WITH_CACERTS_TMPFS))
        result = self.run_cli("precheck")
        self.assertEqual(result.returncode, 3, result.stdout)
        self.assertIn("[FAIL] no-mount", result.stdout)
        self.assertIn("tmpfs", result.stdout)

    def test_precheck_refuses_erofs(self):
        self.set_responses(responses(mounts=MOUNTS_EROFS))
        result = self.run_cli("precheck")
        self.assertEqual(result.returncode, 3)
        self.assertIn("[FAIL] filesystem", result.stdout)
        self.assertIn("erofs", result.stdout)

    def test_precheck_refuses_a_dedup_image(self):
        self.set_responses(responses(ro_compat=0x407B))
        result = self.run_cli("precheck")
        self.assertEqual(result.returncode, 3)
        self.assertIn("[FAIL] ext4-flags", result.stdout)
        self.assertIn("SHARED_BLOCKS", result.stdout)

    def test_precheck_refuses_an_image_with_verity(self):
        self.set_responses(responses(ro_compat=0x807B))
        result = self.run_cli("precheck")
        self.assertEqual(result.returncode, 3)
        self.assertIn("[FAIL] ext4-flags", result.stdout)

    def test_precheck_refuses_a_verity_dm_device(self):
        self.set_responses(responses(dm=DM_VERITY))
        result = self.run_cli("precheck")
        self.assertEqual(result.returncode, 3)
        self.assertIn("[FAIL] dm-verity", result.stdout)
        self.assertIn("CRYPT-VERITY", result.stdout)

    def test_precheck_refuses_without_usable_root(self):
        self.set_responses(responses(root_out="uid=2000(shell) gid=2000(shell)\n"))
        result = self.run_cli("precheck")
        self.assertEqual(result.returncode, 3)
        self.assertIn("[FAIL] root", result.stdout)

    def test_precheck_refuses_apex_managed_cacerts(self):
        self.set_responses(responses(apex="yes"))
        result = self.run_cli("precheck")
        self.assertEqual(result.returncode, 3)
        self.assertIn("[FAIL] apex-cacerts", result.stdout)

    def test_precheck_fails_when_the_store_is_full(self):
        self.set_responses(responses(free_kb=2))
        result = self.run_cli("precheck")
        self.assertEqual(result.returncode, 3)
        self.assertIn("[FAIL] free-space", result.stdout)

    # --- install ------------------------------------------------------

    def test_install_refuses_and_changes_nothing_when_a_check_fails(self):
        self.set_responses(responses(mounts=MOUNTS_EROFS))
        result = self.run_cli("install", "--cert", self.cert)
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        self.assertIn("Nothing was changed", result.stdout)
        self.assertFalse(os.path.exists(self.target_path()))
        self.assertEqual(self.mount_calls(), [])
        self.assertFalse(
            any(call["args"][0] == "push" for call in self.adb_calls()),
            "a refused install must not even push files to the device",
        )

    def test_install_dry_run_only_prints(self):
        result = self.run_cli("install", "--cert", self.cert, "--dry-run")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("push", result.stdout)
        self.assertIn("htk-no-mount-ca.sh install /data/local/tmp/htk-neutral-ca.pem", result.stdout)
        self.assertFalse(os.path.exists(self.target_path()))
        self.assertEqual(self.mount_calls(), [])

    def test_install_writes_the_cert_and_leaves_the_partition_read_only(self):
        result = self.run_cli("install", "--cert", self.cert)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        self.assertIn("HTK-RESULT installed", result.stdout)
        self.assertIn("verified:", result.stdout)
        with open(self.target_path(), encoding="utf-8") as f:
            self.assertEqual(f.read(), self.cert_pem)
        self.assertEqual(
            self.mount_calls(),
            ["-o remount,rw /system", "-o remount,ro /system"],
            "rw only for the write, ro immediately after",
        )
        self.assertFalse(
            os.path.exists(os.path.join(self.root, "data", "local", "tmp", "htk-neutral-ca.pem")),
            "pushed cert must be cleaned up",
        )
        self.assertFalse(
            os.path.exists(os.path.join(self.root, "data", "local", "tmp", "htk-no-mount-ca.sh")),
            "pushed script must be cleaned up",
        )
        install_call = [c for c in self.adb_calls() if "no-mount-ca.sh install" in c["args"][-1]]
        self.assertTrue(install_call, "the install must run through su")
        self.assertTrue(install_call[0]["args"][-1].startswith("su -c "))

    def test_install_rejects_a_malformed_hash(self):
        result = self.run_cli("install", "--cert", self.cert, "--hash", "../../etc/passwd",
                              "--skip-precheck")
        self.assertEqual(result.returncode, 1)
        self.assertIn("not a valid Android certificate hash", result.stderr)
        self.assertEqual(
            self.adb_calls(), [],
            "an invalid hash must be rejected before anything reaches the device",
        )

    def test_install_refuses_a_tool_named_certificate(self):
        tool_cert = os.path.join(self.tmp, "tool.pem")
        subprocess.run(
            [sys.executable, os.path.join(TOOLS, "httptoolkit_ca.py"), "generate",
             "--out", os.path.join(self.tmp, "tool"), "--cn", "HTTP Toolkit CA",
             "--org", "HTTP Toolkit CA", "--allow-tool-name"],
            check=True, capture_output=True, text=True,
        )
        shutil.copy(os.path.join(self.tmp, "tool", "ca.pem"), tool_cert)

        result = self.run_cli("install", "--cert", tool_cert)
        self.assertEqual(result.returncode, 1)
        self.assertIn("interception tool name", result.stderr)
        self.assertFalse(os.path.exists(self.target_path()))

    # --- remove -------------------------------------------------------

    def test_remove_deletes_the_cert(self):
        with open(self.target_path(), "w", encoding="utf-8") as f:
            f.write(self.cert_pem)
        result = self.run_cli("remove", "--hash", self.hash)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("HTK-RESULT removed", result.stdout)
        self.assertFalse(os.path.exists(self.target_path()))
        self.assertEqual(
            self.mount_calls(),
            ["-o remount,rw /system", "-o remount,ro /system"],
        )

    # --- verify -------------------------------------------------------

    def test_verify_finds_the_installed_cert(self):
        with open(self.target_path(), "w", encoding="utf-8") as f:
            f.write(self.cert_pem)
        result = self.run_cli("verify", "--cert", self.cert)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("holds this exact certificate", result.stdout)

    def test_verify_notices_a_missing_cert(self):
        result = self.run_cli("verify", "--cert", self.cert)
        self.assertEqual(result.returncode, 1)
        self.assertIn("is not installed", result.stdout)


if __name__ == "__main__":
    unittest.main()
