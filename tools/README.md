# Stealth CA tooling

Interception on Android has two tell-tales that have nothing to do with Frida or
root: the **name of the CA** the app is asked to trust, and **where that CA
lives** (`/proc/mounts`). These tools deal with both, for a device you own.

They are separate from the app itself - nothing here runs automatically.

```
tools/
├── neutral_ca.py         shared helpers: generate / inspect a CA (openssl)
├── httptoolkit_ca.py     the desktop app's ca.pem / ca.key
├── android_system_ca.py  a CA in Android's real /system store, no mounts
├── no_mount_ca.sh        the on-device half of the above (run as root)
└── tests/                all three, exercised on a normal machine
```

Requires Python 3.8+ and OpenSSL 1.1.1+ (`openssl` on `PATH`; on Windows the copy
that ships with Git for Windows is fine, pass `--openssl`).

## Why the name matters - measured, not guessed

Device: Galaxy A51 5G, Android 13 (One UI), rooted, bootloader unlocked, device
cert store holding 125 factory CAs. The app under test was a Korean marketplace
app (당근/Karrot) with a commercial anti-tamper SDK. Same proxy, same capture
script, one variable:

| # | CA in the system store | Proxy | Result |
| --- | --- | --- | --- |
| A | `HTTP Toolkit CA` + a `mitmproxy` CA (127 certs) | on | traffic captured for ~4s, then the app showed its security popup |
| B | same | off | same popup - so it was not the proxy or the mount |
| C | tool CAs removed, one neutral CA (126 certs) | off | no popup for 35s+, feed normal |
| D | the neutral CA, proxy signing with it | on | **no popup for ~2 minutes**, 379 flows captured (feed, search, item, map, short-form) |

Between A and D nothing else moved: same device, same app build, same proxy port,
same capture script, same mount state (none). The only difference in the trust
store was the CA subject - two tool-named CAs replaced by one neutral one (so the
count went 127 -> 126, i.e. not a like-for-like file count). That is what makes the
SDK's trigger the *name* rather than the mount or the proxy.

Two conclusions that shape everything here:

1. A CA named after an interception tool (`HTTP Toolkit CA`, `mitmproxy`, ...)
   gives the device away, no matter how well the proxy itself is hidden.
2. Hiding a mount is worth doing too (it is the other cheap signal), but a
   neutral *name* is the part that actually changed the outcome.

## 1. A neutral CA for the desktop app

The server keeps its CA in `Config/ca.pem` + `Config/ca.key` inside the app's
user-data directory. Upstream generates it with the subject `HTTP Toolkit CA`,
which this fork patches: new CAs are generated with whatever subject you
configure, and the app warns if that subject contains a tool name.

```bash
# Optional: make the app generate its CA with a neutral subject from now on.
# (a JSON object; anything absent keeps the upstream value)
cat > "<config dir>/ca-subject.json" <<'JSON'
{ "commonName": "Hanul Systems Root CA", "organizationName": "Hanul Systems", "countryName": "KR" }
JSON

# Or use the script to generate one explicitly and install it:
python3 tools/httptoolkit_ca.py generate
python3 tools/httptoolkit_ca.py apply
python3 tools/httptoolkit_ca.py status
python3 tools/httptoolkit_ca.py restore
```

`generate` writes `neutral-ca/ca.pem` + `neutral-ca/ca.key` (gitignored, key mode
`0600`) and prints the certificate's Android hash. `apply`:

- refuses a certificate/key pair that don't match, a non-CA certificate, or a
  subject containing a tool name (`--allow-tool-name` overrides);
- copies `ca.pem`/`ca.key` to `ca.pem.bak-<UTC stamp>` / `ca.key.bak-<stamp>`,
  and checks the copies byte for byte **before** replacing anything;
- writes through a temp file + rename, then reads the result back through
  openssl, so a half-written CA cannot end up where the app looks for one;
- records what it did in `Config/ca-swap.json`, which is what `restore` uses.

`$HTTPTOOLKIT_CONFIG_DIR` overrides the config directory, `--config-dir` overrides
it per call.

**Notes that matter**

- Quit the app completely before `apply`/`restore`: it reads the CA once at
  server start.
- A new CA replaces the one every browser and device was told to trust. They all
  need re-trusting - that is what `restore` is for, and why `apply` keeps backups.
- Re-generating the CA (delete `ca.pem`, or let it expire) produces a *new key*:
  the device must be given the new certificate as well. The patch only controls
  the name, not the identity.

## 2. A no-mount CA in the Android system store

The app's own injection (see `local-patches/server/adb-commands.ts`,
`injectSystemCertificate`) mounts a tmpfs over `/system/etc/security/cacerts`.
That works, but it shows up in `/proc/mounts` - the same observable as a Magisk
module. This does the other thing: writes the certificate into the ext4 image
under `/system`, then puts the partition back to read-only, so there is no mount
at all and the cert survives a reboot like a factory one.

```bash
python3 tools/android_system_ca.py precheck
python3 tools/android_system_ca.py install --cert neutral-ca/ca.pem --reboot
python3 tools/android_system_ca.py verify  --cert neutral-ca/ca.pem
python3 tools/android_system_ca.py remove  --cert neutral-ca/ca.pem
```

`precheck` is read-only and refuses to continue if any of this is true:

| Check | Refuses when | Why |
| --- | --- | --- |
| `root` | `su -c id` does not come back as `uid=0` | nothing can be written without it; better to know now (`--su-cmd "su 0"` for devices that root differently) |
| `no-mount` | anything is mounted on/under the cert store | a mount would hide what we write (and is the signal we're avoiding). Disable the Magisk module and reboot first. |
| `apex-cacerts` | `/apex/com.android.conscrypt/cacerts` exists (Android 14+) | system CAs come from the APEX there, so a `/system` file is not read at all |
| `filesystem` | the store is not on an `ext4` mount | erofs is a read-only image; f2fs/others aren't handled in place |
| `ext4-flags` | `ro_compat` has `SHARED_BLOCKS` (0x4000) or `VERITY` (0x8000) | blocks are shared with other partitions (dedup images), or fs-verity covers the image: writing can corrupt it or fail verification |
| `dm-verity` | a `dm-verity` device exists, or `ro.boot.veritymode=enforcing` | a modified `/system` would fail verification, up to not booting |
| `free-space` | under 8 KiB free | the cert is ~2 KiB; this close to full, something else is wrong |

It also reports the device/Android version, verified-boot state, cert count, the
SELinux label, and the mount options, so a surprising device is visible before
anything is written. `install --dry-run` prints the exact adb commands and
changes nothing.

`install` pushes `no_mount_ca.sh` and the certificate to `/data/local/tmp`, runs
them through `su -c`, and verifies the digest that actually landed. The script
remounts `/` read-write only for the write, and an exit trap remounts it
read-only on **every** failure path - a failed write does not leave the
partition writable. It sets `root:root`, `644`, and
`u:object_r:system_security_cacerts_file:s0` (the label the existing certs have),
syncs, reads the file back, and reports. Then it deletes its temp files.

After the write the tool looks at the device again and fails loudly if anything
is mounted over the store or the partition is still `rw` - the one state you must
never leave a phone in by accident.

Reboot when you want every process to see it (`--reboot` does that and re-checks
afterwards). `remove` reverses it: same remount dance, `rm`, verify gone.

**Risks, plainly**

- This modifies `/system`. If the device dies mid-write, `/system` can be left
  inconsistent and the device may not boot. Only for a device you own and can
  reflash.
- A CA in the system store is trusted by *everything* on the device, including
  apps you didn't mean to intercept. Install it for a session, remove it after.
- `ca.key` can impersonate any TLS site to anything that trusts that CA. It stays
  on this machine, mode `0600`.

## Tests

Everything above runs on a normal machine - no phone, no root:

```bash
python3 -m unittest discover -s tools/tests -p 'test_*.py' -v
```

- `test_no_mount_ca_sh.py` runs the real on-device script against a fake cert
  store with stub `mount`/`chown`/`chcon`: install, idempotent re-install, refusal
  to overwrite a different cert, remove, and that a failed write still returns the
  partition to read-only.
- `test_android_system_ca.py` drives the CLI through `tests/fake_adb.py`, which
  answers with canned device output (ext4/erofs/dedup/verity/APEX/full disk) and,
  in the end-to-end cases, executes the real script locally against a fake
  `/system` tree.
- `test_httptoolkit_ca.py` runs the real CLI against real `openssl`: generation,
  the tool-name refusal, apply → status → restore round-trip (byte for byte),
  mismatched-key refusal, and backups/list.
