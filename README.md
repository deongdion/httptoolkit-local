# HTTP Toolkit Desktop - Local-Only Build

A fork of [httptoolkit-desktop](https://github.com/httptoolkit/httptoolkit-desktop)
that builds a **fully local, self-contained** HTTP Toolkit: no payment, no
accounts or subscriptions, and no communication with httptoolkit's remote
servers. Everything runs on your machine.

## What's different from the official app?

| Area | Official app | This build |
| --- | --- | --- |
| UI | Loaded remotely from `app.httptoolkit.tech` | Bundled in the app, served from a local server (`127.0.0.1`) |
| Accounts / login | Email login via `accounts.httptoolkit.tech` | Removed entirely - no accounts exist |
| Subscriptions / checkout | Pro plan purchase (Paddle/PayPro checkout) | Removed entirely - all Pro features are permanently unlocked locally |
| Error reporting | Sentry (desktop shell, server & UI) | Removed - errors only go to the local log/console |
| Usage metrics | Posthog (`events.httptoolkit.tech`) | Removed at build time (never compiled in) |
| UI auto-update | Service worker, periodic update checks | Disabled |
| Server self-update | oclif auto-update from GitHub releases | Disabled - the server only ever changes when you rebuild |
| Local CA | Subject `HTTP Toolkit CA` | Neutral, configurable subject (`Config/ca-subject.json`, `$HTK_CA_SUBJECT`) - see [tools/README.md](tools/README.md) |

What still works exactly as upstream: all interception (browsers, Android,
iOS, Docker, terminals, Electron, JVM...), HTTP viewing/editing, mocking &
rewrite rules, breakpoints, Send & Mock APIs, CLI/MCP control - now with
every Pro-tier feature unlocked, because there's no server left to check.

Functional downloads that are part of features you explicitly use (e.g.
frida-server APKs for Android interception, ADB tooling) still work - they
are features, not telemetry.

## How it works

The build pipeline (`.github/workflows/build-local.yml`):

1. Checks out the upstream UI & server sources at **pinned refs**
   (see `UI_REF` / `SERVER_REF` in the workflow).
2. Applies the small patches in [`local-patches/`](local-patches):
   - **UI**: `account-store.ts` (permanent local Pro user, no remote account
     API), `server-operation-bridge.ts` (never sends an account JWT),
     `update-management.ts` (no service worker / update checks).
   - **Server**: `constants.ts` (allow local UI origins), `error-tracking.ts`
     (no Sentry), `api-ui-operation-bridge.ts` (treat every user as Pro),
     `index.ts` (never self-update).
   - **Neutral local CA** (`index.ts`): the CA the proxy signs with is generated
     with the subject from `Config/ca-subject.json` (or `$HTK_CA_SUBJECT`), and
     the server warns if that subject contains an interception tool name.
     Upstream hard-codes `HTTP Toolkit CA`, which is exactly what anti-MITM SDKs
     match on - measurements in [tools/README.md](tools/README.md).
   - **Bundled Frida server** (`frida-integration.ts` +
     `server/overrides/frida-bin/`): instead of downloading stock `frida-server`
     from GitHub at interception time, this build ships **Florida** (an
     anti-detection `frida-server` fork) for all four Android ABIs, gzipped, and
     `getFridaServer()` streams the bundled binary. The server itself then
     evades common Frida detection, and Android interception works fully
     offline. (Bundled build: Florida 17.9.1; falls back to the stock download
     if no bundle exists for an arch.)
   - **Frida interception scripts** (`server/overrides/frida/`): override the
     scripts the server injects for Android interception.
     - `config.js` - anti-anti-proxy (`HIDE_PROXY_FROM_APP`: answer the app's
       own proxy-detection APIs with "no proxy" while native `connect()`
       redirect still captures traffic), **plus a native anti-frida-detection
       layer** (Android): libc-level hooks that hide Frida from the common
       detectors - frida files on disk (`access`/`stat` -> not found), gum/frida
       lines and the default `27042` control port in `/proc/self/maps` &
       `/proc/net/tcp` (`read` scrub), frida thread names
       (`pthread_setname_np`), and a self-ptrace anti-debug (`ptrace` -> 0).
       Defeats off-the-shelf detectors only; not commercial packers that use
       raw syscalls + in-memory signature scans. **Plus**: hides Developer
       options / USB debugging status too - system properties (`ro.debuggable`,
       `ro.secure`, `persist.sys.usb.config`'s `adb` flag, ...) are patched
       here at the native layer.
     - `android/android-proxy-override.js`, `native-tls-hook.js` - proxy setup
       and TLS unpinning.
     - `android/android-hide-dev-mode.js` - the Java-level half of hiding
       dev-mode/USB-debugging: `Settings.Global`/`Settings.Secure`
       (`development_settings_enabled`, `adb_enabled`, `adb_wifi_enabled`) and
       `Build.TYPE`/`Build.TAGS` (`userdebug`/`eng`, `test-keys`) are patched
       to read as an ordinary retail, debugging-off device. This only hides
       the signal the app sees - debugging stays enabled at the OS level,
       since Frida injection depends on it.
   - **Late-attach for apps fragile at spawn time** (`frida-android-integration.ts`
     + `adb-commands.ts`): normally the app is spawned paused and Frida attaches
     before it runs a line of its own code, so interception starts from the very
     first instant. A small, explicit list (`EARLY_INIT_CRASH_PACKAGES`) of apps
     whose native startup crashes if Frida is already present that early - e.g.
     Karrot/당근마켓 (`com.towneers.www`), where a LIAPP-protected library's
     `.init_array` constructor dereferences a not-yet-initialized pointer during
     `call_constructors`, well before `JNI_OnLoad` - are instead launched
     normally with no Frida attached, given a moment to get past that window on
     their own, then attached to as an already-running process. Measured on a
     real device: spawn-pausing crashed Karrot 3/3 tries (even with zero
     interception scripts loaded); late-attach survived 5/5. The tradeoff is
     that nothing in that brief early window (sub-second, before any UI or
     network activity) gets intercepted.
   - Telemetry in the UI is compiled out by building without
     `SENTRY_DSN`/`POSTHOG_KEY`.
3. Bundles the built UI into the desktop app and packages installers for
   Windows, macOS (x64/arm64) and Linux (x64/arm64).

The desktop shell itself (`src/`) is changed to serve that bundled UI from a
local HTTP server (`src/ui-server.ts`) instead of loading
`app.httptoolkit.tech`, and its Sentry dependency is removed.

## Stealth CA: what the device sees

Two things give an Android interception setup away, and neither of them is Frida:
the **name** of the CA the device is asked to trust, and whether the cert store is
a **mount**. On a Galaxy A51 5G (Android 13) an app with a commercial anti-tamper
SDK showed its security popup ~4s into a capture while the trusted CA was named
`HTTP Toolkit CA`, and never did in 2+ minutes of the same capture with the same
key reissued under a neutral company-style name - same cert count, same chain.

The fork handles the name itself (see *Neutral local CA* above). Two tools cover
the rest, on a device you own:

- `tools/httptoolkit_ca.py` - generate a neutral CA, install it into the app's
  `Config/ca.pem`/`ca.key` with verified backups, inspect or restore what is
  there now.
- `tools/android_system_ca.py` + `tools/no_mount_ca.sh` - write a CA into the
  real `/system` cert store instead of mounting a tmpfs over it, after checking
  the image is actually writable safely (ext4, no dm-verity, no dedup/shared
  blocks, no APEX-managed cacerts), with an exit trap that always puts the
  partition back to read-only.

Guide, pre-check table, risks and tests: [tools/README.md](tools/README.md).

## Getting a build

Releases are automated: push a tag (`v*`) to this repo and CI builds
everything and publishes it to [Releases](../../releases) by itself
(installers as release assets; intermediate artifacts are cleaned up after
publishing). Download from the latest release there. Builds are unsigned
(so expect the usual OS warnings on first launch).

You can also grab CI artifacts directly from the **Actions** tab →
**Build local-only** → latest run → **Artifacts**.

To build locally instead: reproduce the workflow steps on your machine
(checkout UI+server at the pinned refs, copy `local-patches/` over them,
build both, unpack the server tarball into `httptoolkit-server/`, copy the
UI build into `ui-dist/`, then `npm ci && npm run build`).

## License & credits

All HTTP Toolkit code is © Tim Perry & contributors, licensed under
**AGPL-3.0** (see [LICENSE](LICENSE)). This fork keeps that license: if you
distribute builds or modifications, you must share the source under the same
terms.

HTTP Toolkit is open source, and its Pro tier is how its development is
funded. If you find the tool valuable, please consider [buying a Pro
license](https://httptoolkit.com/pricing/) or
[sponsoring the project](https://github.com/sponsors/pimterry) - including
this fork's users.
