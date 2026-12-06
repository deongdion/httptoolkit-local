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
       raw syscalls + in-memory signature scans.
     - `android/android-proxy-override.js`, `native-tls-hook.js` - proxy setup
       and TLS unpinning.
   - **Android user profiles** (`frida-android-integration.ts` + `frida-js/`):
     Frida only enumerates the main profile's apps, one entry per package, so
     app copies in other profiles (Samsung Dual Messenger, work profiles) were
     invisible and unreachable. The server now lists every running profile's
     launchable apps as their own targets (`<package>@<userId>`) and spawns
     them with Frida's `uid` option - still paused, so injection happens
     before any app code runs. The UI tags each row with its profile. Sending
     that option needs a small overlay on frida-js 0.4.0's `spawnPaused()`,
     applied by `frida-js/apply.mjs` after `npm ci`.
   - Telemetry in the UI is compiled out by building without
     `SENTRY_DSN`/`POSTHOG_KEY`.
3. Bundles the built UI into the desktop app and packages installers for
   Windows, macOS (x64/arm64) and Linux (x64/arm64).

The desktop shell itself (`src/`) is changed to serve that bundled UI from a
local HTTP server (`src/ui-server.ts`) instead of loading
`app.httptoolkit.tech`, and its Sentry dependency is removed.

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
UI build into `ui-dist/`, then `npm ci && npm run build`). For the server,
run `npm ci` first and then, from the server source root,
`node ../local-patches/server/frida-js/apply.mjs`, before its build scripts.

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
