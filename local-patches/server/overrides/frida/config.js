/**************************************************************************************************
 *
 * This file defines various config parameters, used later within the other scripts.
 *
 * In all cases, you'll want to set CERT_PEM and likely PROXY_HOST and PROXY_PORT.
 *
 * Source available at https://github.com/httptoolkit/frida-interception-and-unpinning/
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Tim Perry <tim@httptoolkit.com>
 *
 *************************************************************************************************/

// Put your CA certificate data here in PEM format:
const CERT_PEM = `-----BEGIN CERTIFICATE-----

[!! Put your CA certificate data here, in PEM format !!]

-----END CERTIFICATE-----`;

// Put your intercepting proxy's address here:
const PROXY_HOST = '127.0.0.1';
const PROXY_PORT = 8000;

// If you like, set to to true to enable extra logging:
const DEBUG_MODE = false;

// If you find issues with non-HTTP traffic being captured (due to the
// native connect hook script) you can add ports here to exempt traffic
// on that port from being redirected. Note that this will only affect
// traffic captured by the raw connection hook - for apps using the
// system HTTP proxy settings, traffic on these ports will still be
// sent via the proxy and intercepted despite this setting.
const IGNORED_NON_HTTP_PORTS = [];

// As HTTP/3 is often not well supported by MitM proxies, by default it
// is blocked entirely, so all outgoing UDP connections to port 443
// will fail. If this is set to false, they will instead be left unintercepted.
const BLOCK_HTTP3 = true;

// Set this to true if your proxy supports SOCKS5 connections.
// This makes it possible for native-connect-hook to redirect
// non-HTTP traffic through your proxy (to view it raw, and
// avoid breaking non-HTTP traffic en route).
const PROXY_SUPPORTS_SOCKS5 = false;

// --- Local fork additions: anti-anti-proxy -----------------------------------
//
// Many hardened apps refuse to run when they detect a system HTTP proxy
// (symptom: network errors / infinite loading as soon as interception starts).
// Interception does NOT actually require a system proxy: native-connect-hook.js
// redirects every TCP connection at the connect() level regardless. So by
// default this fork does not advertise a system proxy to the app at all.
//
// SET_SYSTEM_PROXY:    if true, also configure the JVM/ConnectivityManager/
//                      ProxySelector proxy (upstream behaviour). Leave false to
//                      rely purely on the native connect() redirect.
// HIDE_PROXY_FROM_APP: if true (and SET_SYSTEM_PROXY is false), actively answer
//                      the app's own proxy-detection APIs with "no proxy", so
//                      anti-proxy checks pass while traffic is still redirected.
const SET_SYSTEM_PROXY = false;
const HIDE_PROXY_FROM_APP = true;

// NATIVE_ANTI_FRIDA_DETECTION: hides common Frida signals at the libc layer
// (see the installAntiFridaDetection() block below for what exactly it hooks:
// ptrace, open/openat, read, close, access/stat family, pthread_setname_np).
//
// Default OFF. Verified against a real hardened app (kr.bitbyte.moneypig):
// with these hooks live, the app's own perfetto_hprof heap-profiling thread
// crashes with SIGSEGV shortly after launch - some combination of these
// syscall hooks isn't safe against that thread's concurrent /proc reads (not
// narrowed down further; disabling the whole block was the only fix
// confirmed not to crash the app in testing). The Java-level dev-mode/USB-
// debugging hiding (android/android-hide-dev-mode.js) and this file's native
// system-property hiding are unaffected and stay on regardless of this flag.
//
// Turn this on only if you specifically need it and have verified your
// target app survives with it enabled - a crashed target is worse than an
// app that merely detects Frida.
const NATIVE_ANTI_FRIDA_DETECTION = false;


// ----------------------------------------------------------------------------
// You don't need to modify any of the below, it just checks and applies some
// of the configuration that you've entered above.
// ----------------------------------------------------------------------------


if (DEBUG_MODE) {
    // Add logging just for clean output & to separate reloads:
    console.log('\n*** Starting scripts ***');
    if (globalThis.Java?.available) {
        Java.perform(() => {
            setTimeout(() => console.log('*** Scripts completed ***\n'), 5);
            // (We assume that nothing else will take more than 5ms, but app startup
            // probably will, so this should separate script & runtime logs)
        });
    } else {
        setTimeout(() => console.log('*** Scripts completed ***\n'), 5);
        // (We assume that nothing else will take more than 5ms, but app startup
        // probably will, so this should separate script & runtime logs)
    }
} else {
    console.log(''); // Add just a single newline, for minimal clarity
}

// Check the certificate (without literally including the instruction phrasing
// here, as that can be confusing for some users):
if (CERT_PEM.match(/\[!!.* CA certificate data .* !!\]/)) {
    throw new Error('No certificate was provided' +
        '\n\n' +
        'You need to set CERT_PEM in the Frida config script ' +
        'to the contents of your CA certificate.'
    );
}



// ----------------------------------------------------------------------------
// Don't modify any of the below unless you know what you're doing!
// This section defines various utilities & calculates some constants which may
// be used by later scripts elsewhere in this project.
// ----------------------------------------------------------------------------



// As web atob & Node.js Buffer aren't available, we need to reimplement base64 decoding
// in pure JS. This is a quick rough implementation without much error handling etc!

// Base64 character set (plus padding character =) and lookup:
const BASE64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=';
const BASE64_LOOKUP = new Uint8Array(123);
for (let i = 0; i < BASE64_CHARS.length; i++) {
    BASE64_LOOKUP[BASE64_CHARS.charCodeAt(i)] = i;
}


/**
 * Take a base64 string, and return the raw bytes
 * @param {string} input
 * @returns Uint8Array
 */
function decodeBase64(input) {
    // Calculate the length of the output buffer based on padding:
    let outputLength = Math.floor((input.length * 3) / 4);
    if (input[input.length - 1] === '=') outputLength--;
    if (input[input.length - 2] === '=') outputLength--;

    const output = new Uint8Array(outputLength);
    let outputPos = 0;

    // Process each 4-character block:
    for (let i = 0; i < input.length; i += 4) {
        const a = BASE64_LOOKUP[input.charCodeAt(i)];
        const b = BASE64_LOOKUP[input.charCodeAt(i + 1)];
        const c = BASE64_LOOKUP[input.charCodeAt(i + 2)];
        const d = BASE64_LOOKUP[input.charCodeAt(i + 3)];

        // Assemble into 3 bytes:
        const chunk = (a << 18) | (b << 12) | (c << 6) | d;

        // Add each byte to the output buffer, unless it's padding:
        output[outputPos++] = (chunk >> 16) & 0xff;
        if (input.charCodeAt(i + 2) !== 61) output[outputPos++] = (chunk >> 8) & 0xff;
        if (input.charCodeAt(i + 3) !== 61) output[outputPos++] = chunk & 0xff;
    }

    return output;
}

/**
 * Take a single-certificate PEM string, and return the raw DER bytes
 * @param {string} input
 * @returns Uint8Array
 */
function pemToDer(input) {
    const pemLines = input.split('\n');
    if (
        pemLines[0] !== '-----BEGIN CERTIFICATE-----' ||
        pemLines[pemLines.length- 1] !== '-----END CERTIFICATE-----'
    ) {
        throw new Error(
            'Your certificate should be in PEM format, starting & ending ' +
            'with a BEGIN CERTIFICATE & END CERTIFICATE header/footer'
        );
    }

    const base64Data = pemLines.slice(1, -1).map(l => l.trim()).join('');
    if ([...base64Data].some(c => !BASE64_CHARS.includes(c))) {
        throw new Error(
            'Your certificate should be in PEM format, containing only ' +
            'base64 data between a BEGIN & END CERTIFICATE header/footer'
        );
    }

    return decodeBase64(base64Data);
}

const CERT_DER = pemToDer(CERT_PEM);

// Calls the callback with the Frida Module, either immediately if it's already loaded, or as
// soon as it is:
function waitForModule(moduleName, callback) {
    if (Array.isArray(moduleName)) {
        moduleName.forEach(module => waitForModule(module, callback));
        return;
    }

    const module = findLoadedModule(moduleName);

    if (module) {
        callback(module);
        return;
    }

    if (!MODULE_LOAD_CALLBACKS[moduleName]) MODULE_LOAD_CALLBACKS[moduleName] = [];
    MODULE_LOAD_CALLBACKS[moduleName].push(callback);
}

function findLoadedModule(moduleName) {
    try {
        const module = Process.getModuleByName(moduleName);
        module.ensureInitialized();
        return module;
    } catch (e) {}

    try {
        return Module.load(moduleName);
    } catch (e) {}

    return null;
}

const getModuleName = (nameOrPath) => {
    const endOfPath = nameOrPath.lastIndexOf('/');
    return nameOrPath.slice(endOfPath + 1);
};

const MODULE_LOAD_CALLBACKS = {};

// Frida notifies us as libraries are loaded. We use this rather than hooking dlopen ourselves,
// because on Android 8 & older dlopen works out the calling library's linker namespace from its
// return address - which an inline hook necessarily changes, breaking library loading (and so
// the app) entirely. This also spots libraries loaded straight from an APK, which can't be
// looked up by name afterwards.
Process.attachModuleObserver({
    onAdded(module) {
        const moduleName = getModuleName(module.name || module.path || '');
        const callbacks = MODULE_LOAD_CALLBACKS[moduleName];
        if (!callbacks) return;

        delete MODULE_LOAD_CALLBACKS[moduleName];
        callbacks.forEach((callback) => callback(module));
    }
});

// --- Local fork addition: Module.findExportByName compat shim ----------------
//
// The static two-arg form of this lookup (module name or null, export name)
// was removed in newer Frida (our bundled Florida/frida-js pair is 17.x),
// replaced by a global-only lookup function plus a per-module instance
// method. Without this shim, every native hook below that uses the old
// static form fails silently (caught by their own try/catch) and simply
// never installs - easy to miss, since nothing crashes or logs by default
// outside DEBUG_MODE. This shim restores the old calling convention on both
// old and new Frida runtimes.
const staticFindExportByName = Module['findExportByName']; // pre-17.x only; bracket access dodges our own sed-style rewrites
function findModuleExport(moduleName, exportName) {
    if (typeof staticFindExportByName === 'function') {
        // Pre-17.x Frida: the static form still exists, use it directly.
        return staticFindExportByName(moduleName, exportName);
    }
    if (!moduleName) {
        const globalLookup = Module.findGlobalExportByName || Module.getGlobalExportByName;
        return globalLookup ? globalLookup(exportName) : null;
    }
    try {
        return Process.getModuleByName(moduleName).findExportByName(exportName);
    } catch (e) {
        return null;
    }
}

// --- Local fork addition: anti-frida-detection (our stealth version) ---------
//
// Hardened apps probe for Frida and refuse to run / crash when they spot it
// (frida files on disk, gum/frida lines in /proc/self/maps, frida thread names,
// the default 27042 control port in /proc/net/tcp, a self-ptrace anti-debug).
// HTTP Toolkit's interception needs Frida injected, so we hide the common
// native-level signals here, at the libc layer, as early as possible (config.js
// is the first script loaded in every session).
//
// Scope: Android only (guarded on Java.available). This defeats ordinary /
// off-the-shelf detectors. It does NOT defeat commercial packers (LIAPP,
// AppSealing, ...) that use raw syscalls + in-memory signature scans - those
// need target-specific handling and are out of scope for a generic script.
//
// Confirmed against Toss (viva.republica.toss, a Korean fintech app): its
// detector opens/reads /proc/self/maps via a bare inline `svc #0` instruction
// baked into one of its native libraries, bypassing libc's open()/read()
// entirely - so the hooks below (which only patch libc exports) can never see
// it. This block, including the whole NATIVE_ANTI_FRIDA_DETECTION layer
// (stock libc hooks, with or without dl_iterate_phdr below), does nothing to
// help there and in fact itself triggers a native SIGSEGV crash in Toss
// (reproduced both with and without the dl_iterate_phdr hook below enabled) -
// one more real-world case of the "crashed is worse than detected" risk this
// flag already defaults off for. A from-scratch instrumentation approach that
// hooks every raw `svc` site found by scanning a module's executable memory
// was prototyped and also discarded: it correctly found and read the right
// syscalls, but *writing back* a sanitised buffer crashed the app too, via a
// hook-address collision (two `svc` instructions 4 bytes apart, common in
// this kind of densely packed, VM-dispatcher-style code, made one hook's
// "return site" alias another's "entry site"). Properly fixing that needs a
// disassembler-driven relocator, which is out of scope here - so Toss-style
// raw-syscall detection stays unsolved, intentionally, rather than ship
// something unstable for every other app this layer is meant to help.
if (NATIVE_ANTI_FRIDA_DETECTION && globalThis.Java?.available) (function installAntiFridaDetection() {
    const LIBC = 'libc.so';
    const TOKENS = [
        'frida', 'gum-js', 'gmain', 'gdbus', 'pool-frida', 're.frida', 'linjector',
        'frida-agent', 'frida-gadget', 'frida-server'
    ];
    // Frida's default control port 27042 -> ":69A2" as it appears in /proc/net/tcp:
    const PORT_HEX = ':' + (27042).toString(16).toUpperCase().padStart(4, '0');

    const dirty = (s) => {
        if (!s) return false;
        const l = s.toLowerCase();
        for (let i = 0; i < TOKENS.length; i++) if (l.indexOf(TOKENS[i]) !== -1) return true;
        return false;
    };
    const safe = (label, fn) => {
        try { fn(); }
        catch (e) { if (DEBUG_MODE) console.log('[anti-frida] ' + label + ': ' + e); }
    };

    // ptrace() -> always "succeed" (defeats PTRACE_TRACEME self-attach anti-debug)
    safe('ptrace', () => {
        const p = findModuleExport(null, 'ptrace');
        if (p) Interceptor.replace(p, new NativeCallback(
            () => 0, 'long', ['int', 'int', 'pointer', 'pointer']));
    });

    // dl_iterate_phdr() -> wrap the caller's own callback so our wrapper silently
    // skips any loaded module whose name matches TOKENS before the real callback
    // ever sees it. This is the dynamic linker's own, authoritative way to list every
    // loaded ELF module - reading /proc/self/maps text (handled by read() below) is
    // just one way apps query that same list; some instead call this directly
    // (confirmed live against Toss/viva.republica.toss, which does both). Unlike
    // every other hook here, this uses Interceptor.replace (not attach) because we
    // need to substitute the *callback argument itself*, not just observe args/retval:
    safe('dl_iterate_phdr', () => {
        const p = findModuleExport(LIBC, 'dl_iterate_phdr');
        if (!p) return;
        const real = new NativeFunction(p, 'int', ['pointer', 'pointer']);
        // struct dl_phdr_info { ElfW(Addr) dlpi_addr; const char *dlpi_name; ... } -
        // dlpi_name is the second field, one pointer-width into the struct:
        const NAME_OFFSET = Process.pointerSize;
        Interceptor.replace(p, new NativeCallback((cb, data) => {
            if (cb.isNull()) return real(cb, data);
            const wrapped = new NativeCallback((info, size, d) => {
                try {
                    const namePtr = info.add(NAME_OFFSET).readPointer();
                    if (!namePtr.isNull() && dirty(namePtr.readCString())) return 0; // skip, keep iterating
                } catch (e) {}
                return new NativeFunction(cb, 'int', ['pointer', 'pointer', 'pointer'])(info, size, d);
            }, 'int', ['pointer', 'pointer', 'pointer']);
            return real(wrapped, data);
        }, 'int', ['pointer', 'pointer']));
    });

    // Track fds opened on sensitive /proc files, so read() can scrub them:
    const sens = Object.create(null);
    const interesting = (path) => !!path && path.indexOf('/proc/') === 0 &&
        /(maps|smaps|status|task|net\/tcp|cmdline)/.test(path);

    ['open', 'openat'].forEach((name) => safe(name, () => {
        const p = findModuleExport(LIBC, name);
        if (!p) return;
        Interceptor.attach(p, {
            onEnter(a) {
                this.pp = (name === 'open') ? a[0] : a[1];
                try { this.path = this.pp.readUtf8String(); } catch (e) { this.path = null; }
            },
            onLeave(r) {
                const fd = r.toInt32();
                if (fd >= 0 && interesting(this.path)) sens[fd] = this.path;
            }
        });
    }));

    // read() -> drop frida / 27042 lines, zero TracerPid, from sensitive fds:
    safe('read', () => {
        const p = findModuleExport(LIBC, 'read');
        if (!p) return;
        Interceptor.attach(p, {
            onEnter(a) { this.fd = a[0].toInt32(); this.buf = a[1]; },
            onLeave(r) {
                const n = r.toInt32();
                const path = sens[this.fd];
                if (n <= 0 || !path) return;
                try {
                    const c = this.buf.readUtf8String(n);
                    if (!c) return;
                    const isTcp = path.indexOf('net/tcp') !== -1;
                    if (!dirty(c) && !(isTcp && c.indexOf(PORT_HEX) !== -1)) return;
                    let out = c.split('\n')
                        .filter((l) => !dirty(l) && !(isTcp && l.indexOf(PORT_HEX) !== -1))
                        .join('\n');
                    out = out.replace(/TracerPid:\s*\d+/g, 'TracerPid:\t0');
                    const bytes = Memory.allocUtf8String(out);
                    Memory.copy(this.buf, bytes, Math.min(out.length + 1, n));
                    r.replace(ptr(out.length));
                } catch (e) {}
            }
        });
    });

    safe('close', () => {
        const p = findModuleExport(LIBC, 'close');
        if (p) Interceptor.attach(p, { onEnter(a) { delete sens[a[0].toInt32()]; } });
    });

    // access()/stat()/faccessat() -> report "not found" for frida paths, so
    // on-disk existence checks (e.g. /data/local/tmp/frida-server) fail:
    ['access', 'faccessat', 'stat', 'lstat', '__xstat', 'stat64', 'lstat64'].forEach((name) => safe(name, () => {
        const p = findModuleExport(LIBC, name);
        if (!p) return;
        const pathArg = (name === 'faccessat' || name === '__xstat') ? 1 : 0;
        Interceptor.attach(p, {
            onEnter(a) { try { this.path = a[pathArg].readUtf8String(); } catch (e) { this.path = null; } },
            onLeave(r) { if (this.path && dirty(this.path)) r.replace(ptr('-1')); }
        });
    }));

    // pthread_setname_np() -> rename frida worker threads so /proc/<pid>/task
    // name scans don't see gum-js-loop / gmain / pool-frida:
    safe('pthread_setname_np', () => {
        const p = findModuleExport(LIBC, 'pthread_setname_np');
        if (!p) return;
        Interceptor.attach(p, {
            onEnter(a) {
                try {
                    const nm = a[1].readUtf8String();
                    if (nm && dirty(nm)) a[1].writeUtf8String('Thread-' + ((Math.random() * 1000) | 0));
                } catch (e) {}
            }
        });
    });

    if (DEBUG_MODE) console.log('== Anti-Frida-detection installed (native libc hooks) ==');
})();

// --- Local fork addition: hide dev-mode / USB-debugging system properties ---
//
// Many apps/SDKs read Android system properties directly (via __system_property_get,
// the same call getprop uses) rather than going through Settings - this catches that path.
// The Java-level Settings.Global/Secure + Build.TYPE/TAGS equivalent lives in
// android/android-hide-dev-mode.js.
//
// Scope: Android only. Hides the signal only; debugging stays enabled at the OS level
// (Frida injection depends on it).
if (globalThis.Java?.available) (function installDevModePropertyHiding() {
    // Properties with a fixed "looks like retail" value:
    const FIXED_PROP_OVERRIDES = {
        'ro.debuggable': '0',
        'ro.secure': '1',
        'ro.adb.secure': '1',
        'service.adb.root': '0',
        'service.adb.tcp.port': '-1',
        'persist.service.adb.enable': '0',
    };
    // Composite properties that list enabled USB functions comma-separated
    // (e.g. "mtp,adb") - we just strip the "adb" entry, keeping the rest intact:
    const ADB_FLAG_PROPS = ['persist.sys.usb.config', 'sys.usb.config', 'sys.usb.state'];

    const safe = (label, fn) => {
        try { fn(); }
        catch (e) { if (DEBUG_MODE) console.log('[dev-mode-hide] ' + label + ': ' + e); }
    };

    safe('__system_property_get', () => {
        const propGet = findModuleExport(null, '__system_property_get');
        if (!propGet) return;

        Interceptor.attach(propGet, {
            onEnter(args) {
                try { this.name = args[0].readCString(); } catch (e) { this.name = null; }
                this.valueBuf = args[1];
            },
            onLeave(retval) {
                if (!this.name || !this.valueBuf) return;

                if (Object.prototype.hasOwnProperty.call(FIXED_PROP_OVERRIDES, this.name)) {
                    const value = FIXED_PROP_OVERRIDES[this.name];
                    try {
                        this.valueBuf.writeUtf8String(value);
                        retval.replace(value.length);
                    } catch (e) {}
                    return;
                }

                if (ADB_FLAG_PROPS.includes(this.name)) {
                    const len = retval.toInt32();
                    if (len <= 0) return;
                    try {
                        const current = this.valueBuf.readUtf8String(len);
                        if (!current || current.toLowerCase().indexOf('adb') === -1) return;
                        const cleaned = current.split(',')
                            .filter((part) => part.trim().toLowerCase() !== 'adb')
                            .join(',') || 'none';
                        this.valueBuf.writeUtf8String(cleaned);
                        retval.replace(cleaned.length);
                    } catch (e) {}
                }
            }
        });
    });

    if (DEBUG_MODE) console.log('== Developer-mode / USB-debugging properties hidden (native) ==');
})();
