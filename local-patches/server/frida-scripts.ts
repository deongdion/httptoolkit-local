import * as path from 'path';

import * as fs from '../../util/fs';
import { OVERRIDES_DIR } from '../terminal/terminal-env-overrides';

const FRIDA_SCRIPTS_ROOT = path.join(OVERRIDES_DIR, 'frida');

/*
 * Local fork: Java-level blocks must not be able to kill the whole interception.
 *
 * Upstream wraps every Java-side hook in `Java.perform(() => { ... })`. On some
 * devices that call never runs its callback at all, and when it does run it can
 * abort the entire script from inside the VM callback frame:
 *
 *   - Samsung SM-A516N (Galaxy A51 5G), Android 13 / One UI: `Java.available` is
 *     true and `Java.use('java.lang.String')` works when called directly, but
 *     `Java.perform(fn)` never invokes `fn` in spawn mode and fails with
 *     "Error: abort was called" (or "access violation accessing 0x0") when
 *     Frida attaches to an already-running process. Measured with frida 17.15.1
 *     and 17.31.0, on three different apps.
 *   - Because the certificate injection and unpinning scripts are all Java-side,
 *     that single failure took down the whole interception, including the native
 *     connect()/TLS hooks that had already installed successfully.
 *
 * So: run each Java block inline when the VM is ready (exactly what performNow
 * does, without the pending-VM callback path), fall back to the upstream
 * `Java.perform` when it is not, and catch anything a block throws so a failure
 * costs only that one block. The bridge bundle itself is left untouched.
 */
const JAVA_BLOCK_SHIM = `// ---- local patch: exception-safe Java blocks ----
function __htkJavaBlock(fn, label) {
    var ran = false;
    try {
        if (Java.vm && Java.vm.tryGetEnv && Java.vm.tryGetEnv() !== null) {
            ran = true;
            fn();
        }
    } catch (e) {
        console.error('[!] Java block failed'
            + (label ? ' (' + label + ')' : '')
            + ': ' + (e && e.message ? e.message : e));
        return;
    }
    if (ran) return;
    try {
        Java.perform(fn);
    } catch (e) {
        console.error('[!] Java block could not be scheduled'
            + (label ? ' (' + label + ')' : '')
            + ': ' + (e && e.message ? e.message : e));
    }
}
// ---- end local patch ----
`;

function withSafeJavaBlocks(script: string): string {
    // Only rewrite real call sites. The bundled java bridge defines/uses its own
    // `Java.perform`, so it is never passed through here.
    return script.replace(/\bJava\.perform\(/g, '__htkJavaBlock(');
}

function buildFridaConfig(
    configScriptTemplate: string,
    caCertContent: string,
    proxyHost: string,
    proxyPort: number,
    portsToIgnore: number[],
    enableSocks: boolean
) {
    return configScriptTemplate
        .replace(/(?<=const CERT_PEM = `)[^`]+(?=`)/s, caCertContent.trim())
        .replace(/(?<=const PROXY_HOST = ')[^']+(?=')/, proxyHost)
        .replace(/(?<=const PROXY_PORT = )\d+(?=;)/, proxyPort.toString())
        .replace(/(?<=const PROXY_SUPPORTS_SOCKS5 = )false(?=;)/, enableSocks.toString())
        .replace(/(?<=const IGNORED_NON_HTTP_PORTS = )\[\s*\](?=;)/s, JSON.stringify(portsToIgnore));
}

export async function buildAndroidFridaScript(
    caCertContent: string,
    proxyHost: string,
    proxyPort: number,
    portsToIgnore: number[],
    enableSocks: boolean
) {
    const [ javaBridge, configScript, ...hookScripts ] = await Promise.all([
        fs.readFile(path.join(FRIDA_SCRIPTS_ROOT, 'frida-java-bridge.js'), { encoding: 'utf8' }),
        fs.readFile(path.join(FRIDA_SCRIPTS_ROOT, 'config.js'), { encoding: 'utf8' })
            .then((configTemplate) =>
                buildFridaConfig(configTemplate, caCertContent, proxyHost, proxyPort, portsToIgnore, enableSocks)
            ),
        ...[
            ['native-connect-hook.js'],
            ['native-tls-hook.js'],
            ['android', 'android-proxy-override.js'],
            ['android', 'android-system-certificate-injection.js'],
            ['android', 'android-certificate-unpinning.js'],
            ['android', 'android-certificate-unpinning-fallback.js'],
            ['android', 'android-disable-root-detection.js'],
            ['android', 'android-disable-flutter-certificate-pinning.js'],
            // Local fork: shipped since the dev-mode hiding work, but upstream's list
            // here never loaded it, so the Java half of that feature never ran.
            ['android', 'android-hide-dev-mode.js']
        ].map((hookRelPath) =>
            fs.readFile(path.join(FRIDA_SCRIPTS_ROOT, ...hookRelPath), { encoding: 'utf8' })
        )
    ]);

    return [
        javaBridge,
        JAVA_BLOCK_SHIM,
        withSafeJavaBlocks(configScript),
        ...hookScripts.map(withSafeJavaBlocks)
    ].join('\n');
}

export async function buildIosFridaScript(
    caCertContent: string,
    proxyHost: string,
    proxyPort: number,
    portsToIgnore: number[],
    enableSocks: boolean
) {
    const scripts = await Promise.all([
        fs.readFile(path.join(FRIDA_SCRIPTS_ROOT, 'frida-objc-bridge.js'), { encoding: 'utf8' }),
        fs.readFile(path.join(FRIDA_SCRIPTS_ROOT, 'config.js'), { encoding: 'utf8' })
            .then((configTemplate) =>
                buildFridaConfig(configTemplate, caCertContent, proxyHost, proxyPort, portsToIgnore, enableSocks)
            ),
        ...[
            ['ios', 'ios-connect-hook.js'],
            ['ios', 'ios-disable-detection.js'],
            ['native-tls-hook.js'],
            ['native-connect-hook.js'],
        ].map((hookRelPath) =>
            fs.readFile(path.join(FRIDA_SCRIPTS_ROOT, ...hookRelPath), { encoding: 'utf8' })
        )
    ]);

    return scripts.join('\n');
}

export async function buildIpTestScript(
    ips: string[],
    proxyPort: number
) {
    const baseScript = await fs.readFile(
        path.join(FRIDA_SCRIPTS_ROOT, 'utilities', 'test-ip-connectivity.js'),
        { encoding: 'utf8' }
    );

    return baseScript.replace(/(?<=const IP_ADDRESSES_TO_TEST = )\[\s+\](?=;)/s, JSON.stringify(ips))
        .replace(/(?<=const TARGET_PORT = )0(?=;)/, proxyPort.toString());
}
