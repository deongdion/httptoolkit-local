// Overlays our patched frida-js files onto the installed dependency, after `npm ci`.
//
// frida-js 0.4.0's spawnPaused() can't send Frida spawn options, which we need to select an
// Android user profile (Frida's 'uid' option) when intercepting an app copy outside the main
// profile. index.js & index.d.ts here are that version's dist files, with just that change.
//
// Usage, from the server source root:  node ../local-patches/server/frida-js/apply.mjs
// (or pass the server source root as the first argument).

import { copyFileSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const PATCHED_VERSION = '0.4.0';
const PATCHED_FILES = ['index.js', 'index.d.ts'];

const here = dirname(fileURLToPath(import.meta.url));
const serverRoot = process.argv[2] ?? process.cwd();
const installedDir = join(serverRoot, 'node_modules', 'frida-js');

let installedVersion;
try {
    installedVersion = JSON.parse(
        readFileSync(join(installedDir, 'package.json'), 'utf8')
    ).version;
} catch (e) {
    console.error(`frida-js isn't installed in ${serverRoot} - run npm ci first`);
    process.exit(1);
}

if (installedVersion !== PATCHED_VERSION) {
    // Copying 0.4.0's files over another version would silently replace its code & types:
    console.error(
        `frida-js ${installedVersion} is installed, but the override in `
        + `local-patches/server/frida-js is for ${PATCHED_VERSION}. Rebase the override onto `
        + `${installedVersion} (or drop it, if frida-js can now send spawn options) and `
        + `update PATCHED_VERSION here.`
    );
    process.exit(1);
}

for (const file of PATCHED_FILES) {
    copyFileSync(join(here, file), join(installedDir, 'dist', file));
}

console.log(`Overlaid the local frida-js ${PATCHED_VERSION} override (${PATCHED_FILES.join(', ')})`);
