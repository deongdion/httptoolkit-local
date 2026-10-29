// Local-only build: no remote error reporting.
//
// All Sentry integration is removed. Errors are printed to the console and
// appended to the local last-run.log file - nothing is ever sent anywhere.

import * as fs from 'fs';
import * as path from 'path';
import { app } from 'electron';

const DEV_MODE = process.env.HTK_DEV === 'true';

const LOGS_PATH = app.getPath('logs');
const LAST_RUN_LOG_PATH = path.join(LOGS_PATH, 'last-run.log');

export function logError(error: Error | string, _fingerprint?: string[]) {
    console.log(error);

    if (DEV_MODE) return; // In dev, console output is enough

    try {
        fs.mkdirSync(LOGS_PATH, { recursive: true });
        const detail = error instanceof Error
            ? `${error.message}\n${error.stack ?? ''}`
            : String(error);
        fs.appendFileSync(
            LAST_RUN_LOG_PATH,
            `${new Date().toISOString()} ERROR: ${detail}\n`
        );
    } catch {
        // Best effort only - logging failures must never crash the app.
    }
}

export function addBreadcrumb(_breadcrumb: unknown) {
    // Intentionally empty: no breadcrumbs in local-only builds.
}
