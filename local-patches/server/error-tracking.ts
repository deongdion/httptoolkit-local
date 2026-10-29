// Local-only build: no remote error reporting.
//
// All Sentry integration is removed from this build. Errors are only ever
// printed to the local console/stdout - nothing is sent anywhere.

export function initErrorTracking() {
    // Intentionally empty: no remote error reporting in local-only builds.
}

export function addBreadcrumb(_message: string, _data: unknown) {
    // Intentionally empty: no breadcrumbs in local-only builds.
}

export function logError(error: Error | string | unknown, _extra?: { cause?: unknown }): undefined | Promise<void> {
    console.warn(error);
    return undefined;
}
