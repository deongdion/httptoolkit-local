// Local-only build: no updates of any kind.
//
// The UI does not register a service worker, does not check for UI updates,
// does not trigger server self-updates, and never shows "outdated version"
// prompts. The app only ever runs the exact versions it was built with.

export const attemptServerUpdate = () => {
    // No-op: the bundled server never updates itself.
};

export async function runBackgroundUpdates() {
    // No-op: no service worker, no update checks, no external requests.
}

export function checkForOutdatedComponents() {
    // No-op: version-drift warnings are meaningless for a pinned local build.
}
