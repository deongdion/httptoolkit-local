/**************************************************************************************************
 *
 * Local fork addition: hide "Developer options" / "USB debugging" status from the target app,
 * so a test device that has debugging enabled (required for Frida injection itself) still reads
 * as an ordinary, debugging-off consumer phone to in-app checks.
 *
 * This only hides the *signal* apps read - it does not and cannot actually disable USB debugging
 * at the OS level (Frida injection depends on it being enabled).
 *
 * Covers:
 *  - Settings.Global / Settings.Secure keys queried via the typed Java API:
 *    development_settings_enabled, adb_enabled, adb_wifi_enabled
 *  - android.os.Build.TYPE / Build.TAGS, which read "userdebug"/"eng" or "test-keys" on
 *    debug-signed builds (a common secondary "this is a dev device" signal)
 *
 * The native half (system properties like ro.debuggable, ro.secure, and the
 * persist.sys.usb.config "adb" flag) is handled in config.js, since that's the first script
 * loaded in every session and already carries the equivalent native anti-Frida-detection layer.
 *
 * Source structure follows https://github.com/httptoolkit/frida-interception-and-unpinning/
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 *************************************************************************************************/

Java.perform(() => {
    const DEV_SETTINGS_KEYS = [
        'development_settings_enabled',
        'adb_enabled',
        'adb_wifi_enabled'
    ];

    const safe = (label, fn) => {
        try { fn(); }
        catch (e) { if (DEBUG_MODE) console.log('[dev-mode-hide] ' + label + ': ' + e); }
    };

    // Settings.Global.getInt(ContentResolver, name[, def]) / Settings.Secure.getInt(...)
    // Both classes expose the same getInt/getString signatures, so one hooker covers both.
    const hookSettingsClass = (className) => safe(className, () => {
        const Settings = Java.use(className);

        Settings.getInt.overloads.forEach((overload) => {
            overload.implementation = function (resolver, name, ...rest) {
                if (DEV_SETTINGS_KEYS.includes(name)) {
                    if (DEBUG_MODE) console.log(`[dev-mode-hide] ${className}.getInt(${name}) -> 0`);
                    return 0; // 0 = setting disabled
                }
                return overload.apply(this, [resolver, name, ...rest]);
            };
        });

        // Some callers read these as strings instead of ints via the generic getString():
        Settings.getString.overloads.forEach((overload) => {
            overload.implementation = function (resolver, name) {
                if (DEV_SETTINGS_KEYS.includes(name)) {
                    if (DEBUG_MODE) console.log(`[dev-mode-hide] ${className}.getString(${name}) -> "0"`);
                    return "0";
                }
                return overload.apply(this, [resolver, name]);
            };
        });
    });

    hookSettingsClass('android.provider.Settings$Global');
    hookSettingsClass('android.provider.Settings$Secure');

    // Build.TYPE ("user" on retail builds, "userdebug"/"eng" on dev builds) and
    // Build.TAGS ("release-keys" on retail, "test-keys" on dev/custom builds):
    safe('Build fields', () => {
        const Build = Java.use('android.os.Build');
        Build.TYPE.value = 'user';
        Build.TAGS.value = 'release-keys';
    });

    console.log('== Developer-options / USB-debugging status hidden from app (Java layer) ==');
});
