/**************************************************************************************************
 *
 * The first step in intercepting HTTP & HTTPS traffic is to set the default proxy settings,
 * telling the app that all requests should be sent via our HTTP proxy.
 *
 * In this script, we set that up via a few different mechanisms, which cumulatively should
 * ensure that all connections are sent via the proxy, even if they attempt to use their
 * own custom proxy configurations to avoid this.
 *
 * Despite that, this still only covers well behaved apps - it's still possible for apps
 * to send network traffic directly if they're determined to do so, or if they're built
 * with a framework that does not do this by default (Flutter is notably in this category).
 * To handle those less tidy cases, we manually capture traffic to recognized target ports
 * in the native connect() hook script.
 *
 * Source available at https://github.com/httptoolkit/frida-interception-and-unpinning/
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Tim Perry <tim@httptoolkit.com>
 *
 *************************************************************************************************/

Java.perform(() => {
    // Set default JVM system properties for the proxy address. Notably these are used
    // to initialize WebView configuration.
    function setProxySystemProperties() {
        Java.use('java.lang.System').setProperty('http.proxyHost', PROXY_HOST);
        Java.use('java.lang.System').setProperty('http.proxyPort', PROXY_PORT.toString());
        Java.use('java.lang.System').setProperty('https.proxyHost', PROXY_HOST);
        Java.use('java.lang.System').setProperty('https.proxyPort', PROXY_PORT.toString());

        Java.use('java.lang.System').clearProperty('http.nonProxyHosts');
        Java.use('java.lang.System').clearProperty('https.nonProxyHosts');

        // Some Android internals attempt to reset these settings to match the device configuration.
        // We block that directly here:
        const controlledSystemProperties = [
            'http.proxyHost',
            'http.proxyPort',
            'https.proxyHost',
            'https.proxyPort',
            'http.nonProxyHosts',
            'https.nonProxyHosts'
        ];
        Java.use('java.lang.System').clearProperty.implementation = function (property) {
            if (controlledSystemProperties.includes(property)) {
                if (DEBUG_MODE) console.log(`Ignoring attempt to clear ${property} system property`);
                return this.getProperty(property);
            }
            return this.clearProperty(...arguments);
        }
        Java.use('java.lang.System').setProperty.implementation = function (property) {
            if (controlledSystemProperties.includes(property)) {
                if (DEBUG_MODE) console.log(`Ignoring attempt to override ${property} system property`);
                return this.getProperty(property);
            }
            return this.setProperty(...arguments);
        }

        console.log(`== Proxy system configuration overridden to ${PROXY_HOST}:${PROXY_PORT} ==`);
    }

    // Configure the app's proxy directly, via the app connectivity manager service:
    function overrideConnectivityManagerProxy() {
        const ConnectivityManager = Java.use('android.net.ConnectivityManager');
        const ProxyInfo = Java.use('android.net.ProxyInfo');
        ConnectivityManager.getDefaultProxy.implementation = () => ProxyInfo.$new(PROXY_HOST, PROXY_PORT, '');
        // (Not clear if this works 100% - implying there are ConnectivityManager subclasses handling this)
    }

    // Configure the proxy indirectly, by overriding the return value for all ProxySelectors everywhere:
    function overrideProxySelectors() {
        const Collections = Java.use('java.util.Collections');
        const ProxyType = Java.use('java.net.Proxy$Type');
        const InetSocketAddress = Java.use('java.net.InetSocketAddress');
        const ProxyCls = Java.use('java.net.Proxy'); // 'Proxy' is reserved in JS

        const targetProxy = ProxyCls.$new(
            ProxyType.HTTP.value,
            InetSocketAddress.$new(PROXY_HOST, PROXY_PORT)
        );
        const getTargetProxyList = () => Collections.singletonList(targetProxy);

        const ProxySelector = Java.use('java.net.ProxySelector');

        // Find every implementation of ProxySelector by quickly scanning method signatures, and
        // then checking whether each match actually implements java.net.ProxySelector.
        //
        // Scanning every class is slow, so we can the apps own classes in full, but scan platform
        // classes only for *Proxy* (matches all known cases).
        const selectorClassNames = new Set([
            '*Proxy*!select(java.net.URI): java.util.List/s',
            '*!select(java.net.URI): java.util.List/su'
        ].flatMap((query) => Java.enumerateMethods(query))
            .flatMap((matchingLoader) => matchingLoader.classes.map((classData) => classData.name))
        );

        const proxySelectorClasses = [...selectorClassNames]
            .map((className) => Java.use(className))
            .filter((Cls) => ProxySelector.class.isAssignableFrom(Cls.class));

        // Replace the 'select' of every implementation, so they all send traffic to us:
        proxySelectorClasses.forEach(ProxySelectorCls => {
            if (DEBUG_MODE) {
                console.log('Rewriting', ProxySelectorCls.toString());
            }
            ProxySelectorCls.select.implementation = () => getTargetProxyList()
        });

        console.log(`== Proxy configuration overridden to ${PROXY_HOST}:${PROXY_PORT} ==`);
    }

    // Local fork addition: actively hide any proxy from the app's own detection.
    //
    // This is the inverse of the overrides above. Instead of telling the app
    // "use our proxy", we tell every proxy-detection API "there is no proxy",
    // so anti-proxy checks pass. Interception still happens, because
    // native-connect-hook.js redirects the resulting direct connections at the
    // connect() level - the app connects "directly" and lands on us anyway.
    function hideProxyFromApp() {
        const System = Java.use('java.lang.System');
        const proxyProps = new Set([
            'http.proxyHost', 'http.proxyPort',
            'https.proxyHost', 'https.proxyPort',
            'proxyHost', 'proxyPort',
            'socksProxyHost', 'socksProxyPort',
            'http.nonProxyHosts', 'https.nonProxyHosts'
        ]);

        // System.getProperty(key) / getProperty(key, default) -> hide proxy props.
        System.getProperty.overload('java.lang.String').implementation = function (key) {
            if (proxyProps.has(key)) {
                if (DEBUG_MODE) console.log(`Hiding system property ${key} from app`);
                return null;
            }
            return this.getProperty(key);
        };
        System.getProperty.overload('java.lang.String', 'java.lang.String').implementation = function (key, fallback) {
            if (proxyProps.has(key)) {
                if (DEBUG_MODE) console.log(`Hiding system property ${key} from app (-> default)`);
                return fallback; // Return the app's own "no proxy" default.
            }
            return this.getProperty(key, fallback);
        };

        // ConnectivityManager: report no device proxy.
        try {
            const ConnectivityManager = Java.use('android.net.ConnectivityManager');
            ConnectivityManager.getDefaultProxy.implementation = () => null;
            if (ConnectivityManager.getProxyForNetwork) {
                ConnectivityManager.getProxyForNetwork.implementation = () => null;
            }
        } catch (e) {
            if (DEBUG_MODE) console.log(`ConnectivityManager hide skipped: ${e}`);
        }

        // Every ProxySelector.select() -> NO_PROXY, so the app connects directly.
        try {
            const Collections = Java.use('java.util.Collections');
            const ProxyCls = Java.use('java.net.Proxy');
            const noProxyList = () => Collections.singletonList(ProxyCls.NO_PROXY.value);

            const ProxySelector = Java.use('java.net.ProxySelector');
            const selectorClassNames = new Set([
                '*Proxy*!select(java.net.URI): java.util.List/s',
                '*!select(java.net.URI): java.util.List/su'
            ].flatMap((query) => Java.enumerateMethods(query))
                .flatMap((matchingLoader) => matchingLoader.classes.map((classData) => classData.name))
            );

            [...selectorClassNames]
                .map((className) => Java.use(className))
                .filter((Cls) => ProxySelector.class.isAssignableFrom(Cls.class))
                .forEach((ProxySelectorCls) => {
                    if (DEBUG_MODE) console.log('Reporting NO_PROXY from', ProxySelectorCls.toString());
                    ProxySelectorCls.select.implementation = () => noProxyList();
                });
        } catch (e) {
            if (DEBUG_MODE) console.log(`ProxySelector hide skipped: ${e}`);
        }

        console.log('== Proxy hidden from app; traffic still redirected via native connect() ==');
    }

    if (!SET_SYSTEM_PROXY) {
        // Default fork mode: don't advertise a proxy at all, optionally actively
        // deny its existence, and let native-connect-hook do the redirection.
        if (HIDE_PROXY_FROM_APP) {
            try {
                hideProxyFromApp();
            } catch (error) {
                console.warn(`[!] Could not hide proxy from app: ${error}`);
            }
        } else if (DEBUG_MODE) {
            console.log('System proxy not set; relying purely on native connect() redirect');
        }
        return;
    }

    // Upstream mode (SET_SYSTEM_PROXY = true): advertise our proxy to the app.
    // An app that ignores one of these mechanisms may well respect another, and Android's own
    // APIs shift between releases, so each is applied independently: one failing should narrow
    // what we intercept, not stop us configuring the proxy at all.
    const PROXY_OVERRIDES = {
        'JVM proxy system properties': setProxySystemProperties,
        'the app connectivity manager': overrideConnectivityManagerProxy,
        'proxy selectors': overrideProxySelectors
    };

    const failures = Object.entries(PROXY_OVERRIDES).filter(([name, applyOverride]) => {
        try {
            applyOverride();
            return false;
        } catch (error) {
            console.warn(`[!] Could not override ${name}: ${error}`);
            return true;
        }
    });

    if (failures.length === Object.keys(PROXY_OVERRIDES).length) {
        console.error('\n !!! Failed to override the proxy configuration at all !!!');
    }
});
