import * as path from 'path';
import * as fs from 'fs';
import envPaths from 'env-paths';
import { Mutex } from 'async-mutex';

import { delay, isErrorLike } from '@httptoolkit/util';
import {
    PluggableAdmin,
    generateCACertificate
} from 'mockttp';
import {
    MockttpAdminPlugin
} from 'mockttp/dist/pluggable-admin-api/mockttp-pluggable-admin';
import {
    MockRTCAdminPlugin
} from 'mockrtc';

import updateCommand from '@oclif/plugin-update/lib/commands/update';

import { HttpToolkitServerApi } from './api/api-server';
import { checkBrowserConfig } from './browsers';
import { logError } from './error-tracking';
import { IS_PROD_BUILD, MOCKTTP_ALLOWED_ORIGINS } from './constants';

import { readFile, checkAccess, writeFile, ensureDirectoryExists } from './util/fs';

import { addShutdownHandler, registerShutdownHandler, shutdown } from './shutdown';
import { getTimeToCertExpiry, parseCert } from './certificates';

import {
    startDockerInterceptionServices,
    stopDockerInterceptionServices
} from './interceptors/docker/docker-interception-services';
import { clearWebExtensionConfig, updateWebExtensionConfig } from './webextension';
import { HttpClient } from './client/http-client';

// --- Local fork: neutral CA subject -----------------------------------------
//
// Upstream always generates its local CA with the subject 'HTTP Toolkit CA'.
// That name is exactly what anti-MITM SDKs match on: on a Galaxy A51 5G
// (Android 13, One UI) the target app raised its security popup ~4s after the
// first intercepted request while the device trusted a 'HTTP Toolkit CA' cert,
// and never did in 2+ minutes of the same capture once the same key was
// reissued under a neutral subject - same cert count, same chain, only the name
// changed. So what matters here is the *name*, and it should be configurable.
//
// Where the subject comes from, first match wins:
//   1. $HTK_CA_SUBJECT - a JSON object of subject fields, e.g.
//      '{"commonName":"Hanul Systems Root CA","organizationName":"Hanul Systems","countryName":"KR"}'
//   2. <configPath>/ca-subject.json - the same JSON object
//   3. the upstream default ('HTTP Toolkit CA')
//
// This only controls *generation*: an existing ca.pem is left alone, so
// tools/httptoolkit_ca.py can still install a specific CA that a device already
// trusts (reinstalling the CA on the device after every regeneration is the
// alternative, and much more annoying).
const DEFAULT_CA_SUBJECT: Record<string, string> = {
    commonName: 'HTTP Toolkit CA',
    organizationName: 'HTTP Toolkit CA'
};

const CA_SUBJECT_FILE_NAME = 'ca-subject.json';

// Names of MITM tools themselves: a CA with one of these in its name is what
// detection SDKs look for, so we say so loudly rather than silently producing a
// CA that will be caught. See tools/README.md for the measurements.
const KNOWN_TOOL_NAME_PATTERN = /httptoolkit|http\s*toolkit|mitmproxy|mitm|charles|fiddler|burp|proxyman|whistle|telerik/i;

async function getConfiguredCASubject(configPath: string): Promise<Record<string, string>> {
    const rawSubject = process.env['HTK_CA_SUBJECT'] ?? await readFile(
        path.join(configPath, CA_SUBJECT_FILE_NAME),
        'utf8'
    ).catch(() => undefined);

    if (!rawSubject || !rawSubject.trim()) return { ...DEFAULT_CA_SUBJECT };

    let parsed: unknown;
    try {
        parsed = JSON.parse(rawSubject);
    } catch (e) {
        console.warn(
            `Ignoring CA subject config (invalid JSON in $HTK_CA_SUBJECT / ${CA_SUBJECT_FILE_NAME}):`,
            isErrorLike(e) ? e.message : e
        );
        return { ...DEFAULT_CA_SUBJECT };
    }

    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        console.warn('Ignoring CA subject config: expected a JSON object of subject fields');
        return { ...DEFAULT_CA_SUBJECT };
    }

    const subject: Record<string, string> = { ...DEFAULT_CA_SUBJECT };
    for (const [ key, value ] of Object.entries(parsed as Record<string, unknown>)) {
        if (typeof value === 'string' && value.trim()) subject[key] = value.trim();
        else console.warn(`Ignoring CA subject field '${key}': expected a non-empty string`);
    }

    const fullName = `${subject['commonName'] ?? ''} ${subject['organizationName'] ?? ''}`;
    if (KNOWN_TOOL_NAME_PATTERN.test(fullName)) {
        console.warn(
            `CA subject '${fullName.trim()}' contains an interception tool name - ` +
            'anti-MITM SDKs match on exactly this, so expect the device to detect it. ' +
            'See tools/README.md.'
        );
    }

    return subject;
}

// For logs: a CA subject is not a secret (it ships to every client that trusts
// it), but the private key next to it obviously is.
function describeCASubject(subject: Record<string, string>): string {
    return subject['commonName'] ?? Object.values(subject)[0] ?? '(no common name)';
}

async function generateHTTPSConfig(configPath: string) {
    const keyPath = path.join(configPath, 'ca.key');
    const certPath = path.join(configPath, 'ca.pem');

    const [ certContent ] = await Promise.all([
        readFile(certPath, 'utf8').then((certContent) => {
            checkCertExpiry(certContent);
            return certContent;
        }),
        checkAccess(keyPath, fs.constants.R_OK),
    ]).catch(async () => {
        // Cert doesn't exist, or is too close/past expiry. Generate a new one:

        const subject = await getConfiguredCASubject(configPath);
        console.log(`Generating local CA with subject: ${describeCASubject(subject)}`);

        const newCertPair = await generateCACertificate({ subject });

        return Promise.all([
            writeFile(certPath, newCertPair.cert).then(() => newCertPair.cert),
            writeFile(keyPath, newCertPair.key, {
                mode: 0o600 // Only readable for ourselves, nobody else
            })
        ]);
    });

    return {
        keyPath,
        certPath,
        certContent,
        keyLength: 2048, // Reasonably secure keys please
        certificateTransparency: true
    };
}

function checkCertExpiry(certContents: string): void {
    const remainingLifetime = getTimeToCertExpiry(parseCert(certContents));
    if (remainingLifetime < 1000 * 60 * 60 * 48) { // Next two days
        console.warn('Certificate expires soon - it must be regenerated');
        throw new Error('Certificate regeneration required');
    }
}

let shutdownTimer: NodeJS.Timeout | undefined;

function manageBackgroundServices(
    standalone: PluggableAdmin.AdminServer<{
        http: MockttpAdminPlugin,
        webrtc: MockRTCAdminPlugin
    }>,
    httpsConfig: { certPath: string, certContent: string },
    mockttpPort: number
) {
    let activeSessions = 0;

    standalone.on('mock-session-started', async ({ http, webrtc }, sessionId) => {
        activeSessions += 1;
        if (shutdownTimer) {
            clearTimeout(shutdownTimer);
            shutdownTimer = undefined;
        }

        const httpProxyPort = http.getMockServer().port;

        console.log(`Mock session started, http on port ${
            httpProxyPort
        }, webrtc ${
            !!webrtc ? 'enabled' : 'disabled'
        }`);

        startDockerInterceptionServices(httpProxyPort, httpsConfig, ruleParameters)
        .catch((error) => {
            console.log("Could not start Docker components:", error);
        });

        updateWebExtensionConfig(sessionId, httpProxyPort, !!webrtc, mockttpPort)
        .catch((error) => {
            console.log("Could not update WebRTC config:", error);
        });
    });

    standalone.on('mock-session-stopping', ({ http }) => {
        activeSessions -= 1;
        const httpProxyPort = http.getMockServer().port;

        stopDockerInterceptionServices(httpProxyPort, ruleParameters)
        .catch((error) => {
            console.log("Could not stop Docker components:", error);
        });

        clearWebExtensionConfig(httpProxyPort);

        // In some odd cases, the server can end up running even though all UIs & desktop have exited
        // completely. This can be problematic, as it leaves the server holding ports that HTTP Toolkit
        // needs, and blocks future startups. To avoid this, if no Mock sessions are running at all
        // for 10 minutes, the server shuts down automatically. Skipped for dev, where that might be OK.
        // This should catch even hard desktop shell crashes, as sessions shut down automatically if the
        // client websocket becomes non-responsive.
        // We skip this on Mac, where apps don't generally close when the last window closes.
        if (activeSessions <= 0 && IS_PROD_BUILD && process.platform !== 'darwin') {
            if (shutdownTimer) {
                clearTimeout(shutdownTimer);
                shutdownTimer = undefined;
            }

            // We do a two-step timer here: 1 minute then a logged warning, then 9 more minutes
            // until an automatic server shutdown:
            shutdownTimer = setTimeout(() => {
                if (activeSessions !== 0) return;
                console.log('Server is inactive, preparing for auto-shutdown...');

                shutdownTimer = setTimeout(() => {
                    if (activeSessions !== 0) return;
                    shutdown(99, '10 minutes inactive');
                }, 1000 * 60 * 9).unref();
            }, 1000 * 60 * 1).unref();
        }
    });
}

// A map of rule parameters, which may be referenced by the UI, to pass configuration
// set here directly within the Node process to Mockttp (e.g. to set callbacks etc that
// can't be transferred through the API or which need access to server internals).
// This is a constant but mutable dictionary, which will be modified as the appropriate
// parameters change. Mockttp reads from the dictionary each time rules are configured.
const ruleParameters: { [key: string]: any } = {};

export async function runHTK(options: {
    configPath?: string
    authToken?: string
    serverPort: number
    mockttpPort: number
}) {
    const startTime = Date.now();
    registerShutdownHandler();

    const configPath = options.configPath || envPaths('httptoolkit', { suffix: '' }).config;

    await ensureDirectoryExists(configPath);
    await checkBrowserConfig(configPath);

    const configCheckTime = Date.now();
    console.log('Config checked in', configCheckTime - startTime, 'ms');

    const httpsConfig = await generateHTTPSConfig(configPath);

    const certSetupTime = Date.now();
    console.log('Certificates setup in', certSetupTime - configCheckTime, 'ms');

    // Start a Mockttp standalone server
    const standalone = new PluggableAdmin.AdminServer<{
        http: MockttpAdminPlugin,
        webrtc: MockRTCAdminPlugin
    }>({
        adminPlugins: {
            http: MockttpAdminPlugin,
            webrtc: MockRTCAdminPlugin
        },
        pluginDefaults: {
            http: {
                options: {
                    cors: false, // Don't add mocked CORS responses to intercepted traffic
                    recordTraffic: false, // Don't persist traffic here (keep it in the UI)
                    https: httpsConfig // Use our HTTPS config for HTTPS MITMs.
                }
            },
            webrtc: {
                recordMessages: false // Don't persist WebRTC traffic server-side either.
            }
        },
        corsOptions: {
            strict: true, // For the standalone admin API, require valid CORS headers
            origin: MOCKTTP_ALLOWED_ORIGINS, // Only allow mock admin control from our origins
            maxAge: 86400, // Cache CORS responses for as long as possible
            allowPrivateNetworkAccess: true // Allow access from non-local domains in Chrome 102+
        },
        webSocketKeepAlive: 20000, // Send a keep-alive ping to Mockttp clients every minute
        ruleParameters // Rule parameter dictionary
    });

    manageBackgroundServices(standalone, httpsConfig, options.mockttpPort);

    await standalone.start({
        port: options.mockttpPort,
        host: '127.0.0.1'
    });

    addShutdownHandler(() => standalone.stop());

    const standaloneSetupTime = Date.now();
    console.log('Standalone server started in', standaloneSetupTime - certSetupTime, 'ms');

    // Start the HTK server API
    const apiServer = new HttpToolkitServerApi(
        { configPath, authToken: options.authToken, https: httpsConfig },
        new HttpClient(ruleParameters),
        () => standalone.ruleParameterKeys
    );

    apiServer.on('update-requested', () => {
        // Local-only build: the server never updates itself. Updates only ever
        // come from rebuilding this app.
        console.log('Update requested, but ignored (local-only build)');
    });

    await apiServer.start(options.serverPort);

    console.log('Server started in', Date.now() - standaloneSetupTime, 'ms');
    console.log('Total startup took', Date.now() - startTime, 'ms');
}