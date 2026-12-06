import { CustomError } from '@httptoolkit/util';
import { Client as AdbClient, DeviceClient } from '@devicefarmer/adbkit';
import * as FridaJs from 'frida-js';

import { waitUntil, withTimeout } from '../../util/promise';
import { streamToBuffer } from '../../util/stream';
import { HtkConfig } from '../../config';
import {
    EMULATOR_HOST_IPS,
    createPersistentReverseTunnel,
    getConnectedDevices,
    getRootCommand,
    isProbablyRooted
} from '../android/adb-commands';
import { buildAndroidFridaScript } from './frida-scripts';
import {
    FRIDA_ALTERNATE_PORT,
    FRIDA_BINARY_NAME,
    FRIDA_DEFAULT_PORT,
    FridaHost,
    getFridaServer,
    killProcess,
    launchScript,
    testAndSelectProxyAddress,
    createFridaSessionCache,
    clearFridaSessionCache,
    getOrCreateFridaSession
} from './frida-integration';

const ANDROID_DEVICE_HTK_PATH = '/data/local/tmp/.httptoolkit';
const ANDROID_FRIDA_BINARY_PATH = `${ANDROID_DEVICE_HTK_PATH}/${FRIDA_BINARY_NAME}`;

const ALL_X_PERMS = 0o00111;

const isFridaInstalled = (deviceClient: DeviceClient) =>
    deviceClient.readdir(ANDROID_DEVICE_HTK_PATH)
    .then((entries) => entries.some((entry) =>
        entry.name === FRIDA_BINARY_NAME &&
        (entry.mode & ALL_X_PERMS) !== 0 &&
        entry.size > 0
    ))
    .catch(() => false);

const isDevicePortOpen = (deviceClient: DeviceClient, port: number) =>
    withTimeout(1000, deviceClient.openTcp(port))
    .then((conn) => {
        // If the connection opened at all, then something is listening...
        conn.on('error', () => {});
        conn.end();
        return true;
    }).catch(() => {
        // If the port is closed, we jump straight to the error state instead
        return false
    });

export async function getAndroidFridaHosts(adbClient: AdbClient): Promise<Record<string, FridaHost>> {
    const devices = await getConnectedDevices(adbClient);

    return Object.fromEntries(await Promise.all(
        Object.entries(devices).map(async ([id, device]) => [
            id, {
                ...device,
                type: 'android',
                state: await getHostState(adbClient, id)
            }
        ])
    ));
}

const getHostState = async (adbClient: AdbClient, deviceId: string) => {
    const deviceClient = adbClient.getDevice(deviceId);

    let state: FridaHost['state'] = 'unavailable';

    // We run state checks in series, not parallel - slower, but less hammering of
    // ADB APIs & device processing, and no running any unnecessary checks.

    const [defaultPortOpen, alternatePortOpen] = await Promise.all([
        isDevicePortOpen(deviceClient, FRIDA_DEFAULT_PORT),
        isDevicePortOpen(deviceClient, FRIDA_ALTERNATE_PORT)
    ]);

    if (defaultPortOpen || alternatePortOpen) {
        state = 'available';
    } else if (await isFridaInstalled(deviceClient)) {
        state = 'launch-required'
    } else if (await isProbablyRooted(deviceClient)) {
        state = 'setup-required'
    } else {
        // No Frida - looks unrooted - nothing we can do.
        state = 'unavailable';
    }

    return state;
};

const ANDROID_ABI_FRIDA_ARCH_MAP = {
    'arm64-v8a': 'arm64',
    'armeabi': 'arm',
    'armabi-v7a': 'arm',
    'x86': 'x86',
    'x86_64': 'x86_64'
} as const;

export async function setupAndroidHost(config: HtkConfig, adbClient: AdbClient, hostId: string) {
    console.log(`Installing Android Frida server on ${hostId}...`);
    const deviceClient = adbClient.getDevice(hostId);

    const deviceProperties = await deviceClient.getProperties();
    const supportedAbis = (
        deviceProperties['ro.product.cpu.abilist']?.split(',') ??
        [deviceProperties['ro.product.cpu.abi']]
    ).map(abi => abi.trim());

    const firstKnownAbi = supportedAbis.find((abi): abi is keyof typeof ANDROID_ABI_FRIDA_ARCH_MAP =>
        Object.keys(ANDROID_ABI_FRIDA_ARCH_MAP).includes(abi)
    );
    if (!firstKnownAbi) throw new Error(`Did not recognize any device ABIs from ${supportedAbis.join(',')}`);

    const deviceArch = ANDROID_ABI_FRIDA_ARCH_MAP[firstKnownAbi];
    const serverStream = await getFridaServer(config, 'android', deviceArch);

    const transfer = await deviceClient.push(serverStream, ANDROID_FRIDA_BINARY_PATH, 0o555);
    await new Promise<void>((resolve, reject) => {
        transfer.on('end', resolve);
        transfer.on('error', reject);
    });
}

export async function launchAndroidHost(adbClient: AdbClient, hostId: string) {
    console.log(`Launching Android Frida server on ${hostId}...`);
    const deviceClient = adbClient.getDevice(hostId);

    const runAsRoot = await getRootCommand(deviceClient);

    if (!runAsRoot) {
        throw new CustomError("Couldn't get root access to launch Frida Server", {
            code: 'no-root'
        });
    }

    const fridaServerStream = await deviceClient.shell(
        runAsRoot(ANDROID_FRIDA_BINARY_PATH, '-l', `127.0.0.1:${FRIDA_ALTERNATE_PORT}`)
    );
    fridaServerStream.on('error', (e) => {
        console.log('Frida server error:', e);
    });
    fridaServerStream.pipe(process.stdout);

    // Wait until the server becomes accessible
    try {
        await waitUntil(500, 10, async () => {
            try {
                return await getHostState(adbClient, hostId) === 'available';
            } catch (e: any) {
                console.log(e.message ?? e);
                return false;
            }
        });

        return fridaServerStream;
    } catch (e: any) {
        const errorMessage = e?.code === 'wait-loop-failed'
            ? 'Frida server did not startup before timeout'
            : e.message ?? e;
        console.log('Frida launch failed:', errorMessage);

        // Try cleaning up the Frida server (async) just in case it's corrupted somehow:
        deviceClient.shell(runAsRoot('rm', '-f', ANDROID_FRIDA_BINARY_PATH))
        .then((stream) => {
            return new Promise<void>((resolve, reject) => {
                stream.on('close', resolve);
                stream.on('error', reject);
                stream.resume();
            });
        })
        .catch((e) => {
            console.warn(
                `Failed to clean up broken Frida server on ${hostId} at ${ANDROID_FRIDA_BINARY_PATH}: ${
                    e.message ?? e
                }`
            );
        });

        throw new CustomError(errorMessage, { code: e?.code, cause: e });
    }
}

const getFridaStream = (hostId: string, deviceClient: DeviceClient) =>
    // Try alt port first (preferred and more likely to work - it's ours)
    deviceClient.openTcp(FRIDA_ALTERNATE_PORT)
    .catch(() => deviceClient.openTcp(FRIDA_DEFAULT_PORT))
    .catch(() => {
        throw new CustomError(`Couldn't connect to Frida for ${hostId}`, {
            statusCode: 502
        });
    })
    .then((stream) => {
        // Handle errors on this stream - the Frida session will expose them properly,
        // but we want to make sure nothing hard-crashes in the meantime.
        stream.on('error', (e) => {
            console.warn(`Frida stream error for ${hostId}:`, e);
        });
        return stream;
    });

// Frida session cache for Android hosts
const fridaSessionCache = createFridaSessionCache();

async function getOrCreateAndroidFridaSession(hostId: string, deviceClient: DeviceClient) {
    return getOrCreateFridaSession(
        fridaSessionCache,
        hostId,
        () => getFridaStream(hostId, deviceClient)
    );
}

// Each Android user profile ("profile" below) owns a 100000-wide range of app uids
// (UserHandle.PER_USER_RANGE), so an app's profile can always be derived from its uid:
const PER_USER_UID_RANGE = 100000;

// An Android user profile: 0 is the main one, the rest are e.g. Samsung's Dual Messenger
// user or a work profile, each with its own installed copies of some apps.
interface AndroidProfile {
    id: number;
    name: string;
}

export interface AndroidFridaTarget {
    pid: number | null;
    id: string;
    name: string;
    // Only sent for devices that have more than one profile. See formatAndroidFridaTargetId:
    appId?: string; // The package name, i.e. the id of the main profile's copy
    userId?: number;
    profileName?: string;
}

// App copies outside the main profile are addressed as "<package>@<userId>". Main profile apps
// keep their plain package name, exactly as upstream, so nothing changes for them.
const PROFILE_TARGET_SUFFIX = /@(\d+)$/;

export const formatAndroidFridaTargetId = (appId: string, userId: number) =>
    userId === 0 ? appId : `${appId}@${userId}`;

export const parseAndroidFridaTargetId = (targetId: string) => {
    const suffix = PROFILE_TARGET_SUFFIX.exec(targetId);
    if (!suffix) return { appId: targetId, userId: 0 };

    return {
        appId: targetId.slice(0, suffix.index),
        userId: Number(suffix[1])
    };
};

const adbShell = (deviceClient: DeviceClient, command: string[]) =>
    withTimeout(10000, deviceClient.shell(command).then(streamToBuffer))
        .then((output) => output.toString('utf8'));

// E.g. "UserInfo{0:주인:c13} running". The name may be empty, and some Android versions
// print no state at all after the closing brace.
const USER_INFO_LINE = /UserInfo\{(\d+):([^:}]*)(?::[^}]*)?\}[ \t]*(\S*)/g;

const listProfiles = async (deviceClient: DeviceClient) => {
    const output = await adbShell(deviceClient, ['pm', 'list', 'users']);

    const profiles: AndroidProfile[] = [];
    for (const [, id, name, state] of output.matchAll(USER_INFO_LINE)) {
        // Apps can only be launched into profiles that are running. We only skip profiles
        // that explicitly say they're shut down: if we can't tell, we'd rather list a
        // profile (and have a launch fail with a clear error) than silently hide one.
        if (state.toLowerCase() === 'shutdown') continue;

        profiles.push({ id: Number(id), name: name || `User ${id}` });
    }
    return profiles;
};

// Frida launches an app through its launcher ("front-door") activity, so that's what
// makes an app interceptable in a profile. If the query isn't available (Android < 7),
// fall back to the profile's copies of the apps Frida told us are launchable in the main one.
const listLaunchableApps = async (
    deviceClient: DeviceClient,
    userId: number,
    mainProfileLaunchableApps: Set<string>
) => {
    try {
        const output = await adbShell(deviceClient, [
            'cmd', 'package', 'query-activities', '--user', String(userId), '--brief',
            '-a', 'android.intent.action.MAIN', '-c', 'android.intent.category.LAUNCHER'
        ]);

        // One "package/.Activity" line per launcher activity, several per app are possible:
        return [...new Set(
            [...output.matchAll(/^\s*([\w.]+)\/\S+/gm)].map((match) => match[1])
        )];
    } catch (e) {
        const output = await adbShell(deviceClient, [
            'pm', 'list', 'packages', '--user', String(userId)
        ]);

        return [...output.matchAll(/^package:(\S+)/gm)]
            .map((match) => match[1])
            .filter((appId) => mainProfileLaunchableApps.has(appId));
    }
};

// The app processes that are running right now, with the profile each one belongs to.
const listAppProcesses = async (deviceClient: DeviceClient) => {
    const output = await adbShell(deviceClient, ['ps', '-A', '-o', 'PID,UID,NAME']);

    return [...output.matchAll(/^\s*(\d+)\s+(\d+)\s+(\S+)/gm)].map((match) => ({
        pid: Number(match[1]),
        userId: Math.floor(Number(match[2]) / PER_USER_UID_RANGE),
        name: match[3]
    }));
};

// Frida enumerates the main profile's apps only, one entry per package name. On devices that
// have more profiles we ask Android directly and add an entry for every app copy in them too.
// Without this, e.g. a Dual Messenger or work profile copy of an app is invisible & unreachable.
const addProfileTargets = async (
    deviceClient: DeviceClient,
    applications: Awaited<ReturnType<FridaJs.FridaSession['enumerateApplications']>>
): Promise<Array<AndroidFridaTarget>> => {
    let profiles: AndroidProfile[];
    try {
        profiles = await listProfiles(deviceClient);
    } catch (e: any) {
        console.warn(`Couldn't list Android profiles, showing main profile apps only: ${e.message ?? e}`);
        return applications;
    }

    const otherProfiles = profiles.filter((profile) => profile.id !== 0);
    if (otherProfiles.length === 0) return applications;

    const mainProfile = profiles.find((profile) => profile.id === 0) ?? { id: 0, name: 'User 0' };
    const mainProfileLaunchableApps = new Set(applications.map((app) => app.id));
    // Unlabelled apps come back from Frida as "App", which the UI replaces with the package name:
    const appNames = new Map(applications.map((app) => [
        app.id,
        app.name === 'App' ? app.id : app.name
    ]));

    const [processes, launchableApps] = await Promise.all([
        listAppProcesses(deviceClient).catch(() => []),
        Promise.all(otherProfiles.map(async (profile) => ({
            profile,
            appIds: await listLaunchableApps(deviceClient, profile.id, mainProfileLaunchableApps)
        })))
    ]);

    const findPid = (appId: string, userId: number) =>
        processes.find((process) => process.name === appId && process.userId === userId)?.pid ?? null;

    // Frida reports whichever of the package's processes it saw first, which may well be
    // another profile's copy. We only replace it where we know better, i.e. can see that pid
    // belongs to some other profile (frida also finds processes we can't match by name here):
    const mainProfilePid = (app: { id: string, pid: number | null }) => {
        if (app.pid === null || processes.length === 0) return app.pid;

        const process = processes.find((candidate) => candidate.pid === app.pid);
        return process === undefined || process.userId === 0
            ? app.pid
            : findPid(app.id, 0);
    };

    return [
        ...applications.map((app) => ({
            ...app,
            appId: app.id,
            userId: 0,
            profileName: mainProfile.name,
            pid: mainProfilePid(app)
        })),
        ...launchableApps.flatMap(({ profile, appIds }) =>
            appIds.map((appId) => ({
                pid: findPid(appId, profile.id),
                id: formatAndroidFridaTargetId(appId, profile.id),
                appId,
                name: appNames.get(appId) ?? appId,
                userId: profile.id,
                profileName: profile.name
            }))
        )
    ];
};

export async function getAndroidFridaTargets(adbClient: AdbClient, hostId: string): Promise<Array<AndroidFridaTarget>> {
    const deviceClient = adbClient.getDevice(hostId);

    let fridaSession: FridaJs.FridaSession;
    let wasCached: boolean = false;

    let applications: Awaited<ReturnType<FridaJs.FridaSession['enumerateApplications']>>;
    try {
        ({ fridaSession, wasCached } = await getOrCreateAndroidFridaSession(hostId, deviceClient));
        applications = await fridaSession.enumerateApplications();
    } catch (e) {
        clearFridaSessionCache(fridaSessionCache, hostId);
        if (wasCached) {
            // When a cached session fails, we retry with a fresh one:
            return getAndroidFridaTargets(adbClient, hostId);
        } else {
            throw e;
        }
    }

    return addProfileTargets(deviceClient, applications);
}

// Various ports which we know that certain apps use for non-HTTP traffic that we
// can't currently intercept, so we avoid capturing for now.
const KNOWN_APP_PROBLEMATIC_PORTS: Record<string, number[] | undefined> = {
    'com.spotify.music': [4070]
};

const getProcessUserId = async (deviceClient: DeviceClient, pid: number) => {
    const status = await adbShell(deviceClient, ['cat', `/proc/${pid}/status`]).catch(() => '');
    const uid = status.match(/^Uid:\s+(\d+)/m)?.[1];
    return uid === undefined ? undefined : Math.floor(Number(uid) / PER_USER_UID_RANGE);
};

const spawnPausedInProfile = async (
    deviceClient: DeviceClient,
    fridaSession: FridaJs.FridaSession,
    appId: string,
    userId: number
) => {
    if (userId === 0) return fridaSession.spawnPaused(appId, undefined);

    // Frida's 'uid' spawn option is really an Android user id: it makes Frida stop & relaunch
    // the app's copy in that profile, still paused so we can inject before any app code runs.
    const spawned = await fridaSession.spawnPaused(appId, undefined, { uid: ['x', userId] });

    // Frida servers that predate the option ignore it, and would silently hand us the main
    // profile's copy of the app instead, so check that we really got the one we asked for:
    const spawnedUserId = await getProcessUserId(deviceClient, spawned.pid);
    if (spawnedUserId !== undefined && spawnedUserId !== userId) {
        await killProcess(spawned.session).catch(() => {});
        throw new CustomError(
            `Frida launched ${appId} in profile ${spawnedUserId} instead of ${userId}: `
            + `the Frida server on this device is too old to select profiles`,
            { code: 'frida-profile-unsupported' }
        );
    }

    return spawned;
};

export async function interceptAndroidFridaTarget(
    adbClient: AdbClient,
    hostId: string,
    targetId: string,
    caCertContent: string,
    proxyPort: number,
    enableSocks: boolean
) {
    const { appId, userId } = parseAndroidFridaTargetId(targetId);

    console.log(`Intercepting ${appId}${userId === 0 ? '' : ` (profile ${userId})`} via Android Frida on ${hostId}...`);
    const deviceClient = adbClient.getDevice(hostId);

    // We try to tunnel the proxy over ADB, but if we can't then that's OK - we'll use wifi/etc instead
    const tunnelCreated = await createPersistentReverseTunnel(deviceClient, proxyPort, proxyPort)
        .then(() => true)
        .catch(() => false);

    const fridaStream = await getFridaStream(hostId, deviceClient);

    const fridaSession = await FridaJs.connect({
        stream: fridaStream
    });

    const { session } = await spawnPausedInProfile(deviceClient, fridaSession, appId, userId);

    try {
        const proxyIp = await testAndSelectProxyAddress(session, proxyPort, {
            // Localhost here is local to the device - it's the reverse tunnel
            // over ADB, which is generally more robust than wifi etc
            extraAddresses: [
                '127.0.0.1',
                ...EMULATOR_HOST_IPS,
            ]
        }).catch((e) => {
            console.warn(`Failed to select proxy address for ${appId} on ${hostId}: ${e.message ?? e}`);

            // This can be flaky in some weird cases - when all else fails, we always fallback to the
            // ADB reverse tunnel if that's available
            if (tunnelCreated) return '127.0.0.1'
            else throw e;
        });

        const interceptionScript = await buildAndroidFridaScript(
            caCertContent,
            proxyIp,
            proxyPort,
            KNOWN_APP_PROBLEMATIC_PORTS[appId] ?? [],
            enableSocks
        );

        await launchScript(`Android (${formatAndroidFridaTargetId(appId, userId)})`, session, interceptionScript);
        await session.resume();
        console.log(`Frida Android interception started: ${formatAndroidFridaTargetId(appId, userId)} on ${hostId} forwarding to ${proxyIp}:${proxyPort}`);

        return session;
    } catch (e) {
        // If anything goes wrong, just make sure we shut down the app again
        await killProcess(session).catch(console.log)
        throw e;
    }
}
