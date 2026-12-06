export interface FridaHost {
    id: string;
    name: string;
    type: string;
    state:
        | 'unavailable'
        | 'setup-required'
        | 'launch-required'
        | 'available'
}

export interface FridaTarget {
    id: string;
    name: string;
    // Android only, and only sent for devices with more than one user profile (e.g. Samsung's
    // Dual Messenger or a work profile). Copies of an app outside the main profile are
    // addressed as "<package>@<userId>"; the main profile's copy keeps its plain package name.
    appId?: string;
    userId?: number;
    profileName?: string;
}

export type FridaActivationOptions =
    | { action: 'setup', hostId: string }
    | { action: 'launch', hostId: string }
    | { action: 'intercept', hostId: string, targetId: string, enableSocks: boolean };