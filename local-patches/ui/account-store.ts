// Local-only build of HTTP Toolkit.
//
// This build runs entirely on your machine: there are no accounts, no
// subscriptions, no checkout, and no communication with httptoolkit.tech
// (or any other) servers from the account system. All Pro features are
// permanently unlocked locally, as if you were a Pro (perpetual) user.
import { observable, computed } from 'mobx';

import { ObservablePromise, observablePromise } from '../../util/observable';
import { User, SKU, SubscriptionPlans } from '@httptoolkit/accounts';

const LOCAL_PRO_USER: User = {
    userId: 'local-user',
    email: 'local@user',
    banned: false,
    featureFlags: [
        'raw-tunnels',
        'arc-browser',
        'tls-mirroring'
    ],
    subscription: {
        status: 'active',
        quantity: 1,
        expiry: new Date('2100-01-01T00:00:00.000Z'),
        sku: 'pro-perpetual',
        tierCode: 'pro',
        interval: 'perpetual',
        plan: 'pro-perpetual',
        canManageSubscription: false
    },
    isStatusUnexpired() { return true; },
    isPaidUser() { return true; },
    isPastDueUser() { return false; },
    userHasSubscription() { return true; }
};

export class AccountStore {

    constructor(
        private goToSettings: () => void
    ) {}

    readonly initialized = Promise.resolve();

    @observable
    user: User = LOCAL_PRO_USER;

    @observable
    accountDataLastUpdated = 1;

    // Set when we know a checkout/cancel is processing elsewhere:
    @observable
    isAccountUpdateInProcess = false;

    @computed get userEmail() {
        return this.user.email;
    }

    @computed get userSubscription() {
        return this.user.userHasSubscription()
            ? this.user.subscription
            : undefined;
    }

    // Never used in the local-only build: there are no remote services to
    // delegate auth to (the server bridge always sends `jwt: false`).
    get userJwt(): string {
        throw new Error('No account JWT: local-only build has no accounts');
    }

    // Plan metadata is never needed (nothing is ever for sale) so this
    // intentionally never resolves:
    subscriptionPlans: ObservablePromise<SubscriptionPlans> = observablePromise(
        new Promise<SubscriptionPlans>(() => {})
    );

    @computed get isLoggedIn() {
        return true;
    }

    @computed get featureFlags() {
        return this.user.featureFlags.slice();
    }

    @computed get mightBePaidUser() {
        return true;
    }

    @observable
    modal: 'login' | 'pick-a-plan' | 'post-checkout' | undefined;

    getPro = (_source: string) => {
        // Nothing to buy: all features are already unlocked locally.
    };

    logIn = async () => true;

    cancelLogin() {
        // No-op: logins don't exist in the local-only build.
    }

    finalizeLogin = async (_email: string) => {
        // No-op: logins don't exist in the local-only build.
    };

    logOut() {
        // No-op: there's no account to log out of, and the local
        // Pro access never expires.
    }

    setSelectedPlan(_plan: SKU | undefined) {
        // No-op: there are no plans to pick in the local-only build.
    }

    cancelCheckout() {
        // No-op: there's no checkout in the local-only build.
    }

    get canManageSubscription() {
        return false;
    }

    cancelSubscription = async () => {
        // No-op: there's no subscription to cancel.
    };

}
