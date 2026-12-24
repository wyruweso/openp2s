/**
 * Microsoft Entra ID authentication.
 *
 * Deliberately thin. MSAL does the OAuth work - both interactive flows,
 * silent acquisition, refresh token rotation, expiry - and OpenP2S only
 * decides where the cache lives and how the result is surfaced. There is no
 * manual refresh-token handling anywhere in this codebase, on purpose: it is
 * the part of an OAuth client most likely to be got subtly wrong, and MSAL
 * already gets it right.
 *
 * Flow:
 *
 *   load cache -> acquireTokenSilent
 *      hit  -> use it
 *      miss -> the chosen interactive flow -> cache updated
 *
 * Conditional Access can invalidate a cached session at any moment, so a
 * silent failure is an ordinary outcome that falls through to interactive
 * sign-in, not an error.
 */

import {
  InteractionRequiredAuthError,
  LogLevel,
  PublicClientApplication,
  type AccountInfo,
  type AuthenticationResult,
  type Configuration,
  type ICachePlugin,
  type TokenCacheContext,
} from '@azure/msal-node';
import { AuthError, AuthUnreachableError, describeError, SignInRequiredError } from '../errors.ts';
import { GRAPH_SCOPE, groupCredential, isProfileTenant } from './groupToken.ts';
import type { EntraAuthConfig } from '../profile/types.ts';
import {
  cacheKey,
  legacyCacheKey,
  type CacheIdentity,
  type InteractiveFlow,
} from './cache/identity.ts';
import type { TokenCacheStore } from './cache/store.ts';

export interface DeviceCodePrompt {
  readonly verificationUri: string;
  readonly userCode: string;
  readonly expiresInSeconds: number;
  /** The full message MSAL suggests. Never contains a token. */
  readonly message: string;
}

export interface AuthOutcome {
  /**
   * The gateway credential: an Entra access token, or the two-token TLV
   * envelope when the profile enables group-aware authentication and a Graph
   * token was available.
   */
  readonly accessToken: string;
  readonly expiresOn: Date | undefined;
  readonly account: string | undefined;
  readonly tenantId: string | undefined;
  /** True when the token came from cache without user interaction. */
  readonly fromCache: boolean;
  /** The MSAL account this belongs to. A username would not identify it. */
  readonly homeAccountId?: string;
  /** True when the credential carries a Graph token as well as the VPN token. */
  readonly groupToken?: boolean;
  /**
   * Why the profile's group token could not be used, when it could not. The
   * credential is then the VPN token alone. Never contains a token.
   */
  readonly groupTokenFailure?: string;
}

/**
 * The slice of authentication the connection orchestrator actually needs.
 *
 * Depending on this rather than on EntraAuthenticator keeps the lifecycle
 * tests free of MSAL and of any network at all, and makes it obvious that
 * connect() never reaches for anything else on the authenticator.
 */
export interface TokenSource {
  acquireToken(forceInteractive?: boolean): Promise<AuthOutcome>;
  /**
   * A current credential for a session already under way, with no user
   * interaction: the same account and the same kind of credential, or an AuthError.
   */
  acquireTokenSilently(session: SessionCredential): Promise<AuthOutcome>;
}

/** What a session started with, and so what a reconnect has to keep. */
export type SessionCredential = Pick<AuthOutcome, 'homeAccountId' | 'groupToken'>;

/**
 * The part of MSAL's client this module actually uses.
 *
 * `PublicClientApplication` satisfies it structurally. Naming the surface
 * separately is what lets the flow above - silent hit, silent miss falling
 * through to device code, error mapping - be exercised without a network or
 * a tenant, which is otherwise the whole of this file.
 */
export interface MsalClient {
  getTokenCache(): { getAllAccounts(): Promise<AccountInfo[]> };
  acquireTokenSilent(request: {
    account: AccountInfo;
    scopes: string[];
  }): Promise<AuthenticationResult | null>;
  acquireTokenByDeviceCode(request: {
    scopes: string[];
    deviceCodeCallback: (response: {
      verificationUri: string;
      userCode: string;
      expiresIn: number;
      message: string;
    }) => void;
  }): Promise<AuthenticationResult | null>;
  acquireTokenInteractive(request: {
    scopes: string[];
    openBrowser: (url: string) => Promise<void>;
    successTemplate?: string;
  }): Promise<AuthenticationResult | null>;
}

export type { InteractiveFlow };

/** MSAL's codes for a request that got no answer, as opposed to a refusal. */
const UNREACHABLE_CODES = new Set([
  'network_error',
  'endpoints_resolution_error',
  'openid_config_error',
  'temporarily_unavailable',
]);

/** Tells a renewal Entra refused from one it never answered. */
export function renewalError(
  cause: unknown,
  refusal = 'the Entra session can no longer be renewed without signing in',
): AuthError {
  const code = (cause as { errorCode?: unknown } | undefined)?.errorCode;
  return typeof code === 'string' && UNREACHABLE_CODES.has(code)
    ? new AuthUnreachableError('Entra could not be reached', { cause })
    : new (requiresSignIn(cause) ? SignInRequiredError : AuthError)(refusal, { cause });
}

/**
 * The default, and it does not depend on the environment.
 *
 * Browser + PKCE is what the spec recommends for a native client. DISPLAY is
 * not consulted: it can be set with no working browser and unset where one
 * would open, so either answer moves someone onto a flow they did not choose.
 * A headless machine asks for device code, and is told to when none opens.
 */
export const DEFAULT_FLOW: InteractiveFlow = 'browser';

export interface EntraAuthenticatorOptions {
  readonly auth: EntraAuthConfig;
  readonly store: TokenCacheStore;
  /** Called when the device-code flow needs the user to enter a code. */
  readonly onDeviceCode?: (prompt: DeviceCodePrompt) => void;
  /**
   * Which interactive flow to use when the cache cannot serve the token.
   *
   * 'browser' is the loopback authorization-code flow with PKCE: the code is
   * bound to a locally generated verifier and delivered to 127.0.0.1, so it is
   * not open to the approve-my-sign-in trick a device code is - which is why
   * many tenants block device code outright.
   *
   * 'device-code' is the only flow that works with no local browser. It is
   * never selected for the user - see DEFAULT_FLOW.
   */
  readonly flow?: InteractiveFlow;
  /** Opens a URL in the user's browser. Required by the 'browser' flow. */
  readonly openBrowser?: (url: string) => Promise<void>;
  /** Never start a sign-in: renew a cached session silently, or fail. */
  readonly nonInteractive?: boolean;
  /** Diagnostics sink. Receives redacted strings only. */
  readonly onDebug?: (message: string) => void;
  /**
   * Builds the MSAL client. Defaults to a real PublicClientApplication.
   *
   * The configuration passed in is the one this module assembled, so a
   * substitute still sees the authority and the cache plugin that would have
   * been used.
   */
  readonly clientFactory?: (configuration: Configuration) => MsalClient;
}

/**
 * Turn a common Entra failure into something actionable.
 *
 * The raw MSAL message is an AADSTS code and a correlation id, which tells a
 * user nothing about what to do. Free-standing because it depends only on the
 * error: nothing about which tenant or account was involved changes the
 * advice.
 */
export function explainAuthFailure(error: unknown, flow?: InteractiveFlow): string | undefined {
  const message = describeError(error);

  // Codes are matched whole, because a code can start with a shorter one: a bare
  // AADSTS50011 also matched AADSTS500113, and gave the wrong advice for it.

  // An application with no reply address at all is usually the wrong application
  // to sign in as, so trying another sign-in flow is not the first thing to do.
  if (/\bAADSTS500113\b/i.test(message)) {
    return (
      'This application has no reply address registered, so it is probably not the\n' +
      'one to sign in with. With a custom audience, the profile may need a separate\n' +
      '<applicationid>, or you can pass --client-id. Your VPN administrator can tell\n' +
      'you which application to use.'
    );
  }

  // Flow-specific first: the same AADSTS code means different things to a
  // user depending on which sign-in they were doing.
  if (/\bAADSTS50011\b|redirect.?uri/i.test(message)) {
    return flow === 'browser'
      ? 'This application id does not permit the loopback redirect the browser\n' +
          'sign-in needs. Try --auth device-code, or --client-id with an\n' +
          'application registered in your tenant that allows http://localhost.'
      : 'The reply address was rejected by this tenant.';
  }

  if (/\bAADSTS50059\b|tenant.*not found/i.test(message)) {
    return 'The tenant in the profile could not be found. Check the <tenant> URL.';
  }
  if (/\bAADSTS700016\b|application.*not found|unauthorized_client/i.test(message)) {
    return (
      'The application id was rejected by this tenant. The profile audience ' +
      'may not be registered here; try passing --client-id explicitly.'
    );
  }
  if (/\bAADSTS(?:65001|90094|650057)\b|consent/i.test(message)) {
    return (
      'This tenant does not allow OpenP2S to sign in as this application. An\n' +
      "administrator can grant consent for it or authorize it on the gateway's\n" +
      'application, or you can pass another one with --client-id.'
    );
  }
  if (/\bAADSTS50076\b|\bAADSTS50079\b|multi-factor/i.test(message)) {
    return 'Multi-factor authentication is required. Complete the sign-in in the browser.';
  }
  if (/\bAADSTS53003\b|conditional access/i.test(message)) {
    return 'A Conditional Access policy blocked this sign-in. Contact your administrator.';
  }
  // Only the device-code flow has a code that can expire, and an expired code
  // is a different story from one that was simply never approved.
  if (/expired_token/i.test(message)) {
    return flow === 'browser'
      ? 'The browser sign-in did not complete. Run connect again.'
      : 'The device code expired before sign-in completed. Run connect again.';
  }
  if (/authorization_pending/i.test(message)) {
    return flow === 'browser'
      ? 'The browser sign-in did not complete. Run connect again.'
      : 'The device-code sign-in was still pending when OpenP2S stopped waiting.\nRun connect again and approve it in the browser.';
  }
  if (/timed out/i.test(message)) {
    return flow === 'browser'
      ? 'Browser sign-in timed out or was cancelled. Run connect again, or use\n--auth device-code on a machine with no browser.'
      : 'Sign-in timed out before it completed. Run connect again.';
  }
  return undefined;
}

/**
 * MSAL error codes no silent retry can get past.
 *
 * MSAL does not count `invalid_grant` as needing interaction, but Entra answers
 * a revoked or expired refresh token with it.
 */
const SIGN_IN_REQUIRED_CODES: ReadonlySet<string> = new Set([
  'interaction_required',
  'login_required',
  'consent_required',
  'invalid_grant',
  'no_tokens_found',
  'refresh_token_expired',
  'bad_token',
  'ui_not_allowed',
  'interrupted_user',
]);

/** By name and code too: the bundled executable can hold two copies of MSAL's classes. */
export function requiresSignIn(error: unknown): boolean {
  if (error instanceof InteractionRequiredAuthError) return true;
  if (!(error instanceof Error)) return false;
  if (error.name === 'InteractionRequiredAuthError') return true;
  const code = (error as { errorCode?: unknown }).errorCode;
  return typeof code === 'string' && SIGN_IN_REQUIRED_CODES.has(code);
}

/**
 * Bridge MSAL's cache plugin contract onto TokenCacheStore.
 *
 * MSAL hands us an opaque serialised blob and tells us when it changed. We
 * never inspect or modify it - doing so would mean taking responsibility for
 * a format that is not ours.
 */
function createCachePlugin(store: TokenCacheStore, key: string): ICachePlugin {
  return {
    async beforeCacheAccess(context: TokenCacheContext): Promise<void> {
      const cached = await store.load(key);
      if (cached) {
        context.tokenCache.deserialize(cached);
      }
    },
    async afterCacheAccess(context: TokenCacheContext): Promise<void> {
      if (context.cacheHasChanged) {
        await store.save(key, context.tokenCache.serialize());
      }
    },
  };
}

export class EntraAuthenticator implements TokenSource {
  private readonly auth: EntraAuthConfig;
  private readonly store: TokenCacheStore;
  private readonly options: EntraAuthenticatorOptions;
  private readonly key: string;
  private client: MsalClient | undefined;

  constructor(options: EntraAuthenticatorOptions) {
    this.options = options;
    this.auth = options.auth;
    this.store = options.store;
    this.key = cacheKey(this.identity);
  }

  /** The flow this authenticator will use if the cache cannot serve it. */
  get flow(): InteractiveFlow {
    return this.options.flow ?? DEFAULT_FLOW;
  }

  get identity(): CacheIdentity {
    return {
      authority: this.auth.authority,
      audience: this.auth.audience,
      clientId: this.auth.clientId,
      flow: this.flow,
    };
  }

  get cacheKey(): string {
    return this.key;
  }

  /** The scope requested for the VPN gateway: "<audience>/.default". */
  get scopes(): string[] {
    return [this.auth.scope];
  }

  private getClient(): MsalClient {
    if (this.client) return this.client;

    const configuration: Configuration = {
      auth: {
        clientId: this.auth.clientId,
        // Validated against Microsoft's published login hosts by the profile
        // parser before it ever reaches here.
        authority: this.auth.authority,
      },
      cache: {
        cachePlugin: createCachePlugin(this.store, this.key),
      },
      system: {
        loggerOptions: {
          // MSAL logs can carry token fragments at Verbose. Warning and above
          // only, routed through describeError() so anything that slips
          // through is redacted before a human sees it.
          logLevel: LogLevel.Warning,
          piiLoggingEnabled: false,
          loggerCallback: (_level, message, containsPii) => {
            if (containsPii) return;
            this.options.onDebug?.(describeError(message));
          },
        },
      },
    };

    this.client = this.options.clientFactory
      ? this.options.clientFactory(configuration)
      : new PublicClientApplication(configuration);
    return this.client;
  }

  /** Accounts in the cache for this tenant/audience. Safe to display. */
  async listAccounts(): Promise<AccountInfo[]> {
    try {
      const cache = this.getClient().getTokenCache();
      return await cache.getAllAccounts();
    } catch {
      return [];
    }
  }

  /**
   * Get an access token, silently if the cache allows it.
   *
   * `forceInteractive` skips the silent attempt, for when the gateway has
   * already rejected a cached token.
   */
  async acquireToken(forceInteractive = false): Promise<AuthOutcome> {
    // Nothing reads a 0.1.x entry, so it goes on every path rather than
    // staying on disk as a refresh token no code will use.
    await this.discardLegacyCache();

    if (!forceInteractive) {
      const silent = await this.trySilent();
      if (!(silent instanceof AuthError)) return silent;
      if (this.options.nonInteractive) throw silent;
    }
    if (this.options.nonInteractive) {
      throw this.signInRequired('a fresh sign-in was asked for, but signing in is disabled');
    }

    // One flow, chosen up front. Falling back to device code when the browser
    // flow is refused would mask exactly the errors worth seeing - a
    // Conditional Access denial, or a redirect URI the app does not permit.
    const flow = this.flow;
    return flow === 'browser' ? await this.acquireByBrowser() : await this.acquireByDeviceCode();
  }

  /**
   * A current token for a reconnect, without involving the user.
   *
   * A reconnect can happen at any time, with nobody watching. A sign-in started
   * then would open a browser out of nowhere, teach people to approve prompts
   * they did not ask for, and wait with no timeout while the tunnel stays down.
   *
   * Nor may it change what the session is. Another account in the cache would be
   * a different identity, and gaining or losing the Graph token could move the
   * user to another address pool, with nobody watching. So this is stricter than
   * connecting: anything else is an error, and connecting again starts a new
   * session the user can see. The official client does fall back here, and this
   * is a deliberate difference.
   */
  async acquireTokenSilently(session: SessionCredential): Promise<AuthOutcome> {
    let accounts: AccountInfo[];
    try {
      accounts = await this.getClient().getTokenCache().getAllAccounts();
    } catch (error) {
      throw new AuthError('could not read the token cache', { cause: error });
    }
    const account = accounts.find((known) => known.homeAccountId === session.homeAccountId);
    if (!account) {
      throw this.signInRequired(
        'the account this session signed in with is no longer in the token cache',
      );
    }

    let result: AuthenticationResult | null;
    try {
      result = await this.getClient().acquireTokenSilent({ account, scopes: this.scopes });
    } catch (error) {
      throw renewalError(error);
    }
    if (!result?.accessToken || result.account?.homeAccountId !== session.homeAccountId) {
      throw new AuthError(
        'Entra did not return a token for the account this session signed in with',
      );
    }

    const vpnOnly = this.vpnOutcome(result, true);
    return session.groupToken ? await this.withGroupToken(vpnOnly, result) : vpnOnly;
  }

  /**
   * Loopback authorization-code flow with PKCE.
   *
   * MSAL opens the system browser, listens on 127.0.0.1 for the redirect and
   * exchanges the code against a verifier it generated locally.
   *
   * The redirect URI is a temporary localhost address. Whether it is accepted
   * depends on the client application registration named by the profile, and
   * is only validated during sign-in - so a profile whose audience does not
   * permit it fails here with AADSTS50011, and needs --client-id.
   */
  private async acquireByBrowser(): Promise<AuthOutcome> {
    let result: AuthenticationResult | null;

    // No ambient fallback: a module-level xdg-open means any test reaching
    // this path opens real browser tabs on whoever runs the suite.
    const openBrowser = this.options.openBrowser;
    if (!openBrowser) {
      throw new AuthError('the browser sign-in flow needs a way to open a URL', {
        hint: 'Programming error: pass openBrowser, or select the device-code flow.',
      });
    }

    try {
      result = await this.getClient().acquireTokenInteractive({
        scopes: this.scopes,
        openBrowser,
        // "Response received", not "Signed in": the browser has handed back
        // an authorization code, but the token exchange can still fail. The
        // terminal reports the actual outcome.
        successTemplate:
          '<!doctype html><meta charset="utf-8"><title>OpenP2S</title>' +
          '<body style="font:14px system-ui;padding:3rem">' +
          '<h1>Authentication response received</h1>' +
          '<p>You can close this tab. Return to the terminal for the result.</p>',
      });
    } catch (error) {
      // MSAL propagates whatever openBrowser rejected with, and its hint says
      // more than explainAuthFailure() could reconstruct from the message.
      if (error instanceof AuthError) throw error;

      throw new AuthError(`Entra authentication failed: ${describeError(error)}`, {
        cause: error,
        hint: explainAuthFailure(error, 'browser'),
      });
    }

    if (!result?.accessToken) {
      throw new AuthError('Entra returned no access token');
    }
    return this.toOutcome(result, false);
  }

  /**
   * A token without signing in, or why there is none: a SignInRequiredError when
   * only a person can help. A group-token failure does not count: by then the
   * identity is chosen.
   */
  private async trySilent(): Promise<AuthOutcome | AuthError> {
    const retryable = (cause: unknown): AuthError =>
      new AuthError(`could not renew the cached Entra session: ${describeError(cause)}`, {
        cause,
        hint: 'Entra or the network may be unavailable; trying again later can succeed.',
      });

    let accounts: AccountInfo[];
    try {
      // Not listAccounts(), which answers "none" for a cache it cannot read.
      accounts = await this.getClient().getTokenCache().getAllAccounts();
    } catch (error) {
      this.options.onDebug?.(`could not read the token cache: ${describeError(error)}`);
      return retryable(error);
    }

    let refusal: unknown;
    let glitch: unknown;
    for (const account of accounts) {
      let result: AuthenticationResult | null;
      try {
        result = await this.getClient().acquireTokenSilent({
          account,
          scopes: this.scopes,
        });
      } catch (error) {
        this.options.onDebug?.(`silent acquisition failed: ${describeError(error)}`);
        if (requiresSignIn(error)) refusal = error;
        else glitch = error;
        continue;
      }
      // Whatever happens with Graph, this account is now the identity. Trying
      // another account or signing in again could change who connects.
      if (result?.accessToken) return this.toOutcome(result, true);
      glitch = new Error('Entra returned no access token');
    }

    // One account that might renew later is reason enough to try later.
    if (glitch !== undefined) return retryable(glitch);
    return refusal === undefined
      ? this.signInRequired('there is no cached Entra session for this profile')
      : this.signInRequired(
          `the cached Entra session can no longer be renewed without signing in: ${describeError(refusal)}`,
          refusal,
        );
  }

  private signInRequired(message: string, cause?: unknown): SignInRequiredError {
    const login =
      this.flow === 'browser'
        ? 'openp2s auth login <profile> --no-browser'
        : 'openp2s auth login <profile> --auth device-code';
    return new SignInRequiredError(message, {
      ...(cause !== undefined ? { cause } : {}),
      hint: `Sign in as the user this runs as, then start it again:\n  ${login}`,
    });
  }

  /**
   * Device code flow: the explicit option for a machine with no browser.
   *
   * Kept because it is the only flow that works over SSH without forwarding.
   * It is not the default: a device code is phishable - an attacker can start
   * the flow and have the victim approve it - which is why tenants often
   * block it by Conditional Access.
   */
  private async acquireByDeviceCode(): Promise<AuthOutcome> {
    let result: AuthenticationResult | null;

    try {
      result = await this.getClient().acquireTokenByDeviceCode({
        scopes: this.scopes,
        deviceCodeCallback: (response) => {
          // MSAL invokes this with whatever the devicecode endpoint returned,
          // including an error body - which has no userCode. Printing that
          // verbatim gives the user "Open: undefined / Code: undefined" and no
          // idea that the tenant in their profile is the problem.
          if (!response?.verificationUri || !response.userCode) {
            throw new AuthError('Entra did not return a device code', {
              hint:
                `Tenant: ${this.auth.authority}\n` +
                'Check that the profile is current and its tenant still exists.',
            });
          }
          this.options.onDeviceCode?.({
            verificationUri: response.verificationUri,
            userCode: response.userCode,
            expiresInSeconds: response.expiresIn,
            message: response.message,
          });
        },
      });
    } catch (error) {
      // An AuthError from here is one we raised inside the callback, with a
      // hint written for that specific failure. Wrapping it would replace
      // that hint with whatever explainAuthFailure() makes of the message -
      // which, for our own wording, is nothing at all.
      if (error instanceof AuthError) throw error;

      throw new AuthError(`Entra authentication failed: ${describeError(error)}`, {
        cause: error,
        hint: explainAuthFailure(error, 'device-code'),
      });
    }

    if (!result?.accessToken) {
      throw new AuthError('Entra returned no access token');
    }

    return this.toOutcome(result, false);
  }

  private vpnOutcome(result: AuthenticationResult, fromCache: boolean): AuthOutcome {
    return {
      accessToken: result.accessToken,
      expiresOn: result.expiresOn ?? undefined,
      account: result.account?.username,
      tenantId: result.tenantId,
      fromCache,
      ...(result.account ? { homeAccountId: result.account.homeAccountId } : {}),
    };
  }

  private async withGroupToken(
    vpnOnly: AuthOutcome,
    result: AuthenticationResult,
  ): Promise<AuthOutcome> {
    const group = await this.acquireGroupToken(result);
    return {
      ...vpnOnly,
      groupToken: true,
      accessToken: groupCredential(result.accessToken, group.accessToken),
      expiresOn:
        vpnOnly.expiresOn && group.expiresOn
          ? new Date(Math.min(vpnOnly.expiresOn.getTime(), group.expiresOn.getTime()))
          : undefined,
    };
  }

  private async toOutcome(result: AuthenticationResult, fromCache: boolean): Promise<AuthOutcome> {
    const vpnOnly = this.vpnOutcome(result, fromCache);
    if (!this.auth.enableGroupToken) return vpnOnly;

    // The official client carries on with the VPN token when it cannot get a
    // Graph token, and so does this. Refusing would break connections that work
    // today, and nothing in OpenP2S could put them right, because Graph is only
    // ever acquired silently. The caller reports the failure, so a default
    // address pool does not come as a silent surprise.
    try {
      return await this.withGroupToken(vpnOnly, result);
    } catch (error) {
      return { ...vpnOnly, groupTokenFailure: describeError(error) };
    }
  }

  private async acquireGroupToken(result: AuthenticationResult): Promise<AuthenticationResult> {
    // Do not send Public-cloud Graph credentials to another cloud.
    if (new URL(this.auth.authority).hostname !== 'login.microsoftonline.com') {
      throw new AuthError('group-token authentication currently supports Azure Public only');
    }
    if (!result.account || !isProfileTenant(this.auth.tenantId, result.tenantId)) {
      throw new AuthError('cannot bind the group token to the VPN account and tenant');
    }
    // Silently only, as in the official client: a prompt here could pick a
    // different identity from the VPN token's.
    let group: AuthenticationResult | null;
    try {
      group = await this.getClient().acquireTokenSilent({
        account: result.account,
        scopes: [GRAPH_SCOPE],
      });
    } catch (error) {
      throw renewalError(error, 'could not acquire the Microsoft Graph group token');
    }
    if (
      !group?.account ||
      !group.accessToken ||
      group.account.homeAccountId !== result.account.homeAccountId ||
      group.tenantId !== result.tenantId
    ) {
      // Stricter than the official client, which does not check. A token for
      // someone else must never reach the gateway alongside this user's.
      throw new AuthError('Microsoft Graph did not return a token for the VPN account and tenant');
    }
    return group;
  }

  /** Forget the cached session for this tenant/audience/client/flow. */
  async clearCache(): Promise<void> {
    await this.store.delete(this.key);
    await this.discardLegacyCache();
  }

  /** Best effort: an entry nothing reads is not worth failing a sign-in over. */
  private async discardLegacyCache(): Promise<void> {
    try {
      await this.store.delete(legacyCacheKey(this.identity));
    } catch (error) {
      this.options.onDebug?.(`could not remove the 0.1.x cache entry: ${describeError(error)}`);
    }
  }
}
