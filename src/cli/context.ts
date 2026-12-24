/**
 * Shared command wiring.
 *
 * Every command needs the same handful of collaborators - paths, a command
 * runner, an elevator, a cache store - and building them in one place keeps
 * the command modules about their own logic rather than about construction.
 */

import { readFile } from 'node:fs/promises';
import { hostname } from 'node:os';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { FileTokenCacheStore } from '../auth/cache/fileStore.ts';
import {
  SecretServiceTokenCacheStore,
  secretServiceAvailable,
  systemSecretTool,
} from '../auth/cache/secretServiceStore.ts';
import { LazyTokenCacheStore, chooseTokenStore, tokenStoreMode } from '../auth/cache/select.ts';
import type { TokenCacheStore } from '../auth/cache/store.ts';
import { SystemdCredsTokenCacheStore } from '../auth/cache/systemdCredsStore.ts';
import { openInBrowser, remoteSignIn } from '../auth/browser.ts';
import type { InteractiveFlow } from '../auth/entra.ts';
import { EntraAuthenticator } from '../auth/entra.ts';
import { ProfileError } from '../errors.ts';
import { SystemdResolvedConfigurator } from '../network/systemdResolved.ts';
import { AzureProfileParser } from '../profile/parser.ts';
import type { AzureVpnProfile, EntraAuthConfig } from '../profile/types.ts';
import { SystemCommandRunner, type CommandRunner } from '../platform/exec.ts';
import {
  ensurePrivateDir,
  namedPaths,
  resolvePaths,
  type OpenP2SPaths,
} from '../platform/paths.ts';
import { Elevator } from '../platform/privilege.ts';
import { SessionStore } from '../platform/session.ts';
import { Ui } from './ui.ts';

/**
 * Repository root, found relative to this file rather than the cwd.
 *
 * Undefined in the single-executable build: there is no checkout to resolve
 * against, and `import.meta.url` is meaningless once the source has been
 * bundled into the binary. Callers fall back to the installed locations - see
 * src/openvpn/binary.ts.
 */
export function repoRoot(): string | undefined {
  try {
    const url = import.meta.url;
    if (!url) return undefined;
    return resolve(dirname(fileURLToPath(url)), '..', '..');
  } catch {
    return undefined;
  }
}

export interface ContextOptions extends GlobalOptions {
  /** Have sudo ask through SUDO_ASKPASS rather than the terminal. */
  readonly askpass?: boolean;
}

export interface GlobalOptions {
  readonly verbose?: boolean;
  readonly quiet?: boolean;
  /** Which connection, when it is not the unnamed one. */
  readonly name?: string;
}

/** A command for this connection, to show in a message. */
export function commandFor(command: string, name: string | undefined): string {
  return `openp2s ${command}${name === undefined ? '' : ` --name ${name}`}`;
}

export interface CommandContext {
  readonly ui: Ui;
  readonly paths: OpenP2SPaths;
  readonly runner: CommandRunner;
  readonly elevator: Elevator;
  readonly session: SessionStore;
  readonly repoRoot: string | undefined;
  /** The --name given, if any. */
  readonly connectionName?: string | undefined;
}

export function createContext(options: ContextOptions = {}): CommandContext {
  const ui = new Ui({
    ...(options.quiet !== undefined ? { quiet: options.quiet } : {}),
    ...(options.verbose !== undefined ? { verbose: options.verbose } : {}),
  });
  const base = resolvePaths();
  const paths = options.name === undefined ? base : namedPaths(base, options.name);

  return {
    ui,
    paths,
    runner: new SystemCommandRunner(),
    elevator: new Elevator({ askpass: options.askpass ?? false }),
    session: new SessionStore(paths.sessionFile),
    repoRoot: repoRoot(),
    connectionName: options.name,
  };
}

export function createDnsConfigurator(context: CommandContext): SystemdResolvedConfigurator {
  return new SystemdResolvedConfigurator({
    runner: context.runner,
    elevator: context.elevator,
  });
}

export function createCacheStore(context: CommandContext): TokenCacheStore {
  const mode = tokenStoreMode(process.env);
  ensurePrivateDir(context.paths.stateDir);
  ensurePrivateDir(context.paths.cacheDir);
  const secretTool = systemSecretTool();
  return new LazyTokenCacheStore(() =>
    chooseTokenStore({
      mode,
      keyring: () => new SecretServiceTokenCacheStore(secretTool),
      keyringAvailable: () => secretServiceAvailable(secretTool),
      file: () => new FileTokenCacheStore({ directory: context.paths.cacheDir }),
      systemdCreds: () =>
        new SystemdCredsTokenCacheStore({
          directory: context.paths.cacheDir,
          runner: context.runner,
        }),
      fileLocation: context.paths.cacheDir,
    }),
  );
}

export interface AuthOverrides {
  /** Which interactive flow to use. Omitted means DEFAULT_FLOW ('browser'). */
  readonly flow?: InteractiveFlow;
  readonly clientId?: string | undefined;
  readonly scope?: string | undefined;
  /** Renew silently or fail; never start a sign-in. */
  readonly nonInteractive?: boolean | undefined;
  /** Print the sign-in URL instead of opening it, for a browser on another machine. */
  readonly noBrowser?: boolean | undefined;
}

/**
 * Work out which Entra identity a command is talking about.
 *
 * Every command that touches the token cache must derive this the same way,
 * because the cache key is (authority, audience, clientId). If `login` applied
 * a `--client-id` override and `status` did not, they would compute different
 * keys and `status` would report no session for one that exists - and `clear`
 * would fail to delete it. One function, used by login, status, clear and
 * connect, makes that impossible.
 */
export function resolveAuthIdentity(
  profile: AzureVpnProfile,
  overrides: AuthOverrides = {},
): EntraAuthConfig {
  return {
    ...profile.auth,
    ...(overrides.clientId ? { clientId: overrides.clientId } : {}),
    ...(overrides.scope ? { scope: overrides.scope } : {}),
  };
}

export function createAuthenticator(
  context: CommandContext,
  profile: AzureVpnProfile,
  overrides: AuthOverrides = {},
): EntraAuthenticator {
  return new EntraAuthenticator({
    auth: resolveAuthIdentity(profile, overrides),
    store: createCacheStore(context),
    ...(overrides.flow ? { flow: overrides.flow } : {}),
    ...(overrides.nonInteractive ? { nonInteractive: true } : {}),
    onDeviceCode: (prompt) => context.ui.deviceCode(prompt.verificationUri, prompt.userCode),
    onDebug: (message) => context.ui.debug(message),
    // Open first, announce second: openInBrowser() throws when nothing here
    // can open a URL, and "continue in your browser" would be a lie.
    openBrowser: async (url) => {
      if (overrides.noBrowser) {
        printSignInUrl(context.ui, url);
        return;
      }
      await openInBrowser(url, {
        browser: process.env['BROWSER'],
        onWarning: (message) => context.ui.warn(message),
      });
      context.ui.browserPrompt();
    },
  });
}

/** The --no-browser opener: validate, then hand the URL to a person. */
export function printSignInUrl(ui: Ui, url: string, host: string = hostname()): void {
  const signIn = remoteSignIn(url);
  ui.remoteBrowserPrompt(signIn.url, signIn.port, host);
}

/** Read and parse a profile, with a readable error when the file is missing. */
export async function loadProfile(path: string): Promise<AzureVpnProfile> {
  let contents: string;
  try {
    contents = await readFile(path, 'utf8');
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    throw new ProfileError(
      code === 'ENOENT' ? `profile not found: ${path}` : `could not read profile: ${path}`,
      {
        cause: error,
        ...(code === 'ENOENT'
          ? {
              hint: 'Download azurevpnconfig.xml from the Azure portal (VPN gateway > Point-to-site configuration).',
            }
          : {}),
      },
    );
  }

  return new AzureProfileParser().parseFile(path, contents);
}
