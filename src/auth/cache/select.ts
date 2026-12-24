/** Where the token cache is kept, as OPENP2S_TOKEN_STORE asks: a file by default. */

import { OpenP2SError } from '../../errors.ts';
import type { TokenCacheStore } from './store.ts';

export const TOKEN_STORE_MODES = ['file', 'keyring', 'systemd-creds', 'memory'] as const;
export type TokenStoreMode = (typeof TOKEN_STORE_MODES)[number];

export const KEYRING_LOCATION = 'system keyring (Secret Service)';
export const MEMORY_LOCATION = 'memory only (not saved)';

export function tokenStoreMode(env: Readonly<Record<string, string | undefined>>): TokenStoreMode {
  const raw = env['OPENP2S_TOKEN_STORE']?.trim().toLowerCase();
  if (!raw) return 'file';
  if ((TOKEN_STORE_MODES as readonly string[]).includes(raw)) return raw as TokenStoreMode;
  throw new OpenP2SError(`OPENP2S_TOKEN_STORE=${raw} is not a token store`, {
    hint: `Use one of: ${TOKEN_STORE_MODES.join(', ')}.`,
  });
}

/** Holds sessions for the life of this process only. */
export class MemoryTokenCacheStore implements TokenCacheStore {
  private readonly entries = new Map<string, string>();

  load(key: string): Promise<string | undefined> {
    return Promise.resolve(this.entries.get(key));
  }

  save(key: string, value: string): Promise<void> {
    this.entries.set(key, value);
    return Promise.resolve();
  }

  delete(key: string): Promise<void> {
    this.entries.delete(key);
    return Promise.resolve();
  }

  list(): Promise<string[]> {
    return Promise.resolve([...this.entries.keys()]);
  }
}

/** An encrypted store, moving over any session still held by the file store. */
export class MigratingTokenCacheStore implements TokenCacheStore {
  private readonly primary: TokenCacheStore;
  private readonly legacy: TokenCacheStore;

  constructor(primary: TokenCacheStore, legacy: TokenCacheStore) {
    this.primary = primary;
    this.legacy = legacy;
  }

  async load(key: string): Promise<string | undefined> {
    const current = await this.primary.load(key);
    if (current !== undefined) return current;

    const old = await this.legacy.load(key).catch(() => undefined);
    if (old === undefined) return undefined;
    await this.primary.save(key, old);
    await this.legacy.delete(key);
    return old;
  }

  async save(key: string, value: string): Promise<void> {
    await this.primary.save(key, value);
    await this.legacy.delete(key).catch(() => undefined);
  }

  async delete(key: string): Promise<void> {
    await this.primary.delete(key);
    await this.legacy.delete(key).catch(() => undefined);
  }

  async list(): Promise<string[]> {
    const [current, old] = await Promise.all([
      this.primary.list(),
      this.legacy.list().catch(() => [] as string[]),
    ]);
    return [...new Set([...current, ...old])];
  }
}

export interface TokenStoreChoice {
  readonly store: TokenCacheStore;
  /** Where sessions are kept, for messages. */
  readonly location: string;
}

export interface ChooseTokenStoreOptions {
  readonly mode: TokenStoreMode;
  readonly keyring: () => TokenCacheStore;
  readonly keyringAvailable: () => Promise<boolean>;
  readonly systemdCreds: () => TokenCacheStore;
  readonly file: () => TokenCacheStore;
  readonly fileLocation: string;
}

export async function chooseTokenStore(
  options: ChooseTokenStoreOptions,
): Promise<TokenStoreChoice> {
  if (options.mode === 'file') {
    return { store: options.file(), location: options.fileLocation };
  }
  if (options.mode === 'memory') {
    return { store: new MemoryTokenCacheStore(), location: MEMORY_LOCATION };
  }
  if (options.mode === 'systemd-creds') {
    return {
      store: new MigratingTokenCacheStore(options.systemdCreds(), options.file()),
      location: `${options.fileLocation} (encrypted by systemd-creds)`,
    };
  }

  if (!(await options.keyringAvailable())) {
    throw new OpenP2SError('no system keyring is available to hold the token cache', {
      hint:
        'OPENP2S_TOKEN_STORE=keyring needs secret-tool (libsecret-tools) and a\n' +
        'running, unlocked Secret Service such as GNOME Keyring or KWallet.',
    });
  }
  return {
    store: new MigratingTokenCacheStore(options.keyring(), options.file()),
    location: KEYRING_LOCATION,
  };
}

/** A TokenCacheStore that makes its choice the first time it is used. */
export class LazyTokenCacheStore implements TokenCacheStore {
  private readonly choose: () => Promise<TokenStoreChoice>;
  private choice: Promise<TokenStoreChoice> | undefined;

  constructor(choose: () => Promise<TokenStoreChoice>) {
    this.choose = choose;
  }

  private resolve(): Promise<TokenStoreChoice> {
    this.choice ??= this.choose();
    return this.choice;
  }

  async location(): Promise<string> {
    return (await this.resolve()).location;
  }

  async load(key: string): Promise<string | undefined> {
    return (await this.resolve()).store.load(key);
  }

  async save(key: string, value: string): Promise<void> {
    await (await this.resolve()).store.save(key, value);
  }

  async delete(key: string): Promise<void> {
    await (await this.resolve()).store.delete(key);
  }

  async list(): Promise<string[]> {
    return (await this.resolve()).store.list();
  }
}
