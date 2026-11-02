/**
 * Which TokenCacheStore a command uses, decided once per process on first
 * use.
 *
 * OPENP2S_TOKEN_STORE chooses:
 *
 *   auto     the system keyring when one answers, otherwise the 0600 file
 *            (the default)
 *   keyring  the system keyring only: fail rather than write a file
 *   file     the 0600 file under ~/.local/state/openp2s/cache
 *   memory   nothing persisted; every connect signs in again
 *
 * When the keyring is used, a session an earlier version left in the file
 * store is moved into the keyring on first use and the file deleted, so an
 * upgrade neither forces a new sign-in nor leaves the old copy behind.
 */

import { OpenP2SError } from '../../errors.ts';
import type { TokenCacheStore } from './store.ts';

export const TOKEN_STORE_MODES = ['auto', 'keyring', 'file', 'memory'] as const;
export type TokenStoreMode = (typeof TOKEN_STORE_MODES)[number];

export const KEYRING_LOCATION = 'system keyring (Secret Service)';
export const MEMORY_LOCATION = 'memory only (not saved)';

export function tokenStoreMode(env: Readonly<Record<string, string | undefined>>): TokenStoreMode {
  const raw = env['OPENP2S_TOKEN_STORE']?.trim().toLowerCase();
  if (!raw) return 'auto';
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

/**
 * The keyring, taking over sessions still held by the file store.
 *
 * Reads fall through to the file store once; anything found there is
 * written to the keyring and then deleted from the file. Writes and deletes
 * also clear the file copy, so a fresh sign-in never leaves an older
 * plaintext session beside it.
 */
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
    // save() verifies the keyring kept it before the file copy goes.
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

  if (await options.keyringAvailable()) {
    return {
      store: new MigratingTokenCacheStore(options.keyring(), options.file()),
      location: KEYRING_LOCATION,
    };
  }
  if (options.mode === 'keyring') {
    throw new OpenP2SError('no system keyring is available to hold the token cache', {
      hint:
        'OPENP2S_TOKEN_STORE=keyring needs secret-tool (libsecret-tools) and a\n' +
        'running, unlocked Secret Service such as GNOME Keyring or KWallet.\n' +
        'Set OPENP2S_TOKEN_STORE=memory to sign in on every connect instead.',
    });
  }
  return { store: options.file(), location: options.fileLocation };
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
