/**
 * Choosing where the token cache lives, and moving an old file-store session
 * into the keyring.
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import {
  KEYRING_LOCATION,
  LazyTokenCacheStore,
  MEMORY_LOCATION,
  MemoryTokenCacheStore,
  MigratingTokenCacheStore,
  chooseTokenStore,
  tokenStoreMode,
  type ChooseTokenStoreOptions,
} from '../src/auth/cache/select.ts';
import type { TokenCacheStore } from '../src/auth/cache/store.ts';
import { OpenP2SError } from '../src/errors.ts';

const KEY = '0123456789abcdef0123456789abcdef';

function options(
  overrides: Partial<ChooseTokenStoreOptions> & { available?: boolean } = {},
): ChooseTokenStoreOptions & { keyringStore: TokenCacheStore; fileStore: TokenCacheStore } {
  const keyringStore = new MemoryTokenCacheStore();
  const fileStore = new MemoryTokenCacheStore();
  return {
    mode: 'keyring',
    keyring: () => keyringStore,
    keyringAvailable: () => Promise.resolve(overrides.available ?? true),
    systemdCreds: () => keyringStore,
    file: () => fileStore,
    fileLocation: '/home/user/.local/state/openp2s/cache',
    ...overrides,
    keyringStore,
    fileStore,
  };
}

describe('tokenStoreMode', () => {
  it('defaults to the file', () => {
    assert.equal(tokenStoreMode({}), 'file');
    assert.equal(tokenStoreMode({ OPENP2S_TOKEN_STORE: ' ' }), 'file');
  });

  it('accepts the documented modes, in any case', () => {
    assert.equal(tokenStoreMode({ OPENP2S_TOKEN_STORE: 'Keyring' }), 'keyring');
    assert.equal(tokenStoreMode({ OPENP2S_TOKEN_STORE: 'file' }), 'file');
    assert.equal(tokenStoreMode({ OPENP2S_TOKEN_STORE: 'memory' }), 'memory');
    assert.equal(tokenStoreMode({ OPENP2S_TOKEN_STORE: 'systemd-creds' }), 'systemd-creds');
  });

  it('rejects anything else rather than guessing', () => {
    assert.throws(() => tokenStoreMode({ OPENP2S_TOKEN_STORE: 'kwallet' }), OpenP2SError);
  });
});

describe('chooseTokenStore', () => {
  it('uses the keyring when asked to and one answers', async () => {
    const choice = await chooseTokenStore(options());
    assert.equal(choice.location, KEYRING_LOCATION);
  });

  it('uses the file in file mode', async () => {
    const opts = options({ mode: 'file' });
    const choice = await chooseTokenStore(opts);
    assert.equal(choice.store, opts.fileStore);
    assert.equal(choice.location, opts.fileLocation);
  });

  it('seals an existing session in systemd-creds mode', async () => {
    const opts = options({ mode: 'systemd-creds', available: false });
    await opts.fileStore.save(KEY, 'session');
    const { store } = await chooseTokenStore(opts);

    assert.equal(await store.load(KEY), 'session');
    assert.deepEqual(await opts.fileStore.list(), []);
    assert.deepEqual(await opts.keyringStore.list(), [KEY]);
  });

  it('refuses to fall back to the file in keyring mode', async () => {
    await assert.rejects(chooseTokenStore(options({ available: false })), OpenP2SError);
  });

  it('never probes the keyring in file or memory mode', async () => {
    for (const mode of ['file', 'memory'] as const) {
      let probed = false;
      await chooseTokenStore(
        options({
          mode,
          keyringAvailable: () => {
            probed = true;
            return Promise.resolve(true);
          },
        }),
      );
      assert.equal(probed, false, mode);
    }
  });

  it('keeps nothing beyond the process in memory mode', async () => {
    const first = await chooseTokenStore(options({ mode: 'memory' }));
    await first.store.save(KEY, 'blob');
    const second = await chooseTokenStore(options({ mode: 'memory' }));
    assert.equal(second.location, MEMORY_LOCATION);
    assert.equal(await second.store.load(KEY), undefined);
  });
});

describe('auth login', () => {
  it('refuses to sign in when nothing would be kept', () => {
    const { status, stderr } = spawnSync(
      process.execPath,
      [
        join(import.meta.dirname, '../src/cli/run.ts'),
        'auth',
        'login',
        join(import.meta.dirname, 'fixtures', 'valid-full.xml'),
      ],
      { encoding: 'utf8', env: { ...process.env, OPENP2S_TOKEN_STORE: 'memory' } },
    );
    assert.equal(status, 3);
    assert.match(stderr, /keeps no session/);
  });
});

describe('MigratingTokenCacheStore', () => {
  it('moves a file-store session into the keyring and deletes the file copy', async () => {
    const keyring = new MemoryTokenCacheStore();
    const file = new MemoryTokenCacheStore();
    await file.save(KEY, 'old session');

    const store = new MigratingTokenCacheStore(keyring, file);
    assert.equal(await store.load(KEY), 'old session');
    assert.equal(await keyring.load(KEY), 'old session');
    assert.equal(await file.load(KEY), undefined);
  });

  it('keeps the file copy when the keyring refuses it', async () => {
    const file = new MemoryTokenCacheStore();
    await file.save(KEY, 'old session');
    const broken: TokenCacheStore = {
      load: () => Promise.resolve(undefined),
      save: () => Promise.reject(new OpenP2SError('the system keyring did not keep it')),
      delete: () => Promise.resolve(),
      list: () => Promise.resolve([]),
    };

    const store = new MigratingTokenCacheStore(broken, file);
    await assert.rejects(store.load(KEY), OpenP2SError);
    assert.equal(await file.load(KEY), 'old session');
  });

  it('clears any file copy when a fresh session is saved', async () => {
    const keyring = new MemoryTokenCacheStore();
    const file = new MemoryTokenCacheStore();
    await file.save(KEY, 'stale');

    await new MigratingTokenCacheStore(keyring, file).save(KEY, 'fresh');
    assert.equal(await keyring.load(KEY), 'fresh');
    assert.equal(await file.load(KEY), undefined);
  });

  it('lists sessions from both until they have moved', async () => {
    const keyring = new MemoryTokenCacheStore();
    const file = new MemoryTokenCacheStore();
    await keyring.save('aaaaaaaaaaaaaaaa', 'x');
    await file.save('bbbbbbbbbbbbbbbb', 'y');
    const keys = await new MigratingTokenCacheStore(keyring, file).list();
    assert.deepEqual(keys.sort(), ['aaaaaaaaaaaaaaaa', 'bbbbbbbbbbbbbbbb']);
  });
});

describe('LazyTokenCacheStore', () => {
  it('chooses once, on first use', async () => {
    let choices = 0;
    const backing = new MemoryTokenCacheStore();
    const store = new LazyTokenCacheStore(() => {
      choices += 1;
      return Promise.resolve({ store: backing, location: 'test' });
    });
    assert.equal(choices, 0);
    await store.save(KEY, 'blob');
    assert.equal(await store.load(KEY), 'blob');
    assert.equal(await store.location(), 'test');
    assert.equal(choices, 1);
  });
});
