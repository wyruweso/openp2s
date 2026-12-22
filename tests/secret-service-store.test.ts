/**
 * Token cache in the system keyring, through secret-tool.
 *
 * secret-tool is replaced by an in-memory fake that behaves as the real one
 * does - including its worst habit, reporting success when no Secret Service
 * answered - so these run with no D-Bus and no keyring.
 */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  SecretServiceTokenCacheStore,
  secretServiceAvailable,
  type SecretToolResult,
  type SecretToolRunner,
} from '../src/auth/cache/secretServiceStore.ts';
import { OpenP2SError } from '../src/errors.ts';
import { syntheticJwt } from './helpers/syntheticToken.ts';

interface FakeKeyring {
  readonly run: SecretToolRunner;
  readonly calls: Array<{ args: string[]; input: string | undefined }>;
  readonly entries: Map<string, string>;
}

/**
 * A fake secret-tool. `working: false` models a session with no Secret
 * Service: every command exits 0, nothing is kept, and lookups find nothing.
 */
function fakeSecretTool({ working = true } = {}): FakeKeyring {
  const entries = new Map<string, string>();
  const calls: Array<{ args: string[]; input: string | undefined }> = [];
  const ok = (stdout = ''): SecretToolResult => ({ code: 0, stdout, stderr: '' });
  const missing: SecretToolResult = { code: 1, stdout: '', stderr: '' };

  const attributesOf = (args: readonly string[]): string =>
    args.filter((arg) => !arg.startsWith('--')).join(' ');

  const run: SecretToolRunner = (args, input) => {
    calls.push({ args: [...args], input });
    const [command, ...rest] = args;
    if (!working) {
      return Promise.resolve(command === 'lookup' || command === 'clear' ? missing : ok());
    }
    const key = attributesOf(rest);
    switch (command) {
      case 'store':
        entries.set(key, (input ?? '').slice(0, 8192));
        return Promise.resolve(ok());
      case 'lookup': {
        const value = entries.get(key);
        return Promise.resolve(value === undefined ? missing : ok(value));
      }
      case 'clear': {
        const matching = [...entries.keys()].filter((entry) => `${entry} `.startsWith(`${key} `));
        for (const entry of matching) entries.delete(entry);
        return Promise.resolve(matching.length > 0 ? ok() : missing);
      }
      case 'search': {
        const wanted = attributesOf(rest.filter((arg) => arg !== '--all'));
        // Like libsecret 0.21: attributes on stderr, everything else on stdout.
        const lines: string[] = [];
        const attributeLines: string[] = [];
        let index = 0;
        for (const [attributes, value] of entries) {
          // Exact attribute values, as the real search matches them.
          if (!`${attributes} `.startsWith(`${wanted} `)) continue;
          const pairs = attributes.split(' ');
          lines.push(`[/${(index += 1)}]`, 'label = test', `secret = ${value}`);
          for (let i = 0; i + 1 < pairs.length; i += 2) {
            attributeLines.push(`attribute.${pairs[i]} = ${pairs[i + 1]}`);
          }
        }
        return Promise.resolve({
          code: 0,
          stdout: lines.join('\n'),
          stderr: attributeLines.join('\n'),
        });
      }
      default:
        return Promise.resolve({ code: 2, stdout: '', stderr: 'usage' });
    }
  };
  return { run, calls, entries };
}

const KEY = '0123456789abcdef0123456789abcdef';

describe('SecretServiceTokenCacheStore', () => {
  it('returns undefined for a key that was never saved', async () => {
    const store = new SecretServiceTokenCacheStore(fakeSecretTool().run);
    assert.equal(await store.load(KEY), undefined);
  });

  it('round-trips a cache blob', async () => {
    const store = new SecretServiceTokenCacheStore(fakeSecretTool().run);
    const blob = JSON.stringify({ RefreshToken: { x: { secret: syntheticJwt() } } });
    await store.save(KEY, blob);
    assert.equal(await store.load(KEY), blob);
  });

  it('round-trips a cache larger than secret-tool stores in one entry', async () => {
    const store = new SecretServiceTokenCacheStore(fakeSecretTool().run);
    const large = JSON.stringify({ name: 'Zoë', secret: 'x'.repeat(20_000) });
    await store.save(KEY, large);
    assert.equal(await store.load(KEY), large);

    await store.save(KEY, '{}');
    assert.equal(await store.load(KEY), '{}');
  });

  it('treats a partly written session as missing', async () => {
    const keyring = fakeSecretTool();
    const store = new SecretServiceTokenCacheStore(keyring.run);
    await store.save(KEY, 'x'.repeat(20_000));
    keyring.entries.delete([...keyring.entries.keys()].at(-1) ?? '');
    assert.equal(await store.load(KEY), undefined);
  });

  it('passes the blob on stdin only, never in an argument', async () => {
    const keyring = fakeSecretTool();
    const store = new SecretServiceTokenCacheStore(keyring.run);
    const token = syntheticJwt();
    await store.save(KEY, token);

    const storeCall = keyring.calls.find((call) => call.args[0] === 'store');
    const encoded = Buffer.from(token).toString('base64');
    assert.ok(storeCall?.input?.endsWith(encoded));
    for (const arg of keyring.calls.flatMap((call) => call.args)) {
      assert.ok(!arg.includes(token) && !arg.includes(encoded), `token leaked into argv: ${arg}`);
    }
  });

  it('refuses a save the keyring did not keep, instead of trusting the exit code', async () => {
    const store = new SecretServiceTokenCacheStore(fakeSecretTool({ working: false }).run);
    await assert.rejects(store.save(KEY, 'blob'), OpenP2SError);
  });

  it('lists saved keys, reading only attribute lines', async () => {
    const keyring = fakeSecretTool();
    const store = new SecretServiceTokenCacheStore(keyring.run);
    const other = 'deadbeefdeadbeef';
    // A secret that looks like a key line must not be mistaken for one.
    await store.save(KEY, 'attribute.cache-key = 0000000000000000');
    await store.save(other, 'blob');
    assert.deepEqual((await store.list()).sort(), [KEY, other].sort());
  });

  it('deletes an entry, and treats deleting a missing one as success', async () => {
    const store = new SecretServiceTokenCacheStore(fakeSecretTool().run);
    await store.save(KEY, 'blob');
    await store.delete(KEY);
    assert.equal(await store.load(KEY), undefined);
    await store.delete(KEY);
  });

  it('rejects a malformed key before running anything', async () => {
    const keyring = fakeSecretTool();
    const store = new SecretServiceTokenCacheStore(keyring.run);
    await assert.rejects(store.load('--all'), OpenP2SError);
    await assert.rejects(store.save('../etc', 'x'), OpenP2SError);
    assert.equal(keyring.calls.length, 0);
  });
});

describe('secretServiceAvailable', () => {
  it('is true when a written value reads back', async () => {
    assert.equal(await secretServiceAvailable(fakeSecretTool().run), true);
  });

  it('is false when secret-tool reports success but keeps nothing', async () => {
    assert.equal(await secretServiceAvailable(fakeSecretTool({ working: false }).run), false);
  });

  it('is false when secret-tool cannot be run at all', async () => {
    const missing: SecretToolRunner = () => Promise.reject(new OpenP2SError('failed to run'));
    assert.equal(await secretServiceAvailable(missing), false);
  });

  it('leaves nothing behind in the keyring', async () => {
    const keyring = fakeSecretTool();
    await secretServiceAvailable(keyring.run);
    assert.equal(keyring.entries.size, 0);
  });
});
