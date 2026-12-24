/**
 * Token cache sealed with systemd-creds. A scripted systemd-creds stands in for
 * the real one: it writes a file without the plaintext and checks the
 * credential name on the way out, which is all the store relies on.
 */

import assert from 'node:assert/strict';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { FileTokenCacheStore } from '../src/auth/cache/fileStore.ts';
import { MigratingTokenCacheStore } from '../src/auth/cache/select.ts';
import { cacheKey, type CacheIdentity } from '../src/auth/cache/identity.ts';
import { SystemdCredsTokenCacheStore } from '../src/auth/cache/systemdCredsStore.ts';
import { OpenP2SError } from '../src/errors.ts';
import type { CommandResult, CommandRunner, RunOptions } from '../src/platform/exec.ts';

const IDENTITY: CacheIdentity = {
  authority: 'https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555',
  audience: '41b23e61-6c1e-4545-b367-cd054e0ed4b4',
  clientId: '41b23e61-6c1e-4545-b367-cd054e0ed4b4',
  flow: 'browser',
};
const KEY = cacheKey(IDENTITY);
const BLOB = JSON.stringify({ RefreshToken: { x: { secret: 'refresh-token-plaintext' } } });
const EXECUTABLE = '/usr/bin/systemd-creds';

interface Call {
  readonly args: string[];
  readonly options: RunOptions;
}

/** A systemd-creds that seals by reversing and tagging, and records its calls. */
class FakeSystemdCreds implements CommandRunner {
  readonly calls: Call[] = [];
  /** Forces the next call of this verb to fail with this result. */
  fail: { verb: 'encrypt' | 'decrypt'; result: CommandResult } | undefined;
  /** Forces every call to reject, as a missing executable does. */
  reject: Error | undefined;

  run(command: string, args: readonly string[], options: RunOptions = {}): Promise<CommandResult> {
    this.calls.push({ args: [...args], options });
    assert.equal(command, EXECUTABLE);
    if (this.reject) return Promise.reject(this.reject);

    const [scope, verb, nameFlag] = args;
    assert.equal(scope, '--user', 'the store must use the per-user key');
    const name = String(nameFlag).replace(/^--name=/, '');

    const fail = this.fail;
    if (fail !== undefined && fail.verb === verb) return Promise.resolve(fail.result);

    if (verb === 'encrypt') {
      assert.equal(args[3], '-', 'the plaintext must come from stdin');
      const sealed = `SEALED:${name}:${[...(options.input ?? '')].reverse().join('')}`;
      writeFileSync(String(args[4]), sealed, { mode: 0o644 });
      return Promise.resolve({ code: 0, stdout: '', stderr: '' });
    }
    if (verb === 'decrypt') {
      assert.equal(args[4], '-', 'the plaintext must go to stdout');
      const sealed = readFileSync(String(args[3]), 'utf8');
      const prefix = `SEALED:${name}:`;
      if (!sealed.startsWith(prefix)) {
        return Promise.resolve({
          code: 1,
          stdout: '',
          stderr: 'Embedded credential name does not match',
        });
      }
      return Promise.resolve({
        code: 0,
        stdout: [...sealed.slice(prefix.length)].reverse().join(''),
        stderr: '',
      });
    }
    throw new Error(`unexpected systemd-creds call: ${args.join(' ')}`);
  }

  verbs(): string[] {
    return this.calls.map((call) => String(call.args[1]));
  }
}

let directory: string;
let creds: FakeSystemdCreds;
let store: SystemdCredsTokenCacheStore;

beforeEach(() => {
  directory = join(mkdtempSync(join(tmpdir(), 'openp2s-creds-')), 'cache');
  creds = new FakeSystemdCreds();
  store = new SystemdCredsTokenCacheStore({ directory, runner: creds, executable: EXECUTABLE });
});

afterEach(() => {
  rmSync(join(directory, '..'), { recursive: true, force: true });
});

const sealedPath = (key = KEY): string => join(directory, `${key}.cred`);
const plaintextPath = (key = KEY): string => join(directory, `${key}.msal.json`);

describe('sealing', () => {
  it('round-trips a cache blob', async () => {
    await store.save(KEY, BLOB);
    assert.equal(await store.load(KEY), BLOB);
  });

  it('keeps concurrent writes to the same key separate', async () => {
    await Promise.all([store.save(KEY, BLOB), store.save(KEY, BLOB)]);
    assert.notEqual(creds.calls[0]?.args[4], creds.calls[1]?.args[4]);
    assert.deepEqual(readdirSync(directory), [`${KEY}.cred`]);
  });

  it('returns undefined for a key that was never saved', async () => {
    assert.equal(await store.load(KEY), undefined);
    assert.deepEqual(creds.calls, [], 'nothing to decrypt');
  });

  it('hands the plaintext over on stdin, never in argv', async () => {
    await store.save(KEY, BLOB);

    const [encrypt] = creds.calls;
    assert.ok(encrypt);
    assert.equal(encrypt.options.input, BLOB);
    assert.ok(!encrypt.args.some((arg) => arg.includes('refresh-token-plaintext')));
    assert.deepEqual(encrypt.args.slice(0, 4), ['--user', 'encrypt', `--name=openp2s-${KEY}`, '-']);
    assert.match(
      String(encrypt.args[4]),
      new RegExp(`${KEY}\\.cred\\.${process.pid}\\.[0-9a-f]{12}\\.tmp$`),
    );
  });

  it('decrypts the sealed file to stdout under the same credential name', async () => {
    await store.save(KEY, BLOB);
    await store.load(KEY);

    assert.deepEqual(creds.calls[1]?.args, [
      '--user',
      'decrypt',
      `--name=openp2s-${KEY}`,
      sealedPath(),
      '-',
    ]);
  });

  it('never writes the plaintext to disk', async () => {
    await store.save(KEY, BLOB);

    for (const entry of readdirSync(directory)) {
      const contents = readFileSync(join(directory, entry), 'utf8');
      assert.ok(!contents.includes('refresh-token-plaintext'), `${entry} holds the plaintext`);
    }
  });

  it('writes the sealed file 0600 in a 0700 directory, leaving no temp file', async () => {
    // The fake writes 0644, as a umask might: the store must not rely on it.
    await store.save(KEY, BLOB);
    await store.save(KEY, BLOB);

    assert.deepEqual(readdirSync(directory), [`${KEY}.cred`]);
    assert.equal(statSync(sealedPath()).mode & 0o777, 0o600);
    assert.equal(statSync(directory).mode & 0o777, 0o700);
  });

  it('refuses a malformed cache key rather than building a path or a name from it', async () => {
    for (const bad of ['../escape', 'a/b', '..', 'NOTHEX', '']) {
      await assert.rejects(() => store.load(bad), /malformed cache key/);
      await assert.rejects(() => store.save(bad, '{}'), /malformed cache key/);
    }
    assert.deepEqual(creds.calls, []);
  });
});

describe('a sealed file other users can reach', () => {
  it('is deleted and refused without being decrypted', async () => {
    await store.save(KEY, BLOB);
    chmodSync(sealedPath(), 0o640);

    await assert.rejects(
      () => store.load(KEY),
      (error: unknown) => {
        assert.ok(error instanceof OpenP2SError);
        assert.match(error.message, /accessible to other users/);
        return true;
      },
    );
    assert.ok(!existsSync(sealedPath()));
    assert.deepEqual(creds.verbs(), ['encrypt']);
  });
});

describe('failures', () => {
  it('reports stderr but never the decrypted output', async () => {
    await store.save(KEY, BLOB);
    creds.fail = {
      verb: 'decrypt',
      result: { code: 1, stdout: 'refresh-token-plaintext', stderr: 'Failed to decrypt.' },
    };

    await assert.rejects(
      () => store.load(KEY),
      (error: unknown) => {
        assert.ok(error instanceof OpenP2SError);
        assert.match(error.message, /could not decrypt the token cache/);
        assert.match(error.message, /exited with code 1: Failed to decrypt\./);
        assert.ok(!JSON.stringify([error.message, error.hint]).includes('refresh-token-plaintext'));
        return true;
      },
    );
  });

  it('never puts the value being sealed into an error, and leaves no temp file', async () => {
    creds.fail = {
      verb: 'encrypt',
      result: {
        code: 1,
        stdout: '',
        stderr:
          'Failed to determine local credential key: io.systemd.InteractiveAuthenticationRequired',
      },
    };

    await assert.rejects(
      () => store.save(KEY, BLOB),
      (error: unknown) => {
        assert.ok(error instanceof OpenP2SError);
        assert.match(error.message, /could not encrypt the token cache/);
        assert.match(error.message, /InteractiveAuthenticationRequired/);
        assert.ok(!JSON.stringify([error.message, error.hint]).includes('refresh-token-plaintext'));
        return true;
      },
    );
    assert.deepEqual(existsSync(directory) ? readdirSync(directory) : [], []);
  });

  it('redacts a credential that systemd-creds echoes on stderr', async () => {
    await store.save(KEY, BLOB);
    const leaked = `1.${'A'.repeat(60)}`;
    creds.fail = {
      verb: 'decrypt',
      result: { code: 1, stdout: '', stderr: `bad input ${leaked}` },
    };

    await assert.rejects(
      () => store.load(KEY),
      (error: unknown) => {
        assert.ok(error instanceof OpenP2SError);
        assert.ok(!error.message.includes(leaked));
        return true;
      },
    );
  });

  it('wraps a systemd-creds that cannot be run', async () => {
    creds.reject = new OpenP2SError(`failed to execute ${EXECUTABLE}`, {
      hint: `${EXECUTABLE} was not found on PATH`,
    });

    await assert.rejects(
      () => store.save(KEY, BLOB),
      (error: unknown) => {
        assert.ok(error instanceof OpenP2SError);
        assert.match(error.message, /could not encrypt the token cache with systemd-creds/);
        assert.match(String(error.hint), /not found/);
        return true;
      },
    );
  });
});

describe('migrating the plaintext cache', () => {
  const file = (): FileTokenCacheStore => new FileTokenCacheStore({ directory });
  const migrating = (): MigratingTokenCacheStore => new MigratingTokenCacheStore(store, file());

  it('seals a plaintext entry on first read and removes it', async () => {
    await file().save(KEY, BLOB);

    assert.equal(await migrating().load(KEY), BLOB);
    assert.ok(!existsSync(plaintextPath()), 'the plaintext copy must be gone');
    assert.equal(await store.load(KEY), BLOB);
  });

  it('keeps the plaintext entry when it cannot be sealed', async () => {
    await file().save(KEY, BLOB);
    creds.fail = { verb: 'encrypt', result: { code: 1, stdout: '', stderr: 'no key' } };

    await assert.rejects(() => migrating().load(KEY), /could not encrypt/);
    assert.ok(existsSync(plaintextPath()), 'a failed seal must not lose the session');
    assert.ok(!existsSync(sealedPath()));
  });
});

describe('listing and deleting', () => {
  it('lists sealed keys only', async () => {
    await store.save(KEY, BLOB);
    writeFileSync(join(directory, `${KEY}.cred.123.tmp`), 'partial');
    writeFileSync(plaintextPath(), '{}', { mode: 0o600 });

    assert.deepEqual(await store.list(), [KEY]);
  });

  it('lists nothing when the directory does not exist yet', async () => {
    assert.deepEqual(await store.list(), []);
  });

  it('deletes the sealed file', async () => {
    await store.save(KEY, BLOB);
    await store.delete(KEY);
    assert.deepEqual(readdirSync(directory), []);
  });

  it('treats deleting a missing entry as success', async () => {
    mkdirSync(directory, { recursive: true });
    await store.delete(KEY);
  });
});
