/** `openp2s auth clear <profile>` leaves no refresh token of that profile behind. */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { cacheKey } from '../src/auth/cache/identity.ts';
import { FileTokenCacheStore } from '../src/auth/cache/fileStore.ts';
import { loadProfile } from '../src/cli/context.ts';
import { ensurePrivateDir, resolvePaths } from '../src/platform/paths.ts';
import { AZURE_VPN_CLIENT_ID } from '../src/profile/validate.ts';

const FIXTURE = join(import.meta.dirname, 'fixtures/azure-schema.xml');
const MICROSOFT_AUDIENCE = '41b23e61-6c1e-4545-b367-cd054e0ed4b4';
const CUSTOM_AUDIENCE = '11111111-2222-3333-4444-555555555555';
const OWN_APPLICATION = '99999999-8888-7777-6666-555555555555';

let workDir: string;
let env: Record<string, string>;
let store: FileTokenCacheStore;
let profilePath: string;

beforeEach(() => {
  workDir = mkdtempSync(join(tmpdir(), 'openp2s-auth-clear-'));
  chmodSync(workDir, 0o700);
  env = { XDG_STATE_HOME: join(workDir, 'state'), XDG_RUNTIME_DIR: workDir };

  const paths = resolvePaths(env);
  ensurePrivateDir(paths.stateDir);
  ensurePrivateDir(paths.cacheDir);
  store = new FileTokenCacheStore({ directory: paths.cacheDir });

  profilePath = join(workDir, 'profile.xml');
  const xml = readFileSync(FIXTURE, 'utf8').replace(MICROSOFT_AUDIENCE, CUSTOM_AUDIENCE);
  writeFileSync(profilePath, xml);
});

afterEach(() => {
  rmSync(workDir, { recursive: true, force: true });
});

async function plantSessions(clientIds: readonly string[]): Promise<string[]> {
  const { auth } = await loadProfile(profilePath);
  const keys = clientIds.map((clientId) => cacheKey({ ...auth, clientId, flow: 'browser' }));
  for (const key of keys) await store.save(key, '{"synthetic":true}');
  return keys;
}

function clear(args: readonly string[] = []): void {
  const result = spawnSync(
    process.execPath,
    [join(import.meta.dirname, '../src/cli/run.ts'), 'auth', 'clear', profilePath, ...args],
    { encoding: 'utf8', env: { ...process.env, ...env, NO_COLOR: '1' } },
  );
  assert.equal(result.status, 0, result.stderr);
}

describe('auth clear with a custom audience', () => {
  it('removes the session 0.3.0 cached as the audience itself', async () => {
    await plantSessions([AZURE_VPN_CLIENT_ID, CUSTOM_AUDIENCE]);
    clear();
    assert.deepEqual(await store.list(), []);
  });

  it('removes only the named session with --client-id', async () => {
    const [current, former] = await plantSessions([
      AZURE_VPN_CLIENT_ID,
      CUSTOM_AUDIENCE,
      OWN_APPLICATION,
    ]);
    clear(['--client-id', OWN_APPLICATION]);
    assert.deepEqual((await store.list()).sort(), [current, former].sort());
  });
});
