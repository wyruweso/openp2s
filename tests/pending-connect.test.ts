/** Stopping a `connect` that has no session record yet, only the lock. */

import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { once } from 'node:events';
import { afterEach, describe, it } from 'node:test';
import { stopPendingConnect } from '../src/cli/commands/disconnect.ts';
import { isProcessAlive, processStartTime, type LockHolder } from '../src/platform/lock.ts';

let child: ChildProcess | undefined;

afterEach(() => {
  child?.kill('SIGKILL');
  child = undefined;
});

async function holder(script = ''): Promise<LockHolder & { startTime: number }> {
  child = spawn(process.execPath, ['-e', `${script};console.log('up');setInterval(()=>{},1000)`], {
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  assert.ok(child.stdout && child.pid);
  await once(child.stdout, 'data');
  const startTime = processStartTime(child.pid);
  assert.ok(startTime !== undefined);
  return { pid: child.pid, startTime, acquiredAt: '' };
}

describe('stopping a connect in progress', () => {
  it('stops the process that holds the lock', async () => {
    const lock = await holder();
    assert.equal(await stopPendingConnect(lock, 5_000), true);
    assert.equal(isProcessAlive(lock.pid, lock.startTime), false);
  });

  it('reports that there is none when nobody holds the lock', async () => {
    assert.equal(await stopPendingConnect(undefined, 5_000), false);
  });

  it('never signals a process it cannot identify', async () => {
    const lock = await holder();
    assert.equal(await stopPendingConnect({ ...lock, startTime: undefined }, 5_000), false);
    assert.equal(
      await stopPendingConnect({ ...lock, startTime: lock.startTime - 1 }, 5_000),
      false,
    );
    assert.equal(isProcessAlive(lock.pid, lock.startTime), true);
  });

  it('says so, and does not kill, when it will not stop', async () => {
    const lock = await holder("process.on('SIGTERM',()=>{})");
    await assert.rejects(() => stopPendingConnect(lock, 200), /did not stop/);
    assert.equal(isProcessAlive(lock.pid, lock.startTime), true);
  });
});
