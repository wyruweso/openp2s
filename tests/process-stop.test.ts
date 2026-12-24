/**
 * Stopping OpenVPN when it is not our own child.
 *
 * The child is normally sudo, with OpenVPN below it. What has to be true at the
 * end is that OpenVPN is gone, and sudo's exit is not evidence of that. So these
 * use real processes: a parent standing in for sudo, and a child that ignores
 * SIGTERM standing in for an OpenVPN that is stuck.
 */

import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';
import { NodeProcessSpawner, OpenVpnProcess } from '../src/openvpn/process.ts';
import { isProcessAlive, processStartTime, type ProcessIdentity } from '../src/platform/lock.ts';
import { FakeSpawner } from './helpers/fakeOpenVpn.ts';

const STUCK =
  "process.on('SIGTERM', () => {}); console.log(process.pid); setInterval(() => {}, 1e3)";
const SUDO = `
  const child = require('node:child_process').spawn(process.execPath, ['-e', ${JSON.stringify(STUCK)}], {
    stdio: ['ignore', 'inherit', 'inherit'],
  });
  process.on('SIGTERM', () => child.kill('SIGTERM'));
  child.on('exit', () => process.exit(0));
`;

const started: number[] = [];

afterEach(() => {
  for (const pid of started.splice(0)) {
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      // Already gone.
    }
  }
});

/** Start the pair, returning once the stand-in for OpenVPN is running. */
async function start(knownPid: boolean): Promise<{
  tunnel: OpenVpnProcess;
  openvpn: ProcessIdentity;
}> {
  const known: { openvpn?: ProcessIdentity } = {};
  const tunnel = new OpenVpnProcess({
    command: process.execPath,
    args: ['-e', SUDO],
    elevated: true,
    spawner: new NodeProcessSpawner(),
    ...(knownPid ? { identity: () => known.openvpn } : {}),
  });
  const pid = new Promise<number>((resolve) => {
    tunnel.on('line', (line) => {
      if (/^\d+$/.test(line)) resolve(Number(line));
    });
  });
  tunnel.start();
  if (tunnel.pid !== undefined) started.push(tunnel.pid);
  const value = await pid;
  started.push(value);
  const startTime = processStartTime(value);
  assert.ok(startTime !== undefined);
  known.openvpn = { pid: value, startTime };
  return { tunnel, openvpn: known.openvpn };
}

describe('stopping an OpenVPN that runs below sudo', () => {
  it('kills OpenVPN itself, not sudo, when it will not go', async () => {
    const { tunnel, openvpn } = await start(true);
    await tunnel.stop(200);
    assert.equal(isProcessAlive(openvpn.pid, openvpn.startTime), false);
    assert.equal(tunnel.isGone, true);
  });

  it('leaves sudo alone and claims nothing when the pid is unknown', async () => {
    // Killing sudo would orphan OpenVPN and lose the only handle on it.
    const { tunnel, openvpn } = await start(false);
    await tunnel.stop(200);
    assert.equal(isProcessAlive(openvpn.pid, openvpn.startTime), true);
    assert.equal(tunnel.isGone, false);
    assert.equal(tunnel.hasExited, false);
  });

  it('does not take the death of sudo for the death of OpenVPN', async () => {
    const { tunnel, openvpn } = await start(true);
    const exited = new Promise((resolve) => tunnel.once('exit', resolve));
    process.kill(tunnel.pid ?? 0, 'SIGKILL');
    await exited;
    assert.equal(tunnel.isGone, false);

    await tunnel.stop(200);
    assert.equal(isProcessAlive(openvpn.pid, openvpn.startTime), false);
    assert.equal(tunnel.isGone, true);
  });
});

describe('a signal that could not be sent', () => {
  it('is not mistaken for an exit', () => {
    // Node reports EPERM, which is what signalling sudo gives, on the same
    // 'error' event as a failed spawn.
    const spawner = new FakeSpawner();
    const tunnel = new OpenVpnProcess({ command: 'sudo', args: [], spawner });
    tunnel.start();
    spawner.process.emit('error', Object.assign(new Error('kill EPERM'), { code: 'EPERM' }));
    assert.equal(tunnel.hasExited, false);
  });
});

describe('asking over the management socket first', () => {
  it('sends no signal when that is enough', async () => {
    const spawner = new FakeSpawner();
    const tunnel = new OpenVpnProcess({
      command: 'sudo',
      args: [],
      spawner,
      requestStop: () => {
        setTimeout(() => spawner.process.exit(0), 10);
        return true;
      },
    });
    tunnel.start();
    await tunnel.stop(2_000);
    assert.equal(tunnel.isGone, true);
    assert.deepEqual(spawner.process.signals, []);
  });

  it('falls back to a signal when it is not', async () => {
    const spawner = new FakeSpawner();
    const tunnel = new OpenVpnProcess({
      command: 'sudo',
      args: [],
      spawner,
      requestStop: () => true,
    });
    tunnel.start();
    await tunnel.stop(100);
    assert.deepEqual(spawner.process.signals, ['SIGTERM']);
  });
});
