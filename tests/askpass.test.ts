import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { connectCommand } from '../src/cli/commands/connect.ts';
import { OpenP2SError } from '../src/errors.ts';
import { Elevator } from '../src/platform/privilege.ts';

const USER = { euid: 1000, uid: 1000, gid: 1000, path: '/usr/bin:/bin' };

describe('--askpass', () => {
  it('has sudo use the helper, for OpenVPN and for DNS', () => {
    const elevator = new Elevator({ ...USER, askpass: true });
    assert.deepEqual(elevator.plan('sh', ['-c', 'true']).args.slice(0, 2), ['-A', '--']);
    assert.deepEqual(elevator.planNetworkOnly('/opt/openvpn', []).args.slice(0, 2), ['-A', '--']);
  });

  it('is off unless asked for', () => {
    assert.equal(new Elevator(USER).plan('sh', []).args[0], '--');
  });

  it('refuses to start without a helper to run', async () => {
    const before = process.env['SUDO_ASKPASS'];
    delete process.env['SUDO_ASKPASS'];
    try {
      await assert.rejects(connectCommand('/nonexistent.xml', { askpass: true }), (error) => {
        assert.ok(error instanceof OpenP2SError);
        assert.match(error.message, /SUDO_ASKPASS/);
        return true;
      });
    } finally {
      if (before !== undefined) process.env['SUDO_ASKPASS'] = before;
    }
  });
});
