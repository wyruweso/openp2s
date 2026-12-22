/** Which process `openp2s reconnect` signals, and when it refuses to. */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { reconnectTarget } from '../src/cli/commands/reconnect.ts';
import { processStartTime, type SessionRecord } from '../src/platform/session.ts';

const startTime = processStartTime(process.pid);

const CONNECTED: SessionRecord = {
  version: 1,
  profileName: 'contoso',
  gateway: 'azuregateway-example.vpn.azure.com',
  openvpnPid: process.pid,
  openvpnStartTime: startTime,
  ownerPid: process.pid,
  ownerStartTime: startTime,
  interfaceName: 'tun0',
  assignedAddress: '172.16.0.5',
  dnsServers: [],
  dnsDomains: [],
  pushedRoutes: [],
  includeRoutes: [],
  account: undefined,
  connectedAt: new Date().toISOString(),
  credentialsPath: '',
  managementSocket: '/run/user/1000/openp2s/mgmt.sock',
  configPath: '/run/user/1000/openp2s/openvpn.conf',
};

describe('openp2s reconnect', () => {
  it('signals the connect process that owns the tunnel', () => {
    assert.equal(reconnectTarget(CONNECTED), process.pid);
  });

  it('refuses when there is no live tunnel', () => {
    for (const record of [
      undefined,
      { ...CONNECTED, openvpnPid: undefined },
      { ...CONNECTED, openvpnStartTime: 1 },
      { ...CONNECTED, disconnectRequestedAt: new Date().toISOString() },
    ]) {
      assert.throws(() => reconnectTarget(record), /not connected/);
    }
  });

  it('never signals a process that would not expect it', () => {
    for (const ownerStartTime of [undefined, 1]) {
      assert.throws(
        () => reconnectTarget({ ...CONNECTED, ownerStartTime }),
        /does not support reconnecting/,
      );
    }
  });
});
