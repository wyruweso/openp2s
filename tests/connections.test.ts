import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { overlaps, type KnownConnection } from '../src/cli/connections.ts';
import { ConnectionLock, processStartTime } from '../src/platform/lock.ts';
import type { SessionRecord } from '../src/platform/session.ts';

function record(changes: Partial<SessionRecord>): SessionRecord {
  return {
    version: 1,
    profileName: 'Contoso',
    gateway: 'gw.example.invalid',
    openvpnPid: process.pid,
    openvpnStartTime: processStartTime(process.pid),
    ownerPid: process.pid,
    interfaceName: 'tun0',
    assignedAddress: '10.0.0.2',
    dnsServers: [],
    dnsDomains: [],
    pushedRoutes: [],
    includeRoutes: [],
    account: undefined,
    connectedAt: new Date().toISOString(),
    credentialsPath: '',
    managementSocket: '',
    configPath: '',
    ...changes,
  };
}

const known = (name: string | undefined, changes: Partial<SessionRecord>): KnownConnection => ({
  name,
  record: record(changes),
  lock: new ConnectionLock('/nonexistent'),
});

describe('overlaps', () => {
  const mine = record({
    pushedRoutes: ['route 10.0.0.0 255.0.0.0', 'route 10.5.0.0 255.255.128.0'],
    dnsDomains: ['corp.example'],
  });

  it('names a network or a DNS suffix that another connection has too', () => {
    const others = [
      known('work', { includeRoutes: ['10.5.0.0/17'], dnsDomains: ['corp.example'] }),
    ];
    const warnings = overlaps(mine, 'client', others);
    assert.equal(warnings.length, 2);
    assert.match(warnings[0] ?? '', /"work".*10\.5\.0\.0\/17/);
    assert.match(warnings[1] ?? '', /corp\.example/);
  });

  it('compares IPv6 routes by address', () => {
    const local = record({ includeRoutes: ['FD00:0:0:0:0:0:0:0/64'] });
    const other = known('work', { includeRoutes: ['fd00::/64'] });
    assert.match(overlaps(local, 'client', [other])[0] ?? '', /fd00::\/64/);
  });

  it('does not turn invalid netmasks into matching prefixes', () => {
    const other = known('work', {
      pushedRoutes: ['route 10.0.0.0 0.255.0.0', 'route 10.0.0.0 255', 'route 10.0.0.0 255.0.0.00'],
    });
    assert.deepEqual(overlaps(mine, 'client', [other]), []);
  });

  it('says nothing about itself, a dead connection or a different network', () => {
    const others = [
      known('client', { pushedRoutes: mine.pushedRoutes }),
      known('old', { pushedRoutes: mine.pushedRoutes, openvpnStartTime: 1 }),
      known('other', { pushedRoutes: ['route 10.0.0.0 255.255.0.0'] }),
    ];
    assert.deepEqual(overlaps(mine, 'client', others), []);
  });
});
