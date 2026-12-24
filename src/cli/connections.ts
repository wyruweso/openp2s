/** Looking at every connection of this user, the unnamed one and those with a --name. */

import { isIPv4, isIPv6, SocketAddress } from 'node:net';
import { describeError } from '../errors.ts';
import { ConnectionLock, isProcessAlive } from '../platform/lock.ts';
import { connectionNames, namedPaths, resolvePaths } from '../platform/paths.ts';
import { SessionStore, type SessionRecord } from '../platform/session.ts';
import type { Ui } from './ui.ts';

export interface KnownConnection {
  readonly name: string | undefined;
  readonly record: SessionRecord | undefined;
  readonly lock: ConnectionLock;
}

export async function knownConnections(ui: Ui): Promise<KnownConnection[]> {
  const base = resolvePaths();
  const connections: KnownConnection[] = [];
  for (const name of [undefined, ...connectionNames(base)]) {
    const paths = name === undefined ? base : namedPaths(base, name);
    try {
      connections.push({
        name,
        record: await new SessionStore(paths.sessionFile).read(),
        lock: new ConnectionLock(paths.lockFile),
      });
    } catch (error) {
      // A warning about another connection must never abort a live tunnel.
      ui.warn(`${name ?? 'unnamed connection'}: ${describeError(error)}`);
    }
  }
  return connections;
}

/** "10.0.0.0/8" from "route 10.0.0.0 255.0.0.0", so both kinds of route compare. */
function pushedCidr(pushed: string): string[] {
  const [option, network = '', mask = '255.255.255.255'] = pushed.split(/\s+/);
  if (option !== 'route' || !isIPv4(network) || !isIPv4(mask)) return [];
  const bits = mask
    .split('.')
    .map((octet) => Number(octet).toString(2).padStart(8, '0'))
    .join('');
  // A discontinuous mask has no CIDR equivalent.
  if (bits.includes('01')) return [];
  return [`${network}/${bits.replace(/0+$/, '').length}`];
}

function profileCidr(cidr: string): string {
  const [address, prefix] = cidr.split('/');
  if (!address || !prefix || !isIPv6(address) || address.includes('%')) return cidr;
  return `${new SocketAddress({ address, family: 'ipv6' }).address}/${prefix}`;
}

const routesOf = (record: SessionRecord): string[] => [
  ...record.pushedRoutes.flatMap(pushedCidr),
  ...record.includeRoutes.map(profileCidr),
];

/** What this connection and another live one both claim, as warnings. */
export function overlaps(
  record: SessionRecord,
  name: string | undefined,
  connections: readonly KnownConnection[],
): string[] {
  const warnings: string[] = [];
  for (const other of connections) {
    if (other.name === name || !other.record) continue;
    if (!isProcessAlive(other.record.openvpnPid, other.record.openvpnStartTime)) continue;

    const who = other.name === undefined ? 'the unnamed connection' : `"${other.name}"`;
    const theirs = new Set(routesOf(other.record));
    const routes = [...new Set(routesOf(record))].filter((route) => theirs.has(route));
    if (routes.length > 0) {
      warnings.push(`${who} also has the route to ${routes.join(', ')}`);
    }
    const domains = record.dnsDomains.filter((domain) => other.record?.dnsDomains.includes(domain));
    if (domains.length > 0) {
      warnings.push(`${who} also resolves ${domains.join(', ')}; either may answer`);
    }
  }
  return warnings;
}
