/** Looking at every connection of this user, the unnamed one and those with a --name. */

import { ConnectionLock, isProcessAlive } from '../platform/lock.ts';
import { connectionNames, namedPaths, resolvePaths } from '../platform/paths.ts';
import { SessionStore, type SessionRecord } from '../platform/session.ts';

export interface KnownConnection {
  readonly name: string | undefined;
  readonly record: SessionRecord | undefined;
  readonly lock: ConnectionLock;
}

export async function knownConnections(): Promise<KnownConnection[]> {
  const base = resolvePaths();
  return await Promise.all(
    [undefined, ...connectionNames(base)].map(async (name) => {
      const paths = name === undefined ? base : namedPaths(base, name);
      return {
        name,
        record: await new SessionStore(paths.sessionFile).read(),
        lock: new ConnectionLock(paths.lockFile),
      };
    }),
  );
}

/** "10.0.0.0/8" from "route 10.0.0.0 255.0.0.0", so both kinds of route compare. */
function toCidr(pushed: string): string {
  const [, network = '', mask = '255.255.255.255'] = pushed.split(/\s+/);
  const ones = mask.split('.').flatMap((octet) => [...Number(octet).toString(2)]);
  return `${network}/${ones.filter((bit) => bit === '1').length}`;
}

const routesOf = (record: SessionRecord): string[] => [
  ...record.pushedRoutes.map(toCidr),
  ...record.includeRoutes,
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
      warnings.push(
        `${who} also has the route to ${routes.join(', ')}; this one now gets that traffic`,
      );
    }
    const domains = record.dnsDomains.filter((domain) => other.record?.dnsDomains.includes(domain));
    if (domains.length > 0) {
      warnings.push(`${who} also resolves ${domains.join(', ')}; either may answer`);
    }
  }
  return warnings;
}
