/**
 * Which network interface a name refers to right now.
 *
 * Once our tun0 has gone, another VPN can hold the name, but not the index.
 */

import { readFileSync } from 'node:fs';
import { isValidInterfaceName } from './dns.ts';

/** The interface's index, or undefined if there is no such interface. */
export function interfaceIndex(name: string): number | undefined {
  if (!isValidInterfaceName(name)) return undefined;
  try {
    const index = Number(readFileSync(`/sys/class/net/${name}/ifindex`, 'utf8'));
    return Number.isInteger(index) && index > 0 ? index : undefined;
  } catch {
    return undefined;
  }
}
