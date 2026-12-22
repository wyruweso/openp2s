import { BlockList, isIP } from 'node:net';

const family = (address: string): 'ipv4' | 'ipv6' => (isIP(address) === 6 ? 'ipv6' : 'ipv4');

/** RFC 1918, plus the shared and IPv6 local ranges a virtual network can also use. */
const PRIVATE_RANGES = (
  [
    ['10.0.0.0', 8],
    ['172.16.0.0', 12],
    ['192.168.0.0', 16],
    ['100.64.0.0', 10],
    ['fc00::', 7],
  ] as const
).map(([network, bits]) => {
  const range = new BlockList();
  range.addSubnet(network, bits, family(network));
  return { bits, range };
});

/** True when the whole network is private, so no public address is in it. */
export function isPrivateNetwork(address: string, prefixLength: number): boolean {
  return PRIVATE_RANGES.some(
    ({ bits, range }) => prefixLength >= bits && range.check(address, family(address)),
  );
}

/** True when `resolvectl query` answered with private addresses and nothing else. */
export function answersPrivately(queryOutput: string): boolean {
  const addresses = queryOutput.split(/\s+/).filter((word) => isIP(word) !== 0);
  return addresses.length > 0 && addresses.every((address) => isPrivateNetwork(address, 128));
}
