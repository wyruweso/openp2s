import { BlockList, isIP } from 'node:net';

/** RFC 1918, plus the shared and IPv6 local ranges a virtual network can also use. */
const PRIVATE_RANGES = new BlockList();
PRIVATE_RANGES.addSubnet('10.0.0.0', 8);
PRIVATE_RANGES.addSubnet('172.16.0.0', 12);
PRIVATE_RANGES.addSubnet('192.168.0.0', 16);
PRIVATE_RANGES.addSubnet('100.64.0.0', 10);
PRIVATE_RANGES.addSubnet('fc00::', 7, 'ipv6');

/** True when `resolvectl query` answered with private addresses and nothing else. */
export function answersPrivately(queryOutput: string): boolean {
  const addresses = queryOutput.split(/\s+/).filter((word) => isIP(word) !== 0);
  return (
    addresses.length > 0 &&
    addresses.every((address) =>
      PRIVATE_RANGES.check(address, isIP(address) === 6 ? 'ipv6' : 'ipv4'),
    )
  );
}
