/**
 * DNS configuration, behind a platform-neutral interface.
 *
 * A tunnel can come up perfectly and still leave Azure Virtual Desktop failing
 * with "Access is forbidden from this network" - because corporate DNS
 * resolves the AVD name to a private address reachable through the tunnel,
 * while public DNS returns the public endpoint, which is then refused.
 */

import { BlockList, isIP } from 'node:net';

/**
 * The route-only domain matching everything.
 *
 * Not used by default: we know the exact suffixes from the profile, and
 * sending every query to the corporate resolver would leak the user's whole
 * browsing history to their employer. Available on request.
 */
export const ALL_DOMAINS = '~.';

export interface DnsPlan {
  readonly interfaceName: string;
  readonly servers: readonly string[];
  readonly domains: readonly string[];
  /** Always false for split DNS. */
  readonly defaultRoute: boolean;
}

export interface DnsConfigureOptions {
  /**
   * Route *all* DNS through the VPN (`~.`).
   *
   * Only ever set from an explicit user request or an explicit profile
   * instruction - never inferred from the mere presence of a DNS server.
   */
  readonly allDomains?: boolean;
}

export interface DnsConfigurator {
  /**
   * Point `interfaceName` at the given servers, for the given domains only.
   *
   * Implementations must configure *split* DNS: the VPN's resolvers handle
   * the listed domains and nothing else.
   */
  configure(
    interfaceName: string,
    dnsServers: readonly string[],
    domains: readonly string[],
    options?: DnsConfigureOptions,
  ): Promise<void>;

  /** Undo everything configure() did for this interface. */
  revert(interfaceName: string): Promise<void>;
}

/**
 * Convert an Azure DNS suffix into a systemd-resolved routing domain.
 *
 *   wvd.microsoft.com   ->  ~wvd.microsoft.com
 *   .wvd.microsoft.com  ->  ~wvd.microsoft.com
 *
 * The `~` prefix is what makes the domain *route-only*: queries for names
 * under it go to this link's servers, but the link does not become a
 * candidate for anything else. Without the tilde, systemd-resolved treats the
 * entry as a search domain and the split-DNS property is lost.
 */
export function toRoutingDomain(suffix: string): string {
  const trimmed = suffix
    .trim()
    .replace(/^[.~]+/, '')
    .replace(/\.+$/, '');
  return `~${trimmed}`;
}

export function toRoutingDomains(suffixes: readonly string[]): string[] {
  const domains: string[] = [];
  for (const suffix of suffixes) {
    const domain = toRoutingDomain(suffix);
    if (domain !== '~' && !domains.includes(domain)) {
      domains.push(domain);
    }
  }
  return domains;
}

/**
 * The DNS servers to attach to the VPN link: the profile's, then the gateway's.
 *
 * The gateway pushes the virtual network's DNS servers in PUSH_REPLY, and the
 * Azure VPN Client uses them. A profile's `<dnsservers>` is a copy taken when
 * it was downloaded, or a hand edit, and can go stale: a profile still naming
 * a resolver the gateway no longer routes gets a link whose every private
 * query times out, while the client on Windows keeps working.
 *
 * The profile's servers stay first because they are an explicit choice, and
 * systemd-resolved uses the first server until it fails. The gateway's follow
 * as fallbacks. Neither list decides *which* names reach these servers: that
 * is still only the routing domains, which the gateway cannot add to.
 */
export function mergeDnsServers(
  fromProfile: readonly string[],
  fromGateway: readonly string[],
): string[] {
  const servers: string[] = [];
  for (const server of [...fromProfile, ...fromGateway]) {
    if (!servers.includes(server)) servers.push(server);
  }
  return servers;
}

/**
 * Reject an interface name that is not a plausible kernel interface.
 *
 * The name comes from our own OpenVPN process, but it becomes an argument to
 * a privileged command, so it is checked rather than trusted. IFNAMSIZ caps
 * this at 15 characters.
 */
export function isValidInterfaceName(name: string): boolean {
  return /^[A-Za-z0-9_.-]{1,15}$/.test(name) && name !== '.' && name !== '..';
}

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

/**
 * Warn when DNS servers are configured with nothing routed to them.
 *
 * This is the Private Link failure mode: the tunnel is healthy, the corporate
 * resolver is attached to the link, and queries still go to public DNS
 * because no routing domain sends them anywhere else. The public answer wins,
 * the browser gets the public endpoint, and the service refuses with
 * "Access is forbidden from this network".
 *
 * Diagnosed by the oal/microsoft-azure-vpn-ubuntu-26.04-lts-fix project.
 */
export function privateLinkWarning(
  servers: readonly string[],
  domains: readonly string[],
  allDomains: boolean,
): string | undefined {
  if (servers.length === 0 || allDomains || domains.length > 0) {
    return undefined;
  }
  return (
    'the VPN has DNS servers but the profile has no DNS suffixes, so nothing is routed ' +
    'to them. Private Link names may still resolve through your public DNS and ' +
    'return public addresses. Pass --dns-domain <suffix> to route specific names, ' +
    'or --dns-all to send every query over the VPN.'
  );
}
