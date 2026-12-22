/**
 * Validators for values that arrive in the Azure XML profile.
 *
 * Every function here treats its input as hostile. A profile is a file the
 * user was handed by someone else, and its contents end up in an OpenVPN
 * config file and in argv for a root process. The parser's job is to reject
 * anything it does not positively recognise, rather than to sanitise.
 */

import { entraLoginHosts, isEntraLoginHost } from '../auth/loginHosts.ts';
import { ProfileError } from '../errors.ts';

/** Longest legal DNS name, and longest legal label. */
const MAX_HOSTNAME_LENGTH = 253;
const MAX_LABEL_LENGTH = 63;

/**
 * RFC 1123 host label: alphanumeric, may contain hyphens internally.
 *
 * Note what this excludes: whitespace, quotes, semicolons, backslashes,
 * newlines, and anything else that could change the meaning of an OpenVPN
 * directive or a command line. This is the gate the gateway hostname passes
 * through before it becomes `remote <host> 443` and OPENVPN_SNI.
 */
const LABEL = /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$/;

export interface HostnameOptions {
  /**
   * Permit a single-label name. Off for the gateway (which must be an FQDN),
   * on for DNS search suffixes, where a bare AD-style label like `corp` is
   * legitimate.
   */
  readonly allowSingleLabel?: boolean;
}

export function validateHostname(
  value: string,
  field: string,
  options: HostnameOptions = {},
): string {
  const host = value.trim();

  if (host.length === 0) {
    throw new ProfileError(`<${field}> is empty`);
  }
  if (host.length > MAX_HOSTNAME_LENGTH) {
    throw new ProfileError(`<${field}> is longer than ${MAX_HOSTNAME_LENGTH} characters`);
  }
  // A trailing dot is legal in DNS but has no place in an OpenVPN remote.
  if (host.endsWith('.') || host.startsWith('.')) {
    throw new ProfileError(`<${field}> must not start or end with a dot: ${host}`);
  }
  if (host.includes('..')) {
    throw new ProfileError(`<${field}> contains an empty DNS label: ${host}`);
  }

  const labels = host.split('.');
  for (const label of labels) {
    if (label.length > MAX_LABEL_LENGTH) {
      throw new ProfileError(`<${field}> has a DNS label longer than ${MAX_LABEL_LENGTH}: ${host}`);
    }
    if (!LABEL.test(label)) {
      throw new ProfileError(`<${field}> is not a valid hostname: ${host}`);
    }
  }

  // An all-numeric final label means this is an IP address, not a hostname.
  // Azure gateways are always named, and accepting a bare IP here would skip
  // the SNI/certificate-name checks that make the connection safe.
  const last = labels[labels.length - 1] ?? '';
  if (/^[0-9]+$/.test(last)) {
    throw new ProfileError(`<${field}> must be a hostname, not an IP address: ${host}`);
  }
  if (labels.length < 2 && !options.allowSingleLabel) {
    throw new ProfileError(`<${field}> must be a fully qualified domain name: ${host}`);
  }

  return host.toLowerCase();
}

/** Strict dotted-quad IPv4, rejecting leading zeros (which invite parser confusion). */
export function isIPv4(value: string): boolean {
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^[0-9]{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith('0')) return false;
    return Number(part) <= 255;
  });
}

/**
 * IPv6, including the compressed `::` form and IPv4-mapped tails.
 *
 * Node's net.isIPv6 would do this, but doing it here keeps every profile
 * validation rule in one readable place and lets the error messages name the
 * offending XML element.
 */
export function isIPv6(value: string): boolean {
  if (!/^[0-9A-Fa-f:.]+$/.test(value)) return false;

  const doubleColons = value.split('::').length - 1;
  if (doubleColons > 1) return false;

  let head = value;
  let tailGroups = 0;

  // An IPv4 tail (::ffff:192.0.2.1) counts as two groups.
  const lastColon = value.lastIndexOf(':');
  const tail = value.slice(lastColon + 1);
  if (tail.includes('.')) {
    if (!isIPv4(tail)) return false;
    head = value.slice(0, lastColon);
    tailGroups = 2;
  }

  const [left, right] = doubleColons === 1 ? head.split('::') : [head, undefined];
  const leftGroups = left && left.length > 0 ? left.split(':') : [];
  const rightGroups = right && right.length > 0 ? right.split(':') : [];

  for (const group of [...leftGroups, ...rightGroups]) {
    if (!/^[0-9A-Fa-f]{1,4}$/.test(group)) return false;
  }

  const total = leftGroups.length + rightGroups.length + tailGroups;
  return doubleColons === 1 ? total <= 7 : total === 8;
}

export function validateIpAddress(value: string, field: string): string {
  const address = value.trim();
  if (!isIPv4(address) && !isIPv6(address)) {
    throw new ProfileError(`<${field}> is not a valid IP address: ${address}`);
  }
  return address;
}

export interface ParsedPrefix {
  readonly address: string;
  readonly prefixLength: number;
  readonly family: 4 | 6;
  /** Canonical "address/length" form. */
  readonly cidr: string;
}

/**
 * Parse a route prefix in CIDR form.
 *
 * Azure profiles express include-routes as `10.0.0.0/16`. Bare addresses are
 * accepted and treated as host routes (/32 or /128), because some profiles in
 * the wild omit the length.
 */
export function validatePrefix(value: string, field: string): ParsedPrefix {
  const raw = value.trim();
  const slash = raw.lastIndexOf('/');
  const address = slash === -1 ? raw : raw.slice(0, slash);
  const lengthText = slash === -1 ? undefined : raw.slice(slash + 1);

  let family: 4 | 6;
  if (isIPv4(address)) {
    family = 4;
  } else if (isIPv6(address)) {
    family = 6;
  } else {
    throw new ProfileError(`<${field}> is not a valid route prefix: ${raw}`);
  }

  const maxLength = family === 4 ? 32 : 128;
  let prefixLength = maxLength;

  if (lengthText !== undefined) {
    if (!/^[0-9]{1,3}$/.test(lengthText)) {
      throw new ProfileError(`<${field}> has a malformed prefix length: ${raw}`);
    }
    prefixLength = Number(lengthText);
    if (prefixLength > maxLength) {
      throw new ProfileError(
        `<${field}> prefix length /${prefixLength} exceeds the maximum for IPv${family}: ${raw}`,
      );
    }
  }

  return { address, prefixLength, family, cidr: `${address}/${prefixLength}` };
}

export interface ParsedTenant {
  /**
   * Normalised authority URL: https, the recognised host, and the tenant
   * identifier. No trailing slash - MSAL accepts it in this form, and changing
   * a value that works to match a comment would be the wrong way round.
   */
  readonly authority: string;
  readonly host: string;
  /** Tenant GUID, domain name, or "common"/"organizations". */
  readonly tenantId: string;
}

export function validateTenantUrl(value: string, field = 'tenant'): ParsedTenant {
  const raw = value.trim();
  if (raw.length === 0) {
    throw new ProfileError(`<${field}> is empty`);
  }

  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new ProfileError(`<${field}> is not a valid URL: ${raw}`, {
      hint: 'Expected something like https://login.microsoftonline.com/<tenant-id>',
    });
  }

  if (url.protocol !== 'https:') {
    throw new ProfileError(`<${field}> must use https, got ${url.protocol}//: ${raw}`);
  }
  if (url.username || url.password) {
    throw new ProfileError(`<${field}> must not contain credentials: ${raw}`);
  }
  // WHATWG URL erases :443, so anything left is non-standard - and would be
  // dropped when the authority is rebuilt below, sending credentials somewhere
  // other than the profile asked for.
  if (url.port !== '') {
    throw new ProfileError(`<${field}> must not use a non-standard port: ${raw}`);
  }

  // Where OpenP2S sends an authentication request: the most security-sensitive
  // field in the profile, and a credential-phishing primitive if it pointed
  // elsewhere. The allowlist is shared with the browser opener.
  const host = url.hostname.toLowerCase();
  if (!isEntraLoginHost(host)) {
    throw new ProfileError(`<${field}> is not a recognised Microsoft Entra endpoint: ${host}`, {
      hint:
        'OpenP2S only sends credentials to Microsoft login endpoints. ' +
        `Recognised hosts: ${entraLoginHosts().join(', ')}`,
    });
  }

  // A tenant URL is a host and a tenant identifier, nothing more. Extra parts
  // are not a security bypass - the host allowlist above still decides where
  // credentials go - but a profile carrying them is malformed, and rejecting
  // it beats reinterpreting it as something it does not say.
  if (url.search) {
    throw new ProfileError(`<${field}> must not contain a query string: ${raw}`);
  }
  if (url.hash) {
    throw new ProfileError(`<${field}> must not contain a fragment: ${raw}`);
  }

  const segments = url.pathname.split('/').filter((segment) => segment.length > 0);
  if (segments.length > 1) {
    throw new ProfileError(`<${field}> must name only a tenant, got path ${url.pathname}: ${raw}`, {
      hint: 'Expected https://login.microsoftonline.com/<tenant-id>',
    });
  }

  const tenantId = segments[0];
  if (!tenantId) {
    throw new ProfileError(`<${field}> does not name a tenant: ${raw}`, {
      hint: 'Expected https://login.microsoftonline.com/<tenant-id>',
    });
  }
  if (!isTenantIdentifier(tenantId)) {
    throw new ProfileError(`<${field}> has a malformed tenant identifier: ${tenantId}`);
  }

  return { authority: `https://${host}/${tenantId}`, host, tenantId };
}

const GUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

/**
 * Validate the application to sign in as, from <applicationid>.
 *
 * It goes to the authority as the client id, so hold it to what an application
 * id is rather than passing on whatever the profile says.
 */
export function validateApplicationId(value: string, field = 'applicationid'): string {
  const raw = value.trim();
  if (!GUID.test(raw)) {
    throw new ProfileError(`<${field}> must be an application GUID: ${raw}`);
  }
  return raw.toLowerCase();
}

function isTenantIdentifier(value: string): boolean {
  if (GUID.test(value)) return true;
  if (value === 'common' || value === 'organizations' || value === 'consumers') return true;
  // Verified domain names are also valid tenant identifiers.
  return /^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/.test(value) && value.includes('.');
}

/** https://learn.microsoft.com/azure/vpn-gateway/point-to-site-entra-register-custom-app */
export const AZURE_VPN_CLIENT_ID = 'c632b3df-fb67-4d84-bdcf-b95ad541b5c8';

/** Unlike a custom audience, these are also the application to sign in as. */
const MICROSOFT_AUDIENCES: ReadonlySet<string> = new Set([
  AZURE_VPN_CLIENT_ID,
  '41b23e61-6c1e-4545-b367-cd054e0ed4b4', // Azure Public
  '51bb15d4-3a4f-4ebf-9dca-40096fe32426', // Azure Government
  '538ee9e6-310a-468d-afef-ea97365856a9', // Azure Germany
  '49f817b6-84ae-4cc0-928c-73f27289b3aa', // Azure operated by 21Vianet
]);

export function audienceApplicationId(audience: string): string | undefined {
  // Bare, or as in api://<guid>.
  const last = audience.split('/').pop() ?? '';
  return GUID.test(last) ? last.toLowerCase() : undefined;
}

/**
 * Validate the audience the access token is requested for.
 *
 * Azure profiles use either a bare application GUID (the newer
 * Microsoft-registered app) or an application ID URI (the older manually
 * registered form). Both are accepted; neither is hardcoded, because which
 * one a tenant uses depends on when and how its gateway was configured.
 */
export interface ParsedAudience {
  readonly value: string;
  readonly kind: 'guid' | 'uri';
  /** The OAuth scope to request, always "<audience>/.default". */
  readonly scope: string;
  /** Application id to authenticate as when the profile names none. */
  readonly defaultClientId: string;
}

function defaultClientId(audience: string): string {
  const own = audienceApplicationId(audience);
  return own && MICROSOFT_AUDIENCES.has(own) ? own : AZURE_VPN_CLIENT_ID;
}

export function validateAudience(value: string, field = 'audience'): ParsedAudience {
  const raw = value.trim();
  if (raw.length === 0) {
    throw new ProfileError(`<${field}> is empty`);
  }

  if (GUID.test(raw)) {
    const normalised = raw.toLowerCase();
    return {
      value: normalised,
      kind: 'guid',
      scope: `${normalised}/.default`,
      defaultClientId: defaultClientId(normalised),
    };
  }

  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new ProfileError(`<${field}> is neither a GUID nor a URI: ${raw}`, {
      hint: 'Expected an application GUID or an application ID URI such as https://vpn.example.com',
    });
  }

  if (url.protocol !== 'https:' && url.protocol !== 'api:') {
    throw new ProfileError(`<${field}> URI must use https or api scheme: ${raw}`);
  }

  // The scope is built by appending "/.default" to this string verbatim, so a
  // URI carrying a query or fragment produces something that is not a scope at
  // all - "https://vpn.example/x?foo=bar/.default". Reject the input rather
  // than sending that to the token endpoint.
  if (url.username || url.password) {
    throw new ProfileError(`<${field}> must not contain credentials: ${raw}`);
  }
  if (url.search) {
    throw new ProfileError(`<${field}> must not contain a query string: ${raw}`, {
      hint: 'The OAuth scope is this URI with "/.default" appended, so it must be a bare URI.',
    });
  }
  if (url.hash) {
    throw new ProfileError(`<${field}> must not contain a fragment: ${raw}`, {
      hint: 'The OAuth scope is this URI with "/.default" appended, so it must be a bare URI.',
    });
  }

  const trimmed = raw.replace(/\/+$/, '');

  return {
    value: trimmed,
    kind: 'uri',
    scope: `${trimmed}/.default`,
    defaultClientId: defaultClientId(trimmed),
  };
}

/**
 * A DNS suffix from <dnssuffixes>.
 *
 * These become systemd-resolved routing domains, so the same injection
 * concerns apply as for the gateway hostname. Azure writes them with or
 * without a leading dot; both normalise to the bare suffix.
 */
export function validateDnsSuffix(value: string, field = 'dnssuffix'): string {
  const suffix = value.trim().replace(/^\.+/, '').replace(/\.+$/, '');
  if (suffix.length === 0) {
    throw new ProfileError(`<${field}> is empty`);
  }
  return validateHostname(suffix, field, { allowSingleLabel: true });
}

/**
 * Validate a certificate thumbprint from <servervalidation><Cert><hash>.
 *
 * Azure writes a SHA-1 digest: 40 hex characters, sometimes colon-separated.
 * It is normalised and recorded for diagnostics only - see the note on
 * AzureVpnProfile.certificateThumbprint for why it is not used as a trust
 * anchor.
 */
export function validateCertificateThumbprint(value: string, field = 'hash'): string {
  const hash = value.trim().replace(/[:\s]/g, '').toLowerCase();

  if (!/^[0-9a-f]+$/.test(hash)) {
    throw new ProfileError(`<${field}> is not a hexadecimal certificate thumbprint`);
  }
  // SHA-1 (40) is what Azure emits; accept SHA-256 (64) too rather than
  // rejecting a profile that happens to use a better digest.
  if (hash.length !== 40 && hash.length !== 64) {
    throw new ProfileError(
      `<${field}> is ${hash.length} hex characters; expected 40 (SHA-1) or 64 (SHA-256)`,
    );
  }
  return hash;
}
