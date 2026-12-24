/**
 * Locating the OpenP2S OpenVPN binary.
 *
 * OpenP2S will not fall back to the system openvpn. Stock OpenVPN cannot
 * complete an Entra handshake - it truncates the access token at 128 bytes
 * and sends the wrong OCC string and peer-info - so silently using it would
 * produce a connection that fails in a way that looks like a server fault.
 * Better to say plainly that the binary has not been built yet.
 */

import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { OpenP2SError } from '../errors.ts';
import type { CommandRunner } from '../platform/exec.ts';

export interface OpenVpnBinary {
  readonly path: string;
  readonly upstreamVersion: string | undefined;
  readonly upstreamCommit: string | undefined;
  readonly patchSha256: string | undefined;
  readonly binarySha256: string | undefined;
  /** True when the binary understands --experimental-azure-compat. */
  readonly azureCompatAvailable: boolean;
  /** USER_PASS_LEN in this build; the credential size ceiling. Undefined when unknown. */
  readonly userPassLen: number | undefined;
  readonly patchStack: string | undefined;
  /**
   * True when BUILDINFO described this exact binary.
   *
   * False for a binary supplied with --openvpn-binary that has no BUILDINFO
   * beside it: its capabilities are then unknown, and must not be assumed.
   */
  readonly provenanceKnown: boolean;
}

function sha256Of(path: string): string | undefined {
  try {
    return createHash('sha256').update(readFileSync(path)).digest('hex');
  } catch {
    return undefined;
  }
}

function parseBuildInfo(path: string): Record<string, string> {
  const info: Record<string, string> = {};
  try {
    for (const line of readFileSync(path, 'utf8').split('\n')) {
      if (line.startsWith('#') || !line.includes('=')) continue;
      const index = line.indexOf('=');
      info[line.slice(0, index).trim()] = line.slice(index + 1).trim();
    }
  } catch {
    // A missing or unreadable BUILDINFO is not fatal; it only costs us the
    // provenance detail in `openp2s status`.
  }
  return info;
}

export interface LocateOptions {
  /** Explicit path from --openvpn-binary. */
  readonly override?: string | undefined;
  /**
   * Repository root, used to find build/openvpn in a source checkout.
   *
   * Undefined in a packaged build, where there is no checkout to look in and
   * only the installed locations apply.
   */
  readonly repoRoot?: string | undefined;
  /** Overrides process.execPath, so sibling discovery is testable. */
  readonly execPath?: string;
  /**
   * Overrides the well-known absolute install locations.
   *
   * The same reason execPath is overridable, and the last input that was not:
   * with these fixed, what discovery returns depends on whether the machine
   * running the tests happens to have the package installed, and the
   * not-found path cannot be reached deliberately at all.
   */
  readonly installedPaths?: readonly string[];
}

/**
 * Where an installed package puts the patched binary.
 *
 * Deliberately *not* /usr/sbin/openvpn: OpenP2S must never pick up the
 * distribution's OpenVPN, which cannot authenticate to an Azure gateway. The
 * private path makes that impossible by accident.
 */
export const INSTALLED_BINARY_PATHS: readonly string[] = [
  '/usr/lib/openp2s/openvpn',
  '/usr/libexec/openp2s/openvpn',
  '/usr/local/lib/openp2s/openvpn',
  '/opt/openp2s/sbin/openvpn',
];

/**
 * Every path discovery will consider, in precedence order.
 *
 * Exported so the ordering, and the absence of any distribution location from
 * it, can be asserted directly rather than inferred from whichever candidate
 * happens to exist on the machine running the tests.
 */
export function openVpnCandidates(options: LocateOptions): string[] {
  const buildRoot = options.repoRoot ? join(options.repoRoot, 'build', 'openvpn') : undefined;

  const execDir = dirname(options.execPath ?? process.execPath);

  return [
    // Absolute, because Elevator refuses to run a relative path.
    options.override && resolve(options.override),
    // A source checkout, if we are running from one.
    buildRoot ? join(buildRoot, 'sbin', 'openvpn') : undefined,
    // Beside the executable: what makes the portable tarball work in place.
    // Under a plain `node` this does not exist, so it costs nothing.
    join(execDir, 'openvpn-openp2s'),
    // The executable's own prefix, so /usr, /usr/local and a relocated tree
    // all work without enumerating them.
    join(execDir, '..', 'lib', 'openp2s', 'openvpn'),
    join(execDir, '..', 'libexec', 'openp2s', 'openvpn'),
    // Well-known absolute locations, for the case where the CLI is reached
    // through a symlink from somewhere else on PATH.
    ...(options.installedPaths ?? INSTALLED_BINARY_PATHS),
  ].filter((candidate): candidate is string => Boolean(candidate));
}

export function locateOpenVpnBinary(options: LocateOptions): OpenVpnBinary {
  const buildRoot = options.repoRoot ? join(options.repoRoot, 'build', 'openvpn') : undefined;
  const candidates = openVpnCandidates(options);

  const found = candidates.find((candidate) => existsSync(candidate));

  if (!found) {
    throw new OpenP2SError('the OpenP2S OpenVPN binary was not found', {
      hint:
        'Looked in:\n' +
        candidates.map((candidate) => `  ${candidate}`).join('\n') +
        '\n\nBuild it with scripts/build-openvpn.sh, install the openp2s ' +
        'package, or pass --openvpn-binary.\n' +
        'OpenP2S will not fall back to the system openvpn: stock builds ' +
        'truncate the Entra access token and cannot authenticate to an Azure ' +
        'gateway.',
    });
  }

  // BUILDINFO sits next to the binary in a package, or under build/ in a
  // checkout. Prefer the one beside the binary: it describes *that* file.
  const beside = parseBuildInfo(join(dirname(found), 'BUILDINFO'));
  const fromCheckout = buildRoot ? parseBuildInfo(join(buildRoot, 'BUILDINFO')) : {};
  const info = Object.keys(beside).length > 0 ? beside : fromCheckout;

  // A BUILDINFO that names a different binary describes something else.
  const declaredSha = info['binary_sha256'];
  const provenanceKnown = declaredSha !== undefined && declaredSha === sha256Of(found);

  // Once provenance is unknown, nothing in that BUILDINFO may be believed -
  // user_pass_len least of all.
  const trusted = provenanceKnown ? info : {};
  // NaN or Infinity would silently pass every token size check.
  const limit = trusted['user_pass_len'] ?? '';
  const userPassLen =
    /^[1-9]\d*$/.test(limit) && Number.isSafeInteger(Number(limit)) ? Number(limit) : undefined;

  return {
    path: found,
    upstreamVersion: trusted['openvpn_version'],
    upstreamCommit: trusted['openvpn_commit'],
    patchSha256: trusted['long_credentials_sha256'] ?? trusted['openp2s_patch_compat_sha256'],
    // Reported even when it mismatches: that is what a caller wants to see.
    binarySha256: info['binary_sha256'],
    azureCompatAvailable: trusted['azure_compat_available'] === '1',
    provenanceKnown,
    // Never guess this for an unknown binary. Assuming 4096 would let a token
    // through that a stock build silently truncates, and assuming stock's 128
    // would refuse every token on a build that may take them.
    userPassLen,
    patchStack: trusted['patch_stack'],
  };
}

/** The dynamic loader's complaint, if that is why the program did not start. */
export function describeLoaderFailure(output: string): string | undefined {
  const missing = /error while loading shared libraries: ([^\s:]+): cannot open/.exec(output);
  if (missing) return `${missing[1]} is not installed`;

  const outdated = /: version [`']([^`'\s]+)' not found \(required by /.exec(output);
  if (outdated) return `the installed libraries do not provide ${outdated[1]}`;

  return undefined;
}

export const REBUILD_HINT =
  'This OpenVPN was built for other library versions, usually another major\n' +
  'version of OpenSSL. Build it on this system from the OpenP2S source:\n\n' +
  '    scripts/build-openvpn.sh\n' +
  '    openp2s connect <profile> --openvpn-binary build/openvpn/sbin/openvpn';

/** Reports loader failures only. The real run describes anything else better. */
export async function findLoaderFailure(
  path: string,
  runner: CommandRunner,
): Promise<string | undefined> {
  try {
    const result = await runner.run(path, ['--version'], {
      timeoutMs: 5_000,
      env: { LC_ALL: 'C' },
    });
    return result.code === 0 ? undefined : describeLoaderFailure(result.stderr);
  } catch {
    return undefined;
  }
}

export async function requireLoadableBinary(path: string, runner: CommandRunner): Promise<void> {
  const failure = await findLoaderFailure(path, runner);
  if (failure) {
    throw new OpenP2SError(`${path} cannot start on this system: ${failure}`, {
      hint: REBUILD_HINT,
    });
  }
}
