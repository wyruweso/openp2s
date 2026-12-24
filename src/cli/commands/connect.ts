/**
 * `openp2s connect <profile.xml>`
 *
 * Runs in the foreground and owns the tunnel: Ctrl+C disconnects cleanly.
 * A second terminal can query it with `openp2s status` or shut it down with
 * `openp2s disconnect`, via the session record in the runtime directory.
 */

import { resolve } from 'node:path';
import type { InteractiveFlow } from '../../auth/entra.ts';
import { OpenP2SError } from '../../errors.ts';
import {
  PINNED_ROOT_HINT,
  PINNED_ROOT_MESSAGE,
  pinnedRootSupport,
  resolveCaPath,
} from '../../openvpn/ca.ts';
import { locateOpenVpnBinary, requireLoadableBinary } from '../../openvpn/binary.ts';
import { requireCertificateName } from '../../openvpn/certificateName.ts';
import { withoutDefaultRoutes } from '../../openvpn/config.ts';
import { isSystemdResolvedActive } from '../../network/systemdResolved.ts';
import { ConnectionLock } from '../../platform/lock.ts';
import { ensurePrivateDir } from '../../platform/paths.ts';
import type { SessionRecord } from '../../platform/session.ts';
import { Connection } from '../connection.ts';
import { knownConnections, overlaps } from '../connections.ts';
import {
  commandFor,
  createAuthenticator,
  createContext,
  createDnsConfigurator,
  loadProfile,
  type ContextOptions,
} from '../context.ts';
import { handleInterrupts } from '../interrupt.ts';
import type { Ui } from '../ui.ts';

/**
 * What `openp2s disconnect` returns for the same state; the two must agree.
 *
 * Wins over the "tunnel died" code below: that the connection is gone is
 * visible anyway, that something is still running is not.
 */
const TEARDOWN_INCOMPLETE_EXIT = 5;

/** The individual problems are already reported through `onWarning`. */
function reportResidue(ui: Ui, name: string | undefined): void {
  ui.line();
  ui.warn(
    'the disconnect did not finish; the session record is kept so the cleanup can be retried',
  );
  ui.hint(
    `Run \`${commandFor('disconnect', name)}\` again, or \`${commandFor('status', name)}\` to see what remains.`,
  );
}

export interface ConnectOptions extends ContextOptions {
  readonly ca?: string;
  readonly clientId?: string;
  /** Which interactive sign-in flow to use. */
  readonly authFlow?: InteractiveFlow;
  readonly scope?: string;
  /** Renew the cached session silently or fail; never start a sign-in. */
  readonly nonInteractive?: boolean;
  readonly openvpnBinary?: string;
  /**
   * Proceed with an OpenVPN whose capabilities cannot be established.
   *
   * Without BUILDINFO beside it, OpenP2S cannot know its USER_PASS_LEN, and a
   * stock build truncates the Entra token silently. So the size check that would
   * catch that is skipped, with a warning.
   */
  readonly allowUnsupportedOpenvpn?: boolean;
  /**
   * Accept the system trust store for a profile that asked for a pinned root.
   *
   * A deliberate downgrade of the profile's trust policy, so it must be asked
   * for; it is never inferred.
   */
  readonly allowSystemTrustStore?: boolean;
  readonly timeout?: number;
  readonly noDns?: boolean;
  /**
   * Send the Azure OCC string and peer-info.
   *
   * Off by default: measurement against a live gateway showed only the patch's
   * buffer sizes are required. See README.md.
   */
  readonly azureCompat?: boolean;
  /** Keep the default route outside the VPN, whatever the gateway or profile says. */
  readonly noDefaultRoute?: boolean;
  /** Route every DNS query over the VPN. Explicit request only. */
  readonly dnsAll?: boolean;
  readonly dnsDomains?: readonly string[];
  readonly verifyName?: string;
}

export async function connectCommand(
  profilePath: string,
  options: ConnectOptions = {},
): Promise<number> {
  if (options.askpass && !process.env['SUDO_ASKPASS']) {
    throw new OpenP2SError(
      '--askpass needs SUDO_ASKPASS to name a program that asks for a password',
      {
        hint: 'For example: SUDO_ASKPASS=/usr/bin/ssh-askpass openp2s connect <profile> --askpass',
      },
    );
  }
  const context = createContext(options);
  const { paths } = context;

  // Refuse to stack a second tunnel on top of a live one. Two openvpn
  // processes fighting over tun0 and the DNS link is not a state worth
  // supporting.
  //
  // Taken atomically, before anything else: reading the session record and
  // then deciding is a race, and two simultaneous connects would both see
  // "nothing running" and both proceed.
  ensurePrivateDir(paths.runtimeDir);
  const lock = new ConnectionLock(paths.lockFile, options.name);
  const acquisition = await lock.acquire(resolve(profilePath));

  if (!acquisition.acquired) {
    const existing = await context.session.read();
    const since = acquisition.heldBy ? ` since ${acquisition.heldBy.acquiredAt}` : '';
    const what = existing ? `already connected to ${existing.gateway}` : 'already connecting';
    throw new OpenP2SError(`${what}${since}`, {
      hint:
        `Run: ${commandFor('disconnect', options.name)}\n` +
        'To keep both, give this one a name of its own:\n' +
        '  openp2s connect <profile> --name <name>',
    });
  }

  // The lock is ours from here on, so every exit path must release it.
  const releaseLock = (): void => lock.release();
  process.once('exit', releaseLock);

  try {
    return await runConnect(context, profilePath, options, lock);
  } catch (error) {
    lock.release();
    throw error;
  }
}

async function runConnect(
  context: ReturnType<typeof createContext>,
  profilePath: string,
  options: ConnectOptions,
  lock: ConnectionLock,
): Promise<number> {
  const { ui, paths } = context;

  // A record left by a crashed run; the lock proved nothing is running.
  if (await context.session.read()) {
    ui.debug('clearing a stale session record');
    await context.session.clear();
  }

  const loaded = await loadProfile(profilePath);
  const profile = options.noDefaultRoute ? withoutDefaultRoutes(loaded) : loaded;
  const binary = locateOpenVpnBinary({
    repoRoot: context.repoRoot,
    ...(options.openvpnBinary ? { override: options.openvpnBinary } : {}),
  });
  const ca = resolveCaPath(options.ca, { gateways: profile.gateways });
  const certificateName = requireCertificateName(profile, options.verifyName);

  // A binary with no BUILDINFO beside it could be anything, including the
  // distribution's own OpenVPN. Its USER_PASS_LEN would then be 128, the
  // token would be truncated, and the gateway would reject a credential that
  // looked fine on this side. Refuse rather than guess.
  if (binary.userPassLen === undefined && !options.allowUnsupportedOpenvpn) {
    throw new OpenP2SError(`cannot establish what ${binary.path} is`, {
      hint:
        'No matching BUILDINFO gives a valid USER_PASS_LEN for this binary.\n' +
        'A stock OpenVPN truncates the Entra access token\n' +
        'and the gateway rejects it, which looks like a server fault.\n\n' +
        'Use the binary from scripts/build-openvpn.sh or the openp2s package,\n' +
        'or pass --allow-unsupported-openvpn to try anyway.',
    });
  }

  await requireLoadableBinary(binary.path, context.runner);

  ui.heading(`Profile: ${profile.name}`);
  ui.fields([
    ['Gateway', profile.gateway],
    ['Certificate name', certificateName],
    ['Authentication', 'Microsoft Entra ID'],
  ]);
  ui.line();

  // The profile asks for a stricter trust policy than this client implements.
  // Connecting anyway would silently substitute a weaker one and report
  // success. `doctor` reports the same profile as a failure; both go through
  // pinnedRootSupport() so they cannot disagree.
  if (pinnedRootSupport(profile, options) === 'unsupported') {
    throw new OpenP2SError(PINNED_ROOT_MESSAGE, { hint: PINNED_ROOT_HINT });
  }
  if (pinnedRootSupport(profile, options) === 'overridden') {
    ui.warn(
      'this profile asks for pinned-root validation; --allow-system-trust-store ' +
        "was given, so OpenP2S's usual certificate validation is used instead",
    );
  }

  if (!ca.pinned) {
    // Not a problem, just less specific: the chain is still verified, against
    // the whole store rather than one pinned root.
    ui.debug(
      `validating against the system CA trust store (${ca.path}) rather than a ` +
        'single pinned root; ensure the system CA certificates are installed and current',
    );
  }

  // Should not happen with the shipped binary, which carries the patch. See
  // the hint below.
  if (options.azureCompat && !binary.azureCompatAvailable) {
    // The shipped binary always carries the patch, so this should be
    // unreachable in a normal install. It stays because --openvpn-binary can
    // point at anything, and "unknown option" from OpenVPN is a worse message.
    throw new OpenP2SError('--experimental-azure-compat needs an OpenVPN built with that support', {
      hint:
        'The OpenVPN shipped with OpenP2S carries it. This binary does not,\n' +
        'so it was built elsewhere or is an older OpenP2S build.\n\n' +
        'Rebuild with: scripts/build-openvpn.sh',
    });
  }

  // Conflicting or pointless DNS options are a mistake, not a preference.
  if (options.noDns && (options.dnsAll || options.dnsDomains?.length)) {
    throw new OpenP2SError('--no-dns cannot be combined with --dns-all or --dns-domain');
  }
  // --dns-domain and --dns-all are accepted for a profile with no DNS servers
  // of its own: the gateway may push some. If it does not, the connection says
  // so once the tunnel is up.
  const dnsRequested = Boolean(options.dnsAll || options.dnsDomains?.length);
  const wantsDns = !options.noDns && (profile.dnsServers.length > 0 || dnsRequested);
  const resolvedActive = !options.noDns && (await isSystemdResolvedActive(context.runner));

  // Fail before authenticating rather than after the tunnel is up. DNS
  // configuration is fatal to a connect (the teardown stops OpenVPN), so
  // warning that "the tunnel will still come up" would be untrue - and for
  // an Azure Private Link profile a tunnel without its DNS is the exact
  // failure mode this client exists to avoid.
  if (wantsDns && !resolvedActive) {
    throw new OpenP2SError('systemd-resolved is not active, but this profile requires split DNS', {
      hint:
        'The profile supplies DNS servers, or --dns-domain or --dns-all asked for\n' +
        'them, and without systemd-resolved they cannot be applied. Private names\n' +
        'would resolve through your public resolver, which is what breaks Azure\n' +
        'Private Link.\n\n' +
        'Start it:      sudo systemctl enable --now systemd-resolved\n' +
        'On Debian, install it first:  sudo apt install systemd-resolved\n' +
        `Or connect without DNS configuration:  ${commandFor('connect <profile>', options.name)} --no-dns`,
    });
  }

  // Servers the gateway pushes need systemd-resolved as much as the profile's
  // do. A profile with neither servers nor a DNS option has never required it,
  // so without it such a connect goes ahead as before, ignoring what is pushed,
  // rather than failing once the tunnel is already up.
  const skipDns = options.noDns || !resolvedActive;

  if (!context.elevator.isRoot) {
    ui.debug(context.elevator.describe());
  }

  const authenticator = createAuthenticator(context, profile, {
    ...(options.clientId ? { clientId: options.clientId } : {}),
    ...(options.authFlow ? { flow: options.authFlow } : {}),
    ...(options.scope ? { scope: options.scope } : {}),
    ...(options.nonInteractive ? { nonInteractive: true } : {}),
  });

  const connection = new Connection({
    profile,
    profilePath: resolve(profilePath),
    ...(options.name ? { connectionName: options.name } : {}),
    paths,
    binary,
    caPath: ca.path,
    ...(ca.inlinePem ? { inlineCa: ca.inlinePem } : {}),
    authenticator,
    dns: createDnsConfigurator(context),
    elevator: context.elevator,
    connectTimeoutMs: (options.timeout ?? 90) * 1000,
    verb: ui.isVerbose ? 4 : 3,
    verifyName: certificateName,
    ...(options.azureCompat ? { azureCompat: true } : {}),
    ...(options.noDefaultRoute ? { noDefaultRoute: true } : {}),
    ...(skipDns ? { skipDns: true } : {}),
    ...(options.dnsAll ? { dnsAllDomains: true } : {}),
    ...(options.dnsDomains ? { extraDnsDomains: options.dnsDomains } : {}),
    // Unknown only with --allow-unsupported-openvpn: anything else was refused above.
    credentialLimits:
      binary.userPassLen === undefined ? 'unknown' : { userPassLen: binary.userPassLen },
    events: {
      onAuthenticated: (outcome) => {
        ui.ok(
          outcome.fromCache
            ? `Authenticated using cached Entra session${outcome.account ? ` (${outcome.account})` : ''}`
            : `Authenticated${outcome.account ? ` as ${outcome.account}` : ''}`,
        );
      },
      onTunnelUp: (details) => {
        ui.ok('Azure VPN gateway certificate verified');
        ui.ok('VPN connected');
        if (details.assignedAddress) {
          ui.ok(`Assigned ${details.assignedAddress}`);
        }
        if (details.pushedRoutes.length > 0) {
          ui.ok(
            `Installed ${details.pushedRoutes.length} Azure route${details.pushedRoutes.length === 1 ? '' : 's'}`,
          );
        }
      },
      onReconnected: () => ui.ok('VPN reconnected'),
      onDnsConfigured: () =>
        ui.ok(options.dnsAll ? 'Configured VPN-wide DNS (~.)' : 'Configured split DNS'),
      onWarning: (message) => ui.warn(message),
      onLogLine: (line) => ui.debug(line),
    },
  });

  // Signal handling is installed before connect() so that Ctrl+C during the
  // device-code wait tears down just as cleanly as Ctrl+C once connected.
  let stopping: Promise<number> | undefined;
  const stop = async (signal: NodeJS.Signals): Promise<number> => {
    ui.line();
    ui.line(`Received ${signal}, disconnecting...`);
    await connection.disconnect();
    lock.release();
    if (connection.hasResidue) {
      reportResidue(ui, options.name);
      return TEARDOWN_INCOMPLETE_EXIT;
    }
    ui.ok('Disconnected');
    return 0;
  };
  const shutdown = (signal: NodeJS.Signals): void => {
    stopping = stop(signal).catch(() => {
      lock.release();
      return 1;
    });
    // A sign-in still waiting for the user would otherwise keep us alive.
    void stopping.then((code) => process.exit(code));
  };

  handleInterrupts(process, {
    begin: shutdown,
    acknowledge: (seconds) =>
      ui.line(`Still disconnecting. If this hangs, Ctrl+C will quit in ${seconds}s.`),
    quit: () => {
      ui.warn('quitting before the disconnect finished; OpenVPN may still be running');
      ui.hint('Run `openp2s disconnect` to finish it, or `openp2s status` to see what remains.');
      process.exit(TEARDOWN_INCOMPLETE_EXIT);
    },
  });
  // Sent by `openp2s reconnect`.
  process.on('SIGUSR2', () => connection.requestReconnect());

  let record: SessionRecord;
  try {
    record = await connection.connect();
  } catch (error) {
    // Stopping OpenVPN makes connect() fail too; that is not worth reporting.
    if (stopping) return await stopping;
    if (options.nonInteractive && connection.renewalError && !connection.hasResidue) {
      throw connection.renewalError;
    }
    throw error;
  }

  ui.line();
  ui.heading('Connected');
  ui.fields([
    ['Interface', record.interfaceName ?? 'unknown'],
    ['Address', record.assignedAddress ?? 'unknown'],
    ['DNS servers', record.dnsServers.length > 0 ? [...record.dnsServers] : undefined],
    [
      'DNS domains',
      record.dnsDomains.length > 0 ? record.dnsDomains.map((d) => `~${d}`) : undefined,
    ],
  ]);
  ui.line();
  for (const warning of overlaps(record, options.name, await knownConnections(ui)))
    ui.warn(warning);
  ui.line('Press Ctrl+C to disconnect.');

  // Hold the foreground until openvpn exits, whether that is because the user
  // pressed Ctrl+C, another terminal ran `openp2s disconnect`, or the gateway
  // dropped us.
  const exit = await connection.waitForExit();
  if (stopping) return await stopping;

  // `openp2s disconnect` stamps the session record before it signals OpenVPN,
  // so a requested shutdown can be told apart from the tunnel dying. Without
  // that, a perfectly normal disconnect from another terminal would be
  // reported here as a failure.
  const finalRecord = await context.session.read();
  const requested = Boolean(finalRecord?.disconnectRequestedAt);

  await connection.cleanup();
  lock.release();

  if (requested) {
    if (connection.hasResidue) {
      reportResidue(ui, options.name);
      return TEARDOWN_INCOMPLETE_EXIT;
    }
    ui.line();
    ui.ok('Disconnected');
    return 0;
  }

  if (options.nonInteractive && connection.renewalError && !connection.hasResidue) {
    return connection.renewalError.exitCode;
  }

  ui.line();
  ui.warn(
    exit.signal
      ? `openvpn terminated unexpectedly on ${exit.signal}`
      : `openvpn exited unexpectedly with code ${exit.code ?? 'unknown'}`,
  );
  if (connection.hasResidue) {
    reportResidue(ui, options.name);
    return TEARDOWN_INCOMPLETE_EXIT;
  }
  ui.ok('Cleaned up');
  // An unrequested loss of the tunnel is a failure even if OpenVPN happened
  // to exit cleanly: the connection the user asked for is gone.
  return 4;
}
