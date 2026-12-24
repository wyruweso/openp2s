/**
 * Connection orchestration.
 *
 * Owns the ordering and, more importantly, the teardown. The sequence is:
 *
 *   authenticate -> write credentials -> write config -> start openvpn
 *     -> wait for the tunnel -> configure split DNS -> hold
 *
 * Every step records what it brought up in `EstablishedState`, and `cleanup()`
 * hands that to the shared `teardownConnection()`. That is what makes the
 * failure paths uniform: it does not matter whether we fell over during DNS
 * setup, or the user pressed Ctrl+C while waiting for a device code, or openvpn
 * died - the same teardown runs, and the token file is always removed.
 *
 * Deliberately not a stack of undo closures unwound in reverse: teardown order
 * is not setup order reversed - DNS is configured after OpenVPN starts and must
 * be reverted only once OpenVPN is confirmed gone. That policy lives in
 * teardown.ts, shared with `openp2s disconnect`.
 *
 * Cleanup is idempotent and never throws, because it also runs from signal
 * handlers where there is nobody left to catch anything.
 */

import { setTimeout as sleep } from 'node:timers/promises';
import type { AuthOutcome, TokenSource } from '../auth/entra.ts';
import { groupTokenWarning } from '../auth/groupToken.ts';
import { RuntimeCredentials, writePrivateFile } from '../auth/runtimeCredentials.ts';
import {
  AuthError,
  AuthUnreachableError,
  describeError,
  OpenP2SError,
  TunnelError,
} from '../errors.ts';
import { AZURE_USERNAME } from '../openvpn/azureCompat.ts';
import { ManagementServer, supportsMultilinePassword } from '../openvpn/management.ts';
import {
  assertTokenFits,
  tokenPressureWarning,
  unknownLimitWarning,
  type CredentialLimits,
} from '../auth/tokenLimits.ts';
import type { OpenVpnBinary } from '../openvpn/binary.ts';
import {
  canExclude,
  renderOpenVpnConfig,
  usesLocalGateway,
  type CredentialDelivery,
} from '../openvpn/config.ts';
import {
  OpenVpnProcess,
  pushedRouteCovers,
  type ConnectionStage,
  type ProcessSpawner,
  type TunnelDetails,
} from '../openvpn/process.ts';
import {
  dnsCovers,
  mergeDnsServers,
  privateLinkWarning,
  type DnsConfigurator,
} from '../network/dns.ts';
import { interfaceIndex } from '../network/links.ts';
import type { AzureVpnProfile } from '../profile/types.ts';
import { ensurePrivateDir, type OpenP2SPaths } from '../platform/paths.ts';
import type { Elevator } from '../platform/privilege.ts';
import { processStartTime, type ProcessIdentity } from '../platform/lock.ts';
import { SessionStore, type SessionRecord } from '../platform/session.ts';
import { commandFor } from './context.ts';
import { teardownConnection, type TeardownResult } from './teardown.ts';

export interface ConnectionEvents {
  onAuthenticated?: (outcome: AuthOutcome) => void;
  onTunnelUp?: (details: TunnelDetails) => void;
  onReconnected?: (details: TunnelDetails) => void;
  onDnsConfigured?: (servers: readonly string[], domains: readonly string[]) => void;
  onLogLine?: (line: string) => void;
  onWarning?: (message: string) => void;
}

export interface ConnectionOptions {
  readonly profile: AzureVpnProfile;
  /** Where it was read from, for the session record. */
  readonly profilePath?: string;
  readonly connectionName?: string;
  readonly paths: OpenP2SPaths;
  readonly binary: OpenVpnBinary;
  readonly caPath: string;
  /** Roots to embed in the config instead of naming caPath. */
  readonly inlineCa?: string;
  readonly authenticator: TokenSource;
  readonly dns: DnsConfigurator;
  readonly elevator: Elevator;
  readonly events?: ConnectionEvents;
  readonly spawner?: ProcessSpawner;
  readonly connectTimeoutMs?: number;
  readonly verb?: number;
  /** Ignore a default route the gateway pushes. */
  readonly noDefaultRoute?: boolean;
  readonly verifyName?: string | undefined;
  /** Skip applying DNS settings, for users who manage resolution themselves. */
  readonly skipDns?: boolean;
  /** Route every DNS query over the VPN (`~.`). Explicit request only. */
  readonly dnsAllDomains?: boolean;
  /** Extra routing domains beyond those in the profile. */
  readonly extraDnsDomains?: readonly string[];
  /** How long openvpn gets to exit on SIGTERM before SIGKILL. */
  readonly stopGracePeriodMs?: number;
  /** Send the Azure OCC string and peer-info. Off by default. */
  readonly azureCompat?: boolean;
  /**
   * Force the 0600 credentials file instead of the management socket.
   *
   * The management socket is preferred and chosen automatically when the
   * binary supports it; this is an escape hatch.
   */
  readonly useCredentialsFile?: boolean;
  /** Credential size limits reported by the build. 'unknown' skips the size check. */
  readonly credentialLimits?: CredentialLimits | 'unknown';
  /** How long, and how often, a reconnect asks an Entra it cannot reach. */
  readonly renewalRetry?: { readonly windowMs: number; readonly intervalMs: number };
  /**
   * Probe mode: run unprivileged, stop once the protocol exchange has gone as
   * far as it can without root, and report the stage reached.
   *
   * Never configures DNS, never writes a session record, never touches the
   * host's network state.
   */
  readonly probe?: boolean;
}

/** Long enough for a laptop to rejoin its network after sleep. */
const RENEWAL_RETRY = { windowMs: 60_000, intervalMs: 5_000 };

/** What the connection actually brought up, for teardown to undo. */
interface EstablishedState {
  credentialsPath?: string;
  managementSocketPath?: string;
  configPath?: string;
  interfaceName?: string;
  /** The link DNS was applied to; see TunnelDetails.linkGeneration. */
  dnsLinkGeneration?: number;
  interfaceIndex?: number | undefined;
  dnsConfigured: boolean;
}

export class Connection {
  private readonly options: ConnectionOptions;
  private readonly credentials: RuntimeCredentials;
  private readonly session: SessionStore;
  private tunnel: OpenVpnProcess | undefined;
  private management: ManagementServer | undefined;
  /** OpenVPN's own process, as it reported it. The child is sudo's. */
  private openvpn: ProcessIdentity | undefined;
  private cleaning: Promise<void> | undefined;
  private pendingReconnect: TunnelDetails | undefined;
  private handlingReconnect = false;
  private sessionUpdates: Promise<unknown> = Promise.resolve();
  private readonly established: EstablishedState = { dnsConfigured: false };
  /** Set when a teardown could not finish; the caller must not forget us. */
  private teardownIncomplete = false;
  private renewalFailure: AuthError | undefined;

  constructor(options: ConnectionOptions) {
    this.options = options;
    this.credentials = new RuntimeCredentials({
      directory: options.paths.runtimeDir,
      credentialsPath: options.paths.credentialsFile,
      user: options.paths.user,
    });
    this.session = new SessionStore(options.paths.sessionFile);
  }

  get details(): TunnelDetails | undefined {
    return this.tunnel?.details;
  }

  /**
   * Bring the connection up. Throws on any failure, after cleaning up.
   *
   * Note the try/catch: a caller that gets an exception from connect() can
   * assume teardown already happened, so it only has to report.
   */
  async connect(): Promise<SessionRecord> {
    try {
      return await this.run();
    } catch (error) {
      await this.cleanup();
      throw error;
    }
  }

  /** Does nothing when credentials come from a file, which has no management socket. */
  requestReconnect(): void {
    this.management?.requestReconnect();
  }

  private async run(): Promise<SessionRecord> {
    const { profile, paths, binary, events } = this.options;

    // A Graph token works well beyond this gateway, so it never goes to a peer
    // whose certificate name is unchecked. connect always has a name by now;
    // this catches a probe of a host the name rule does not cover.
    if (profile.auth.enableGroupToken && !this.options.verifyName) {
      throw new OpenP2SError(
        `${profile.gateway} has no certificate name to check, so its group token cannot be sent`,
        {
          hint:
            'Pass the name with --verify-name. To find it first, probe a copy of the\n' +
            'profile with <enablegrouptoken> set to false, which sends only the VPN token.',
        },
      );
    }

    ensurePrivateDir(paths.runtimeDir);

    // ---- 1. Entra -------------------------------------------------------
    const outcome = await this.options.authenticator.acquireToken();
    events?.onAuthenticated?.(outcome);
    if (outcome.groupTokenFailure) {
      events?.onWarning?.(groupTokenWarning(outcome.groupTokenFailure));
    }

    // Measure the token before handing it anywhere. OpenVPN would truncate a
    // token past USER_PASS_LEN silently, and the resulting AUTH_FAILED gives
    // no hint at the real cause.
    const limits = this.options.credentialLimits;
    if (limits === 'unknown') {
      events?.onWarning?.(unknownLimitWarning(outcome.accessToken));
    } else if (limits) {
      assertTokenFits(outcome.accessToken, limits);
      const pressure = tokenPressureWarning(outcome.accessToken, limits);
      if (pressure) events?.onWarning?.(pressure);
    } else {
      assertTokenFits(outcome.accessToken);
      const pressure = tokenPressureWarning(outcome.accessToken);
      if (pressure) events?.onWarning?.(pressure);
    }

    // ---- 2. credential delivery -----------------------------------------
    // Preferred: a private management socket, so the token stays in process
    // memory and no file is ever created. Requires OpenVPN >= 2.7.2, whose
    // management interface accepts a multi-line base64 password; older
    // builds cap a parameter at 256 bytes and cannot carry a token.
    const canUseManagement =
      !this.options.useCredentialsFile && supportsMultilinePassword(binary.upstreamVersion);

    let credentials: CredentialDelivery;
    let credentialsPath: string | undefined;
    let managementSocket: string | undefined;

    if (canUseManagement) {
      const server = new ManagementServer({
        socketPath: paths.managementSocket,
        credentials: { username: AZURE_USERNAME, password: outcome.accessToken },
        refreshPassword: () => this.currentToken(outcome),
        onPid: (pid) => {
          const startTime = processStartTime(pid);
          if (startTime !== undefined) this.openvpn = { pid, startTime };
        },
        onRefreshFailed: (error) => {
          if (this.cleaning) return;
          // Management stops OpenVPN here. Its exit status loses the reason.
          if (error instanceof AuthError) this.renewalFailure = error;
          events?.onWarning?.(
            `could not get a current Entra token to reconnect with: ${describeError(error)}. ` +
              'Stopping OpenVPN; run connect again.',
          );
        },
        ...(events?.onLogLine ? { onDebug: events.onLogLine } : {}),
      });
      await server.start();
      this.management = server;
      managementSocket = server.path;
      credentials = { kind: 'management', socketPath: server.path };
      this.established.managementSocketPath = server.path;
    } else {
      events?.onWarning?.(
        binary.upstreamVersion
          ? `OpenVPN ${binary.upstreamVersion} predates the multi-line management ` +
              'password (2.7.2); falling back to a 0600 credentials file'
          : "this OpenVPN's version is unknown, so it may not support the multi-line management " +
              'password (2.7.2); using a 0600 credentials file',
      );
      await this.credentials.write(outcome.accessToken);
      credentialsPath = this.credentials.path;
      credentials = { kind: 'file', path: this.credentials.path };
      this.established.credentialsPath = this.credentials.path;
    }

    const cannotExclude = profile.excludeRoutes.filter((route) => !canExclude(route));
    if (cannotExclude.length > 0) {
      events?.onWarning?.(
        `cannot keep ${cannotExclude.map((route) => route.cidr).join(', ')} outside the VPN: ` +
          'only IPv4 networks can be excluded',
      );
    }

    // ---- 3. openvpn -----------------------------------------------------
    let tunnel = await this.startOpenVpn(credentials);

    if (this.options.probe) {
      // Unprivileged: openvpn cannot open the tun device, so wait for the
      // furthest stage that does not need root and then stop.
      await tunnel.waitForStage('push', this.options.connectTimeoutMs ?? 60_000);
      return this.probeRecord(outcome.account);
    }

    let details = await tunnel.waitForConnection();
    const { gatewayAddress } = details;
    if (
      gatewayAddress &&
      !usesLocalGateway(profile) &&
      details.pushedRoutes.some((route) => pushedRouteCovers(route, gatewayAddress))
    ) {
      // Forced tunnelling set on the gateway. It is only known now, and this
      // tunnel has just cut itself off, so start again with a way around it.
      events?.onLogLine?.('a pushed route covers the gateway itself; connecting again around it');
      await tunnel.stop(this.options.stopGracePeriodMs);
      if (!tunnel.isGone) throw new TunnelError('could not restart openvpn');
      this.openvpn = undefined;
      tunnel = await this.startOpenVpn(credentials, true);
      details = await tunnel.waitForConnection();
    }
    events?.onTunnelUp?.(details);

    // ---- 4. split DNS, only once the interface actually exists ----------
    const dnsServers = await this.applyDns(details);

    // ---- 5. session record ----------------------------------------------
    const record: SessionRecord = {
      version: 1,
      profileName: profile.name,
      gateway: profile.gateway,
      ...this.processFields(),
      ownerPid: process.pid,
      ownerStartTime: this.management ? processStartTime(process.pid) : undefined,
      interfaceName: details.interfaceName,
      interfaceIndex: this.established.interfaceIndex,
      assignedAddress: details.assignedAddress,
      ...this.dnsFields(dnsServers),
      pushedRoutes: details.pushedRoutes,
      includeRoutes: profile.includeRoutes.map((route) => route.cidr),
      account: outcome.account,
      profilePath: this.options.profilePath,
      connectedAt: new Date().toISOString(),
      openvpn: {
        path: this.options.binary.path,
        version: this.options.binary.upstreamVersion,
        commit: this.options.binary.upstreamCommit,
        patchStack: this.options.binary.patchStack,
        binarySha256: this.options.binary.binarySha256,
        userPassLen: this.options.binary.userPassLen,
        azureCompatAvailable: this.options.binary.azureCompatAvailable,
      },
      credentialsPath: credentialsPath ?? '',
      managementSocket: managementSocket ?? '',
      configPath: paths.configFile,
    };

    // Ctrl+C while DNS was being applied: the teardown has already run, and a
    // record written now would outlive the connection.
    if (this.cleaning) throw new TunnelError('the connection was interrupted');
    await this.session.write(record);

    tunnel.on('restarting', () => {
      events?.onWarning?.('the tunnel dropped; OpenVPN is reconnecting');
      this.updateSession({ reconnecting: true }).catch((error: unknown) =>
        events?.onLogLine?.(`could not update the session record: ${describeError(error)}`),
      );
    });
    tunnel.on('reconnected', (current) => {
      this.queueReconnect(current);
    });

    return record;
  }

  /** Write the config, which embeds the tls-auth key and so is 0600, and run OpenVPN. */
  private async startOpenVpn(
    credentials: CredentialDelivery,
    guardGateway = false,
  ): Promise<OpenVpnProcess> {
    const { profile, paths, binary, events } = this.options;
    const config = renderOpenVpnConfig({
      profile,
      credentials,
      caPath: this.options.caPath,
      ...(this.options.inlineCa ? { inlineCa: this.options.inlineCa } : {}),
      verb: this.options.verb ?? 3,
      verifyName: this.options.verifyName,
      ...(this.options.noDefaultRoute ? { noDefaultRoute: true } : {}),
      ...(this.options.azureCompat !== undefined ? { azureCompat: this.options.azureCompat } : {}),
      // Probe mode is enforced in the config, not by the privilege level:
      // `dev null` + route-noexec + ifconfig-noexec, so the run cannot alter
      // the host even under sudo. See RenderOptions.probe.
      ...(this.options.probe
        ? { probe: true }
        : guardGateway
          ? { guardGateway }
          : { keepLink: this.canKeepLink() }),
    });
    await writePrivateFile(paths.configFile, config);
    this.established.configPath = paths.configFile;

    // No environment is passed at all any more: every Azure-specific setting
    // is a directive inside the config file, which sidesteps sudo's
    // env_reset policy entirely.
    const plan = this.options.elevator.planNetworkOnly(binary.path, ['--config', paths.configFile]);

    const tunnel = new OpenVpnProcess({
      command: plan.command,
      args: plan.args,
      elevated: plan.elevated,
      identity: () => this.openvpn,
      requestStop: () => this.management?.requestStop() ?? false,
      connectTimeoutMs: this.options.connectTimeoutMs ?? 90_000,
      ...(this.options.noDefaultRoute ? { noDefaultRoute: true } : {}),
      ...(this.options.spawner ? { spawner: this.options.spawner } : {}),
      ...(events?.onLogLine ? { onLogLine: events.onLogLine } : {}),
    });

    // Ctrl+C may have torn everything down in the meantime.
    if (this.cleaning) throw new TunnelError('the connection was interrupted');
    this.tunnel = tunnel;
    tunnel.start();
    return tunnel;
  }

  /** Routing domains for the VPN's resolvers, apart from `~.`. */
  private get routedDomains(): string[] {
    return [...this.options.profile.dnsSuffixes, ...(this.options.extraDnsDomains ?? [])];
  }

  /**
   * Whether the interface can stay up while OpenVPN reconnects.
   *
   * Its DNS stays with it, and those resolvers are behind the tunnel that is
   * down. If they were also the ones asked for the gateway or for Entra, the
   * tunnel could never come back. Nor could it if a route kept pointing at the
   * router of a network this machine has since left.
   */
  private canKeepLink(): boolean {
    const { profile, skipDns, dnsAllDomains } = this.options;
    const needed = [...profile.gateways, new URL(profile.auth.authority).hostname];
    if (usesLocalGateway(profile)) return false;
    return Boolean(skipDns) || !dnsCovers(needed, this.routedDomains, dnsAllDomains ?? false);
  }

  /**
   * Point the tunnel's link at the VPN's DNS: the profile's servers, then the
   * ones the gateway pushed. Returns the servers applied, or none.
   *
   * Called again when a reconnect came back with a new tun device, because
   * systemd-resolved forgets what it knew about the old one. The gateway sends
   * a fresh PUSH_REPLY with it, so its servers are read again too.
   */
  private async applyDns(details: TunnelDetails): Promise<readonly string[]> {
    const { profile, events } = this.options;
    if (this.options.skipDns) return [];

    const servers = mergeDnsServers(profile.dnsServers, details.pushedDnsServers);
    if (servers.length === 0) {
      // Accepted at startup because the gateway might have supplied servers.
      // It did not, so the request cannot be honoured; the tunnel is still up.
      if (this.options.dnsAllDomains || this.options.extraDnsDomains?.length) {
        events?.onWarning?.(
          'neither the profile nor the gateway supplied a DNS server, so --dns-domain and ' +
            '--dns-all have nothing to route queries to; private names will resolve through ' +
            'your normal resolver',
        );
      }
      return [];
    }

    if (!details.interfaceName) {
      // Should not happen: openvpn logs the device before completing
      // initialisation. Warn rather than fail, since the tunnel itself is up.
      events?.onWarning?.(
        'the tunnel is up but OpenVPN did not report an interface name; ' +
          'skipping DNS configuration',
      );
      return [];
    }

    const { interfaceName, linkGeneration } = details;
    this.established.interfaceIndex = interfaceIndex(interfaceName);
    const domains = this.routedDomains;

    const warning = privateLinkWarning(servers, domains, this.options.dnsAllDomains ?? false);
    if (warning) events?.onWarning?.(warning);

    await this.options.dns.configure(interfaceName, servers, domains, {
      allDomains: this.options.dnsAllDomains ?? false,
    });
    this.established.dnsConfigured = true;
    this.established.interfaceName = interfaceName;
    this.established.dnsLinkGeneration = linkGeneration;
    events?.onDnsConfigured?.(servers, profile.dnsSuffixes);
    return servers;
  }

  /** The process to record, signal and watch: OpenVPN if known, or else the child. */
  private processFields(): Pick<SessionRecord, 'openvpnPid' | 'openvpnStartTime' | 'pidIsSudo'> {
    if (this.openvpn) {
      return { openvpnPid: this.openvpn.pid, openvpnStartTime: this.openvpn.startTime };
    }
    const pid = this.tunnel?.pid;
    return {
      openvpnPid: pid,
      ...(this.tunnel?.childIsSudo ? { pidIsSudo: true } : {}),
      openvpnStartTime: pid === undefined ? undefined : processStartTime(pid),
    };
  }

  /** What the session record says about DNS, given the servers applied. */
  private dnsFields(servers: readonly string[]): Pick<SessionRecord, 'dnsServers' | 'dnsDomains'> {
    const applied = servers.length > 0;
    return {
      dnsServers: [...servers],
      dnsDomains: applied ? (this.options.dnsAllDomains ? ['.'] : this.routedDomains) : [],
    };
  }

  /**
   * Change the session record, unless it is no longer this process's to change.
   *
   * `openp2s disconnect` in another terminal stamps the record and then removes
   * it. A record that has gone must not come back, and a stamped one must keep
   * its stamp. The stamp could still land between this read and write, because
   * nothing locks the file across processes, but the window is very small.
   *
   * One at a time, so a drop and the reconnect after it cannot swap places.
   */
  private updateSession(changes: Partial<SessionRecord>): Promise<boolean> {
    const update = this.sessionUpdates.then(async () => {
      if (this.cleaning) return false;
      const current = await this.session.read();
      if (!current || current.disconnectRequestedAt) return false;
      await this.session.write({ ...current, ...changes });
      return true;
    });
    this.sessionUpdates = update.catch(() => undefined);
    return update;
  }

  /**
   * Handle reconnects one at a time, keeping only the newest that is waiting.
   *
   * On an unstable network OpenVPN can come back again while sudo is still
   * configuring DNS for the last attempt. Run side by side, whichever finished
   * last would decide what the record says. The details are copied because
   * OpenVpnProcess goes on changing its own.
   */
  private queueReconnect(details: TunnelDetails): void {
    this.pendingReconnect = { ...details };
    if (this.handlingReconnect) return;
    this.handlingReconnect = true;
    void this.drainReconnects();
  }

  private async drainReconnects(): Promise<void> {
    while (this.pendingReconnect) {
      const details = this.pendingReconnect;
      this.pendingReconnect = undefined;
      await this.handleReconnect(details);
    }
    this.handlingReconnect = false;
  }

  /**
   * Restore what a reconnect lost. Never throws: this runs from an event, and
   * the tunnel is up either way.
   *
   * The tunnel's new details go in the record first, whatever then happens with
   * DNS, because `status` and `disconnect` rely on them. A DNS failure is reported
   * loudly, because private names then silently resolve through public DNS.
   */
  private async handleReconnect(details: TunnelDetails): Promise<void> {
    const events = this.options.events;

    try {
      const updated = await this.updateSession({
        interfaceName: details.interfaceName,
        interfaceIndex: details.interfaceName ? interfaceIndex(details.interfaceName) : undefined,
        assignedAddress: details.assignedAddress,
        pushedRoutes: details.pushedRoutes,
        reconnecting: undefined,
      });
      if (!updated) return;
    } catch (error) {
      // Restoring DNS matters more than the record, so carry on.
      events?.onWarning?.(
        `the tunnel reconnected but the session record could not be updated: ${describeError(error)}`,
      );
    }

    const { dnsConfigured, dnsLinkGeneration } = this.established;
    if (dnsConfigured && dnsLinkGeneration === details.linkGeneration) {
      events?.onReconnected?.(details);
      return;
    }

    // The old link has gone, and resolved dropped its settings with it. Until DNS
    // is applied to the new one there is nothing here for a teardown to revert.
    this.established.dnsConfigured = false;
    if (details.interfaceName) this.established.interfaceName = details.interfaceName;

    let applied: readonly string[] = [];
    let failure: unknown;
    try {
      applied = await this.applyDns(details);
    } catch (error) {
      failure = error;
    }

    // A newer reconnect is waiting, so this link has gone too. Whether it could be
    // configured no longer matters, and the newer one will set the record straight.
    if (this.pendingReconnect) return;

    try {
      await this.updateSession({
        ...this.dnsFields(applied),
        dnsFailure: failure === undefined ? undefined : describeError(failure),
      });
    } catch (error) {
      events?.onWarning?.(
        `the tunnel reconnected but the session record could not be updated: ${describeError(error)}`,
      );
    }

    if (failure !== undefined) {
      events?.onWarning?.(
        `the tunnel reconnected but VPN DNS could not be restored: ${describeError(failure)}. ` +
          'Private names will not resolve correctly. Press Ctrl+C and connect again.',
      );
      return;
    }
    events?.onReconnected?.(details);
  }

  /**
   * A token for a reconnect. Same checks as the first, and never signs in.
   *
   * It keeps the account and kind of credential the session started with. If it
   * cannot, this rejects and OpenVPN stops. An Entra that cannot be reached is
   * asked again for a while first: the network is often not back yet either.
   */
  private async currentToken(session: AuthOutcome): Promise<string> {
    const { credentialLimits } = this.options;
    const { windowMs, intervalMs } = this.options.renewalRetry ?? RENEWAL_RETRY;
    const deadline = Date.now() + windowMs;
    for (;;) {
      try {
        const outcome = await this.options.authenticator.acquireTokenSilently(session);
        if (credentialLimits !== 'unknown') assertTokenFits(outcome.accessToken, credentialLimits);
        return outcome.accessToken;
      } catch (error) {
        const retry = error instanceof AuthUnreachableError && Date.now() < deadline;
        if (!retry || this.cleaning) throw error;
        this.options.events?.onLogLine?.(`${describeError(error)}; trying again`);
      }
      await sleep(intervalMs, undefined, { ref: false });
    }
  }

  /**
   * Leave behind enough for `openp2s disconnect` to finish the job.
   *
   * The session record is normally written only once the tunnel is up and DNS
   * is configured. But a connect can fail *after* OpenVPN has started - the
   * tunnel never comes up, or DNS setup fails - and then fail again trying to
   * stop it. Without this, the foreground process exits reporting an error
   * while an OpenVPN it spawned is still running, and the next
   * `openp2s disconnect` says "Not connected" because no record was ever
   * written.
   *
   * So an incomplete teardown always leaves a record, whether or not one
   * existed before. It describes what is actually outstanding rather than a
   * healthy connection: `status` reports it as stale or disconnecting, and
   * `disconnect` has the pid, the interface and the paths it needs.
   */
  private async writeRecoveryRecord(result: TeardownResult): Promise<void> {
    const profile = this.options.profile;

    try {
      const existing = await this.session.read();
      const dnsRemains = this.established.dnsConfigured && !result.dnsCleared;
      const record: SessionRecord = {
        version: 1,
        profileName: existing?.profileName ?? profile.name,
        profilePath: existing?.profilePath ?? this.options.profilePath,
        gateway: existing?.gateway ?? profile.gateway,
        ...(result.tunnelStopped ? { openvpnPid: undefined } : this.processFields()),
        ownerPid: process.pid,
        interfaceName: this.established.interfaceName,
        interfaceIndex: this.established.interfaceIndex,
        assignedAddress: existing?.assignedAddress,
        // Only what is still installed. DNS that was reverted, or never applied,
        // must not be described as outstanding, or no retry could ever finish.
        dnsServers: dnsRemains ? (existing?.dnsServers ?? profile.dnsServers) : [],
        dnsDomains: dnsRemains ? (existing?.dnsDomains ?? profile.dnsSuffixes) : [],
        pushedRoutes: existing?.pushedRoutes ?? [],
        includeRoutes: existing?.includeRoutes ?? [],
        account: existing?.account,
        connectedAt: existing?.connectedAt ?? new Date().toISOString(),
        credentialsPath: result.tunnelStopped ? '' : (this.established.credentialsPath ?? ''),
        managementSocket: result.tunnelStopped ? '' : (this.established.managementSocketPath ?? ''),
        configPath: result.tunnelStopped ? '' : (this.established.configPath ?? ''),
      };

      await this.session.write(record);
      this.options.events?.onWarning?.(
        `a session record was kept so \`${commandFor('disconnect', this.options.connectionName)}\` can finish the cleanup`,
      );
    } catch (error) {
      // Nothing else to try, and cleanup must not fail. Say so, because the
      // user is now the only one who can finish this.
      this.options.events?.onWarning?.(
        `could not record what is still running: ${describeError(error)}. ` +
          'Check `ps` for openvpn and `resolvectl status` for leftover DNS.',
      );
    }
  }

  /** Summarise a probe run without writing any session state. */
  private probeRecord(account: string | undefined): SessionRecord {
    const details = this.tunnel?.details;
    return {
      version: 1,
      profileName: this.options.profile.name,
      gateway: this.options.profile.gateway,
      openvpnPid: undefined,
      ownerPid: process.pid,
      interfaceName: details?.interfaceName,
      assignedAddress: details?.assignedAddress,
      dnsServers: [],
      dnsDomains: [],
      pushedRoutes: details?.pushedRoutes ?? [],
      includeRoutes: [],
      account,
      connectedAt: new Date().toISOString(),
      credentialsPath: '',
      managementSocket: '',
      configPath: '',
    };
  }

  /** Stage reached, for probe reporting. */
  get stage(): ConnectionStage {
    return this.tunnel?.details.stage ?? 'start';
  }

  get failureReason(): string | undefined {
    return this.tunnel?.details.failureReason;
  }

  get renewalError(): AuthError | undefined {
    return this.renewalFailure;
  }

  /** The gateway certificate's CN, once verified. */
  get certificateName(): string | undefined {
    return this.tunnel?.details.certificateName;
  }

  get tlsCipher(): string | undefined {
    return this.tunnel?.details.tlsCipher;
  }

  /** DNS servers the gateway pushed, for probe reporting. */
  get pushedDnsServers(): readonly string[] {
    return this.tunnel?.details.pushedDnsServers ?? [];
  }

  /** Resolve when openvpn exits, so the CLI can hold the foreground. */
  async waitForExit(): Promise<{ code: number | null; signal: string | null }> {
    const tunnel = this.tunnel;
    if (!tunnel || tunnel.hasExited) {
      return { code: null, signal: null };
    }
    return await new Promise((resolve) => {
      tunnel.once('exit', resolve);
    });
  }

  /**
   * Undo everything. Idempotent, and never throws.
   *
   * Delegates to the shared `teardownConnection()` so that Ctrl+C here and
   * `openp2s disconnect` from another terminal follow exactly the same
   * policy - in particular, DNS is reverted only once the tunnel is confirmed
   * gone. An LIFO unwind of the setup steps would get that backwards, because
   * DNS is configured after OpenVPN starts and would therefore be undone
   * first.
   *
   * Every caller waits for the same teardown: Ctrl+C can arrive while a failed
   * connect is already cleaning up.
   */
  cleanup(): Promise<void> {
    this.cleaning ??= this.tearDown();
    return this.cleaning;
  }

  private async tearDown(): Promise<void> {
    const tunnel = this.tunnel;
    const events = this.options.events;

    const result = await teardownConnection(
      {
        ...this.processFields(),
        interfaceName: this.established.interfaceName,
        interfaceIndex: this.established.interfaceIndex,
        dnsConfigured: this.established.dnsConfigured,
        artifacts: [
          this.established.credentialsPath
            ? { label: 'credentials', path: this.established.credentialsPath }
            : undefined,
          this.established.configPath
            ? { label: 'generated config', path: this.established.configPath }
            : undefined,
        ].filter((artifact): artifact is { label: string; path: string } => artifact !== undefined),
      },
      {
        dns: this.options.dns,
        ...(this.options.stopGracePeriodMs !== undefined
          ? { graceMs: this.options.stopGracePeriodMs }
          : {}),
        // The child is ours, but it is sudo and not OpenVPN. OpenVpnProcess
        // knows how to reach the one behind it, and whether it has gone.
        stopTunnel: async () => {
          if (!tunnel) return true;
          await tunnel.stop(this.options.stopGracePeriodMs);
          return tunnel.isGone;
        },
        ...(events?.onWarning ? { onWarning: events.onWarning } : {}),
      },
    );

    this.teardownIncomplete = !result.complete;

    // Everything below follows the teardown's verdict rather than overriding
    // it. Doing this unconditionally undid the policy the teardown had just
    // applied: it would close the management socket and delete the credentials
    // of an OpenVPN that is still running, and clear the session record that
    // is the only description of what is still up.
    if (result.tunnelStopped) {
      // The management socket is ours to close, not merely to unlink - and
      // only once nothing is left to talk to.
      if (this.management) {
        await this.management.stop();
        this.management = undefined;
      }

      // Belt and braces: make certain the token file is gone. Worth checking
      // twice, but only now that nothing can still be reading it.
      try {
        await this.credentials.remove();
        if (await this.credentials.exists()) {
          events?.onWarning?.(
            `the credentials file at ${this.credentials.path} could not be removed; ` +
              'delete it manually',
          );
        }
      } catch {
        // remove() does not throw, but never let cleanup fail.
      }
    } else if (this.management) {
      events?.onWarning?.(
        'leaving the management socket open: openvpn may still be running and it is ' +
          'the way to reach it',
      );
      // Open, but no longer a reason to stay alive. Nothing calls
      // process.exit(), so a listening handle would keep the CLI running
      // indefinitely after it had already reported the failure.
      this.management.unref();
    }

    // The session record is how `openp2s disconnect` finds what is still
    // running. It goes only when there is nothing left to find.
    if (result.complete) {
      await this.session.clear();
    } else {
      await this.writeRecoveryRecord(result);
    }
  }

  /** True when teardown left something behind. */
  get hasResidue(): boolean {
    return this.teardownIncomplete;
  }

  /** Stop the tunnel and tear everything down. */
  async disconnect(): Promise<void> {
    await this.cleanup();
  }
}

export { TunnelError };
