/**
 * OpenVPN process lifecycle.
 *
 * Responsibilities, in order:
 *   1. spawn the patched binary with an argv array (never a shell string);
 *   2. watch its output for the milestones that tell us the tunnel is real -
 *      which interface, which address, and whether initialisation finished;
 *   3. guarantee the process is gone when we say it is.
 *
 * The output parsing is deliberately narrow. It looks for four specific
 * OpenVPN log lines and ignores everything else, so an unexpected message
 * cannot be mistaken for a connection.
 */

import { spawn, type ChildProcess } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { isIP, isIPv4 } from 'node:net';
import { isValidInterfaceName } from '../network/dns.ts';
import { redact, TunnelError } from '../errors.ts';
import { isProcessAlive, type ProcessIdentity } from '../platform/lock.ts';
import { describeLoaderFailure, REBUILD_HINT } from './binary.ts';
import { isDefaultRoute } from './config.ts';

/**
 * How far the connection got.
 *
 * Ordered, and tracked as a high-water mark, so a failure can be attributed to
 * an exact stage rather than reported as a bare "it did not work".
 * "Fails at key-method-2" and "fails at TLS handshake" point at completely
 * different causes, and the distinction is most of the diagnosis.
 */
export const CONNECTION_STAGES = [
  'start',
  'tcp', // TCP connection established with the gateway
  'tls', // TLS handshake completed, control channel up
  'cert', // gateway certificate chain verified
  'auth', // key-method-2 accepted; the gateway took our Entra token
  'push', // PUSH_REPLY received: addresses and routes assigned
  'tun', // tun device opened (needs root)
  'complete', // Initialization Sequence Completed
] as const;

export type ConnectionStage = (typeof CONNECTION_STAGES)[number];

export function stageRank(stage: ConnectionStage): number {
  return CONNECTION_STAGES.indexOf(stage);
}

export interface TunnelDetails {
  /** Tunnel interface, e.g. "tun0". Known once the device is opened. */
  interfaceName: string | undefined;
  /** Changes whenever the interface is a new one, even under the same name. */
  linkGeneration: number;
  /** The gateway's own IPv4 address, outside the tunnel. */
  gatewayAddress: string | undefined;
  /** Address assigned to us by the gateway. */
  assignedAddress: string | undefined;
  /** Routes the gateway pushed, as they appeared in PUSH_REPLY. */
  pushedRoutes: string[];
  /** DNS servers the gateway pushed. See parsePushedDnsServers(). */
  pushedDnsServers: string[];
  /** Furthest stage reached. */
  stage: ConnectionStage;
  /** Negotiated control-channel cipher, when the log reports it. */
  tlsCipher: string | undefined;
  /** Why it stopped, when we can name a reason. */
  failureReason: string | undefined;
  /** The gateway certificate's CN, as `--verify-name` wants it. */
  certificateName: string | undefined;
}

/**
 * The slice of a child process this module needs.
 *
 * Separate `onExit`/`onError` rather than an overloaded `on`, so that both the
 * real adapter and the test fake can implement it without a type assertion.
 */
export interface SpawnedProcess {
  readonly pid: number | undefined;
  kill(signal: NodeJS.Signals): boolean;
  onExit(listener: (code: number | null, signal: string | null) => void): void;
  onError(listener: (error: Error) => void): void;
  onStdout(listener: (chunk: string) => void): void;
  onStderr(listener: (chunk: string) => void): void;
}

export interface ProcessSpawner {
  spawn(command: string, args: readonly string[]): SpawnedProcess;
}

/** Real spawner. shell:false is the whole point. */
export class NodeProcessSpawner implements ProcessSpawner {
  spawn(command: string, args: readonly string[]): SpawnedProcess {
    // No environment is added. Everything OpenVPN needs is a directive in the
    // generated config, which also means nothing has to survive sudo's
    // env_reset policy. See src/platform/privilege.ts.
    const child: ChildProcess = spawn(command, [...args], {
      shell: false,
      // sudo prompts on /dev/tty. With the terminal as stdin it would take
      // Ctrl+C for itself, and a disconnect would look like a crash.
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env },
    });

    child.stdout?.setEncoding('utf8');
    child.stderr?.setEncoding('utf8');

    return {
      get pid(): number | undefined {
        return child.pid;
      },
      kill: (signal: NodeJS.Signals): boolean => child.kill(signal),
      onExit: (listener): void => {
        child.on('exit', listener);
      },
      onError: (listener): void => {
        child.on('error', listener);
      },
      onStdout: (listener): void => {
        child.stdout?.on('data', listener);
      },
      onStderr: (listener): void => {
        child.stderr?.on('data', listener);
      },
    };
  }
}

/**
 * The OpenVPN log lines we care about.
 *
 * Matched per line, not against the accumulated stream, so a milestone cannot
 * be assembled out of two messages. Deliberately not anchored: OpenVPN prefixes
 * a timestamp, and AUTH_FAILED arrives inside "AUTH: Received control message:
 * AUTH_FAILED". A milestone can therefore be spelled inside a longer message -
 * which is why `handleLine` consumes the PUSH_REPLY echo, the one line whose
 * text the peer chooses, before any of these see it.
 */
const PATTERNS = {
  /** "TCP connection established with [AF_INET]a.b.c.d:443" */
  tcp: /TCP connection established with (?:\[AF_INET\]([\d.]+):\d+(?=\s|$))?/,
  /** "Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384" */
  tlsCipher: /Control Channel: (TLSv[\d.]+), cipher (\S+(?: \S+)?)/,
  /** Earlier TLS evidence, before the control channel line. */
  tlsStart: /TLS: Initial packet from|TLS: soft reset|VERIFY OK/,
  /** "VERIFY OK: depth=0, CN=..." - the leaf certificate verified. */
  certOk: /VERIFY OK: depth=0/,
  /** Any soft restart: the tunnel has gone and OpenVPN is reconnecting. */
  restarting: /SIGUSR1\[[^\]]*\] received, process restarting/,
  /** The CN alone. Subject fields are comma-separated in this line. */
  certName: /VERIFY OK: depth=0, (?:[^,]*, )*CN=([^,]+)/,
  /** "VERIFY X509NAME ERROR: CN=actual, must be expected" */
  certNameMismatch: /VERIFY X509NAME ERROR: (.*), must be /,
  /** key-method-2 accepted; the gateway took our credentials. */
  authOk: /Peer Connection Initiated|SENT CONTROL|PUSH: Received control message/,
  /** "TUN/TAP device tun0 opened" */
  device: /TUN\/TAP device (\S+) opened/,
  /** "net_addr_v4_add: 172.16.0.5/24 dev tun0" */
  address: /net_addr_v([46])_add:\s+([0-9a-fA-F.:]+)\/(\d{1,3})\s+dev\s+(\S+)/,
  /** "PUSH: Received control message: 'PUSH_REPLY,route 10.0.0.0 255.0.0.0,...'" */
  pushReply: /PUSH: Received control message:\s*'PUSH_REPLY,(.*)'/,
  /** The milestone that means the tunnel is usable. */
  completed: /Initialization Sequence Completed/,
  /** Authentication was rejected by the gateway. */
  authFailed: /AUTH_FAILED|auth-failure|SIGTERM\[soft,auth-failure\]/,
  /** TLS could not be established. */
  tlsError: /TLS Error:|TLS handshake failed|VERIFY ERROR/,
  /** The gateway dropped us mid-handshake, the classic OCC/peer-info rejection. */
  reset:
    /Connection reset, restarting|SIGUSR1\[soft,connection-reset\]|TLS Error: TLS key negotiation failed/,
  /** Needs root; expected and harmless during an unprivileged probe. */
  tunPermission: /Cannot open TUN\/TAP dev|Operation not permitted|ERROR: Cannot ioctl TUNSETIFF/,
} as const;

/**
 * The DNS servers in a PUSH_REPLY's options, in the order they were pushed.
 *
 * Azure sends them as `dhcp-option DNS <address>`. The text is the gateway's
 * and each address becomes an argument to a privileged `resolvectl`, so an
 * entry is kept only when it is exactly that directive and the value is an IP
 * address - anything else is dropped rather than repaired. Pushed `DOMAIN`
 * options are not read: which names go to the VPN resolvers stays a decision
 * of the profile and the user, never of the server.
 */
export function parsePushedDnsServers(pushOptions: string): string[] {
  const servers: string[] = [];
  for (const entry of pushOptions.split(',')) {
    const match = /^dhcp-option\s+DNS6?\s+(\S+)$/.exec(entry.trim());
    const address = match?.[1];
    // The gateway cannot choose a local interface scope.
    if (address && !address.includes('%') && isIP(address) !== 0 && !servers.includes(address)) {
      servers.push(address);
    }
  }
  return servers;
}

/** Whether a pushed `route <network> [netmask]` would carry traffic for this address. */
export function pushedRouteCovers(route: string, address: string): boolean {
  const [, network = '', mask = '255.255.255.255'] = route.split(/\s+/);
  if (![network, mask, address].every(isIPv4)) return false;
  const bits = (ip: string): number =>
    ip.split('.').reduce((value, octet) => (value << 8) | Number(octet), 0);
  return ((bits(network) ^ bits(address)) & bits(mask)) === 0;
}

const STOP_POLL_MS = 20;

/** SIGKILL cannot be refused, but the kernel may take a moment to act on it. */
const KILL_WAIT_MS = 200;

export interface OpenVpnProcessOptions {
  readonly command: string;
  readonly args: readonly string[];
  /** The command is sudo, so the child is not OpenVPN itself. */
  readonly elevated?: boolean;
  /** OpenVPN's own process, once it has said which that is. */
  readonly identity?: () => ProcessIdentity | undefined;
  /** Ask OpenVPN to exit without a signal. False if it could not be asked. */
  readonly requestStop?: () => boolean;
  readonly spawner?: ProcessSpawner;
  /** How long to wait for "Initialization Sequence Completed". */
  readonly connectTimeoutMs?: number;
  /** Leave out pushed default routes, which the config has OpenVPN ignore. */
  readonly noDefaultRoute?: boolean;
  /** Called for each output line, already redacted. */
  readonly onLogLine?: (line: string) => void;
}

export interface OpenVpnEvents {
  connected: [TunnelDetails];
  /** The tunnel dropped and OpenVPN is reconnecting. */
  restarting: [];
  /** The tunnel is back. The interface and address may have changed. */
  reconnected: [TunnelDetails];
  exit: [{ code: number | null; signal: string | null }];
  line: [string];
  stage: [ConnectionStage];
}

/**
 * Wraps a running openvpn process.
 *
 * Emits 'connected' exactly once, when initialisation completes; 'line' for
 * each redacted output line; and 'exit' when the process is gone.
 */
export class OpenVpnProcess extends EventEmitter<OpenVpnEvents> {
  readonly details: TunnelDetails = {
    interfaceName: undefined,
    linkGeneration: 0,
    gatewayAddress: undefined,
    assignedAddress: undefined,
    pushedRoutes: [],
    pushedDnsServers: [],
    stage: 'start',
    tlsCipher: undefined,
    failureReason: undefined,
    certificateName: undefined,
  };

  private process: SpawnedProcess | undefined;
  private buffer = '';
  private connected = false;
  private dropped = false;
  /** The last PUSH_REPLY said more parts follow, so the next one adds to it. */
  private pushContinues = false;
  private exited = false;
  private exitInfo: { code: number | null; signal: string | null } | undefined;
  private readonly recentLines: string[] = [];
  private readonly options: OpenVpnProcessOptions;
  private readonly spawner: ProcessSpawner;

  constructor(options: OpenVpnProcessOptions) {
    super();
    this.options = options;
    this.spawner = options.spawner ?? new NodeProcessSpawner();
  }

  get pid(): number | undefined {
    return this.process?.pid;
  }

  get childIsSudo(): boolean {
    return this.options.elevated === true;
  }

  get hasExited(): boolean {
    return this.exited;
  }

  get stage(): ConnectionStage {
    return this.details.stage;
  }

  /** Record a stage, never going backwards. */
  private reachStage(stage: ConnectionStage): void {
    if (stageRank(stage) > stageRank(this.details.stage)) {
      this.details.stage = stage;
      this.emit('stage', stage);
    }
  }

  /**
   * Resolve once the connection reaches `target`, or reject if it stops first.
   *
   * Used by probe mode, which only needs to know whether the protocol
   * exchange got as far as PUSH_REPLY - everything past that requires root.
   */
  async waitForStage(target: ConnectionStage, timeoutMs = 60_000): Promise<ConnectionStage> {
    if (stageRank(this.details.stage) >= stageRank(target)) {
      return this.details.stage;
    }

    return await new Promise<ConnectionStage>((resolve) => {
      let settled = false;
      const finish = (action: () => void): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        action();
      };

      const timer = setTimeout(() => finish(() => resolve(this.details.stage)), timeoutMs);
      timer.unref?.();

      const onStage = (stage: ConnectionStage): void => {
        if (stageRank(stage) >= stageRank(target)) {
          finish(() => resolve(stage));
        }
      };

      this.on('stage', onStage);
      this.once('exit', () => finish(() => resolve(this.details.stage)));
      if (this.exited) finish(() => resolve(this.details.stage));
    });
  }

  start(): void {
    if (this.process) {
      throw new TunnelError('openvpn process already started');
    }

    const child = this.spawner.spawn(this.options.command, this.options.args);
    this.process = child;

    child.onStdout((chunk) => this.ingest(chunk));
    child.onStderr((chunk) => this.ingest(chunk));

    child.onError((error: Error) => {
      // Node reports a signal it could not send here as well, and that is no exit.
      if (child.pid !== undefined) return;
      this.exited = true;
      this.emit('exit', { code: null, signal: null });
      this.emit('line', `openvpn failed to start: ${redact(error.message)}`);
    });

    child.onExit((code: number | null, signal: string | null) => {
      this.flush();
      this.exited = true;
      this.exitInfo = { code, signal };
      this.emit('exit', { code, signal });
    });
  }

  /**
   * Resolve when the tunnel is up, reject if openvpn dies or stalls first.
   *
   * The three outcomes are distinguished so the CLI can say something useful:
   * "authentication rejected" is a very different problem from "timed out".
   */
  async waitForConnection(): Promise<TunnelDetails> {
    if (this.connected) return this.details;

    const timeoutMs = this.options.connectTimeoutMs ?? 60_000;

    return await new Promise<TunnelDetails>((resolve, reject) => {
      let settled = false;

      const finish = (action: () => void): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        action();
      };

      const timer = setTimeout(() => {
        finish(() =>
          reject(
            new TunnelError(
              `timed out after ${Math.round(timeoutMs / 1000)}s waiting for the tunnel`,
              {
                hint: this.diagnose() ?? 'Run with --verbose to see the full OpenVPN log.',
              },
            ),
          ),
        );
      }, timeoutMs);
      timer.unref?.();

      this.once('connected', (details) => finish(() => resolve(details)));

      this.once('exit', ({ code, signal }) => {
        finish(() =>
          reject(
            new TunnelError(
              `openvpn exited before the tunnel came up (${signal ? `signal ${signal}` : `code ${code}`})`,
              { hint: this.diagnose() ?? 'Run with --verbose to see the full OpenVPN log.' },
            ),
          ),
        );
      });

      // Already gone before we got here.
      if (this.exited) {
        const info = this.exitInfo;
        finish(() =>
          reject(
            new TunnelError(
              `openvpn exited before the tunnel came up (code ${info?.code ?? 'unknown'})`,
              { hint: this.diagnose() ?? undefined },
            ),
          ),
        );
      }
    });
  }

  /**
   * Turn the tail of the log into an explanation, when we recognise one.
   *
   * Beats making a user read 200 lines of OpenVPN output to discover their
   * token was rejected.
   */
  private diagnose(): string | undefined {
    const tail = this.recentLines.join('\n');

    // Can still happen after requireLoadableBinary(): sudo drops LD_LIBRARY_PATH.
    const loader = describeLoaderFailure(tail);
    if (loader) return `OpenVPN could not start: ${loader}.\n${REBUILD_HINT}`;

    const mismatch = PATTERNS.certNameMismatch.exec(tail);
    if (mismatch) {
      return (
        `The gateway presented ${mismatch[1]}, which is not the expected certificate name. ` +
        'Some gateways, such as Virtual WAN, present a name OpenP2S cannot work out: if the ' +
        'CN ends in .vpn.azure.com, pass that CN with --verify-name. Any other name may mean ' +
        'this is not your gateway, so check with your VPN administrator before accepting it.'
      );
    }
    if (PATTERNS.authFailed.test(tail)) {
      return (
        'The gateway rejected the Entra access token (AUTH_FAILED). The token ' +
        'may have expired, or Conditional Access may require a fresh sign-in. ' +
        'Try: openp2s auth clear, then connect again.'
      );
    }
    if (/VERIFY ERROR/.test(tail)) {
      return (
        'The gateway certificate failed validation, and OpenP2S will not connect without ' +
        'a valid certificate. If the gateway has moved to a certificate authority this ' +
        'version does not know, update OpenP2S or pass the root with --ca.'
      );
    }
    if (PATTERNS.tlsError.test(tail)) {
      return (
        'The TLS handshake failed. If this binary was not built from ' +
        'long-credentials.patch, the Azure gateway will reject it.'
      );
    }
    if (/Operation not permitted|Cannot open TUN\/TAP/.test(tail)) {
      return 'Could not create the tun device. openvpn needs root; check that sudo succeeded.';
    }
    return undefined;
  }

  /** Split incoming bytes into lines; OpenVPN output is line-oriented. */
  private ingest(chunk: string): void {
    this.buffer += chunk;
    let newline = this.buffer.indexOf('\n');

    while (newline !== -1) {
      const line = this.buffer.slice(0, newline);
      this.buffer = this.buffer.slice(newline + 1);
      this.handleLine(line);
      newline = this.buffer.indexOf('\n');
    }
  }

  private flush(): void {
    if (this.buffer.trim().length > 0) {
      this.handleLine(this.buffer);
      this.buffer = '';
    }
  }

  private handleLine(rawLine: string): void {
    // Redact before anything else touches it. OpenVPN should never print a
    // token, but this is the one place every line passes through, so it is
    // the right place to be certain.
    const line = redact(rawLine.trimEnd());
    if (line.length === 0) return;

    this.recentLines.push(line);
    if (this.recentLines.length > 50) {
      this.recentLines.shift();
    }

    this.emit('line', line);
    this.options.onLogLine?.(line);

    // ---- the one line the peer writes -----------------------------------
    // Everything after "PUSH_REPLY," is a string the gateway chose. Consumed
    // here so no other pattern reads it: a pushed option spelling
    // "Initialization Sequence Completed" would otherwise announce a tunnel
    // that does not exist. Nothing is lost - 'push' outranks 'auth', and the
    // stage is a high-water mark.
    const push = PATTERNS.pushReply.exec(line);
    if (push?.[1]) {
      const entries = push[1].split(',').map((entry) => entry.trim());
      const routes = entries
        .filter((entry) => entry.startsWith('route '))
        .filter((entry) => !(this.options.noDefaultRoute && isDefaultRoute(entry)));
      const servers = parsePushedDnsServers(push[1]);

      // A long reply arrives in parts; all but the last end in "push-continuation 2".
      const { pushedRoutes, pushedDnsServers } = this.details;
      this.details.pushedRoutes = this.pushContinues ? [...pushedRoutes, ...routes] : routes;
      this.details.pushedDnsServers = this.pushContinues
        ? [...new Set([...pushedDnsServers, ...servers])]
        : servers;
      this.pushContinues = entries.at(-1) === 'push-continuation 2';

      this.reachStage(this.pushContinues ? 'auth' : 'push');
      return;
    }

    // ---- stage tracking ------------------------------------------------
    const tcp = PATTERNS.tcp.exec(line);
    if (tcp) {
      this.details.gatewayAddress = tcp[1] && isIPv4(tcp[1]) ? tcp[1] : undefined;
      this.reachStage('tcp');
    }
    const cipher = PATTERNS.tlsCipher.exec(line);
    if (cipher) {
      this.details.tlsCipher = `${cipher[1]} / ${cipher[2]}`;
      this.reachStage('tls');
    } else if (PATTERNS.tlsStart.test(line)) {
      this.reachStage('tls');
    }
    if (PATTERNS.certOk.test(line)) {
      this.reachStage('cert');
      const name = PATTERNS.certName.exec(line);
      if (name?.[1]) this.details.certificateName = name[1].trim();
    }
    if (PATTERNS.authOk.test(line)) {
      this.reachStage('auth');
    }
    if (PATTERNS.authFailed.test(line)) {
      this.details.failureReason = 'the gateway rejected the Entra access token (AUTH_FAILED)';
    } else if (PATTERNS.reset.test(line)) {
      this.details.failureReason ??=
        'the gateway reset the connection during the control-channel exchange';
    } else if (PATTERNS.tunPermission.test(line)) {
      this.details.failureReason ??= 'could not open the tun device (needs root)';
    }

    // OpenVPN treats this as a retryable TLS failure and would keep reconnecting
    // to a server that cannot pass. A wrong certificate is not a transient fault.
    const mismatch = PATTERNS.certNameMismatch.exec(line);
    if (mismatch) {
      // Named here as well as in the hint: a probe reports this reason, and it is
      // how a user finds the name to pass to --verify-name.
      this.details.failureReason = `the gateway presented ${mismatch[1]}, not the expected certificate name`;
      void this.stop();
      return;
    }

    if (PATTERNS.restarting.test(line)) {
      this.pushContinues = false;
      // Once per outage, not once per retry.
      if (this.connected && !this.dropped) {
        this.dropped = true;
        this.emit('restarting');
      }
    }

    const device = PATTERNS.device.exec(line);
    if (device?.[1] && isValidInterfaceName(device[1])) {
      this.details.linkGeneration += 1;
      this.details.interfaceName = device[1];
      this.details.assignedAddress = undefined;
      this.reachStage('tun');
    }

    const [, family, address, prefix, iface] = PATTERNS.address.exec(line) ?? [];
    if (
      address &&
      isIP(address) === Number(family) &&
      Number(prefix) <= (family === '4' ? 32 : 128) &&
      iface &&
      isValidInterfaceName(iface)
    ) {
      // Counted here as well: a kernel (DCO) device is announced in other words.
      this.details.linkGeneration += 1;
      this.details.assignedAddress = address;
      this.details.interfaceName = iface;
    }

    if (PATTERNS.completed.test(line)) {
      if (this.connected) {
        this.dropped = false;
        this.emit('reconnected', this.details);
      } else {
        this.connected = true;
        this.reachStage('complete');
        this.emit('connected', this.details);
      }
    }
  }

  /**
   * Whether OpenVPN is gone, as far as can be known.
   *
   * Its own pid decides when we have it. The child's exit is only a stand-in:
   * that is sudo, which can be killed and leave OpenVPN running.
   */
  get isGone(): boolean {
    const openvpn = this.options.identity?.();
    return openvpn ? !isProcessAlive(openvpn.pid, openvpn.startTime) : this.exited;
  }

  /**
   * Stop openvpn: ask, then SIGTERM, then SIGKILL.
   *
   * Always resolves. A disconnect path that can throw would leave DNS and
   * credentials behind, which is exactly the state we must never be in. It can
   * fail to stop it, though, so check `isGone` afterwards.
   */
  async stop(gracePeriodMs: number | undefined = 5_000): Promise<void> {
    if (!this.process || this.isGone) return;

    const deadline = Date.now() + gracePeriodMs;
    if (this.options.requestStop?.() && (await this.goneBy(Date.now() + gracePeriodMs / 2))) {
      return;
    }

    this.signal('SIGTERM');
    if (await this.goneBy(deadline)) return;

    this.signal('SIGKILL');
    await this.goneBy(Date.now() + KILL_WAIT_MS);
  }

  private async goneBy(deadline: number): Promise<boolean> {
    while (!this.isGone) {
      if (Date.now() >= deadline) return false;
      await new Promise((resolve) => setTimeout(resolve, STOP_POLL_MS));
    }
    return true;
  }

  /** Signal OpenVPN itself if we know which process it is, or else the child. */
  private signal(signal: 'SIGTERM' | 'SIGKILL'): void {
    const openvpn = this.options.identity?.();
    if (openvpn && isProcessAlive(openvpn.pid, openvpn.startTime)) {
      try {
        // No sudo needed: OpenVPN runs as this user. See planNetworkOnly().
        process.kill(openvpn.pid, signal);
        return;
      } catch {
        // Fall through to the child.
      }
    }

    // sudo passes SIGTERM on, but nothing can catch SIGKILL. It would take sudo
    // away and leave OpenVPN running with nobody watching it.
    if (signal === 'SIGKILL' && this.options.elevated) return;

    try {
      this.process?.kill(signal);
    } catch {
      // Already gone.
    }
  }
}
