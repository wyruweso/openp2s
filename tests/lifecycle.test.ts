/**
 * Connection lifecycle and cleanup.
 *
 * The central claim these tests defend is: whatever goes wrong, the access
 * token does not survive it. Each case drives a different failure and then
 * asserts on the state of the runtime directory afterwards.
 *
 * Nothing here spawns a process, touches the network, or changes DNS.
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createConnection } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import {
  EntraAuthenticator,
  type AuthOutcome,
  type SessionCredential,
  type TokenSource,
} from '../src/auth/entra.ts';
import { connectCommand } from '../src/cli/commands/connect.ts';
import { NodeProcessSpawner } from '../src/openvpn/process.ts';
import { SystemCommandRunner } from '../src/platform/exec.ts';
import { ConnectionLock } from '../src/platform/lock.ts';
import {
  AuthError,
  AuthUnreachableError,
  NetworkError,
  SignInRequiredError,
  TunnelError,
} from '../src/errors.ts';
import type { DnsConfigurator } from '../src/network/dns.ts';
import type { OpenVpnBinary } from '../src/openvpn/binary.ts';
import { OpenVpnProcess } from '../src/openvpn/process.ts';
import { AzureProfileParser } from '../src/profile/parser.ts';
import { routeFromPrefix, type AzureVpnProfile } from '../src/profile/types.ts';
import type { OpenP2SPaths, UserIdentity } from '../src/platform/paths.ts';
import { Elevator } from '../src/platform/privilege.ts';
import {
  isProcessAlive,
  processStartTime,
  SessionStore,
  type SessionRecord,
} from '../src/platform/session.ts';
import { Connection, type ConnectionOptions } from '../src/cli/connection.ts';
import {
  AUTH_FAILED_LOG,
  FakeSpawner,
  SUCCESSFUL_CONNECT_LOG,
  TLS_ERROR_LOG,
} from './helpers/fakeOpenVpn.ts';
import { syntheticJwt } from './helpers/syntheticToken.ts';

const FAKE_TOKEN = syntheticJwt();

const USER: UserIdentity = {
  uid: 1000,
  gid: 1000,
  username: 'test',
  home: '/home/test',
};

class FakeTokenSource implements TokenSource {
  calls = 0;
  silentCalls = 0;
  lastSession: SessionCredential | undefined;
  private readonly outcome: AuthOutcome | Error;
  renewal: AuthOutcome | Error;

  constructor(outcome: AuthOutcome | Error, renewal: AuthOutcome | Error = outcome) {
    this.outcome = outcome;
    this.renewal = renewal;
  }

  async acquireToken(): Promise<AuthOutcome> {
    this.calls += 1;
    if (this.outcome instanceof Error) throw this.outcome;
    return this.outcome;
  }

  async acquireTokenSilently(session: SessionCredential): Promise<AuthOutcome> {
    this.silentCalls += 1;
    this.lastSession = session;
    if (this.renewal instanceof Error) throw this.renewal;
    return this.renewal;
  }
}

class FakeDns implements DnsConfigurator {
  readonly configured: Array<{ iface: string; servers: string[]; domains: string[] }> = [];
  readonly reverted: string[] = [];
  failOnConfigure: Error | undefined;
  /** Fails only this interface, once the gate opens. */
  failOnInterface: string | undefined;
  /** When set, configure() waits for this, like a slow sudo. */
  gate: Promise<void> | undefined;

  async configure(
    iface: string,
    servers: readonly string[],
    domains: readonly string[],
  ): Promise<void> {
    if (this.gate) await this.gate;
    if (this.failOnConfigure) throw this.failOnConfigure;
    if (iface === this.failOnInterface) throw new NetworkError(`${iface} has gone`);
    this.configured.push({ iface, servers: [...servers], domains: [...domains] });
  }

  async revert(iface: string): Promise<boolean> {
    this.reverted.push(iface);
    return true;
  }
}

const BINARY: OpenVpnBinary = {
  path: '/opt/openp2s/openvpn',
  upstreamVersion: '2.7.6',
  upstreamCommit: '327a33de',
  patchSha256: 'deadbeef',
  binarySha256: 'cafebabe',
  azureCompatAvailable: true,
  provenanceKnown: true,
  userPassLen: 4096,
  patchStack: 'long-credentials experimental-azure-compat',
};

function successOutcome(): AuthOutcome {
  return {
    accessToken: FAKE_TOKEN,
    expiresOn: new Date(Date.now() + 3600_000),
    account: 'user@contoso.example',
    tenantId: '11111111-2222-3333-4444-555555555555',
    fromCache: true,
    homeAccountId: 'home-1',
  };
}

let workDir: string;
let paths: OpenP2SPaths;
let profile: AzureVpnProfile;

beforeEach(() => {
  workDir = mkdtempSync(join(tmpdir(), 'openp2s-test-'));
  paths = {
    user: USER,
    runtimeDir: join(workDir, 'runtime'),
    stateDir: join(workDir, 'state'),
    cacheDir: join(workDir, 'state', 'cache'),
    sessionFile: join(workDir, 'runtime', 'session.json'),
    lockFile: join(workDir, 'runtime', 'connect.lock'),
    credentialsFile: join(workDir, 'runtime', 'credentials'),
    managementSocket: join(workDir, 'runtime', 'mgmt.sock'),
    configFile: join(workDir, 'runtime', 'openvpn.conf'),
    logFile: join(workDir, 'runtime', 'openvpn.log'),
  };
  const xml = readFileSync(join(import.meta.dirname, 'fixtures', 'valid-full.xml'), 'utf8');
  profile = new AzureProfileParser().parse(xml, { name: 'contoso' });
});

afterEach(() => {
  rmSync(workDir, { recursive: true, force: true });
});

interface BuildOptions {
  readonly elevator?: Elevator;
  readonly auth?: TokenSource;
  readonly dns?: FakeDns;
  readonly spawner?: FakeSpawner;
  readonly skipDns?: boolean;
  readonly connectTimeoutMs?: number;
  readonly stopGracePeriodMs?: number;
  readonly profile?: AzureVpnProfile;
  readonly azureCompat?: boolean;
  /** Force the 0600 credentials file instead of the management socket. */
  readonly useCredentialsFile?: boolean;
  readonly binaryVersion?: string | undefined;
  /** What the build reports as its USER_PASS_LEN, as BUILDINFO would. */
  readonly credentialLimits?: ConnectionOptions['credentialLimits'];
  /** Overrides the token the fake authenticator returns. */
  readonly accessToken?: string;
  readonly verifyName?: string;
  readonly inlineCa?: string;
  /** Routing domains passed with --dns-domain. */
  readonly extraDnsDomains?: readonly string[];
  readonly dnsAllDomains?: boolean;
  readonly noDefaultRoute?: boolean;
  readonly renewalRetry?: { readonly windowMs: number; readonly intervalMs: number };
}

function build(options: BuildOptions = {}): {
  connection: Connection;
  dns: FakeDns;
  spawner: FakeSpawner;
  warnings: string[];
} {
  const dns = options.dns ?? new FakeDns();
  const spawner = options.spawner ?? new FakeSpawner({ script: SUCCESSFUL_CONNECT_LOG });
  const warnings: string[] = [];

  const connection = new Connection({
    profile: options.profile ?? profile,
    profilePath: '/home/user/work.xml',
    paths,
    binary:
      'binaryVersion' in options ? { ...BINARY, upstreamVersion: options.binaryVersion } : BINARY,
    caPath: '/etc/ssl/certs/DigiCert_Global_Root_G2.pem',
    authenticator:
      options.auth ??
      new FakeTokenSource(
        options.accessToken
          ? { ...successOutcome(), accessToken: options.accessToken }
          : successOutcome(),
      ),
    dns,
    elevator: options.elevator ?? new Elevator({ euid: 0 }),
    spawner,
    connectTimeoutMs: options.connectTimeoutMs ?? 2_000,
    stopGracePeriodMs: options.stopGracePeriodMs ?? 200,
    ...(options.credentialLimits ? { credentialLimits: options.credentialLimits } : {}),
    ...(options.azureCompat ? { azureCompat: true } : {}),
    ...(options.useCredentialsFile ? { useCredentialsFile: true } : {}),
    ...(options.skipDns ? { skipDns: true } : {}),
    ...(options.verifyName ? { verifyName: options.verifyName } : {}),
    ...(options.inlineCa ? { inlineCa: options.inlineCa } : {}),
    ...(options.extraDnsDomains ? { extraDnsDomains: options.extraDnsDomains } : {}),
    ...(options.dnsAllDomains ? { dnsAllDomains: true } : {}),
    ...(options.noDefaultRoute ? { noDefaultRoute: true } : {}),
    ...(options.renewalRetry ? { renewalRetry: options.renewalRetry } : {}),
    events: { onWarning: (message) => warnings.push(message) },
  });

  return { connection, dns, spawner, warnings };
}

/**
 * Assert that no secret material is left anywhere under the runtime dir.
 *
 * The guarantee is "once teardown completes". Where OpenVPN could not be
 * confirmed stopped, these files are kept deliberately - a live process may
 * still be reading them, and they are how a retry finds what to clean up. That
 * case is asserted separately, including that the residue is reported rather
 * than silently left.
 */
function assertNoSecretsLeftBehind(): void {
  assert.ok(!existsSync(paths.credentialsFile), 'credentials file must be removed');
  assert.ok(!existsSync(paths.configFile), 'generated config must be removed');
  assert.ok(!existsSync(paths.managementSocket), 'management socket must be removed');
}

describe('lifecycle: group tokens', () => {
  const withGroupToken = (): AzureVpnProfile => ({
    ...profile,
    auth: { ...profile.auth, enableGroupToken: true },
  });

  it('are not sent to a gateway whose certificate name is unchecked', async () => {
    const { connection, spawner } = build({ profile: withGroupToken() });
    await assert.rejects(connection.connect(), /no certificate name to check/);
    assert.equal(spawner.spawnCount, 0, 'OpenVPN must not start');
  });

  it('are allowed once the name is checked', async () => {
    const { connection, spawner } = build({
      profile: withGroupToken(),
      verifyName: '*.vpn.azure.com',
    });
    await connection.connect();
    assert.equal(spawner.spawnCount, 1);
    await connection.disconnect();
  });

  it('say so when the connection has to use the VPN token alone', async () => {
    const { connection, warnings } = build({
      profile: withGroupToken(),
      verifyName: '*.vpn.azure.com',
      auth: new FakeTokenSource({ ...successOutcome(), groupTokenFailure: 'consent required' }),
    });
    await connection.connect();
    assert.ok(
      warnings.some(
        (warning) => /VPN token alone/.test(warning) && /consent required/.test(warning),
      ),
      `expected a group-token warning, got ${JSON.stringify(warnings)}`,
    );
    await connection.disconnect();
  });
});

describe('lifecycle: certificate authority', () => {
  it('hands roots that ship with OpenP2S to OpenVPN in the config', async () => {
    const { connection } = build({ inlineCa: 'INLINE-ROOTS' });
    await connection.connect();
    const config = readFileSync(paths.configFile, 'utf8');
    assert.ok(config.includes('<ca>\nINLINE-ROOTS\n</ca>'));
    assert.ok(!/^ca /m.test(config), 'it must not also name a CA file');
    await connection.disconnect();
  });
});

describe('lifecycle: credential requests on a reconnect', () => {
  /** Plays OpenVPN's side of the management socket. */
  async function openVpnSide(socketPath = paths.managementSocket): Promise<{
    received: string[];
    ask: () => void;
    until: (done: () => boolean) => Promise<void>;
    close: () => void;
  }> {
    const socket = createConnection(socketPath);
    await once(socket, 'connect');
    const received: string[] = [];
    let partial = '';
    socket.on('data', (chunk) => {
      const lines = (partial + chunk.toString()).split('\n');
      partial = lines.pop() ?? '';
      received.push(...lines);
    });
    return {
      received,
      ask: () => socket.write(">PASSWORD:Need 'Auth' username/password\n"),
      until: async (done) => {
        const deadline = Date.now() + 2_000;
        while (!done()) {
          assert.ok(Date.now() < deadline, 'management reply timed out');
          await new Promise((resolve) => setTimeout(resolve, 5));
        }
      },
      close: () => socket.destroy(),
    };
  }

  const answers = (lines: readonly string[]): number =>
    lines.filter((line) => line === 'END').length;

  it('renews the token silently, and never starts a sign-in', async () => {
    const auth = new FakeTokenSource(successOutcome());
    const { connection } = build({ auth });
    await connection.connect();
    const openVpn = await openVpnSide();

    openVpn.ask();
    await openVpn.until(() => answers(openVpn.received) === 1);
    assert.equal(auth.silentCalls, 0, 'the first request uses the token from connect');

    openVpn.ask();
    await openVpn.until(() => answers(openVpn.received) === 2);
    assert.equal(auth.silentCalls, 1);
    assert.equal(auth.calls, 1, 'only connect may start a sign-in');

    openVpn.close();
    await connection.disconnect();
  });

  it('renews for the account and credential the session started with', async () => {
    const auth = new FakeTokenSource({ ...successOutcome(), groupToken: true });
    const { connection } = build({ auth });
    await connection.connect();
    const openVpn = await openVpnSide();

    openVpn.ask();
    await openVpn.until(() => answers(openVpn.received) === 1);
    openVpn.ask();
    await openVpn.until(() => answers(openVpn.received) === 2);

    assert.equal(auth.lastSession?.homeAccountId, 'home-1');
    assert.equal(auth.lastSession?.groupToken, true);

    openVpn.close();
    await connection.disconnect();
  });

  it('returns 6 even if OpenVPN exits before connect starts waiting', async (t) => {
    const env = process.env;
    process.env = { ...env, XDG_RUNTIME_DIR: workDir, XDG_STATE_HOME: workDir };
    t.after(() => {
      process.env = env;
    });
    const events: NodeJS.EventEmitter = process;
    for (const event of ['exit', 'SIGINT', 'SIGTERM', 'SIGHUP', 'SIGUSR2']) {
      const before = new Set(events.listeners(event));
      t.after(() => {
        for (const listener of events.listeners(event)) {
          if (!before.has(listener)) events.off(event, listener as () => void);
        }
      });
    }
    const binary = join(workDir, 'openvpn');
    writeFileSync(binary, '');
    const hash = createHash('sha256').update('').digest('hex');
    writeFileSync(
      join(workDir, 'BUILDINFO'),
      `openvpn_version=2.7.6\nuser_pass_len=4096\nbinary_sha256=${hash}\n`,
    );
    const spawner = new FakeSpawner({ script: SUCCESSFUL_CONNECT_LOG });
    t.mock.method(ConnectionLock.prototype, 'acquire', async () => ({ acquired: true }));
    t.mock.method(SystemCommandRunner.prototype, 'run', async () => ({
      code: 0,
      stdout: '',
      stderr: '',
    }));
    t.mock.method(NodeProcessSpawner.prototype, 'spawn', spawner.spawn.bind(spawner));
    t.mock.method(EntraAuthenticator.prototype, 'acquireToken', async () => successOutcome());
    t.mock.method(EntraAuthenticator.prototype, 'acquireTokenSilently', async () => {
      throw new SignInRequiredError('sign-in required');
    });

    t.mock.method(
      Connection.prototype,
      'waitForExit',
      async function (this: Connection) {
        t.after(() => this.cleanup());
        const peer = await openVpnSide(join(workDir, 'openp2s', 'mgmt.sock'));
        try {
          peer.ask();
          await peer.until(() => answers(peer.received) === 1);
          peer.ask();
          await peer.until(() => peer.received.includes('signal SIGTERM'));
          spawner.process.exit(0);
          return await this.waitForExit();
        } finally {
          peer.close();
        }
      },
      { times: 1 },
    );

    const code = await connectCommand(join(import.meta.dirname, 'fixtures', 'valid-full.xml'), {
      openvpnBinary: binary,
      nonInteractive: true,
      quiet: true,
      noDns: true,
    });
    assert.equal(code, 6);
    assert.ok(!existsSync(join(workDir, 'openp2s', 'session.json')));
  });

  it('stops OpenVPN and says why when the session cannot be renewed', async () => {
    const auth = new FakeTokenSource(successOutcome(), new SignInRequiredError('sign-in required'));
    const { connection, warnings } = build({ auth });
    await connection.connect();
    const openVpn = await openVpnSide();

    openVpn.ask();
    await openVpn.until(() => answers(openVpn.received) === 1);
    openVpn.ask();
    await openVpn.until(() => openVpn.received.includes('signal SIGTERM'));

    assert.equal(answers(openVpn.received), 1, 'the old token must not be sent again');
    assert.ok(warnings.some((warning) => /run connect again/.test(warning)));
    assert.equal(connection.renewalError?.exitCode, 6);

    openVpn.close();
    await connection.disconnect();
  });

  it('asks again while Entra cannot be reached', async () => {
    const auth = new FakeTokenSource(successOutcome(), new AuthUnreachableError('no network'));
    const { connection, warnings } = build({
      auth,
      renewalRetry: { windowMs: 2_000, intervalMs: 5 },
    });
    await connection.connect();
    const openVpn = await openVpnSide();

    openVpn.ask();
    await openVpn.until(() => answers(openVpn.received) === 1);
    openVpn.ask();
    await openVpn.until(() => auth.silentCalls >= 3);
    auth.renewal = successOutcome();
    await openVpn.until(() => answers(openVpn.received) === 2);

    assert.ok(!openVpn.received.includes('signal SIGTERM'));
    assert.deepEqual(warnings, []);

    openVpn.close();
    await connection.disconnect();
  });

  it('gives up on an Entra that stays out of reach', async () => {
    const auth = new FakeTokenSource(successOutcome(), new AuthUnreachableError('no network'));
    const { connection, warnings } = build({
      auth,
      renewalRetry: { windowMs: 50, intervalMs: 5 },
    });
    await connection.connect();
    const openVpn = await openVpnSide();

    openVpn.ask();
    await openVpn.until(() => answers(openVpn.received) === 1);
    openVpn.ask();
    await openVpn.until(() => openVpn.received.includes('signal SIGTERM'));

    assert.ok(auth.silentCalls > 1);
    assert.ok(warnings.some((warning) => /no network/.test(warning)));
    assert.equal(connection.renewalError?.exitCode, 3);

    openVpn.close();
    await connection.disconnect();
  });

  it('holds a renewed token to the same size limit as the first', async () => {
    const auth = new FakeTokenSource(successOutcome(), {
      ...successOutcome(),
      accessToken: 'x'.repeat(5_000),
    });
    const { connection, warnings } = build({ auth, credentialLimits: { userPassLen: 4096 } });
    await connection.connect();
    const openVpn = await openVpnSide();

    openVpn.ask();
    await openVpn.until(() => answers(openVpn.received) === 1);
    openVpn.ask();
    await openVpn.until(() => openVpn.received.includes('signal SIGTERM'));

    assert.equal(answers(openVpn.received), 1, 'an oversized token must not be sent');
    assert.ok(warnings.some((warning) => /5000 bytes/.test(warning)));

    openVpn.close();
    await connection.disconnect();
  });
});

describe('lifecycle: successful connection', () => {
  it('brings the tunnel up and records the session', async () => {
    const { connection, dns } = build();
    const record = await connection.connect();

    assert.equal(record.gateway, 'azuregateway-fake-0000.vpn.azure.com');
    assert.equal(record.interfaceName, 'tun0');
    assert.equal(record.assignedAddress, '172.16.0.5');
    assert.equal(record.account, 'user@contoso.example');
    assert.deepEqual(record.pushedRoutes, ['route 10.20.0.0 255.255.0.0']);
    assert.deepEqual(record.includeRoutes, ['10.20.0.0/16', '10.30.0.0/24']);
    assert.equal(dns.configured.length, 1);

    await connection.disconnect();
  });

  it('configures DNS only after the interface exists', async () => {
    const { connection, dns } = build();
    await connection.connect();

    assert.deepEqual(dns.configured, [
      {
        iface: 'tun0',
        servers: ['10.10.0.4', '10.10.0.5'],
        domains: ['wvd.microsoft.com', 'corp.contoso.example'],
      },
    ]);

    await connection.disconnect();
  });

  it('emits no Azure directives by default', async () => {
    // Measured against a live gateway: the patch's buffer sizes are the only
    // load-bearing change, so a normal connection needs no Azure-specific
    // directives at all. See README.md.
    const { connection, spawner } = build();
    await connection.connect();

    const config = readFileSync(paths.configFile, 'utf8');
    assert.ok(!/^azure-/m.test(config), 'default config must contain no azure directives');

    // And nothing Azure-specific reaches openvpn any other way. The old design
    // used OPENVPN_* environment variables, which broke under sudo's env_reset
    // and treated VAR=0 as enabled. The config is now the only channel, which
    // "never puts the token in argv" pins from the other side.
    assert.ok(!spawner.commandLine.includes('azure'), 'no azure flag reaches argv');

    await connection.disconnect();
  });

  it('emits experimental-azure-compat as a directive when requested', async () => {
    const { connection } = build({ azureCompat: true });
    await connection.connect();

    const config = readFileSync(paths.configFile, 'utf8');
    assert.match(config, /^experimental-azure-compat$/m);
    // Still a directive, never an environment variable.
    assert.ok(!config.includes('OPENVPN_'));

    await connection.disconnect();
  });

  it('never puts the token in argv', async () => {
    // /proc/<pid>/cmdline is readable by other processes of the same user.
    //
    // The environment is covered structurally rather than here: ProcessSpawner
    // takes only (command, args), so there is no channel through which the
    // connection could pass one, and the elevator has no way to carry anything
    // across sudo's env_reset. Asserting that on the fake would only be
    // asserting something about the fake.
    const { connection, spawner } = build();
    await connection.connect();

    assert.ok(!spawner.commandLine.includes(FAKE_TOKEN), 'token must not appear in argv');
    assert.deepEqual(spawner.args, ['--config', paths.configFile], 'argv is only --config');

    await connection.disconnect();
  });

  it('writes the credentials file 0600 with the token when forced to use one', async () => {
    const { connection } = build({ useCredentialsFile: true });
    await connection.connect();

    const mode = statSync(paths.credentialsFile).mode & 0o777;
    assert.equal(mode, 0o600, `credentials must be 0600, got ${mode.toString(8)}`);
    assert.equal(readFileSync(paths.credentialsFile, 'utf8'), `AzureAD\n${FAKE_TOKEN}\n`);

    await connection.disconnect();
  });

  it('accepts reconnect requests only while it holds the management socket', async () => {
    for (const useCredentialsFile of [false, true]) {
      const { connection } = build({ useCredentialsFile });
      const record = await connection.connect();
      assert.equal(record.ownerStartTime !== undefined, !useCredentialsFile);
      await connection.disconnect();
    }
  });

  it('writes the generated config 0600, because it embeds the tls-auth key', async () => {
    const { connection } = build();
    await connection.connect();

    const mode = statSync(paths.configFile).mode & 0o777;
    assert.equal(mode, 0o600, `config must be 0600, got ${mode.toString(8)}`);
    assert.match(readFileSync(paths.configFile, 'utf8'), /<tls-auth>/);

    await connection.disconnect();
  });

  it('delivers the token over the management socket, creating no file', async () => {
    // The default path. The token stays in process memory; there is no
    // credentials file to write, leak, or forget to delete.
    const { connection } = build();
    await connection.connect();

    assert.ok(
      !existsSync(paths.credentialsFile),
      'no credentials file should exist in management mode',
    );
    const config = readFileSync(paths.configFile, 'utf8');
    assert.match(config, /^management .*mgmt\.sock unix$/m);
    assert.match(config, /^management-client$/m);
    assert.match(config, /^management-query-passwords$/m);
    assert.match(config, /^auth-user-pass$/m, 'auth-user-pass must carry no path');

    await connection.disconnect();
  });

  it('falls back to a credentials file on OpenVPN older than 2.7.2', async () => {
    // The multi-line management password landed in 2.7.2; before that a
    // parameter is capped at 256 bytes and cannot carry a token.
    const { connection, warnings } = build({ binaryVersion: '2.7.1' });
    await connection.connect();

    assert.ok(existsSync(paths.credentialsFile), 'older builds need the file');
    assert.ok(
      warnings.some((w) => w.includes('2.7.2')),
      `expected a fallback warning, got ${JSON.stringify(warnings)}`,
    );

    await connection.disconnect();
  });

  it('skips DNS entirely when asked to', async () => {
    const { connection, dns } = build({ skipDns: true });
    const record = await connection.connect();

    assert.deepEqual(dns.configured, []);
    assert.deepEqual(record.dnsServers, []);

    await connection.disconnect();
  });
});

describe('lifecycle: the token has to fit', () => {
  it('refuses an oversized token before anything is started', async () => {
    // The check exists because OpenVPN truncates silently: the gateway would
    // reject a credential that looked valid here, and the user would see a
    // bare AUTH_FAILED. Refusing has to happen before the token is written
    // anywhere or openvpn is spawned, or the diagnosis costs a live tunnel.
    const { connection, dns, spawner } = build({
      credentialLimits: { userPassLen: 128 },
      accessToken: 'x'.repeat(2300),
    });

    await assert.rejects(() => connection.connect(), AuthError);

    assert.equal(spawner.spawnCount, 0, 'openvpn must not start with a token that cannot fit');
    assert.deepEqual(dns.configured, []);
    assertNoSecretsLeftBehind();
  });

  it('warns but proceeds when the token is close to the limit', async () => {
    // Group membership grows; a token at 95% today breaks in a few months,
    // and the failure then gives no hint that it was gradual.
    const { connection, warnings, spawner } = build({
      credentialLimits: { userPassLen: 4096 },
      accessToken: 'x'.repeat(3900),
    });

    await connection.connect();

    assert.equal(spawner.spawnCount, 1, 'a token that fits must still connect');
    assert.ok(
      warnings.some((warning) => /3900 bytes/.test(warning) && /limit/.test(warning)),
      `expected a pressure warning, got ${JSON.stringify(warnings)}`,
    );

    await connection.disconnect();
  });

  it('measures against the build in hand, not the shipped default', async () => {
    // A binary located with --openvpn-binary may be a stock build. Assuming
    // 4096 for it is how a token gets truncated by an OpenVPN that never
    // said it could not take one.
    const oversizedForStock = 'x'.repeat(200);

    await assert.rejects(
      () =>
        build({
          credentialLimits: { userPassLen: 128 },
          accessToken: oversizedForStock,
        }).connection.connect(),
      AuthError,
    );

    // The same token is unremarkable on the patched build.
    const patched = build({
      credentialLimits: { userPassLen: 4096 },
      accessToken: oversizedForStock,
    });
    await patched.connection.connect();
    assert.deepEqual(patched.warnings, [], 'no warning is warranted at 200 of 4095 bytes');
    await patched.connection.disconnect();
  });
});

describe('lifecycle: an OpenVPN nothing is known about', () => {
  // What --allow-unsupported-openvpn leads to: no BUILDINFO, so no version and
  // no USER_PASS_LEN.
  const UNKNOWN = { binaryVersion: undefined, credentialLimits: 'unknown' } as const;

  it('connects, warning that the token may be truncated', async () => {
    const { connection, spawner, warnings } = build({ ...UNKNOWN, accessToken: 'x'.repeat(2300) });
    await connection.connect();
    await connection.disconnect();

    assert.equal(spawner.spawnCount, 1);
    const warning = warnings.find((message) => /2300 bytes/.test(message));
    assert.match(warning ?? '', /longest credential this OpenVPN accepts is unknown/);
    assert.match(warning ?? '', /cut short/);
  });

  it('does not claim to know its version', async () => {
    const { connection, warnings } = build(UNKNOWN);
    await connection.connect();
    await connection.disconnect();
    assert.ok(!warnings.some((message) => /predates/.test(message)), JSON.stringify(warnings));
    assert.ok(warnings.some((message) => /version is unknown/.test(message)));
  });
});

describe('lifecycle: cleanup on failure', () => {
  it('leaves nothing behind when authentication fails', async () => {
    const auth = new FakeTokenSource(new AuthError('device code expired'));
    const { connection, dns, spawner } = build({ auth });

    await assert.rejects(() => connection.connect(), AuthError);

    // Nothing should have been started or written: authentication is first.
    assert.equal(spawner.spawnCount, 0, 'openvpn must not start if auth failed');
    assert.deepEqual(dns.configured, []);
    assertNoSecretsLeftBehind();
  });

  it('cleans up when openvpn exits before the tunnel comes up', async () => {
    const spawner = new FakeSpawner({ script: AUTH_FAILED_LOG, exitAfterScript: 1 });
    const { connection, dns } = build({ spawner });

    await assert.rejects(
      () => connection.connect(),
      (error: unknown) => {
        assert.ok(error instanceof Error);
        assert.match(error.message, /exited before the tunnel came up/);
        return true;
      },
    );

    assert.deepEqual(dns.configured, [], 'DNS must not be touched if the tunnel never came up');
    assertNoSecretsLeftBehind();
  });

  it('explains an AUTH_FAILED rejection rather than just reporting an exit code', async () => {
    const spawner = new FakeSpawner({ script: AUTH_FAILED_LOG, exitAfterScript: 1 });
    const { connection } = build({ spawner });

    await assert.rejects(
      () => connection.connect(),
      (error: unknown) => {
        const hint = (error as { hint?: string }).hint ?? '';
        assert.match(hint, /rejected the Entra access token/);
        assert.match(hint, /openp2s auth clear/);
        return true;
      },
    );
  });

  it('explains a binary the loader could not start', async () => {
    const spawner = new FakeSpawner({
      script: [
        '/usr/lib/openp2s/openvpn: error while loading shared libraries: libssl.so.3: ' +
          'cannot open shared object file: No such file or directory',
      ],
      exitAfterScript: 127,
    });
    const { connection } = build({ spawner });

    await assert.rejects(
      () => connection.connect(),
      (error: unknown) => {
        const hint = (error as { hint?: string }).hint ?? '';
        assert.match(hint, /libssl\.so\.3 is not installed/);
        assert.match(hint, /scripts\/build-openvpn\.sh/);
        return true;
      },
    );
  });

  it('explains a TLS handshake failure', async () => {
    const spawner = new FakeSpawner({ script: TLS_ERROR_LOG, exitAfterScript: 1 });
    const { connection } = build({ spawner });

    await assert.rejects(
      () => connection.connect(),
      (error: unknown) => {
        assert.match((error as { hint?: string }).hint ?? '', /long-credentials\.patch/);
        return true;
      },
    );
  });

  it('stops openvpn and removes the token when DNS setup fails', async () => {
    // The tunnel is up but unusable; leaving it running with a live token
    // file would be the worst of both worlds.
    const dns = new FakeDns();
    dns.failOnConfigure = new NetworkError('resolvectl exited with code 1');

    const spawner = new FakeSpawner({ script: SUCCESSFUL_CONNECT_LOG });
    const { connection } = build({ dns, spawner });

    await assert.rejects(() => connection.connect(), NetworkError);

    assert.ok(spawner.process.signals.includes('SIGTERM'), 'openvpn must be stopped');
    assertNoSecretsLeftBehind();
    assert.ok(!existsSync(paths.sessionFile), 'no session record for a failed connect');
  });

  it('cleans up when the tunnel never finishes initialising', async () => {
    // openvpn is alive and chatty but never reaches the completion line.
    const spawner = new FakeSpawner({
      script: SUCCESSFUL_CONNECT_LOG.filter((line) => !line.includes('Initialization Sequence')),
    });
    const { connection, dns } = build({ spawner, connectTimeoutMs: 300 });

    await assert.rejects(
      () => connection.connect(),
      (error: unknown) => {
        assert.match((error as Error).message, /timed out after/);
        return true;
      },
    );

    assert.deepEqual(dns.configured, []);
    assert.ok(spawner.process.signals.includes('SIGTERM'));
    assertNoSecretsLeftBehind();
  });

  it('cleans up when openvpn cannot be spawned at all', async () => {
    const spawner = new FakeSpawner({ failToSpawn: new Error('ENOENT: no such file') });
    const { connection } = build({ spawner });

    await assert.rejects(() => connection.connect());
    assertNoSecretsLeftBehind();
  });

  it('escalates to SIGKILL when openvpn ignores SIGTERM', async () => {
    const dns = new FakeDns();
    dns.failOnConfigure = new NetworkError('resolvectl failed');
    const spawner = new FakeSpawner({ script: SUCCESSFUL_CONNECT_LOG, ignoreSignals: true });
    const { connection } = build({ dns, spawner });

    await assert.rejects(() => connection.connect(), NetworkError);

    assert.ok(spawner.process.signals.includes('SIGTERM'));
    assert.ok(spawner.process.signals.includes('SIGKILL'), 'must escalate to SIGKILL');
  });

  it('keeps the runtime files when openvpn would not die, and says so', async () => {
    // A process that survived SIGKILL is still running, and may still be
    // reading its config and credentials. Removing them would not stop it; it
    // would only destroy what a retry needs. So they stay, and the caller is
    // told rather than left to assume a clean teardown.
    const dns = new FakeDns();
    dns.failOnConfigure = new NetworkError('resolvectl failed');
    const spawner = new FakeSpawner({ script: SUCCESSFUL_CONNECT_LOG, ignoreSignals: true });
    const { connection, warnings } = build({ dns, spawner });

    await assert.rejects(() => connection.connect(), NetworkError);

    assert.ok(existsSync(paths.configFile), 'the config a live openvpn may re-read stays');
    assert.ok(
      warnings.some((message) => /may still be running/.test(message)),
      `expected a warning about the surviving process, got: ${JSON.stringify(warnings)}`,
    );
  });

  it('does not record DNS that was never applied, so a retry can finish', async () => {
    const dns = new FakeDns();
    dns.failOnConfigure = new NetworkError('resolvectl failed');
    const spawner = new FakeSpawner({ script: SUCCESSFUL_CONNECT_LOG, ignoreSignals: true });
    const { connection } = build({ dns, spawner });

    await assert.rejects(() => connection.connect(), NetworkError);

    const record = await new SessionStore(paths.sessionFile).read();
    assert.ok(record, 'openvpn may still be running');
    assert.deepEqual(record.dnsServers, []);
    assert.deepEqual(record.dnsDomains, []);
  });

  it('leaves no session record when interrupted while DNS is being applied', async () => {
    const dns = new FakeDns();
    let open = (): void => undefined;
    dns.gate = new Promise((resolve) => {
      open = resolve;
    });
    const { connection, spawner } = build({ dns });
    const connecting = connection.connect();
    const failed = assert.rejects(connecting, TunnelError);
    while (connection.stage !== 'complete') await new Promise((resolve) => setTimeout(resolve, 5));

    await connection.disconnect();
    open();
    await failed;

    assert.ok(spawner.process.signals.includes('SIGTERM'));
    assert.ok(!existsSync(paths.sessionFile));
    assertNoSecretsLeftBehind();
  });

  it('makes a second caller wait for the teardown already running', async () => {
    const spawner = new FakeSpawner({ script: SUCCESSFUL_CONNECT_LOG, ignoreSignals: true });
    const { connection } = build({ spawner });
    await connection.connect();

    void connection.cleanup();
    await connection.disconnect();
    assert.equal(connection.hasResidue, true, 'the verdict must be in by now');
    const recovery = await new SessionStore(paths.sessionFile).read();
    assert.equal(recovery?.profilePath, '/home/user/work.xml');
  });

  it('does not let the gateway announce a tunnel through PUSH_REPLY', async () => {
    // The milestone patterns are unanchored substring matches, so a pushed
    // option spelling the completion message would announce a tunnel that was
    // never opened - `connect` printing "VPN connected" over nothing.
    const spawner = new FakeSpawner({
      script: [
        'TCP connection established with [AF_INET]203.0.113.10:443',
        'VERIFY OK: depth=0, CN=*.vpn.azure.com',
        "PUSH: Received control message: 'PUSH_REPLY,route 10.20.0.0 255.255.0.0," +
          "Initialization Sequence Completed'",
      ],
      exitAfterScript: 1,
    });
    const { connection } = build({ spawner });

    await assert.rejects(() => connection.connect(), TunnelError);

    // Still parsed for what it legitimately carries.
    assert.deepEqual(connection.details?.pushedRoutes, ['route 10.20.0.0 255.255.0.0']);
    assert.equal(connection.stage, 'push');
  });

  it('reports the residue, so the CLI does not claim a clean disconnect', async () => {
    // `connect` decides its exit code from this: without it Ctrl+C printed
    // "Disconnected" and exited 0 with openvpn still running.
    const dns = new FakeDns();
    dns.failOnConfigure = new NetworkError('resolvectl failed');
    const spawner = new FakeSpawner({ script: SUCCESSFUL_CONNECT_LOG, ignoreSignals: true });
    const { connection } = build({ dns, spawner });

    await assert.rejects(() => connection.connect(), NetworkError);

    assert.equal(connection.hasResidue, true, 'a teardown that left files behind must say so');
  });

  it('does not keep the process alive with the socket it left open', async () => {
    // The socket stays open on purpose - it is the only way left to reach a
    // surviving openvpn - but it must not be a reason for the CLI to keep
    // running. Nothing calls process.exit(), so a listening handle nobody is
    // waiting on would hang the command after it had already reported the
    // failure. This is asserted through the handle count rather than the
    // socket's state, because "open" and "keeping us alive" are the two
    // things that have to be true at once.
    const dns = new FakeDns();
    dns.failOnConfigure = new NetworkError('resolvectl failed');
    const spawner = new FakeSpawner({ script: SUCCESSFUL_CONNECT_LOG, ignoreSignals: true });
    const { connection } = build({ dns, spawner });

    await assert.rejects(() => connection.connect(), NetworkError);

    assert.ok(existsSync(paths.managementSocket), 'the socket is still there to be reached');

    const holding = (
      process as unknown as { _getActiveHandles: () => Array<{ listening?: boolean }> }
    )
      ._getActiveHandles()
      .filter((handle) => handle.listening === true);

    assert.deepEqual(holding, [], 'no listening handle may still be holding the event loop open');
  });
});

describe('lifecycle: disconnect', () => {
  it('reverts DNS, stops openvpn, and removes secrets in that order', async () => {
    const { connection, dns, spawner } = build();
    await connection.connect();

    // Management mode: the socket exists, no credentials file does.
    assert.ok(existsSync(paths.managementSocket));
    assert.ok(!existsSync(paths.credentialsFile));
    assert.ok(existsSync(paths.sessionFile));

    await connection.disconnect();

    assert.deepEqual(dns.reverted, ['tun0']);
    assert.ok(spawner.process.signals.includes('SIGTERM'));
    assertNoSecretsLeftBehind();
    assert.ok(!existsSync(paths.sessionFile), 'session record must be cleared');
    // The other half: a finished teardown must not make Ctrl+C exit 5.
    assert.equal(connection.hasResidue, false);
  });

  it('is idempotent', async () => {
    const { connection, dns } = build();
    await connection.connect();

    await connection.disconnect();
    await connection.disconnect();
    await connection.cleanup();

    // Cleanup runs exactly once, so DNS is not reverted repeatedly.
    assert.deepEqual(dns.reverted, ['tun0']);
    assertNoSecretsLeftBehind();
  });

  it('makes a second caller wait for the teardown already running', async () => {
    // Ctrl+C while a teardown is under way exits when disconnect() resolves, so
    // resolving early would cut the first one short.
    const { connection } = build();
    await connection.connect();
    void connection.cleanup();
    await connection.disconnect();
    assertNoSecretsLeftBehind();
    assert.ok(!existsSync(paths.sessionFile));
  });

  it('warns but still removes the token when reverting DNS throws', async () => {
    const dns = new FakeDns();
    const { connection, warnings } = build({ dns });
    await connection.connect();

    dns.revert = async () => {
      throw new Error('resolvectl vanished');
    };

    // Does not throw: disconnect must not abandon the remaining cleanup.
    await connection.disconnect();

    assertNoSecretsLeftBehind();
    assert.ok(
      warnings.some((warning) => warning.includes('revert DNS')),
      `expected a DNS warning, got ${JSON.stringify(warnings)}`,
    );
  });
});

describe('lifecycle: session record', () => {
  it('can be stamped as an intentional disconnect', async () => {
    // How a foreground `connect` tells "the user asked for this" from "the
    // tunnel died". Without the stamp, a normal disconnect from a second
    // terminal is reported as a failure.
    const { connection } = build();
    const record = await connection.connect();
    assert.equal(record.disconnectRequestedAt, undefined);

    const store = new SessionStore(paths.sessionFile);
    await store.write({ ...record, disconnectRequestedAt: new Date().toISOString() });

    const stamped = await store.read();
    assert.ok(stamped?.disconnectRequestedAt, 'the stamp must survive a round trip');

    await connection.disconnect();
  });

  it('records the pid, and the start time when the process is real', async () => {
    // A pid alone can be recycled, so teardown and status identify the
    // process by the (pid, start time) pair. The fake openvpn is not a real
    // process, so 4242 has no start time to read - which is itself the
    // behaviour to pin: an unreadable start time is recorded as absent rather
    // than as a wrong number that a later liveness check would trust.
    const { connection } = build();
    const record = await connection.connect();

    assert.equal(record.openvpnPid, 4242);
    assert.equal(record.openvpnStartTime, undefined, 'an unreadable start time stays absent');

    await connection.disconnect();
  });

  it('records when the only known pid belongs to sudo', async () => {
    const { connection, spawner } = build({
      elevator: new Elevator({ euid: 1000, path: '/usr/bin:/bin' }),
      useCredentialsFile: true,
    });
    const record = await connection.connect();
    await connection.disconnect();
    assert.equal(record.openvpnPid, spawner.process.pid);
    assert.equal(record.pidIsSudo, true);
  });

  it("records and stops OpenVPN by its own pid, which is not the child's under sudo", async () => {
    const openvpn = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)']);
    try {
      const pid = openvpn.pid ?? 0;
      const spawner = new FakeSpawner({ script: [] });
      const { connection } = build({ spawner });
      const connecting = connection.connect();
      while (!existsSync(paths.managementSocket)) {
        await new Promise((resolve) => setTimeout(resolve, 5));
      }
      const socket = createConnection(paths.managementSocket);
      socket.on('error', () => undefined);
      await once(socket, 'connect');
      socket.write(`SUCCESS: pid=${pid}\n`);
      await new Promise((resolve) => setTimeout(resolve, 50));
      socket.destroy();
      const startTime = processStartTime(pid);
      spawner.process.emitLog(SUCCESSFUL_CONNECT_LOG);
      const record = await connecting;
      await connection.disconnect();

      assert.equal(record.openvpnPid, pid);
      assert.equal(record.openvpnStartTime, startTime);
      assert.equal(isProcessAlive(pid, startTime), false);
      assert.equal(connection.hasResidue, false);
    } finally {
      openvpn.kill('SIGKILL');
    }
  });

  it('records no secrets', async () => {
    const { connection } = build();
    await connection.connect();

    const contents = readFileSync(paths.sessionFile, 'utf8');
    assert.ok(!contents.includes(FAKE_TOKEN), 'session record must not contain the token');
    assert.ok(!contents.includes(profile.serverSecret), 'session record must not contain the key');

    await connection.disconnect();
  });

  it('is readable by another command through SessionStore', async () => {
    const { connection } = build();
    await connection.connect();

    const record = await new SessionStore(paths.sessionFile).read();
    assert.equal(record?.gateway, 'azuregateway-fake-0000.vpn.azure.com');
    assert.equal(record?.interfaceName, 'tun0');

    await connection.disconnect();
  });

  it('is written 0600', async () => {
    const { connection } = build();
    await connection.connect();

    assert.equal(statSync(paths.sessionFile).mode & 0o777, 0o600);
    await connection.disconnect();
  });
});

describe('a tunnel that drops and comes back', () => {
  const RECONNECT_LOG = [
    'SIGUSR1[soft,connection-reset] received, process restarting',
    'TUN/TAP device tun1 opened',
    'net_addr_v4_add: 172.16.0.9/24 dev tun1',
    'Initialization Sequence Completed',
  ];

  const SECOND_RECONNECT_LOG = [
    'SIGUSR1[soft,connection-reset] received, process restarting',
    'TUN/TAP device tun2 opened',
    'net_addr_v4_add: 172.16.0.10/24 dev tun2',
    'Initialization Sequence Completed',
  ];

  const RESTART = 'SIGUSR1[soft,connection-reset] received, process restarting';

  const reconnecting = (): boolean =>
    /"reconnecting": true/.test(readFileSync(paths.sessionFile, 'utf8'));

  /** The reconnect work is event-driven, so wait for what it leaves behind. */
  async function until(predicate: () => boolean): Promise<void> {
    const deadline = Date.now() + 2_000;
    while (!predicate()) {
      assert.ok(Date.now() < deadline, 'timed out waiting for the reconnect to be handled');
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
  }

  it('reapplies DNS to the new interface and updates the session record', async () => {
    const { connection, dns, spawner, warnings } = build();
    await connection.connect();
    assert.deepEqual(
      dns.configured.map((entry) => entry.iface),
      ['tun0'],
    );

    spawner.process.emitLog(RECONNECT_LOG);
    await until(() => dns.configured.length === 2);
    assert.equal(dns.configured[1]?.iface, 'tun1');
    assert.ok(warnings.some((warning) => /tunnel dropped/.test(warning)));

    const store = new SessionStore(paths.sessionFile);
    let record = await store.read();
    await until(() => {
      void store.read().then((current) => {
        record = current;
      });
      return record?.interfaceName === 'tun1';
    });
    assert.equal(record?.assignedAddress, '172.16.0.9');

    await connection.disconnect();
    assert.deepEqual(dns.reverted, ['tun1']);
  });

  it('leaves DNS alone when the interface survived, and records the outage', async () => {
    const { connection, dns, spawner, warnings } = build();
    await connection.connect();
    const before = await new SessionStore(paths.sessionFile).read();

    spawner.process.emitLog([RESTART]);
    await until(reconnecting);
    spawner.process.emitLog(['Initialization Sequence Completed']);
    await until(() => !reconnecting());

    assert.equal(dns.configured.length, 1, 'asking again could need a sudo password');
    assert.deepEqual(await new SessionStore(paths.sessionFile).read(), before);
    assert.ok(!warnings.some((warning) => /DNS/.test(warning)));

    await connection.disconnect();
    assert.deepEqual(dns.reverted, ['tun0']);
  });

  it('reapplies DNS to an interface replaced by an attempt that then failed', async () => {
    const { connection, dns, spawner } = build();
    await connection.connect();

    spawner.process.emitLog([RESTART, 'TUN/TAP device tun0 opened']);
    spawner.process.emitLog([RESTART, 'Initialization Sequence Completed']);
    await until(() => dns.configured.length === 2);

    await connection.disconnect();
  });

  it('keeps the interface, unless its DNS would hide the way back', async () => {
    const persists = async (options: BuildOptions): Promise<boolean> => {
      const { connection } = build(options);
      await connection.connect();
      const config = readFileSync(paths.configFile, 'utf8');
      await connection.disconnect();
      return /^persist-tun$/m.test(config);
    };

    assert.equal(await persists({}), true);
    assert.equal(await persists({ dnsAllDomains: true }), false);
    assert.equal(await persists({ dnsAllDomains: true, skipDns: true }), true);
    assert.equal(await persists({ extraDnsDomains: ['.Azure.com'] }), false, 'the gateway');
    assert.equal(await persists({ extraDnsDomains: ['microsoftonline.com'] }), false, 'Entra');

    const all = routeFromPrefix({
      cidr: '0.0.0.0/0',
      address: '0.0.0.0',
      prefixLength: 0,
      family: 4,
    });
    assert.equal(await persists({ profile: { ...profile, includeRoutes: [all] } }), false);
    const lan = routeFromPrefix({
      cidr: '10.9.0.0/24',
      address: '10.9.0.0',
      prefixLength: 24,
      family: 4,
    });
    assert.equal(await persists({ profile: { ...profile, excludeRoutes: [lan] } }), false);
  });

  it('starts again around a pushed route that covers the gateway', async () => {
    const forced = SUCCESSFUL_CONNECT_LOG.map((line) =>
      line.replace('route 10.20.0.0 255.255.0.0', 'route 128.0.0.0 128.0.0.0'),
    );
    const configs: string[] = [];
    const runs: FakeSpawner[] = [];
    const spawner = {
      spawn: (command: string, args: readonly string[]) => {
        configs.push(readFileSync(paths.configFile, 'utf8'));
        const run = new FakeSpawner({ script: forced });
        runs.push(run);
        return run.spawn(command, args);
      },
    } as FakeSpawner;
    const { connection, dns } = build({ spawner });
    await connection.connect();

    assert.equal(runs.length, 2, 'once is enough');
    assert.match(configs[0] ?? '', /^persist-tun$/m);
    assert.match(configs[1] ?? '', /^redirect-private autolocal$/m);
    assert.doesNotMatch(configs[1] ?? '', /^persist-tun$/m);
    assert.deepEqual(runs[0]?.process.signals, ['SIGTERM']);
    assert.equal(dns.configured.length, 1);

    await connection.disconnect();
    assert.deepEqual(runs[1]?.process.signals, ['SIGTERM']);
    assertNoSecretsLeftBehind();
  });

  it('ignores a pushed default route when asked to, and keeps the others', async () => {
    const script = SUCCESSFUL_CONNECT_LOG.map((line) =>
      line.replace(
        'route 10.20.0.0 255.255.0.0',
        'route 0.0.0.0 0.0.0.0,route 10.20.0.0 255.255.0.0',
      ),
    );
    const { connection } = build({ spawner: new FakeSpawner({ script }), noDefaultRoute: true });
    const record = await connection.connect();
    const config = readFileSync(paths.configFile, 'utf8');
    await connection.disconnect();

    assert.ok(record.pushedRoutes.includes('route 10.20.0.0 255.255.0.0'));
    assert.ok(!record.pushedRoutes.some((route) => route.startsWith('route 0.0.0.0')));
    assert.match(config, /^pull-filter ignore "route 0\.0\.0\.0 0\.0\.0\.0"$/m);
    assert.match(
      config,
      /pull-filter accept "route-ipv6 2000::\/32".*pull-filter ignore "route-ipv6 2000::\/3"/s,
    );
  });

  it('says which excluded networks it cannot keep outside the VPN', async () => {
    const v6 = routeFromPrefix({ cidr: 'fd00::/8', address: 'fd00::', prefixLength: 8, family: 6 });
    const { connection, warnings } = build({ profile: { ...profile, excludeRoutes: [v6] } });
    await connection.connect();
    await connection.disconnect();
    assert.ok(warnings.some((warning) => /cannot keep fd00::\/8 outside/.test(warning)));
  });

  it('warns once per outage, however many retries it takes', async () => {
    const { connection, dns, spawner, warnings } = build();
    await connection.connect();
    const retry = 'SIGUSR1[soft,connection-reset] received, process restarting';
    const drops = (): number => warnings.filter((warning) => /tunnel dropped/.test(warning)).length;

    spawner.process.emitLog([retry, retry, ...RECONNECT_LOG]);
    await until(() => dns.configured.length === 2);
    assert.equal(drops(), 1);

    spawner.process.emitLog(SECOND_RECONNECT_LOG);
    await until(() => dns.configured.length === 3);
    assert.equal(drops(), 2);
    await connection.disconnect();
  });

  it('warns loudly when DNS cannot be restored, and keeps the tunnel', async () => {
    const dns = new FakeDns();
    const { connection, spawner, warnings } = build({ dns });
    await connection.connect();

    dns.failOnConfigure = new NetworkError('resolved said no');
    spawner.process.emitLog(RECONNECT_LOG);
    await until(() => warnings.some((warning) => /could not be restored/.test(warning)));

    assert.equal(spawner.process.signals.length, 0);
    await connection.disconnect();
  });

  it('records the new interface even when DNS cannot be restored', async () => {
    const dns = new FakeDns();
    const { connection, spawner, warnings } = build({ dns });
    await connection.connect();

    dns.failOnConfigure = new NetworkError('resolved said no');
    spawner.process.emitLog(RECONNECT_LOG);
    await until(() => warnings.some((warning) => /could not be restored/.test(warning)));

    const record = await new SessionStore(paths.sessionFile).read();
    assert.equal(record?.interfaceName, 'tun1', 'status and disconnect rely on this');
    assert.equal(record?.assignedAddress, '172.16.0.9');
    assert.deepEqual(record?.dnsServers, [], 'the record must not claim DNS it does not have');
    assert.match(record?.dnsFailure ?? '', /resolved said no/, 'doctor reports this');

    await connection.disconnect();
    assert.deepEqual(dns.reverted, [], 'nothing was applied to the new link');
  });

  it('records DNS again once a later reconnect restores it', async () => {
    const dns = new FakeDns();
    const { connection, spawner, warnings } = build({ dns });
    await connection.connect();
    const store = new SessionStore(paths.sessionFile);

    dns.failOnConfigure = new NetworkError('resolved said no');
    spawner.process.emitLog(RECONNECT_LOG);
    await until(() => warnings.some((warning) => /could not be restored/.test(warning)));

    dns.failOnConfigure = undefined;
    spawner.process.emitLog(SECOND_RECONNECT_LOG);
    await until(() => dns.configured.at(-1)?.iface === 'tun2');
    let servers: readonly string[] = [];
    await until(() => {
      void store.read().then((record) => {
        servers = record?.dnsServers ?? [];
      });
      return servers.length > 0;
    });
    assert.equal((await store.read())?.dnsFailure, undefined, 'the failure is over');

    await connection.disconnect();
    assert.deepEqual(dns.reverted, ['tun2']);
  });

  it('handles quick reconnects in order, so the newest decides the record', async () => {
    const dns = new FakeDns();
    const { connection, spawner, warnings } = build({ dns });
    await connection.connect();

    let open = (): void => undefined;
    dns.gate = new Promise((resolve) => {
      open = resolve;
    });
    spawner.process.emitLog(RECONNECT_LOG);
    await new Promise((resolve) => setTimeout(resolve, 20));
    spawner.process.emitLog(SECOND_RECONNECT_LOG);
    await new Promise((resolve) => setTimeout(resolve, 20));
    dns.gate = undefined;
    open();

    await until(() => dns.configured.at(-1)?.iface === 'tun2');
    assert.deepEqual(
      dns.configured.map((entry) => entry.iface),
      ['tun0', 'tun1', 'tun2'],
    );

    await until(() => warnings.length >= 2);
    const record = await new SessionStore(paths.sessionFile).read();
    assert.equal(record?.interfaceName, 'tun2');
    assert.equal(record?.assignedAddress, '172.16.0.10');

    await connection.disconnect();
    assert.deepEqual(dns.reverted, ['tun2']);
  });

  it('does not report a DNS failure on a link a newer reconnect replaced', async () => {
    const dns = new FakeDns();
    const { connection, spawner, warnings } = build({ dns });
    await connection.connect();

    let open = (): void => undefined;
    dns.gate = new Promise((resolve) => {
      open = resolve;
    });
    dns.failOnInterface = 'tun1';
    spawner.process.emitLog(RECONNECT_LOG);
    await new Promise((resolve) => setTimeout(resolve, 20));
    spawner.process.emitLog(SECOND_RECONNECT_LOG);
    await new Promise((resolve) => setTimeout(resolve, 20));
    dns.gate = undefined;
    open();

    await until(() => dns.configured.at(-1)?.iface === 'tun2');
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.ok(!warnings.some((warning) => /could not be restored/.test(warning)));

    await connection.disconnect();
  });

  it('does not recreate a record that disconnect has removed', async () => {
    const dns = new FakeDns();
    const { connection, spawner } = build({ dns });
    await connection.connect();
    const store = new SessionStore(paths.sessionFile);

    await store.clear();
    spawner.process.emitLog(RECONNECT_LOG);
    await new Promise((resolve) => setTimeout(resolve, 50));

    assert.equal(await store.read(), undefined);
    assert.equal(dns.configured.length, 1, 'nor should it reconfigure DNS');

    await connection.disconnect();
  });

  it('leaves a session being disconnected alone', async () => {
    const dns = new FakeDns();
    const { connection, spawner } = build({ dns });
    await connection.connect();
    const store = new SessionStore(paths.sessionFile);

    const record = await store.read();
    assert.ok(record);
    const stamp = new Date().toISOString();
    await store.write({ ...record, disconnectRequestedAt: stamp });

    spawner.process.emitLog(RECONNECT_LOG);
    await new Promise((resolve) => setTimeout(resolve, 50));

    const after = await store.read();
    assert.equal(after?.disconnectRequestedAt, stamp, 'the stamp must survive');
    assert.equal(after?.interfaceName, 'tun0');
    assert.equal(dns.configured.length, 1);

    await connection.disconnect();
  });

  it('stays quiet about restarts before the first connection', async () => {
    const spawner = new FakeSpawner({
      script: [
        'SIGUSR1[soft,connection-reset] received, process restarting',
        ...SUCCESSFUL_CONNECT_LOG,
      ],
    });
    const { connection, warnings } = build({ spawner });
    await connection.connect();
    assert.equal(warnings.filter((warning) => /tunnel dropped/.test(warning)).length, 0);
    await connection.disconnect();
  });
});

describe('OpenVPN log parsing', () => {
  const push = (options: string): string =>
    `PUSH: Received control message: 'PUSH_REPLY,${options}'`;
  const FIRST = push('dhcp-option DNS 10.0.0.4,route 10.1.0.0 255.255.0.0,push-continuation 2');
  const LAST = push('route 10.2.0.0 255.255.0.0,ifconfig 172.16.0.2 255.0.0.0,push-continuation 1');

  function started(): { spawner: FakeSpawner; tunnel: OpenVpnProcess } {
    const spawner = new FakeSpawner();
    const tunnel = new OpenVpnProcess({ command: 'openvpn', args: [], spawner });
    tunnel.start();
    return { spawner, tunnel };
  }

  it('rejects malformed addresses and mismatched families', () => {
    const { spawner, tunnel } = started();
    spawner.process.emitLog([
      'TCP connection established with [AF_INET]999.0.0.1:443',
      'net_addr_v4_add: 10.0.0.256/24 dev tun0',
      'net_addr_v4_add: 10.0.0.1/33 dev tun0',
      'net_addr_v4_add: fd00::1/24 dev tun0',
      'net_addr_v6_add: 10.0.0.1/24 dev tun0',
      'net_addr_v6_add: fd00:::1/64 dev tun0',
      'net_addr_v6_add: fd00::1/129 dev tun0',
      'net_addr_v6_add: fd00::1/64 dev tun0/other',
      push('echo net_addr_v4_add: 10.0.0.1/24 dev tun0,push-continuation 2'),
    ]);
    assert.equal(tunnel.details.gatewayAddress, undefined);
    assert.equal(tunnel.details.assignedAddress, undefined);
    assert.equal(tunnel.details.interfaceName, undefined);
    assert.equal(tunnel.details.linkGeneration, 0);
  });

  it('keeps the full interface name and its current address', () => {
    const { spawner, tunnel } = started();
    spawner.process.emitLog([
      'TCP connection established with [AF_INET]203.0.113.10:443',
      'net_addr_v6_add: 2001:db8::1/64 dev tun-vpn.1',
    ]);
    assert.equal(tunnel.details.gatewayAddress, '203.0.113.10');
    assert.equal(tunnel.details.interfaceName, 'tun-vpn.1');
    assert.equal(tunnel.details.assignedAddress, '2001:db8::1');
    spawner.process.emitLog(['TUN/TAP device tun-vpn.2 opened']);
    assert.equal(tunnel.details.interfaceName, 'tun-vpn.2');
    assert.equal(tunnel.details.assignedAddress, undefined);
    spawner.process.emitLog(['net_addr_v4_add: 10.1.2.3/32 dev tun-vpn.2']);
    assert.equal(tunnel.details.assignedAddress, '10.1.2.3');
  });

  it('keeps what every part carried', () => {
    const { spawner, tunnel } = started();
    spawner.process.emitLog([FIRST, LAST]);
    assert.deepEqual(tunnel.details.pushedRoutes, [
      'route 10.1.0.0 255.255.0.0',
      'route 10.2.0.0 255.255.0.0',
    ]);
    assert.deepEqual(tunnel.details.pushedDnsServers, ['10.0.0.4']);
  });

  it('is not complete until the last part, so a probe does not stop early', () => {
    const { spawner, tunnel } = started();
    spawner.process.emitLog([FIRST]);
    assert.equal(tunnel.stage, 'auth');
    spawner.process.emitLog([LAST]);
    assert.equal(tunnel.stage, 'push');
  });

  it('replaces the previous reply once it is complete', () => {
    const { spawner, tunnel } = started();
    spawner.process.emitLog([FIRST, LAST, push('route 10.9.0.0 255.255.0.0')]);
    assert.deepEqual(tunnel.details.pushedRoutes, ['route 10.9.0.0 255.255.0.0']);
    assert.deepEqual(tunnel.details.pushedDnsServers, []);
  });

  it('does not carry half a reply over to a new connection', () => {
    const { spawner, tunnel } = started();
    spawner.process.emitLog([
      FIRST,
      'SIGUSR1[soft,connection-reset] received, process restarting',
      LAST,
    ]);
    assert.deepEqual(tunnel.details.pushedRoutes, ['route 10.2.0.0 255.255.0.0']);
    assert.deepEqual(tunnel.details.pushedDnsServers, []);
  });
});

describe('lifecycle: DNS servers pushed by the gateway', () => {
  /** SUCCESSFUL_CONNECT_LOG, with the gateway pushing DNS servers as Azure does. */
  function connectLogPushing(...servers: string[]): string[] {
    const options = servers.map((server) => `dhcp-option DNS ${server}`).join(',');
    return SUCCESSFUL_CONNECT_LOG.map((line) =>
      line.includes('PUSH_REPLY,') ? line.replace("'PUSH_REPLY,", `'PUSH_REPLY,${options},`) : line,
    );
  }

  function pushing(...servers: string[]): FakeSpawner {
    return new FakeSpawner({ script: connectLogPushing(...servers) });
  }

  /**
   * Connect, check, and always disconnect. A failed assertion must not leave
   * the management socket listening: the file's test process would then never
   * exit, and the run would hang instead of reporting the failure.
   */
  async function connected(
    options: BuildOptions,
    check: (built: ReturnType<typeof build>, record: SessionRecord) => Promise<void> | void,
  ): Promise<void> {
    const built = build(options);
    try {
      await check(built, await built.connection.connect());
    } finally {
      await built.connection.disconnect();
    }
  }

  it("adds them after the profile's own servers", async () => {
    await connected({ spawner: pushing('10.4.64.4', '10.10.0.5') }, ({ dns }, record) => {
      assert.deepEqual(dns.configured, [
        {
          iface: 'tun0',
          servers: ['10.10.0.4', '10.10.0.5', '10.4.64.4'],
          domains: ['wvd.microsoft.com', 'corp.contoso.example'],
        },
      ]);
      assert.deepEqual(record.dnsServers, ['10.10.0.4', '10.10.0.5', '10.4.64.4']);
    });
  });

  it('uses them when the profile names no DNS servers', async () => {
    // The stale-or-missing <dnsservers> case: the Azure VPN Client resolves
    // private names with this profile, so OpenP2S should too.
    await connected(
      { profile: { ...profile, dnsServers: [] }, spawner: pushing('10.4.64.4') },
      ({ dns }, record) => {
        assert.deepEqual(dns.configured[0]?.servers, ['10.4.64.4']);
        assert.deepEqual(record.dnsServers, ['10.4.64.4']);
        assert.deepEqual(record.dnsDomains, ['wvd.microsoft.com', 'corp.contoso.example']);
      },
    );
  });

  it('configures nothing when neither the profile nor the gateway has a server', async () => {
    await connected({ profile: { ...profile, dnsServers: [] } }, ({ dns, warnings }, record) => {
      assert.deepEqual(dns.configured, []);
      assert.deepEqual(record.dnsServers, []);
      assert.deepEqual(record.dnsDomains, []);
      assert.deepEqual(warnings, []);
    });
  });

  it('says so when --dns-domain has no server to route to', async () => {
    // connect accepts --dns-domain for such a profile, because the gateway
    // might push servers. It did not, so the request cannot be honoured.
    await connected(
      { profile: { ...profile, dnsServers: [] }, extraDnsDomains: ['corp.example'] },
      ({ dns, warnings }) => {
        assert.deepEqual(dns.configured, []);
        assert.ok(
          warnings.some((warning) => /neither the profile nor the gateway/.test(warning)),
          `expected a warning, got ${JSON.stringify(warnings)}`,
        );
      },
    );
  });

  it('are ignored with DNS skipped', async () => {
    await connected({ skipDns: true, spawner: pushing('10.4.64.4') }, ({ dns }, record) => {
      assert.deepEqual(dns.configured, []);
      assert.deepEqual(record.dnsServers, []);
    });
  });

  it('are read again from the PUSH_REPLY of a reconnect', async () => {
    await connected(
      { profile: { ...profile, dnsServers: [] }, spawner: pushing('10.4.64.4') },
      async ({ dns, spawner }) => {
        spawner.process.emitLog([
          'SIGUSR1[soft,connection-reset] received, process restarting',
          "PUSH: Received control message: 'PUSH_REPLY,route 10.20.0.0 255.255.0.0,dhcp-option DNS 10.4.64.6,ifconfig 172.16.0.9 255.255.255.0'",
          'TUN/TAP device tun1 opened',
          'net_addr_v4_add: 172.16.0.9/24 dev tun1',
          'Initialization Sequence Completed',
        ]);

        const deadline = Date.now() + 2_000;
        while (dns.configured.length < 2) {
          assert.ok(Date.now() < deadline, 'timed out waiting for the reconnect to be handled');
          await new Promise((resolve) => setTimeout(resolve, 5));
        }
        assert.deepEqual(dns.configured[1], {
          iface: 'tun1',
          servers: ['10.4.64.6'],
          domains: ['wvd.microsoft.com', 'corp.contoso.example'],
        });
      },
    );
  });
});
