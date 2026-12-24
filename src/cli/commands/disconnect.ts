/**
 * `openp2s disconnect`
 *
 * Runs from any terminal, using the session record to find the tunnel.
 *
 * The teardown itself is `teardownConnection()`, shared with the foreground
 * `connect` path so there is one ordering and one set of rules rather than two
 * that drift apart.
 *
 * What is specific here is the recovery behaviour: the session record is
 * cleared **only** when the teardown reports itself complete. It is the only
 * thing that records where the tunnel and its artifacts are, so deleting it
 * after a partial failure would destroy exactly the information needed to
 * finish the job - and a later `openp2s disconnect` would cheerfully answer
 * "Not connected" while OpenVPN was still running and a credentials file was
 * still on disk.
 */

import { setTimeout as sleep } from 'node:timers/promises';
import { describeError, OpenP2SError } from '../../errors.ts';
import { ConnectionLock, isProcessAlive, type LockHolder } from '../../platform/lock.ts';
import { teardownConnection, type TeardownTargets } from '../teardown.ts';
import {
  commandFor,
  createContext,
  createDnsConfigurator,
  type GlobalOptions,
} from '../context.ts';
import { hintOthers } from './status.ts';

export interface DisconnectOptions extends GlobalOptions {
  /** Wait this long for openvpn to exit before SIGKILL. */
  readonly graceSeconds?: number;
}

/** Anything longer is a mistake, not a preference. */
const MAX_GRACE_SECONDS = 60;

/** A connect being stopped gives OpenVPN five seconds of its own. */
const CONNECT_CLEANUP_MS = 10_000;

export async function disconnectCommand(options: DisconnectOptions = {}): Promise<number> {
  const context = createContext(options);
  const { ui, paths } = context;

  const grace = options.graceSeconds ?? 5;
  if (!Number.isFinite(grace) || grace < 0 || grace > MAX_GRACE_SECONDS) {
    throw new OpenP2SError(`--grace must be between 0 and ${MAX_GRACE_SECONDS} seconds`);
  }

  let record = await context.session.read();
  if (!record) {
    const holder = new ConnectionLock(paths.lockFile).read();
    if (!(await stopPendingConnect(holder, grace * 1000 + CONNECT_CLEANUP_MS))) {
      ui.line('Not connected.');
      await hintOthers(ui, options.name);
      return 0;
    }
    record = await context.session.read();
    if (!record) {
      ui.ok('Disconnected');
      return 0;
    }
  }

  // Record the intent before signalling anything, so a foreground `connect`
  // watching the process reports a requested shutdown rather than a failure.
  // Failing to write it must not prevent the disconnect: a confusing message
  // is better than a tunnel that stays up.
  try {
    await context.session.write({ ...record, disconnectRequestedAt: new Date().toISOString() });
  } catch (error) {
    ui.warn(`could not record the disconnect request: ${describeError(error)}`);
  }

  const targets: TeardownTargets = {
    openvpnPid: record.openvpnPid,
    openvpnStartTime: record.openvpnStartTime,
    pidIsSudo: record.pidIsSudo,
    interfaceName: record.interfaceName,
    interfaceIndex: record.interfaceIndex,
    dnsConfigured: record.dnsServers.length > 0,
    artifacts: [
      // Prefer the paths in the record, so a session written by an older
      // version is still cleaned up correctly.
      { label: 'credentials', path: record.credentialsPath || paths.credentialsFile },
      { label: 'generated config', path: record.configPath || paths.configFile },
      { label: 'management socket', path: record.managementSocket || paths.managementSocket },
      // The lock itself is a kernel-held socket name that vanished with the
      // owning process; this is only the file describing who held it.
      { label: 'lock record', path: paths.lockFile },
    ].filter((artifact) => artifact.path.length > 0),
  };

  const result = await teardownConnection(targets, {
    dns: createDnsConfigurator(context),
    graceMs: grace * 1000,
    signal: (pid, signal) => sendSignal(context, pid, signal),
    onProgress: (message) => ui.ok(message),
    onWarning: (message) => ui.warn(message),
  });

  if (result.complete) {
    await context.session.clear();
    ui.ok('Disconnected');
    return 0;
  }

  // Keep the record so a later attempt knows what is still outstanding.
  ui.line();
  ui.warn(
    `disconnected with ${result.problems.length} problem${result.problems.length === 1 ? '' : 's'}; ` +
      'the session record is kept so the cleanup can be retried',
  );
  ui.hint(
    `Run \`${commandFor('disconnect', options.name)}\` again, or \`${commandFor('status', options.name)}\` to see what remains.`,
  );
  return 5;
}

/**
 * Stop a `connect` that has no tunnel yet. Returns false when there is none.
 *
 * It writes a session record only once the tunnel is up; until then the lock is
 * all that says who it is. It cleans up after itself, so it is never killed.
 */
export async function stopPendingConnect(
  holder: LockHolder | undefined,
  waitMs: number,
): Promise<boolean> {
  // Without a start time the pid could be anyone's by now.
  if (holder?.startTime === undefined) return false;
  const alive = (): boolean => isProcessAlive(holder.pid, holder.startTime);
  if (!alive()) return false;

  process.kill(holder.pid, 'SIGTERM');
  const deadline = Date.now() + waitMs;
  while (alive()) {
    if (Date.now() > deadline) {
      throw new OpenP2SError(`the connect in progress (pid ${holder.pid}) did not stop`);
    }
    await sleep(100);
  }
  return true;
}

/**
 * Send a signal to OpenVPN, without elevation where possible.
 *
 * OpenVPN runs as this user (setpriv --reuid), so the kernel lets us signal it
 * directly. Not asking sudo matters when nobody is at a terminal - a service's
 * ExecStop, say - because sudo would want a password there and the stop would
 * fail. EPERM means the tunnel predates that and OpenVPN is still root, so only
 * then is `kill` elevated. It is invoked with an argv array like every other
 * command; the pid comes from our own session record, but is still passed as
 * its own argument rather than interpolated into a string.
 */
export async function signalOpenvpn(
  pid: number,
  signal: 'SIGTERM' | 'SIGKILL',
  deps: {
    readonly kill: (pid: number, signal: NodeJS.Signals) => void;
    readonly isRoot: boolean;
    readonly elevated: (pid: number, signal: 'SIGTERM' | 'SIGKILL') => Promise<void>;
  },
): Promise<void> {
  try {
    deps.kill(pid, signal);
    return;
  } catch (error) {
    if (deps.isRoot || (error as NodeJS.ErrnoException).code !== 'EPERM') throw error;
  }
  await deps.elevated(pid, signal);
}

async function sendSignal(
  context: ReturnType<typeof createContext>,
  pid: number,
  signal: 'SIGTERM' | 'SIGKILL',
): Promise<void> {
  await signalOpenvpn(pid, signal, {
    kill: (target, sig) => process.kill(target, sig),
    isRoot: context.elevator.isRoot,
    elevated: async (target, sig) => {
      const plan = context.elevator.plan('kill', [`-${sig.replace('SIG', '')}`, String(target)]);
      await context.runner.run(plan.command, plan.args, { timeoutMs: 10_000 });
    },
  });
}
