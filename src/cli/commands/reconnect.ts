/**
 * `openp2s reconnect`
 *
 * Asks the running `connect` to do it: only that process holds the management
 * socket, so OpenVPN restarts without sudo.
 */

import { OpenP2SError } from '../../errors.ts';
import { isProcessAlive, type SessionRecord } from '../../platform/session.ts';
import { commandFor, createContext, type GlobalOptions } from '../context.ts';

export async function reconnectCommand(options: GlobalOptions = {}): Promise<number> {
  const context = createContext(options);
  process.kill(reconnectTarget(await context.session.read(), options.name), 'SIGUSR2');
  context.ui.ok('Reconnecting');
  return 0;
}

/** The process to signal, or an error saying why there is none. */
export function reconnectTarget(record: SessionRecord | undefined, name?: string): number {
  if (
    !record ||
    record.disconnectRequestedAt ||
    !isProcessAlive(record.openvpnPid, record.openvpnStartTime)
  ) {
    throw new OpenP2SError('not connected', { hint: 'Run: openp2s connect <profile>' });
  }

  const { ownerPid, ownerStartTime } = record;
  if (ownerStartTime === undefined || !isProcessAlive(ownerPid, ownerStartTime)) {
    throw new OpenP2SError('this connection does not support reconnecting on request', {
      hint: `Run \`${commandFor('disconnect', name)}\`, then connect again.`,
    });
  }
  return ownerPid;
}
