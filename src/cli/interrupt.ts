/**
 * What Ctrl+C does, the first time and after.
 *
 * The first starts the teardown. Later ones must not stop it halfway, with
 * OpenVPN or the VPN's DNS left behind, unless it has clearly hung.
 */

import type { EventEmitter } from 'node:events';

/** Longer than stopping OpenVPN takes at worst, or any one resolvectl call. */
export const FORCE_QUIT_AFTER_MS = 20_000;

export interface InterruptActions {
  /** Start the teardown. Called once. */
  readonly begin: (signal: NodeJS.Signals) => void;
  /** Another signal arrived; quitting is possible in this many seconds. */
  readonly acknowledge: (secondsLeft: number) => void;
  /** Another signal arrived, and the teardown has had long enough. */
  readonly quit: () => void;
  /** Injectable for tests. */
  readonly now?: () => number;
}

export function handleInterrupts(source: EventEmitter, actions: InterruptActions): void {
  const now = actions.now ?? Date.now;
  let began: number | undefined;

  const handler = (signal: NodeJS.Signals): void => {
    if (began === undefined) {
      began = now();
      actions.begin(signal);
      return;
    }
    const left = began + FORCE_QUIT_AFTER_MS - now();
    if (left > 0) actions.acknowledge(Math.ceil(left / 1000));
    else actions.quit();
  };

  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) source.on(signal, handler);
}
