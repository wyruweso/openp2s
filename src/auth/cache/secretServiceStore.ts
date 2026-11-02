/**
 * Token cache kept in the desktop keyring, through the freedesktop Secret
 * Service (GNOME Keyring, KWallet, KeePassXC).
 *
 * The keyring is encrypted at rest with the login password, so - unlike the
 * 0600 file - a copy of the home directory, a backup of it or a lost disk
 * does not carry a usable refresh token. It does not protect against code
 * already running as the user while the keyring is unlocked; nothing here
 * does (see docs/SECURITY.md).
 *
 * The keyring is reached through `secret-tool` from libsecret-tools rather
 * than a native module, so the single-executable build stays pure
 * JavaScript. The cache blob only ever travels on secret-tool's stdin and
 * stdout: never in argv, never in the environment, never in a file.
 *
 * secret-tool reports success even when no Secret Service answered (a
 * session with no D-Bus, for instance): `store` exits 0 having stored
 * nothing, and `lookup` behaves as if the entry were missing. So every save
 * is read back, and this store is only chosen after secretServiceAvailable()
 * has written, read and removed a throwaway entry.
 */

import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { OpenP2SError } from '../../errors.ts';
import type { TokenCacheStore } from './store.ts';

/** Attributes identify our entries. No secret ever goes into one. */
const APPLICATION = 'openp2s';
const KEY_ATTRIBUTE = 'cache-key';
const CHECK_APPLICATION = 'openp2s-keyring-check';

/** Same shape the file store accepts, so both backends take the same keys. */
const KEY_PATTERN = /^[a-f0-9]{8,64}$/;

/**
 * `secret-tool search` lists each entry's attributes one per line - on
 * stderr, while the label and the secret go to stdout (libsecret 0.21).
 */
const KEY_LINE = /^attribute\.cache-key = ([a-f0-9]{8,64})$/;

/** Long enough for the user to answer a keyring unlock prompt. */
const SECRET_TOOL_TIMEOUT_MS = 120_000;

export interface SecretToolResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

/** Runs secret-tool with `args`; `input`, when given, is written to its stdin. */
export type SecretToolRunner = (
  args: readonly string[],
  input?: string,
) => Promise<SecretToolResult>;

/** The real secret-tool. Rejects only when it cannot be started at all. */
export function systemSecretTool(command = 'secret-tool'): SecretToolRunner {
  return (args, input) =>
    new Promise<SecretToolResult>((resolve, reject) => {
      const child = spawn(command, [...args], {
        shell: false,
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      let stdout = '';
      let stderr = '';
      let settled = false;

      const timer = setTimeout(() => {
        child.kill('SIGKILL');
      }, SECRET_TOOL_TIMEOUT_MS);
      timer.unref?.();

      child.stdout.setEncoding('utf8');
      child.stderr.setEncoding('utf8');
      child.stdout.on('data', (chunk: string) => {
        stdout += chunk;
      });
      child.stderr.on('data', (chunk: string) => {
        stderr += chunk;
      });
      // A child that never started cannot take its input. That failure is
      // reported through 'error' below, not as an unhandled EPIPE.
      child.stdin.on('error', () => undefined);

      child.on('error', (error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        const notFound = (error as NodeJS.ErrnoException).code === 'ENOENT';
        reject(
          new OpenP2SError(`failed to run ${command}`, {
            cause: error,
            ...(notFound
              ? {
                  hint: `${command} was not found. On Debian/Ubuntu: sudo apt install libsecret-tools`,
                }
              : {}),
          }),
        );
      });
      child.on('close', (code) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve({ code: code ?? -1, stdout, stderr });
      });

      child.stdin.end(input ?? '');
    });
}

export class SecretServiceTokenCacheStore implements TokenCacheStore {
  private readonly run: SecretToolRunner;

  constructor(run: SecretToolRunner = systemSecretTool()) {
    this.run = run;
  }

  private attributes(key: string): string[] {
    if (!KEY_PATTERN.test(key)) {
      throw new OpenP2SError(`refusing to use malformed cache key: ${key}`);
    }
    return ['application', APPLICATION, KEY_ATTRIBUTE, key];
  }

  async load(key: string): Promise<string | undefined> {
    const result = await this.run(['lookup', ...this.attributes(key)]);
    // Exit 1 with no output is secret-tool's "no such entry".
    if (result.code !== 0 || result.stdout.length === 0) return undefined;
    return result.stdout;
  }

  async save(key: string, value: string): Promise<void> {
    const attributes = this.attributes(key);
    const stored = await this.run(
      ['store', `--label=OpenP2S Entra token cache (${key.slice(0, 8)})`, ...attributes],
      value,
    );
    if (stored.code !== 0) {
      throw new OpenP2SError('could not save the token cache to the system keyring', {
        hint: stored.stderr.trim() || undefined,
      });
    }

    // secret-tool exits 0 even when nothing was stored; only a read-back counts.
    const readBack = await this.run(['lookup', ...attributes]);
    if (readBack.code !== 0 || readBack.stdout !== value) {
      throw new OpenP2SError('the system keyring did not keep the token cache', {
        hint: 'Check that a Secret Service (GNOME Keyring, KWallet) is running and unlocked.',
      });
    }
  }

  async delete(key: string): Promise<void> {
    // Exit 1 means there was nothing to delete, which is success here.
    await this.run(['clear', ...this.attributes(key)]);
  }

  async list(): Promise<string[]> {
    const result = await this.run(['search', '--all', 'application', APPLICATION]);
    if (result.code !== 0) return [];
    // Attribute lines arrive on stderr, the secrets on stdout; both streams
    // are read in case another libsecret prints everything to one. Only
    // attribute lines are parsed, and neither stream goes anywhere else.
    const keys = new Set<string>();
    for (const line of `${result.stdout}\n${result.stderr}`.split('\n')) {
      const match = KEY_LINE.exec(line.trim());
      if (match?.[1]) keys.add(match[1]);
    }
    return [...keys];
  }
}

/**
 * Does a working Secret Service answer in this session?
 *
 * Exit codes cannot tell (see the module comment), so this stores a random
 * value under throwaway attributes, reads it back and removes it. The value
 * is not a secret.
 */
export async function secretServiceAvailable(
  run: SecretToolRunner = systemSecretTool(),
): Promise<boolean> {
  const nonce = randomBytes(8).toString('hex');
  const attributes = ['application', CHECK_APPLICATION, 'nonce', nonce];
  try {
    const stored = await run(['store', '--label=OpenP2S keyring check', ...attributes], nonce);
    if (stored.code !== 0) return false;
    const readBack = await run(['lookup', ...attributes]);
    return readBack.code === 0 && readBack.stdout === nonce;
  } catch {
    return false;
  } finally {
    await run(['clear', ...attributes]).catch(() => undefined);
  }
}
