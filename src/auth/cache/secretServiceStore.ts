/**
 * Token cache kept in the desktop keyring (GNOME Keyring, KWallet), through
 * secret-tool so that no native module is needed.
 *
 * secret-tool exits 0 even when it stored nothing or cut the value short, so
 * every save is read back.
 */

import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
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

/** secret-tool cuts a value at 8192 bytes, and an MSAL cache can be larger. */
const PART_LENGTH = 8000;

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

function sha256(value: string): string {
  return createHash('sha256').update(value).digest('hex');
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
    const attributes = this.attributes(key);
    let entry = '';
    for (let part = 0; ; part += 1) {
      const result = await this.run(['lookup', ...attributes, 'part', String(part)]);
      if (result.code !== 0 || result.stdout.length === 0) break;
      entry += result.stdout;
    }

    // An interrupted save fails this check and counts as no session.
    const [digest, encoded] = entry.split(':');
    if (encoded === undefined || digest !== sha256(encoded)) return undefined;
    return Buffer.from(encoded, 'base64').toString('utf8');
  }

  async save(key: string, value: string): Promise<void> {
    const attributes = this.attributes(key);
    const encoded = Buffer.from(value, 'utf8').toString('base64');
    const entry = `${sha256(encoded)}:${encoded}`;

    await this.delete(key);
    for (let part = 0; part * PART_LENGTH < entry.length; part += 1) {
      const stored = await this.run(
        [
          'store',
          `--label=OpenP2S Entra session (${key.slice(0, 8)})`,
          ...attributes,
          'part',
          String(part),
        ],
        entry.slice(part * PART_LENGTH, (part + 1) * PART_LENGTH),
      );
      if (stored.code !== 0) {
        throw new OpenP2SError('could not save the token cache to the system keyring', {
          hint: stored.stderr.trim() || undefined,
        });
      }
    }

    if ((await this.load(key)) !== value) {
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
    const keys = new Set<string>();
    for (const line of `${result.stdout}\n${result.stderr}`.split('\n')) {
      const match = KEY_LINE.exec(line.trim());
      if (match?.[1]) keys.add(match[1]);
    }
    return [...keys];
  }
}

/** Stores a random value, reads it back and removes it: exit codes prove nothing. */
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
