/**
 * Token cache encrypted with `systemd-creds --user`, for an account with no
 * desktop session and so no keyring. The key is bound to this user and machine.
 *
 * The plaintext only ever crosses stdin and stdout: not the disk, not argv,
 * and not an error.
 */

import { randomBytes } from 'node:crypto';
import { accessSync, constants } from 'node:fs';
import { chmod, mkdir, readdir, rename, stat, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { OpenP2SError, redact } from '../../errors.ts';
import type { CommandResult, CommandRunner } from '../../platform/exec.ts';
import type { TokenCacheStore } from './store.ts';

const SUFFIX = '.cred';

/** Sealing may go through a slow TPM, and a timeout would lose a finished sign-in. */
const TIMEOUT_MS = 30_000;

/** Tried before PATH, so nothing earlier on PATH is handed the refresh token. */
const DEFAULT_EXECUTABLE = '/usr/bin/systemd-creds';

function defaultExecutable(): string {
  try {
    accessSync(DEFAULT_EXECUTABLE, constants.X_OK);
    return DEFAULT_EXECUTABLE;
  } catch {
    return 'systemd-creds';
  }
}

export interface SystemdCredsTokenCacheOptions {
  readonly directory: string;
  readonly runner: CommandRunner;
  /** Path or name of systemd-creds. Injectable for tests. */
  readonly executable?: string;
}

export class SystemdCredsTokenCacheStore implements TokenCacheStore {
  private readonly directory: string;
  private readonly runner: CommandRunner;
  private readonly executable: string;

  constructor(options: SystemdCredsTokenCacheOptions) {
    this.directory = options.directory;
    this.runner = options.runner;
    this.executable = options.executable ?? defaultExecutable();
  }

  private path(key: string): string {
    if (!/^[a-f0-9]{8,64}$/.test(key)) {
      throw new OpenP2SError(`refusing to use malformed cache key: ${key}`);
    }
    return join(this.directory, `${key}${SUFFIX}`);
  }

  /** Sealed into the file, so one renamed onto another key is refused. */
  private credentialName(key: string): string {
    return `--name=openp2s-${key}`;
  }

  private async ensureDirectory(): Promise<void> {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    await chmod(this.directory, 0o700);
  }

  /** stdout is the decrypted cache, so an error reports only stderr, redacted. */
  private async credsCommand(
    action: string,
    args: readonly string[],
    input?: string,
  ): Promise<CommandResult> {
    let result: CommandResult;
    try {
      result = await this.runner.run(this.executable, ['--user', ...args], {
        timeoutMs: TIMEOUT_MS,
        ...(input !== undefined ? { input } : {}),
      });
    } catch (error) {
      throw new OpenP2SError(`could not ${action} the token cache with systemd-creds`, {
        cause: error,
        ...(error instanceof OpenP2SError && error.hint ? { hint: redact(error.hint) } : {}),
      });
    }

    if (result.code !== 0) {
      const how = result.signal
        ? `was terminated by ${result.signal}`
        : `exited with code ${result.code}`;
      const stderr = redact(result.stderr.trim());
      throw new OpenP2SError(
        `could not ${action} the token cache: systemd-creds ${how}` + (stderr ? `: ${stderr}` : ''),
        {
          hint: 'This needs systemd 256 or later. Unset OPENP2S_TOKEN_STORE to use a plain file.',
        },
      );
    }
    return result;
  }

  async load(key: string): Promise<string | undefined> {
    const path = this.path(key);

    let stats;
    try {
      stats = await stat(path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
      throw new OpenP2SError('could not read the token cache', { cause: error });
    }

    if (stats.mode & (constants.S_IRWXG | constants.S_IRWXO)) {
      await unlink(path).catch(() => undefined);
      throw new OpenP2SError(
        `token cache ${path} was accessible to other users; it has been deleted`,
        { hint: 'Sign in again with: openp2s auth login <profile>' },
      );
    }

    const result = await this.credsCommand('decrypt', [
      'decrypt',
      this.credentialName(key),
      path,
      '-',
    ]);
    return result.stdout;
  }

  async save(key: string, value: string): Promise<void> {
    await this.ensureDirectory();

    const path = this.path(key);
    // Cache writes can overlap even within one process.
    const temporary = `${path}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;

    try {
      await this.credsCommand(
        'encrypt',
        ['encrypt', this.credentialName(key), '-', temporary],
        value,
      );
      await chmod(temporary, 0o600);
      await rename(temporary, path);
    } catch (error) {
      await unlink(temporary).catch(() => undefined);
      if (error instanceof OpenP2SError) throw error;
      throw new OpenP2SError('could not write the token cache', { cause: error });
    }
  }

  async delete(key: string): Promise<void> {
    try {
      await unlink(this.path(key));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw new OpenP2SError('could not delete the token cache', { cause: error });
      }
    }
  }

  async list(): Promise<string[]> {
    let entries: string[];
    try {
      entries = await readdir(this.directory);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return [];
      throw new OpenP2SError('could not list the token cache', { cause: error });
    }
    return entries
      .filter((entry) => entry.endsWith(SUFFIX))
      .map((entry) => entry.slice(0, -SUFFIX.length));
  }
}
