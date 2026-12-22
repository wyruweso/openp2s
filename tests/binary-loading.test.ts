/** An OpenVPN that is present, but linked against libraries this system lacks. */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { binaryCheck } from '../src/cli/commands/doctor.ts';
import { OpenP2SError } from '../src/errors.ts';
import {
  describeLoaderFailure,
  findLoaderFailure,
  type OpenVpnBinary,
} from '../src/openvpn/binary.ts';
import { RecordingCommandRunner } from '../src/platform/exec.ts';

const BINARY = '/usr/lib/openp2s/openvpn';

const NO_OPENSSL_3 =
  `${BINARY}: error while loading shared libraries: libssl.so.3: ` +
  'cannot open shared object file: No such file or directory\n';

const OLD_OPENSSL_3 =
  `${BINARY}: /lib/x86_64-linux-gnu/libssl.so.3: version \`OPENSSL_3.2.0' not found ` +
  `(required by ${BINARY})\n`;

const answering = (code: number, stderr = ''): RecordingCommandRunner =>
  new RecordingCommandRunner(() => ({ code, stdout: '', stderr }));

describe('describeLoaderFailure', () => {
  it('names a missing library', () => {
    assert.equal(describeLoaderFailure(NO_OPENSSL_3), 'libssl.so.3 is not installed');
  });

  it('names a symbol version the installed library lacks', () => {
    assert.match(describeLoaderFailure(OLD_OPENSSL_3) ?? '', /do not provide OPENSSL_3\.2\.0$/);
  });

  it('has nothing to say about ordinary OpenVPN output', () => {
    for (const output of [
      '',
      'OpenVPN 2.7.8 x86_64-pc-linux-gnu [SSL (OpenSSL)]',
      'Options error: Unrecognized option or missing parameter(s)',
      'TLS Error: TLS handshake failed',
    ]) {
      assert.equal(describeLoaderFailure(output), undefined, output);
    }
  });
});

describe('findLoaderFailure', () => {
  it('only asks the binary for its version, as the user', async () => {
    const runner = answering(0);
    assert.equal(await findLoaderFailure(BINARY, runner), undefined);
    assert.deepEqual(runner.commandLines, [`${BINARY} --version`]);
  });

  it('reports the loader and nothing else', async () => {
    assert.match((await findLoaderFailure(BINARY, answering(127, NO_OPENSSL_3))) ?? '', /libssl/);
    assert.equal(await findLoaderFailure(BINARY, answering(1)), undefined);
  });

  it('leaves a binary that cannot be run at all to the real run', async () => {
    const runner = new RecordingCommandRunner(() => new OpenP2SError('failed to execute'));
    assert.equal(await findLoaderFailure(BINARY, runner), undefined);
  });
});

describe('the doctor check on the OpenVPN binary', () => {
  const locate = (): OpenVpnBinary => ({
    path: BINARY,
    upstreamVersion: '2.7.8',
    upstreamCommit: undefined,
    patchSha256: undefined,
    binarySha256: undefined,
    azureCompatAvailable: true,
    provenanceKnown: true,
    userPassLen: 8192,
    patchStack: 'long-credentials',
  });

  it('fails for a binary this system cannot start, and says why', async () => {
    const check = await binaryCheck(answering(127, NO_OPENSSL_3), locate);
    assert.equal(check.status, 'fail');
    assert.match(check.detail ?? '', /libssl\.so\.3/);
    assert.match(check.fix ?? '', /build-openvpn\.sh/);
  });

  it('passes one that starts', async () => {
    const check = await binaryCheck(answering(0), locate);
    assert.equal(check.status, 'ok');
    assert.equal(check.detail, '2.7.8 + long-credentials');
  });

  it('fails without running anything when there is no binary', async () => {
    const runner = answering(0);
    const check = await binaryCheck(runner, () => {
      throw new OpenP2SError('the OpenP2S OpenVPN binary was not found');
    });
    assert.equal(check.status, 'fail');
    assert.deepEqual(runner.calls, []);
  });
});

describe('commands that would start it', () => {
  let workDir: string;

  beforeEach(() => {
    workDir = mkdtempSync(join(tmpdir(), 'openp2s-loading-'));
    chmodSync(workDir, 0o700);
  });

  afterEach(() => {
    rmSync(workDir, { recursive: true, force: true });
  });

  for (const command of ['connect', 'probe']) {
    it(`${command} stops before signing in`, (t) => {
      const binary = join(workDir, 'openvpn');
      const message = NO_OPENSSL_3.replace(BINARY, binary).trim();
      writeFileSync(binary, `#!/bin/sh\necho '${message}' >&2\nexit 127\n`);
      chmodSync(binary, 0o755);
      // A regression must not reach a real browser or sudo.
      const emptyPath = join(workDir, 'bin');
      mkdirSync(emptyPath);

      const result = spawnSync(
        process.execPath,
        [
          join(import.meta.dirname, '../src/cli/run.ts'),
          command,
          join(import.meta.dirname, 'fixtures/azure-schema.xml'),
          '--openvpn-binary',
          binary,
          ...(command === 'connect' ? ['--allow-unsupported-openvpn'] : []),
        ],
        {
          encoding: 'utf8',
          timeout: 20_000,
          env: {
            HOME: workDir,
            PATH: emptyPath,
            NO_COLOR: '1',
            XDG_RUNTIME_DIR: workDir,
            XDG_STATE_HOME: join(workDir, 'state'),
          },
        },
      );

      // The connect lock is shared by the whole machine.
      if (/already connected/.test(result.stderr)) return t.skip('a VPN is connected');

      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /cannot start on this system: libssl\.so\.3 is not installed/);
      assert.match(result.stderr, /scripts\/build-openvpn\.sh/);
      assert.doesNotMatch(result.stdout + result.stderr, /sign.?in|Authenticated/i);
    });
  }
});
