/**
 * Ctrl+C pressed more than once.
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { FORCE_QUIT_AFTER_MS, handleInterrupts } from '../src/cli/interrupt.ts';

describe('interrupting a teardown', () => {
  it('starts one teardown, acknowledges repeats, and quits only once it has had its time', () => {
    const source = new EventEmitter();
    const log: string[] = [];
    let time = 1_000;
    handleInterrupts(source, {
      begin: (signal) => log.push(`begin ${signal}`),
      acknowledge: (seconds) => log.push(`wait ${seconds}`),
      quit: () => log.push('quit'),
      now: () => time,
    });

    source.emit('SIGINT', 'SIGINT');
    source.emit('SIGINT', 'SIGINT');
    time += 5_000;
    source.emit('SIGTERM', 'SIGTERM');
    time += FORCE_QUIT_AFTER_MS;
    source.emit('SIGINT', 'SIGINT');

    assert.deepEqual(log, ['begin SIGINT', 'wait 20', 'wait 15', 'quit']);
  });

  it('survives real repeated signals until the teardown is done', async () => {
    const module = join(import.meta.dirname, '../src/cli/interrupt.ts');
    const child = spawn(process.execPath, [
      '--input-type=module',
      '-e',
      `import { handleInterrupts } from ${JSON.stringify(module)};
       handleInterrupts(process, {
         begin: () => { console.log('begin'); setTimeout(() => { console.log('done'); process.exit(0); }, 400); },
         acknowledge: () => console.log('again'),
         quit: () => process.exit(9),
       });
       setInterval(() => {}, 1000);
       console.log('ready');`,
    ]);
    let output = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => {
      output += chunk;
      // Each reply prompts the next signal, so none are merged by the kernel.
      if (/ready\n$|begin\n$/.test(output)) child.kill('SIGINT');
    });
    const code = await new Promise((resolve) => child.once('exit', resolve));
    assert.equal(code, 0);
    assert.equal(output, 'ready\nbegin\nagain\ndone\n');
  });
});
