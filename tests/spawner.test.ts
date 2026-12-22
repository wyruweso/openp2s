import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { NodeProcessSpawner } from '../src/openvpn/process.ts';

describe('starting OpenVPN', () => {
  it('keeps the terminal away from sudo, which would take Ctrl+C for itself', async () => {
    const child = new NodeProcessSpawner().spawn('readlink', ['/proc/self/fd/0']);
    let output = '';
    child.onStdout((chunk) => {
      output += chunk;
    });
    await new Promise<void>((resolve) => child.onExit(() => resolve()));
    assert.equal(output.trim(), '/dev/null');
  });
});
