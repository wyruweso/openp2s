/**
 * `openp2s auth login --no-browser`: signing in from a browser on another
 * machine, through an SSH tunnel to the loopback port MSAL listens on here.
 *
 * Nothing here opens a browser. What matters is that only a validated Entra
 * URL is ever printed, that the port printed is the one the reply will reach,
 * and that the printed URL is the real one rather than a redacted copy.
 */

import assert from 'node:assert/strict';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { remoteSignIn } from '../src/auth/browser.ts';
import { authLoginCommand } from '../src/cli/commands/auth.ts';
import { printSignInUrl } from '../src/cli/context.ts';
import { Ui } from '../src/cli/ui.ts';
import { AuthError, OpenP2SError } from '../src/errors.ts';

/** The shape of what MSAL hands openBrowser: query parameters included. */
function authorizeUrl(redirect: string | undefined, host = 'login.microsoftonline.com'): string {
  const url = new URL(`https://${host}/11111111-2222-3333-4444-555555555555/oauth2/v2.0/authorize`);
  url.searchParams.set('client_id', '41b23e61-6c1e-4545-b367-cd054e0ed4b4');
  url.searchParams.set('scope', '41b23e61-6c1e-4545-b367-cd054e0ed4b4/.default openid');
  if (redirect !== undefined) url.searchParams.set('redirect_uri', redirect);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('code_challenge', 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
  url.searchParams.set('code_challenge_method', 'S256');
  // Long enough for redact() to treat as a token fragment.
  url.searchParams.set('state', 'A'.repeat(120));
  return url.href;
}

describe('remoteSignIn', () => {
  it('returns the URL and the loopback port of its reply address', () => {
    const url = authorizeUrl('http://localhost:39251');
    assert.deepEqual(remoteSignIn(url), { url, port: 39251 });
  });

  it('accepts a reply address on 127.0.0.1 as well', () => {
    assert.equal(remoteSignIn(authorizeUrl('http://127.0.0.1:40001/')).port, 40001);
  });

  it('validates the URL as the browser opener does', () => {
    assert.throws(
      () => remoteSignIn(authorizeUrl('http://localhost:39251', 'login.example.com')),
      /unexpected authentication host/,
    );
    assert.throws(() => remoteSignIn('http://login.microsoftonline.com/x'), /non-https/);
  });

  it('refuses a URL with no reply address', () => {
    assert.throws(() => remoteSignIn(authorizeUrl(undefined)), AuthError);
  });

  it('refuses a reply address a tunnel to loopback could not reach', () => {
    for (const redirect of [
      'https://localhost:39251',
      'http://example.com:39251',
      'http://localhost',
      'http://10.0.0.1:39251',
    ]) {
      assert.throws(() => remoteSignIn(authorizeUrl(redirect)), /not a loopback port/, redirect);
    }
  });
});

describe('the --no-browser prompt', () => {
  let written: string;
  let original: typeof process.stderr.write;

  beforeEach(() => {
    written = '';
    original = process.stderr.write.bind(process.stderr);
    process.stderr.write = (chunk: string | Uint8Array): boolean => {
      written += String(chunk);
      return true;
    };
  });

  afterEach(() => {
    process.stderr.write = original;
  });

  it('prints the tunnel to open, then the URL, unredacted', () => {
    const url = authorizeUrl('http://localhost:39251');
    printSignInUrl(new Ui(), url, 'agentbox');

    assert.ok(written.includes('ssh -L 39251:127.0.0.1:39251 agentbox'));
    assert.ok(written.includes(url), 'the URL must be printed whole, or it cannot be opened');
    assert.ok(written.indexOf('ssh -L') < written.indexOf(url), 'the tunnel must come first');
  });

  it('prints nothing for a URL that fails validation', () => {
    assert.throws(() =>
      printSignInUrl(new Ui(), authorizeUrl('http://localhost:1', 'evil.example'), 'agentbox'),
    );
    assert.equal(written, '');
  });
});

describe('auth login --no-browser', () => {
  it('refuses the device-code flow, which has no browser to skip', async () => {
    await assert.rejects(
      authLoginCommand('/nonexistent/profile.xml', { noBrowser: true, authFlow: 'device-code' }),
      (error: unknown) => {
        assert.ok(error instanceof OpenP2SError);
        assert.match(error.message, /--no-browser applies to the browser flow/);
        return true;
      },
    );
  });
});
