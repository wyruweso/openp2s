import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { isDefaultRoute, withoutDefaultRoutes } from '../src/openvpn/config.ts';
import { AzureProfileParser } from '../src/profile/parser.ts';
import { routeFromPrefix } from '../src/profile/types.ts';

describe('--no-default-route', () => {
  it('recognises every way a gateway asks for all traffic', () => {
    for (const option of [
      'redirect-gateway def1',
      'route 0.0.0.0 0.0.0.0',
      'route 0.0.0.0 128.0.0.0',
      'route 128.0.0.0 128.0.0.0',
      'route-ipv6 ::/0',
      'route-ipv6 2000::/3',
      'route-ipv6 8000::/1',
    ]) {
      assert.equal(isDefaultRoute(option), true, option);
    }
    for (const option of [
      'route 10.0.0.0 255.0.0.0',
      'route 0.0.0.0 192.0.0.0',
      'route 128.0.0.0 255.0.0.0',
      'route-ipv6 ::/64',
      'route-ipv6 ::/128',
      'route-ipv6 2000::/32',
      'route-ipv6 8000::/16',
      'route-ipv6 fd00::/8',
    ]) {
      assert.equal(isDefaultRoute(option), false, option);
    }
  });

  it("drops the profile's own default routes and keeps its networks", () => {
    const fixture = join(import.meta.dirname, 'fixtures/valid-full.xml');
    const profile = new AzureProfileParser().parseFile(fixture, readFileSync(fixture, 'utf8'));
    const route = (address: string, prefixLength: number, family: 4 | 6) =>
      routeFromPrefix({ cidr: `${address}/${prefixLength}`, address, prefixLength, family });
    const includeRoutes = [
      route('0.0.0.0', 0, 4),
      route('128.0.0.0', 1, 4),
      route('::', 0, 6),
      route('2000::', 3, 6),
      route('4000::', 2, 6),
      route('10.0.0.0', 8, 4),
      route('fd00::', 8, 6),
    ];
    assert.deepEqual(
      withoutDefaultRoutes({ ...profile, includeRoutes }).includeRoutes.map(({ cidr }) => cidr),
      ['4000::/2', '10.0.0.0/8', 'fd00::/8'],
    );
  });
});
