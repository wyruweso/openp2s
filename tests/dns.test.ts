/**
 * Split DNS behaviour.
 *
 * These tests never touch the host's resolver: the command runner records
 * argv instead of executing it, which is the whole reason DNS goes through
 * the CommandRunner abstraction.
 */

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  dnsCovers,
  mergeDnsServers,
  privateLinkWarning,
  toRoutingDomain,
  toRoutingDomains,
} from '../src/network/dns.ts';
import { SystemdResolvedConfigurator } from '../src/network/systemdResolved.ts';
import { parsePushedDnsServers, pushedRouteCovers } from '../src/openvpn/process.ts';
import { RecordingCommandRunner } from '../src/platform/exec.ts';
import { Elevator } from '../src/platform/privilege.ts';
import { NetworkError } from '../src/errors.ts';

/**
 * A stand-in for resolvectl at a known absolute path.
 *
 * The elevator resolves commands to absolute paths before they cross the
 * privilege boundary, so the assertions below name this path rather than a
 * bare `resolvectl` - which is the point: what runs under sudo should not
 * depend on sudo's PATH.
 */
const RESOLVECTL = '/usr/bin/openp2s-test-resolvectl';

function makeConfigurator(
  runner: RecordingCommandRunner,
  euid = 0,
  interfaceIndex: (name: string) => number | undefined = () => 7,
): SystemdResolvedConfigurator {
  return new SystemdResolvedConfigurator({
    runner,
    elevator: new Elevator({ euid }),
    resolvectlPath: RESOLVECTL,
    interfaceIndex,
  });
}

describe('routing domain normalisation', () => {
  it('converts a leading-dot suffix to a route-only domain', () => {
    assert.equal(toRoutingDomain('.wvd.microsoft.com'), '~wvd.microsoft.com');
  });

  it('converts a bare suffix to a route-only domain', () => {
    assert.equal(toRoutingDomain('wvd.microsoft.com'), '~wvd.microsoft.com');
  });

  it('is idempotent for an already-prefixed domain', () => {
    assert.equal(toRoutingDomain('~wvd.microsoft.com'), '~wvd.microsoft.com');
  });

  it('strips a trailing dot', () => {
    assert.equal(toRoutingDomain('wvd.microsoft.com.'), '~wvd.microsoft.com');
  });

  it('deduplicates suffixes that normalise to the same domain', () => {
    assert.deepEqual(
      toRoutingDomains(['.wvd.microsoft.com', 'wvd.microsoft.com', 'corp.example']),
      ['~wvd.microsoft.com', '~corp.example'],
    );
  });

  it('drops an empty suffix rather than emitting a bare tilde', () => {
    // A bare "~" would be a route-only domain matching everything, i.e. the
    // exact global-takeover we are trying to avoid.
    assert.deepEqual(toRoutingDomains(['', '.', '~']), []);
  });
});

describe('pushedRouteCovers', () => {
  it('compares the network under its mask', () => {
    assert.equal(pushedRouteCovers('route 0.0.0.0 0.0.0.0', '203.0.113.10'), true);
    assert.equal(pushedRouteCovers('route 128.0.0.0 128.0.0.0', '203.0.113.10'), true);
    assert.equal(pushedRouteCovers('route 0.0.0.0 128.0.0.0', '203.0.113.10'), false);
    assert.equal(pushedRouteCovers('route 203.0.113.10', '203.0.113.10'), true);
    assert.equal(pushedRouteCovers('route 10.20.0.0 255.255.0.0', '203.0.113.10'), false);
    assert.equal(pushedRouteCovers('route nonsense', '203.0.113.10'), false);
  });
});

describe('dnsCovers', () => {
  const HOST = 'azuregateway-fake-0000.vpn.azure.com';

  it('matches whole labels only', () => {
    assert.equal(dnsCovers([HOST], ['.vpn.azure.com'], false), true);
    assert.equal(dnsCovers([HOST], [HOST.toUpperCase()], false), true);
    assert.equal(dnsCovers([HOST], ['zure.com', 'privatelink.azure.com'], false), false);
    assert.equal(dnsCovers([HOST], [], false), false);
  });

  it('covers everything when every query goes to the VPN', () => {
    assert.equal(dnsCovers([HOST], [], true), true);
  });
});

describe('SystemdResolvedConfigurator.configure', () => {
  it('sets servers, routing domains, and disables default-route', async () => {
    const runner = new RecordingCommandRunner();
    await makeConfigurator(runner).configure(
      'tun0',
      ['10.10.0.4', '10.10.0.5'],
      ['.wvd.microsoft.com', 'corp.contoso.example'],
    );

    assert.deepEqual(runner.commandLines, [
      `${RESOLVECTL} default-route tun0 no`,
      `${RESOLVECTL} domain tun0 ~wvd.microsoft.com ~corp.contoso.example`,
      `${RESOLVECTL} dns tun0 10.10.0.4 10.10.0.5`,
    ]);
  });

  it('always disables default-route, even with no suffixes', async () => {
    // This is the invariant that keeps the VPN from becoming the system
    // resolver. It must hold on every path through configure().
    const runner = new RecordingCommandRunner();
    await makeConfigurator(runner).configure('tun0', ['10.10.0.4'], []);

    assert.deepEqual(runner.commandLines, [
      `${RESOLVECTL} default-route tun0 no`,
      `${RESOLVECTL} dns tun0 10.10.0.4`,
    ]);
  });

  it('never issues a domain without the route-only tilde', async () => {
    const runner = new RecordingCommandRunner();
    await makeConfigurator(runner).configure('tun0', ['10.0.0.1'], ['example.com']);

    const domainCall = runner.calls.find((call) => call.args[0] === 'domain');
    assert.ok(domainCall, 'expected a domain call');
    for (const domain of domainCall.args.slice(2)) {
      assert.ok(domain.startsWith('~'), `domain ${domain} must be route-only`);
    }
  });

  it('does nothing at all when the profile supplies no DNS servers', async () => {
    // Issuing `resolvectl dns tun0` with no servers would clear the link.
    const runner = new RecordingCommandRunner();
    await makeConfigurator(runner).configure('tun0', [], ['.wvd.microsoft.com']);
    assert.deepEqual(runner.calls, []);
  });

  it('tries as the user first, so a polkit rule can spare a reconnect the password', async () => {
    const runner = new RecordingCommandRunner();
    await makeConfigurator(runner, 1000).configure('tun0', ['10.0.0.1'], []);

    assert.deepEqual(runner.commandLines, [
      `${RESOLVECTL} --no-ask-password default-route tun0 no`,
      `${RESOLVECTL} --no-ask-password dns tun0 10.0.0.1`,
    ]);
  });

  it('escalates through sudo when the direct call is refused', async () => {
    // Also what happens on systemd before 256, which rejects --no-ask-password.
    const runner = new RecordingCommandRunner((command) => ({
      code: command === 'sudo' ? 0 : 1,
      stdout: '',
      stderr: '',
    }));
    await makeConfigurator(runner, 1000).configure('tun0', ['10.0.0.1'], []);

    assert.deepEqual(runner.commandLines, [
      `${RESOLVECTL} --no-ask-password default-route tun0 no`,
      `sudo -- ${RESOLVECTL} default-route tun0 no`,
      `${RESOLVECTL} --no-ask-password dns tun0 10.0.0.1`,
      `sudo -- ${RESOLVECTL} dns tun0 10.0.0.1`,
    ]);
  });

  it('never lets the direct attempt open a password prompt', async () => {
    // Without --no-ask-password a desktop polkit agent shows a dialog for every
    // call, before sudo is even tried.
    const runner = new RecordingCommandRunner();
    await makeConfigurator(runner, 1000).configure('tun0', ['10.0.0.1'], ['contoso.example']);

    for (const call of runner.calls.filter((candidate) => candidate.command !== 'sudo')) {
      assert.equal(call.args[0], '--no-ask-password');
    }
  });

  it('reports failure when neither route works', async () => {
    const runner = new RecordingCommandRunner(() => ({ code: 1, stdout: '', stderr: '' }));
    await assert.rejects(
      () => makeConfigurator(runner, 1000).configure('tun0', ['10.0.0.1'], []),
      NetworkError,
    );
    assert.ok(!runner.commandLines.some((line) => line.includes(' dns ')));
  });

  it('makes no direct attempt as root', async () => {
    const runner = new RecordingCommandRunner();
    await makeConfigurator(runner).configure('tun0', ['10.0.0.1'], []);
    assert.ok(!runner.commandLines.some((line) => line.includes('--no-ask-password')));
  });

  it('passes each value as its own argv entry, never a shell string', async () => {
    const runner = new RecordingCommandRunner();
    await makeConfigurator(runner).configure('tun0', ['10.0.0.1', '10.0.0.2'], []);

    const call = runner.calls.find((candidate) => candidate.args[0] === 'dns');
    assert.ok(call);
    assert.deepEqual(call.args, ['dns', 'tun0', '10.0.0.1', '10.0.0.2']);
    for (const arg of call.args) {
      assert.ok(!arg.includes(' '), 'no argument should be a packed command string');
    }
  });

  it('never gives a link servers it could not narrow first', async () => {
    // Once a link has a server, resolved can send it queries. A failure earlier
    // on must leave a link with none, not one taking every query on the machine.
    for (const failing of ['default-route', 'domain']) {
      const runner = new RecordingCommandRunner((_command, args) =>
        args.includes(failing)
          ? { code: 1, stdout: '', stderr: 'failed' }
          : { code: 0, stdout: '', stderr: '' },
      );
      await assert.rejects(
        () => makeConfigurator(runner).configure('tun0', ['10.0.0.1'], ['contoso.example']),
        NetworkError,
      );
      assert.ok(!runner.commandLines.some((line) => line.includes(' dns ')), failing);
    }
  });

  it('raises NetworkError with a diagnosis when resolvectl fails', async () => {
    const runner = new RecordingCommandRunner(() => ({
      code: 1,
      stdout: '',
      stderr:
        'Failed to set DNS configuration: Unit dbus-org.freedesktop.resolve1.service not found',
    }));

    await assert.rejects(
      () => makeConfigurator(runner).configure('tun0', ['10.0.0.1'], []),
      (error: unknown) => {
        assert.ok(error instanceof NetworkError);
        assert.match(error.message, /failed to configure DNS on tun0/);
        assert.match(error.hint ?? '', /systemd-resolved/);
        return true;
      },
    );
  });
});

describe('SystemdResolvedConfigurator.revert', () => {
  it('reverts the link', async () => {
    const runner = new RecordingCommandRunner();
    await makeConfigurator(runner).revert('tun0');
    assert.deepEqual(runner.commandLines, [`${RESOLVECTL} revert tun0`]);
  });

  it('says so when it fails, rather than letting the caller report success', async () => {
    // teardownConnection() catches this and carries on with the cleanup.
    const runner = new RecordingCommandRunner(() => ({ code: 1, stdout: '', stderr: 'denied' }));
    await assert.rejects(
      () => makeConfigurator(runner).revert('tun0'),
      (error: unknown) => error instanceof NetworkError && /tun0/.test(error.message),
    );
  });

  it('runs nothing, and so asks for no password, once the link has gone', async () => {
    const runner = new RecordingCommandRunner();
    const dns = makeConfigurator(runner, 1000, () => undefined);
    assert.equal(await dns.revert('tun0', 7), false);
    assert.deepEqual(runner.calls, []);
  });

  it("leaves another VPN's interface alone when it has taken the name", async () => {
    const runner = new RecordingCommandRunner();
    const dns = makeConfigurator(runner, 1000, () => 9);
    assert.equal(await dns.revert('tun0', 7), false);
    assert.deepEqual(runner.calls, []);
  });

  it('targets the recorded index even if sudo has to wait for a password', async () => {
    const runner = new RecordingCommandRunner((command) => ({
      code: command === 'sudo' ? 0 : 1,
      stdout: '',
      stderr: '',
    }));
    assert.equal(await makeConfigurator(runner, 1000).revert('tun0', 7), true);
    assert.deepEqual(runner.commandLines, [
      `${RESOLVECTL} --no-ask-password revert 7`,
      `sudo -- ${RESOLVECTL} revert 7`,
    ]);
  });

  it('reverts by name when the session recorded no index', async () => {
    const runner = new RecordingCommandRunner();
    assert.equal(await makeConfigurator(runner).revert('tun0'), true);
    assert.deepEqual(runner.commandLines, [`${RESOLVECTL} revert tun0`]);
  });

  it('is content when the link goes while it is being reverted', async () => {
    let index: number | undefined = 7;
    const runner = new RecordingCommandRunner(() => {
      index = undefined;
      return { code: 1, stdout: '', stderr: 'No such device' };
    });
    const dns = makeConfigurator(runner, 0, () => index);
    assert.equal(await dns.revert('tun0', 7), false);
  });

  it('reverts as the user first, then through sudo', async () => {
    const runner = new RecordingCommandRunner((command) => ({
      code: command === 'sudo' ? 0 : 1,
      stdout: '',
      stderr: '',
    }));
    await makeConfigurator(runner, 1000).revert('tun0');
    assert.deepEqual(runner.commandLines, [
      `${RESOLVECTL} --no-ask-password revert tun0`,
      `sudo -- ${RESOLVECTL} revert tun0`,
    ]);
  });

  it('reports a missing resolvectl to teardown', async () => {
    const runner = new RecordingCommandRunner(() => new Error('resolvectl is gone'));
    await assert.rejects(() => makeConfigurator(runner).revert('tun0'), NetworkError);
  });
});

describe('~. is opt-in only', () => {
  it('never emits ~. from profile suffixes alone', async () => {
    // The oal project uses ~. as a general workaround. We have the profile, so
    // we route only the suffixes it names; sending every query to the
    // corporate resolver would leak the user's whole browsing history.
    const runner = new RecordingCommandRunner();
    await makeConfigurator(runner).configure('tun0', ['10.0.0.1'], ['wvd.microsoft.com']);

    const domainCall = runner.calls.find((call) => call.args[0] === 'domain');
    assert.ok(domainCall);
    assert.ok(!domainCall.args.includes('~.'), 'must not route all domains implicitly');
  });

  it('does not infer ~. when a profile has servers but no suffixes', async () => {
    const runner = new RecordingCommandRunner();
    await makeConfigurator(runner).configure('tun0', ['10.0.0.1'], []);
    assert.ok(!runner.commandLines.some((line) => line.includes('~.')));
  });

  it('emits ~. only when explicitly asked', async () => {
    const runner = new RecordingCommandRunner();
    await makeConfigurator(runner).configure('tun0', ['10.0.0.1'], ['wvd.microsoft.com'], {
      allDomains: true,
    });

    assert.deepEqual(runner.commandLines, [
      `${RESOLVECTL} default-route tun0 no`,
      `${RESOLVECTL} domain tun0 ~.`,
      `${RESOLVECTL} dns tun0 10.0.0.1`,
    ]);
  });

  it('still refuses to become the default route even with ~.', async () => {
    // ~. makes this link preferred for unmatched names; default-route yes
    // would make it authoritative. Those are different, and we only ever want
    // the first.
    const runner = new RecordingCommandRunner();
    await makeConfigurator(runner).configure('tun0', ['10.0.0.1'], [], { allDomains: true });
    assert.ok(runner.commandLines.includes(`${RESOLVECTL} default-route tun0 no`));
  });
});

describe('only touches the interface it was given', () => {
  it('rejects an implausible interface name', async () => {
    // OpenP2S never enumerates tun* and reconfigures what it finds; it only
    // ever touches the interface its own openvpn process created. This guard
    // makes that structural.
    const runner = new RecordingCommandRunner();
    for (const bad of ['tun0; rm -rf /', '../../etc', 'a'.repeat(16), '', '.', '..']) {
      await assert.rejects(
        () => makeConfigurator(runner).configure(bad, ['10.0.0.1'], []),
        NetworkError,
      );
    }
    assert.deepEqual(runner.calls, [], 'nothing should have been executed');
  });

  it('reverts only the named interface', async () => {
    const runner = new RecordingCommandRunner();
    await makeConfigurator(runner).revert('tun3');
    assert.deepEqual(runner.commandLines, [`${RESOLVECTL} revert tun3`]);
  });

  it('refuses a revert for an implausible interface name', async () => {
    const runner = new RecordingCommandRunner();
    await assert.rejects(() => makeConfigurator(runner).revert('tun0 tun1'), NetworkError);
    assert.deepEqual(runner.calls, []);
  });
});

describe('Private Link diagnostics', () => {
  it('warns when servers are set but nothing is routed to them', () => {
    // The exact failure the oal project diagnosed: healthy tunnel, corporate
    // resolver attached, queries still answered by public DNS.
    const warning = privateLinkWarning(['10.0.0.53'], [], false);
    assert.ok(warning);
    assert.match(warning, /Private Link/);
  });

  it('does not warn when routing domains are present', () => {
    assert.equal(privateLinkWarning(['10.0.0.53'], ['wvd.microsoft.com'], false), undefined);
  });

  it('does not warn when all domains are routed', () => {
    assert.equal(privateLinkWarning(['10.0.0.53'], [], true), undefined);
  });

  it('does not warn when the profile sets no DNS at all', () => {
    assert.equal(privateLinkWarning([], [], false), undefined);
  });
});

describe('DNS servers pushed by the gateway', () => {
  // The options part of a PUSH_REPLY, as an Azure gateway sends it.
  const AZURE_PUSH =
    'route 10.1.0.0 255.255.0.0,route 10.4.0.0 255.255.0.0,route-gateway 10.3.0.1,' +
    'topology subnet,ifconfig 10.3.0.73 255.255.0.0,' +
    'dhcp-option DNS 10.4.64.4,dhcp-option DNS 10.4.64.5,cipher AES-256-GCM';

  it('reads dhcp-option DNS in the order it was pushed', () => {
    assert.deepEqual(parsePushedDnsServers(AZURE_PUSH), ['10.4.64.4', '10.4.64.5']);
  });

  it('reads IPv6 servers pushed as DNS6', () => {
    assert.deepEqual(parsePushedDnsServers('dhcp-option DNS6 2001:db8::53'), ['2001:db8::53']);
  });

  it('finds none in a reply that pushes none', () => {
    assert.deepEqual(parsePushedDnsServers('route 10.1.0.0 255.255.0.0,topology subnet'), []);
  });

  it('pushes a server only once', () => {
    assert.deepEqual(parsePushedDnsServers('dhcp-option DNS 10.4.64.4,dhcp-option DNS 10.4.64.4'), [
      '10.4.64.4',
    ]);
  });

  it('drops anything that is not exactly an address', () => {
    // Each of these would reach a privileged resolvectl's argv.
    for (const entry of [
      'dhcp-option DNS not-an-address',
      'dhcp-option DNS 10.4.64.4 10.4.64.5',
      'dhcp-option DNS 10.4.64.4;reboot',
      'dhcp-option DNS -h',
      'dhcp-option DNS 999.1.1.1',
      'dhcp-option DNS6 fe80::1%eth0',
      'dhcp-option DNS6 fd00:::53',
      'dhcp-option DNS',
      'dhcp-option dns 10.4.64.4',
      'x dhcp-option DNS 10.4.64.4',
    ]) {
      assert.deepEqual(parsePushedDnsServers(entry), [], entry);
    }
  });

  it('never reads routing domains from the gateway', () => {
    // Which names go to the VPN resolvers is the profile's and the user's call.
    assert.deepEqual(
      parsePushedDnsServers('dhcp-option DOMAIN corp.example,dhcp-option DOMAIN-SEARCH example'),
      [],
    );
  });
});

describe('choosing the VPN link DNS servers', () => {
  it("keeps the profile's servers first, then adds the gateway's", () => {
    assert.deepEqual(mergeDnsServers(['10.0.64.4'], ['10.4.64.4', '10.4.64.5']), [
      '10.0.64.4',
      '10.4.64.4',
      '10.4.64.5',
    ]);
  });

  it('uses the gateway servers when the profile names none', () => {
    assert.deepEqual(mergeDnsServers([], ['10.4.64.4']), ['10.4.64.4']);
  });

  it('is the profile alone when the gateway pushes nothing', () => {
    assert.deepEqual(mergeDnsServers(['10.10.0.4'], []), ['10.10.0.4']);
  });

  it('lists a server named by both only once, in the profile position', () => {
    assert.deepEqual(mergeDnsServers(['10.4.64.5', '10.10.0.4'], ['10.4.64.4', '10.4.64.5']), [
      '10.4.64.5',
      '10.10.0.4',
      '10.4.64.4',
    ]);
  });
});
