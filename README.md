# OpenP2S

OpenP2S is a Linux client for Azure Point-to-Site VPNs that use Microsoft
Entra ID authentication.

Use it when you have an Azure P2S `azurevpnconfig.xml` profile and need to
connect from Linux. Microsoft has announced the retirement of the official
Azure VPN Client for Linux on 31 August 2026; the gateways themselves are
unaffected. OpenP2S handles Entra sign-in, the Azure-compatible
OpenVPN connection, split DNS, and cleanup on disconnect.

```bash
openp2s connect azurevpnconfig.xml
```

## Quick start

**1. Get your profile.** In the Azure portal: **VPN gateway → Point-to-site
configuration → Download VPN client**. Unpack it and find
`azurevpnconfig.xml`.

**2. Install OpenP2S** (see [Installation](#installation)):

```bash
sudo apt install ./openp2s_*_amd64.deb
```

**3. Connect:**

```console
$ openp2s connect azurevpnconfig.xml
✓ Signed in with Microsoft Entra ID
✓ VPN connected
✓ Configured split DNS

Connected
Interface: tun0

Press Ctrl+C to disconnect.
```

The first connection opens a Microsoft Entra sign-in page in your browser.
Later connections reuse the cached session.

## Installation

### Debian / Ubuntu

Download `openp2s_<version>_amd64.deb` from the
[releases page](https://github.com/wyruweso/openp2s/releases), then:

```bash
sha256sum --check SHA256SUMS
sudo apt install ./openp2s_*_amd64.deb
```

This installs `openp2s`, its OpenVPN build, and a man page.

### Arch Linux (AUR)

[`openp2s-bin`](https://aur.archlinux.org/packages/openp2s-bin) is available in
the Arch User Repository (community-maintained):

```bash
paru -S openp2s-bin
# or
yay -S openp2s-bin
```

Or build it directly with `makepkg -si` from a clone of the AUR repository.

### Portable bundle

For manual installation, or to run without installing a package:

```bash
tar xf openp2s-*-linux-amd64.tar.gz
cd openp2s-*-linux-amd64
./openp2s connect ~/azurevpnconfig.xml
```

The bundle works in place — the CLI finds the OpenVPN that shipped beside it.
To install it system-wide instead:

```bash
sudo install -D -m 0755 openp2s          /usr/local/bin/openp2s
sudo install -D -m 0755 openvpn-openp2s  /usr/local/lib/openp2s/openvpn
sudo install -D -m 0644 BUILDINFO        /usr/local/lib/openp2s/BUILDINFO
```

### Systems without OpenSSL 3

The released OpenVPN needs OpenSSL 3. Where only OpenSSL 4 is available, as on
Fedora 45, build it on that system:

```bash
sudo dnf install git gcc make patch pkgconf openssl-devel libcap-ng-devel
git clone --branch v<version> https://github.com/wyruweso/openp2s.git
cd openp2s
scripts/build-openvpn.sh
sudo install -D -m 0755 build/openvpn/sbin/openvpn    /usr/local/lib/openp2s/openvpn
sudo install -D -m 0644 build/openvpn/sbin/BUILDINFO  /usr/local/lib/openp2s/BUILDINFO
```

If you run the portable bundle in place, replace `openvpn-openp2s` and
`BUILDINFO` in it instead.

## Commands

| Command      | What it does                                         |
| ------------ | ---------------------------------------------------- |
| `connect`    | Connect to the VPN. Runs in the foreground.          |
| `status`     | Show the current connection (`--json` for scripting) |
| `disconnect` | Disconnect and clean up                              |
| `reconnect`  | Make a new gateway connection without signing in     |
| `inspect`    | Show what OpenP2S reads from a profile               |
| `doctor`     | Check local requirements and configuration           |
| `probe`      | Test the gateway without creating a tunnel           |
| `convert`    | Write a standalone OpenVPN config                    |
| `auth`       | Manage the cached Entra session                      |

Run `openp2s <command> --help` for options, or `man openp2s`.

## Requirements

- Linux
- systemd-resolved (`resolvectl`) for split DNS
- `sudo`, for OpenVPN and DNS changes only
- `setpriv` from util-linux, which runs OpenVPN as you with only `CAP_NET_ADMIN`.
  Debian and Ubuntu always have it; on Fedora it is in `util-linux`, not `util-linux-core`
- An Azure P2S gateway configured for Microsoft Entra ID authentication

OpenP2S runs as your normal user. `sudo openp2s ...` is refused — it elevates
only the two operations that need root.

Without a terminal, for example from a desktop shortcut, `sudo` cannot ask for
your password. Name a program that can, and pass `--askpass`:

```bash
SUDO_ASKPASS=/usr/bin/ssh-askpass openp2s connect azurevpnconfig.xml --askpass
```

## How it works

1. Parses your Azure VPN profile.
2. Signs you in with Microsoft Entra ID.
3. Runs its own OpenVPN build against the gateway.
4. Applies the profile's split DNS to the VPN interface.
5. Stops OpenVPN, reverts DNS, and removes temporary runtime files.

## Authentication

OpenP2S signs you in through your browser, using the authorization-code flow
with PKCE. The first connection opens a Microsoft sign-in page; later ones
reuse the cached session. MFA and Conditional Access apply normally.

The browser has to be on the machine running OpenP2S: the sign-in completes by
redirecting to a listener on `127.0.0.1`, which a browser elsewhere cannot
reach. If no browser can be opened, OpenP2S says so and stops rather than
waiting for a reply that cannot arrive.

To sign in with another browser or browser profile, set `$BROWSER` to a command.
OpenP2S puts the sign-in URL in place of `%s`, or at the end:

```bash
BROWSER='microsoft-edge --profile-directory="Profile 1"' openp2s connect azurevpnconfig.xml
```

On a machine with no browser — a headless server, or SSH without forwarding —
use the device-code flow instead:

```bash
openp2s connect azurevpnconfig.xml --auth device-code
```

That is opt-in rather than automatic. The device-code flow is susceptible to
phishing: an attacker starts the flow and talks you into approving _their_
sign-in. Organisations can block it for that reason, so OpenP2S will not
quietly fall back to it — if the browser flow fails, you are told, and you
choose.

### Which application signs in

OpenP2S signs in as the application in the profile's `<applicationid>`. Without
one, it uses Microsoft's Azure VPN Client for a custom audience, and the audience
itself for the ones Microsoft registered. `openp2s inspect` shows the result as
`Client ID`.

If sign-in stops at "Need admin approval" or fails with `AADSTS65001` or
`AADSTS650057`, an administrator can either:

- [authorize the Azure VPN Client](https://learn.microsoft.com/azure/vpn-gateway/point-to-site-entra-register-custom-app)
  (`c632b3df-fb67-4d84-bdcf-b95ad541b5c8`) on the audience application, or
- register a public client with the redirect address `http://localhost` and
  permission to use the audience application's scope. This keeps OpenP2S separate
  in the sign-in logs and Conditional Access.

```bash
openp2s connect azurevpnconfig.xml --client-id <application-id>
```

### Cached sessions

```bash
openp2s auth login azurevpnconfig.xml   # sign in without connecting
openp2s auth status                     # show cached sessions
openp2s auth clear azurevpnconfig.xml   # forget this profile's session
openp2s auth clear --all                # forget every cached session
```

The session is cached in a file only you can read. To keep it in the system
keyring instead, set `OPENP2S_TOKEN_STORE=keyring`, or `systemd-creds` on a
machine with no desktop — see [docs/SECURITY.md](docs/SECURITY.md).

### Running unattended

A service has nobody to answer a sign-in prompt. Sign in once, as the user the
service runs as, then connect with `--non-interactive`:

```bash
openp2s auth login azurevpnconfig.xml --no-browser
openp2s connect azurevpnconfig.xml --non-interactive
```

`--no-browser` opens nothing. It prints the sign-in URL and an `ssh -L` command
that forwards the loopback port the reply will arrive on, so you can finish the
sign-in in a browser on the machine you are connecting from.

`--non-interactive` renews the cached session silently and never starts a
sign-in. When it cannot, it exits with 6 if someone has to sign in again, and 3
if the failure may pass on its own (no network, Entra unavailable) - so a
supervisor can retry on 3 and stop on 6. In a systemd unit,
`RestartPreventExitStatus=6` does that.

The service also needs `sudo` without a password. That makes its account equal to
root ([docs/SECURITY.md](docs/SECURITY.md)), so use one that does nothing else.

## Split DNS

Azure P2S profiles may specify private DNS servers and search domains. OpenP2S
applies them **only to the VPN interface and only for those domains**, so your
ordinary browsing does not go through your employer's resolver.

The gateway also pushes the virtual network's DNS servers when the tunnel comes
up, as it does for the Azure VPN Client. OpenP2S adds them after the profile's
own, so a profile whose servers have gone stale, or that names none, still gets
working resolvers. Pushed servers never widen which names go to the VPN: that
is still only the profile's suffixes and `--dns-domain`. `openp2s probe` shows
what the gateway pushes.

This matters for Azure Virtual Desktop and Private Link, where public DNS
returns an endpoint that is then refused — a failure that looks like a broken
service even though the VPN is connected.

- `--no-dns` — leave DNS alone entirely
- `--dns-all` — route _every_ DNS query over the VPN

## Routes

The gateway pushes the routes of the virtual network. A profile can add to them:
networks in `<includeroutes>` go through the VPN, and networks in
`<excluderoutes>` stay on your normal connection. `openp2s inspect` lists both.

Including `0.0.0.0/0` sends all IPv4 traffic to the VPN, and a gateway can push
the same. An Azure gateway does not provide internet access itself, so public
sites then stop working unless your organisation routes them onwards.
`openp2s connect --no-default-route` ignores such a route and keeps the others, so
only the virtual network goes through the VPN. Check that your organisation
allows it.

## Several VPNs at once

Give each further connection a name:

```bash
openp2s connect work.xml
openp2s connect client.xml --name client
openp2s status --all
openp2s disconnect --name client
```

Each has its own interface, routes and split DNS. OpenP2S warns when two
connections claim the same network or DNS suffix.

## Troubleshooting

Start here:

```bash
openp2s doctor azurevpnconfig.xml    # check the environment and the profile
openp2s inspect azurevpnconfig.xml   # see what OpenP2S read from the profile
openp2s probe azurevpnconfig.xml     # test the gateway, no tunnel created
```

`probe` reports how far the exchange got — TCP, TLS, certificate,
credentials, `PUSH_REPLY` — which usually identifies the problem on its own.

Add `--verbose` for detail. If `probe` shows the gateway rejecting the session
after credentials are sent, try:

```bash
openp2s connect azurevpnconfig.xml --experimental-azure-compat
```

If the tunnel is up but a private name still resolves to a public address —
the Azure Virtual Desktop and Private Link failure described above — give
`doctor` a hostname to check:

```bash
openp2s doctor azurevpnconfig.xml --dns-probe myhost.privatelink.example
```

`doctor` resolves that name through the VPN interface only and reports whether
the result is a private address. The hostname must be supplied explicitly
because the VPN profile does not contain one.

### The tunnel is up but traffic has stopped

If the gateway sends no keepalive, OpenVPN can take about 15 minutes to notice a
connection that died with the network. Reconnect at once from another terminal:

```bash
openp2s reconnect
```

If the gateway assigns a new address, or with `--dns-all`, split DNS has to be
applied again, which may ask for your `sudo` password in the terminal that runs
`connect`.

To have Linux give up on dead connections after about 100 seconds instead, lower
`tcp_retries2`. This affects every TCP connection on the machine:

```bash
echo 'net.ipv4.tcp_retries2 = 8' | sudo tee /etc/sysctl.d/90-openp2s.conf
sudo sysctl --system
```

## Why does OpenP2S bundle OpenVPN?

Azure Entra access tokens are larger than two fixed limits in stock OpenVPN:
the token is sent as the OpenVPN password, and it does not fit. OpenP2S ships
a pinned OpenVPN build with those limits raised.

That build also contains an experimental Azure compatibility mode, **disabled
by default**. The gateways tested so far do not need it; if `probe` suggests
otherwise, `--experimental-azure-compat` turns it on.

OpenP2S never falls back to your system OpenVPN binary. A stock build
truncates the token and the gateway rejects it, which looks like a server
fault rather than a client one.

Each release publishes `BUILDINFO`, `SHA256SUMS`, and the complete
corresponding source for the OpenVPN it ships.

## Group-based VPN address pools

Profiles with `<enablegrouptoken>true</enablegrouptoken>` obtain a Microsoft
Graph token using the same application, account and tenant as the VPN token.
Both tokens are sent to the VPN gateway in its `TlvToken` credential format,
as the official client does.

Group authentication supports Azure Public, and the application must already
have the necessary Graph consent. If no Graph token can be obtained, OpenP2S
warns and connects with the VPN token alone, as the official client does, so
the gateway may assign its default address pool.
The combined credential needs the included OpenVPN build with its 8192-byte
credential limit. Existing profiles without the flag keep their single-token
behaviour. See [protocol notes](docs/group-token.md).

## Security

- OpenP2S runs as your normal user and elevates only OpenVPN and DNS changes.
- Sign-in is browser-based with PKCE by default; device code is opt-in.
- Access tokens never appear in a command line or an environment variable.
- Runtime files are private to your Unix user; a compatibility fallback may
  use a temporary `0600` credential file.
- VPN certificate verification is always enabled and cannot be turned off.

See [docs/SECURITY.md](docs/SECURITY.md) for details and known limitations.

## Current limitations

- Tested end-to-end against **Azure Public** only.
- Requires **systemd-resolved**; other resolvers are not supported.
- **Entra ID authentication only** — not certificate or RADIUS profiles.
- Command line only; no NetworkManager integration or GUI.
- **x86-64 (amd64) only** — releases are published for amd64. The build
  tooling also supports arm64, but that is not yet a tested or supported
  release target.
- The gateway certificate name is worked out from the hostname only for
  standard Azure gateways. Virtual WAN and other hosts need `--verify-name`;
  see `docs/SECURITY.md`.

## Prior work

OpenP2S builds on several pieces of prior investigation:

- **[`cveld/azure-vpn-client-headless-container`](https://github.com/cveld/azure-vpn-client-headless-container)**
  — reverse engineering of Azure/OpenVPN wire compatibility. The Azure OCC
  string and the `IV_VER=AzMac` peer-info it established are reproduced
  verbatim by the optional compatibility mode, where only an exact match is of
  any use.
- **[Luca Boccassi's OpenVPN patch series](https://gerrit.openvpn.net/q/owner:luca.boccassi@gmail.com)**
  — demonstrated Azure Entra authentication with OpenVPN and addressed the same
  two credential-size limits OpenP2S raises: the management interface's
  multi-line password support
  ([Gerrit 1593](https://gerrit.openvpn.net/c/openvpn/+/1593), merged for
  2.7.2, which OpenP2S relies on to keep the token off disk) and the
  key-method-2 control-channel buffer
  ([Gerrit 1622](https://gerrit.openvpn.net/c/openvpn/+/1622), still open).
  OpenP2S validates its own equivalent against its pinned OpenVPN release.
- **[`oal/microsoft-azure-vpn-ubuntu-26.04-lts-fix`](https://github.com/oal/microsoft-azure-vpn-ubuntu-26.04-lts-fix)**
  — analysis of the systemd-resolved routing-domain failure mode that can break
  Azure Private Link and Azure Virtual Desktop even when the tunnel itself is
  healthy.

## Disclaimer

OpenP2S is an independent project and is not affiliated with, endorsed by, or
supported by Microsoft. Azure, Microsoft Entra ID, and Azure Virtual Desktop
are trademarks of Microsoft Corporation.

## License

GPL-2.0-only. See [LICENSE](LICENSE).

The bundled OpenVPN is upstream OpenVPN with the patches described above,
under its own GPL-2.0 terms with linking exceptions; see `openvpn-COPYING` in
any release.
