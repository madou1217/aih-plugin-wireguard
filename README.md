# aih-plugin-wireguard

AIH `network.connector` plugin for **WireGuard**.

- Connector id: `wireguard`
- Operations: `install`, `uninstall`, `configure`, `enable`, `restart`, `disable`, `probe`, `verify-handshake`, `authorization-status`
- Version is reported, never enforced. `engines.aih` is wide (`>=0.0.0`).

## What it does

- Detects `wg` / `wg-quick` and, on macOS, `wireguard-go`; reports tools version.
- Stores interface config under `$HOME/.ai_home/plugin-state/network.wireguard/`
  (directory 0700, config 0600).
- Generates a standard tunnel configuration. Windows uses its official tunnel service and UAC; macOS uses wg-quick with the standard administrator authorization dialog; Linux uses provisioned sudo access.
- Checks the actual service/interface after startup. A successful command alone never proves a running tunnel.
- macOS clears its previous mapping before launching the owned service, then waits up to 12 seconds for a valid mapped socket and a readable WireGuard interface. Stop removes the same persistent service and root configuration. Lifecycle failures preserve the actual command error.
- The launcher disables Python bytecode writes so signed extracted files stay immutable across restart.
- `install` / `uninstall` use Homebrew (`wireguard-tools`, plus `wireguard-go` on macOS) and return the
  command output for the WebUI log panel.

## Connectivity reporting

| Mode | Evidence |
|---|---|
| `wireguard-tunnel` | configured peer has a handshake within 180 seconds; SSH relay must also be live when used |
| `unknown` | interface exists but usable handshake evidence is missing |
| `unavailable` | tools/config missing, or the interface is down |

This plugin deliberately **does not** report `direct-p2p` or `derp-relay`:
WireGuard local tooling does not distinguish a direct peer from a relayed
endpoint, so claiming P2P would be unsupported.

Windows and macOS require administrator access to read peer telemetry. Use
`verify-handshake` to request the system authorization dialog. Public records
expire after 180 seconds; an expired record reports missing evidence even when
the tunnel still carries data. Status polling never opens an authorization
dialog. Startup and restart collect the same public telemetry inside their
already-authorized lifecycle command and wait up to 12 seconds for the configured
peer to complete a recent handshake. This does not imply that interface startup
proves peer reachability; missing handshakes still report `unknown`.
A failed or timed-out authorization reports a diagnostic error and
must not be reported as a failed peer handshake or reuse a previous operation's
output.

Authorization requests also persist `authorization.json` with a unique request
ID, operation, timestamps, phase, and numeric exit code. The phases distinguish
an authorization cancellation or timeout from failure after the privileged
command started. The receipt contains no command text, keys, or raw output;
status polling never requests elevation or refreshes this receipt.
Use `authorization-status` (查看授权回执) in the plugin page to read the last
request ID, operation, phase, timestamps, and exit code without administrator
access. It remains readable while a lifecycle operation waits for authorization;
reading a successful historical receipt does not verify the current handshake.

## Windows administrator launch

Administrator operations use the system PowerShell executable by absolute path.
The protected state directory holds a request-specific UTF-8 script; a short UAC
bootstrap checks its SHA-256 before execution. The operation body stays out of
ShellExecute's limited argument space. Temporary scripts are removed when the
request finishes. Environment names are normalized using Windows case-insensitive
semantics. A launch failure retains the system error message and nested Win32
error code, while cancellation, timeout, and command failure remain distinct.
UAC approval is still required; this does not grant permanent elevation.

## Install

Via WebUI: configure `proxyUrl` first if the Server process has no outbound
network, then click install. Progress and Homebrew output are shown in the
connector card.

Via CLI:

```sh
aih plugin install ./wireguard-0.2.5.aih-plugin \
  --trust-key ./public.pem \
  --expect-fingerprint 3960e945419f8f267c3f47b1
```

## Configure

```json
{
  "interfaceName": "wg0",
  "privateKey": "<base64 private key>",
  "address": "10.0.0.2/32",
  "dns": "1.1.1.1",
  "peerPublicKey": "<base64 peer public key>",
  "presharedKey": "<optional>",
  "endpoint": "vpn.example.com:51820",
  "allowedIPs": "0.0.0.0/0, ::/0",
  "listenPort": "51820",
  "persistentKeepalive": "25",
  "proxyUrl": "socks5h://127.0.0.1:1080"
}
```

`privateKey`, `presharedKey` and `proxyUrl` are secret fields; status responses
never echo them.

### SSH transport (no inbound port required)

If the peer cannot accept inbound UDP (NAT / carrier-grade NAT / cloud security
group), reuse an existing SSH account instead of opening a port:

```json
{
  "interfaceName": "wg0",
  "transport": "ssh",
  "sshHost": "peer.example.com",
  "sshPort": "22",
  "sshUser": "ubuntu",
  "sshIdentityFile": "~/.ssh/id_ed25519",
  "sshPeerUdp": "127.0.0.1:51820",
  "privateKey": "...",
  "address": "10.0.0.2/32",
  "peerPublicKey": "...",
  "allowedIPs": "10.0.0.1/32"
}
```

The plugin starts `ssh` to the peer and carries WireGuard's UDP datagrams over
that connection (length-prefixed over stdin/stdout), with loopback UDP ports on
both ends (`localUdpPort` 51822, `remoteUdpPort` 51821). Nothing listens on a
public interface; only the SSH port the host already exposes is used. The peer
must point its WireGuard `Endpoint` at `127.0.0.1:<remoteUdpPort>`.

## Boundaries

- On macOS, enabling/disabling opens the standard administrator authorization dialog when sudo is unavailable. On Linux, the administrator provisions sudo access.
- On Windows the plugin verifies the official WireGuard LLC installer, requests UAC, and checks the tunnel service after startup. A successful installer exit alone never proves a running tunnel.
- Windows listen ports are probed before startup; ports reserved by the OS must be changed in connector configuration. Existing stopped services are restarted safely.
- On Linux the generated config is installed to `/etc/wireguard/<iface>.conf`
  before `wg-quick up <iface>`, because the shipped AppArmor profile only
  allows `wg-quick` to read that directory; the copy is removed on disable.
- macOS installation includes wireguard-go and resolves wg-quick logical names to actual utun interfaces.
- Linux recognizes apt/dnf/pacman/zypper/apk, but never automatically escalates privileges. Windows uses its official client and UAC.
- SSH requires a pre-verified known_hosts entry and a loopback remote UDP target.
- Installation does not enable a tunnel or change routes. Existing configuration is retained.
- No Electron, WebView, CDP, or traffic interception.


## Routed private addresses on Windows

Windows administrator operations wait for the exact request's result receipt,
not the entire elevated process tree. If a completed result arrives after the
wait expires, `authorization-status` reconciles that request and reports the
late completion without another UAC prompt. A timeout alone does not prove that
the command never ran. Read-only diagnostics must use Python `-B` to keep signed
plugin directories immutable.

`enable-private-routing` uses the normal UAC flow to enable WeakHostSend and
WeakHostReceive on this WireGuard interface for IPv4. This is needed only when
an authenticated peer routes this host's physical private IP through the tunnel.
Provide `{"localAddress":"192.168.1.20"}` with the host's actual private IPv4
address to also enable WeakHostSend on its physical owner. Windows otherwise
chooses the physical default route for replies with that source address. The
operation verifies that exactly one active physical adapter owns the address;
it never enables WeakHostReceive on the physical adapter.
The previous values, adapter GUID and interface index are saved in the protected
plugin state directory. Restart reapplies the opt-in setting to that same adapter.
`restore-private-routing` verifies restoration before deleting the original record;
disabling the tunnel restores the values before removing its service. A mismatched
adapter identity stops the operation and retains the recovery record.
Both adapter aliases, GUIDs and original settings are checked when reapplying or
restoring. Windows can assign a new interface index after a service restart; the
current index is resolved only after the same adapter GUID is verified. A change
of GUID still stops the operation and retains the original recovery record. Other network interfaces, firewall rules, authentication, and encryption
are unchanged. The peer's AllowedIPs must already include the specific routed /32.
AIH labels this path as a private address carried by WireGuard; it is not an
independent physical LAN or extra bandwidth.

## Interactive Windows authorization

Windows administrator operations invoke ShellExecuteEx directly with the current
foreground window as owner (falling back to the shell window). A bounded helper
preserves the native Win32 launch error, including cancellation code 1223. The
protected request script still has its SHA-256 verified before execution. On a
wait timeout the request files remain available to a late approved operation; a
status read can reconcile that exact request's receipt. A pending authorization
or an existing tunnel interface never establishes connectivity. No system
consent settings are modified and no approval is automated.

## Guided connection workspace

The AIH plugin workspace separates connection overview, configuration, and
diagnostics. The authenticated status projection reports only allowlisted
non-secret configuration values, configured field names, configuration
completeness, and whether saved changes still need applying. Secret values
are never returned. Saving a configuration does not claim that it is active.
Successful connection application clears the pending flag; failed application
keeps it visible. Existing state remains compatible with this version.
