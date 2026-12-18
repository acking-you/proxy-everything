# CipherRelay（密流）

A self-hosted encrypted proxy: a Rust server, a local HTTP/HTTPS/SOCKS5 client
and a Flutter app for Windows, macOS, Linux, Android and iOS. The repository
and binaries keep their `proxy-everything` names; protocols and application
identifiers stay compatible.

```
App ─► local client (HTTP · SOCKS5 · TUN) ══ encrypted, over TCP or QUIC ══► server ─► Internet
                                                                               └─► relay ─► …
```

## Features

- **Encrypted native sessions**: TCP, UDP and ICMP payloads are always
  encrypted (AES-256-GCM), node probes included.
- **Wire protocols**. Automatic native connections prefer verified v3
  forwarding per service. The v3 data handshake adds no round trip.
  Approved older endpoints retain encrypted legacy compatibility.
- **Carriers**. A bare address selects TCP. A catalogue node can offer TCP
  and TLS 1.3 QUIC together. A cold tie on one node favors QUIC. A switch affects new
  sessions only. QUIC pools isolate connections that stop acknowledging traffic
  and optionally switch new sessions to a per-node standby UDP port when the
  primary port is unreachable, without replaying existing requests or falling
  back to TCP ([recovery behavior](docs/quic-transport.md#how-it-works)).
- **Local proxy**: HTTP, HTTPS CONNECT and SOCKS5, including UDP ASSOCIATE, on
  one port. Optionally sets the system proxy.
- **TUN capture**: whole-device capture with process bypass and loop prevention
  on desktop. Desktop TUN and Android VPN block ordinary captured non-DNS UDP
  by default. [Direct UDP fallback](docs/client-usage.md) is opt-in. Windows
  process-bypassed UDP preserves source mappings across STUN/P2P targets
  when ownership is unambiguous. Windows can temporarily route an active
  proxy server IP through the physical adapter for QUIC or an incompatible
  TCP interface binding. This affects all programs using that IP
  ([details](docs/client-usage.md#loop-prevention-invariant)).
- **Routing**: geo-based direct or proxy decisions, a reverse mode and keyword lists.
- **Control plane**: nodes, groups, relay chains with load balancing, metrics
  and a managed SOCKS5 endpoint that rejects mainland China source IPs
  (Hong Kong, Macao and Taiwan remain eligible).
- **App proxies**: send single apps through the proxy without TUN (macOS and Windows).

## Quick start

### Server

```bash
docker run -d --name proxy-server --restart=always -p 1081:1081 \
  -e SECRET_KEY=your-32-char-secret-key \
  ackingliu/http2-server:latest
```

Open TCP 1081 in the firewall and use a private 32-byte `SECRET_KEY`. The
one-line systemd installer, multiple instances and every variable are in
[server deployment](docs/server-deployment.md) and [systemd](docs/systemd-deployment.md).
QUIC needs an additional UDP listener and a certificate: [QUIC carrier](docs/quic-transport.md).

### App

Install CipherRelay from the [app releases](https://github.com/Proxy-UI/Proxy-UI-Flutter/releases),
add the server as a node, and connect. Per-platform notes are in [client usage](docs/client-usage.md).

### CLI

Download `http-proxy-cli` from the [releases](https://github.com/acking-you/proxy-everything/releases):

```bash
./http-proxy-cli -s YOUR_SERVER -c 7890 --local-only         # loopback listener for this run
./http-proxy-cli -s YOUR_SERVER -c 7890 --set-system-proxy   # TCP
./http-proxy-cli -s quic://YOUR_SERVER:10811 -c 7890         # QUIC
./http-proxy-cli -s YOUR_SERVER -c 7890 --tun                # capture all traffic (administrator)
./http-proxy-cli -s YOUR_SERVER -c 7890 --endpoint-dns encrypted   # resolve the server over DoH
```

With `--local-only`, point applications at `127.0.0.1:7890` (HTTP or
SOCKS5). Options, TOML configuration, SOCKS5 UDP and TUN are covered in
[client usage](docs/client-usage.md).

## Transport choices

| Setting | Default | Alternative | Before switching |
| --- | --- | --- | --- |
| Wire protocol | Automatic on ordinary app and CLI connections | Require v3 with `PROXY_WIRE_PROTOCOL=v3` or **Require v3** | Verify every relay and exit before enforcing [v3](docs/secure-transport-v3.md) |
| Carrier | TCP: a bare `host` | QUIC: `quic://host:port` | Deploy a QUIC listener with a certificate ([QUIC](docs/quic-transport.md)) |
| Endpoint DNS | `auto` (DoH first) | `encrypted`, custom `https://` / `udp://`, or `system` | `auto` resists pollution opportunistically; strict lists fail closed unless they end in `system` ([endpoint DNS](docs/endpoint-dns.md)) |

They combine freely, and none changes what a session carries.
Compatibility and recovery behaviour: [network resilience](docs/network-resilience.md).

## Management

Use **Website rules → Route graphs** to give a site an ordered fallback
chain or make one graph the default for unmatched sites. New TCP streams skip
unreachable nodes. Background checks follow active graphs and restore recovered
endpoints automatically. Existing connections stay pinned. Captured shared
DNS uses the default graph for native failover while process exclusions retain
their physical routes. The 3D galaxy shows both single-node and graph paths.
Lights on equal-width arcs show the exits and reflect selections in the last
minute. They move with camera interaction and rest when the view settles.
Traffic counts still update. Choose a numbered pin to inspect its
endpoint, use it on its own or move it to the front of a graph. Returning to
graph routing restores the saved website and default choices. See
[route graphs and node health](docs/routing.md) for setup, recovery limits and
a complete example.

With 2.8.3 and native 0.13.5, single nodes in the catalogue also default to
**Automatic**. A typed server uses only its configured socket. Keep **Require v3**
off for automatic upgrades with approved legacy compatibility. A relay can
answer a management Ping while its exits are still being checked. The
client checks the actual exit before it sends a destination. When an older
exit gives no confirmation, the primary can still use its approved legacy
session ahead of a v3 backup.

In **Website rules → Route graphs**, add a node once to compare its known
TCP and QUIC endpoints. To try QUIC first and TCP only if it fails, expand
the node and add each carrier separately. Saved chains retain their order.
The graph shows which paths carry open streams and which one will be tried
next. Details distinguish entry Ping, forwarding quality and v3 support.

If saving a preference in 2.8.0 stopped forwarding, open the affected graph
and review **Restore automatic selection**. This lets an older relay keep
forwarding on the listed addresses without clearing a verified v3 minimum.
See [routing and recovery](docs/routing.md) and the
[selection rules](docs/adaptive-access.md).

Website rules support hostname globs such as `*media*` and subdomain
rules such as `*.example.org`. Each profile starts with a 1024-rule limit.
Change it from the rule count in **Website rules** or via `PUT /v1/rules/limit`.

Open **Usage** to compare daily uploads and downloads for the last 7 or 30
days. Select a date for a breakdown by node or open one node's history.
The app keeps 30 local calendar days of [traffic usage](docs/traffic-usage.md).

**Agent access** on desktop and `http-proxy-cli --controller-port` expose the
same opt-in loopback API for nodes, website rules, graphs, usage and health checks.
See the [local REST controller](docs/local-controller.md) for curl and OpenAPI
or [MCP](docs/mcp.md) for the 19 tools available to agents.

| Tool | Purpose |
| --- | --- |
| `proxy-tui` | Terminal monitor and runtime configuration of nodes, groups, relay and metrics |
| `http-proxy-admin` | Scriptable control CLI with JSON output, including managed SOCKS5 |

```bash
proxy-tui -H 127.0.0.1 -p 1081 -k SESSION_KEY --token ADMIN_TOKEN
http-proxy-admin -H 127.0.0.1 -p 1081 -k SESSION_KEY ping
```

In the TUI, the `Nodes` tab takes `host:port`, while the `Relay` tab needs a
typed target such as `node host:port`, `group_ref asia` or a full proxy URL.
See [TUI and admin CLI](docs/metrics-monitoring.md), [dynamic relay](docs/dynamic-relay-config.md)
and [managed SOCKS5](docs/managed-socks5.md).

## Documentation

- **Use and deploy**: [client usage](docs/client-usage.md) ·
  [server (Docker)](docs/server-deployment.md) · [systemd](docs/systemd-deployment.md) ·
  [QUIC carrier](docs/quic-transport.md) · [managed SOCKS5](docs/managed-socks5.md) ·
  [dynamic relay](docs/dynamic-relay-config.md) · [metrics and management](docs/metrics-monitoring.md) ·
  [Android VPN](docs/android-vpn.md) · [iOS](docs/ios-development.md) ·
  [Mac App Store edition](docs/mac-app-store.md)
- **Protocols and design**: [v3 wire protocol](docs/secure-transport-v3.md) ·
  [adaptive access and forwarding quality](docs/adaptive-access.md) ·
  [network resilience](docs/network-resilience.md) · [endpoint DNS](docs/endpoint-dns.md) ·
  [TUN ICMP echo](docs/tun-icmp-echo.md) ·
  [node probe batching](docs/node-probe-batch.md) · [Rust UI runtime](docs/rust-ui-runtime.md) ·
  [galaxy geometry](docs/galaxy-geometry.md)
- **Operations and records**: [releasing](docs/releasing.md) ·
  [admin test script](docs/admin-test.md) · [QUIC validation](docs/quic-validation.md) ·
  [node sync incident](docs/node-sync-incident.md) · [memory investigation](docs/memory-usage-investigation.md)

## Development

```bash
cargo build --workspace --locked
make clippy
make fmt
cargo test --workspace --locked
```

On Windows (MSVC toolchain, VS 2022 Build Tools with C++, CMake, FVM):

```powershell
.\scripts\windows\build.ps1 -Configuration Debug   # Rust, FFI DLL and the Flutter app
.\scripts\windows\run-ui.ps1                       # app with hot reload
```

Workspace packages live in `crates/*`. Node storage, metrics, state files and
relay policy build independently as `proxy-nodes`, `proxy-metrics`, `proxy-state`
and `proxy-relay`. Their previous public paths remain available via
`proxy-core`. The standalone `proxy-wire` and `proxy-access-model` crates expose
endpoint, protocol and access types without the transport runtime.
See [Rust API migration](docs/adaptive-access.md#rust-调用方升级) for the
extension traits and typed parse errors. For a focused iteration, run `make test CRATES="proxy-nodes proxy-relay"`.

The Flutter app lives in the `ui/flutter` submodule and runs only through FVM.
`proxy-core` owns the single mimalloc build (`deps/better_mimalloc_rs`) used by
every binary and the FFI library. Layout, checks, compatibility rules and
packaging are in [AGENTS.md](AGENTS.md); release steps are in [releasing](docs/releasing.md).

## Editions and naming

Every platform shows **CipherRelay** (`CipherRelay.exe`, `CipherRelay`,
`CipherRelay.app`). Bundle and package IDs, storage, protocols and Windows
single-instance keys are unchanged from Proxy UI, so upgrades keep their
settings. macOS has two editions: the direct download (a Developer ID DMG with
system proxy, TUN helper, LAN access and process bypass) and a sandboxed Mac App
Store edition with a Packet Tunnel and separate settings
([Mac App Store](docs/mac-app-store.md)). For release file names, see
[client packaging](ui/flutter/README.md#application-and-package-names).
