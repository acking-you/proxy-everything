# QUIC carrier

A native session makes three independent choices:

| Choice | Options | Selected by |
| --- | --- | --- |
| Carrier | TCP (default) or QUIC | The node address: `host` or `quic://host` |
| Wire protocol | Automatic, verified v3 preferred | Fixed CLI version via `PROXY_WIRE_PROTOCOL` or **Require v3** in the app ([v3](secure-transport-v3.md)) |
| Destination | TCP, UDP association or ICMP | The request (`ProxyHeader.transport`) |

QUIC replaces only the carrier. Every session keeps its legacy or v3 framing
inside its own QUIC stream, so relays, control requests, SOCKS5 UDP and ICMP
work unchanged, and nodes and relay routes can mix carriers. There is no TCP
fallback: a QUIC failure fails that session, and choosing TCP is explicit.

## Adaptive access

[Adaptive access](adaptive-access.md) is opt-in. An explicitly authorized
TCP endpoint can carry a **new** stream if QUIC forwarding is impaired.
The server can include a five-second sender sample in an encrypted Pong
on the same QUIC connection. The client checks the connection, sequence,
age and traffic volume before using it. A healthy Ping cannot undo forwarding
isolation. Look for `QUIC send quality changed` and `forwarding quality changed`
to distinguish a change in the sender window from a routing decision.

The server advertises its bound ports by default. For NAT, configure
`PROXY_ACCESS_TCP_PORT` and `PROXY_ACCESS_QUIC_PORT` with the actual external
ports before starting the server. Zero or an invalid value suppresses that
carrier's offer. These variables leave the listeners and existing
`get_quic_endpoint` operation unchanged. Never combine independent processes
into a single management identity based on a shared address.

## Server

QUIC listens on a UDP port next to the TCP listener. It needs a certificate
whose SAN matches the host clients dial, and the same 32-byte `SECRET_KEY` as
the clients. Like TCP, QUIC also accepts the built-in default key; migrating
an existing node to QUIC does not require changing its clients' key. A private
random key is recommended for deployments. Certificate validation remains
mandatory regardless of the application key:

```sh
export SECRET_KEY='<32-byte secret shared with clients>'
http-proxy-server -H 0.0.0.0 -p 1081 \
  --quic-listen 0.0.0.0:10811 \
  --quic-cert /etc/proxy/fullchain.pem --quic-key /etc/proxy/private-key.pem
```

`PROXY_QUIC_LISTEN`, `PROXY_QUIC_CERT` and `PROXY_QUIC_KEY` are the environment
equivalents. Open the **UDP** port in the host and cloud firewalls; with Docker,
add `-p 10811:10811/udp` and mount the certificate. TCP clients are unaffected.

## Client

```sh
http-proxy-cli -s quic://proxy.example:10811 -c 1080
# equivalent:
http-proxy-cli -s proxy.example -p 10811 --transport quic -c 1080
# with an optional standby UDP ingress on the same server identity:
http-proxy-cli -s quic://proxy.example:10811 --quic-standby-port 10812 -c 1080
```

- TOML: `server_host = "quic://proxy.example"` or `transport = "quic"`, plus an
  optional `quic_ca = "/path/to/ca.pem"`, `quic_standby_port = 10812`, or per-node
  `quic_standby = { "proxy.example:10811" = 10812 }`.
- `--quic-standby` or `PROXY_QUIC_STANDBY="proxy.example:10811=10812"` (comma-separated
  `host:primary=standby` rules) applies per logical
  node across the CLI, relays and the app's native library without changing
  node discovery or UI settings. The command line overrides the TOML file,
  which overrides `PROXY_QUIC_STANDBY`; in the file and on the command line,
  the standby port of the configured server wins over a rule for the same
  node. `--quic-standby ""` drops every rule from the file and the
  environment, so only `--quic-standby-port` on the same command line can
  still add one. Both UDP ports must converge to the same QUIC
  service and return datagrams from the port the client dialed (for example via
  stateful `nftables`/`iptables` `REDIRECT`).
- `--transport` overrides the address's scheme. A port in the address overrides
  `-p`; otherwise the usual CLI, TOML, `SERVER_PORT`, then 1081 order applies.
- Certificates are verified against the Mozilla roots. Add a private CA with
  `--quic-ca`, `quic_ca` or `PROXY_QUIC_CA` (the variable also covers the app's
  native library). Host names are always verified; there is no insecure mode.

In the app, choose QUIC in the server configuration, or paste a
`quic://host:port` address. Switching the carrier there fills in the port the
catalogue reports for it, since a node's QUIC listener is a different port.
On the node map, the TCP/QUIC choice in the toolbar or a node's panel decides
what tests and connections use wherever a node serves both; see below.

## Switching upstreams

A new endpoint or carrier applies to new sessions only. Established TCP
connections, QUIC streams and UDP associations keep their carrier until they end.

| Where | Behaviour |
| --- | --- |
| App, `proxy_switch_upstream(handle, host, port)` | `host` may be `quic://…`; a bare host switches back to TCP. The local listener keeps running. |
| Windows TUN | Installs the new host's bypass routes and probes the chosen carrier before publishing it. A failure keeps the old upstream. |
| macOS and Linux TUN | Carrier and port change live. A different host needs TUN restarted, so its bypass routes are refreshed. |
| iOS packet tunnel | `proxy_packet_tunnel_switch_upstream`, through the existing method channel. |
| CLI | Fixed at start. |

Managed SOCKS5 links always use the node's plain or advertised host, whichever
carrier fetched them.

## Detecting QUIC nodes

A catalogue entry names a node's TCP address only; its QUIC listener is a
separate UDP port. `GetQuicEndpoint` returns the port of the QUIC listener the
node bound, or none. Like `ListNodes`, it needs only the session key. Nodes that
predate the operation reject it, which clients treat as unknown rather than as
"no QUIC".

The app asks the whole catalogue after each refresh with the `quic_endpoints`
operation: one call, answered in order, 16 nodes at a time by default, each with
its own deadline. It marks capable nodes and tests one over QUIC by probing
`quic://<host>:<port>`, where `<host>` is the address the app reached the node at.
The node's certificate must cover that name.

For nodes serving both, the node map's carrier choice applies to every test,
connection and latency it shows; nodes serving one carrier always use it. Each
carrier keeps its own last result, persisted apart, so a node's panel shows TCP
and QUIC side by side. A configured `quic://` server is recognised as its
catalogue node by host and reported QUIC port, or by host alone when no other
node shares it.

## How it works

**Handshake.** TLS 1.3 with ALPN `proxy-everything/1`; 0-RTT is disabled.
Unvalidated client addresses first receive a QUIC Retry. The first stream then
authenticates the application: each side sends HMAC-SHA256 keyed with
`SECRET_KEY` over 32 bytes exported from TLS (label
`EXPORTER-proxy-everything-quic-v1`, context `client` or `server`) and verifies
the peer's tag. Because the tag is bound to this TLS connection, it cannot be
replayed on another. The server allows one stream before authentication and
1024 concurrent streams after it.

**Streams.** Each further bidirectional stream carries one native session.
Closing a stream mirrors closing a TCP socket: `shutdown` sends FIN and keeps
reading, and dropping the stream delivers what was written, then FIN, and stops
unread input. Sibling streams are unaffected. UDP datagrams keep their
boundaries inside the stream; QUIC DATAGRAM frames are not used.

**Client pool.** One authenticated connection is shared per runtime, host,
actual dialed UDP port, resolved addresses, credential digest and trust
generation, with up to 64 entries. Concurrent callers targeting an unpooled
endpoint coalesce onto one in-flight dial while keeping their own deadlines: an
individual caller timing out or cancelling does not abort the dial for other
waiting callers, and cancelling the last waiter aborts the dial immediately.
Dialing races addresses the way TCP does: IPv4 and IPv6 interleaved, a 250 ms
stagger, 4 s per attempt and 16 dials at once. The node's name is resolved
first, under the [endpoint DNS](endpoint-dns.md) budget; the 10 s acquisition
deadline starts once its addresses are known. If every cached address fails
for any reason but a rejected `SECRET_KEY`, DNS is refreshed once within that
deadline. A node with a single ingress lets every
address finish, so one address that fails TLS does not hide another that is
the node. Application bytes are never replayed; only acquisition
before handing a stream to the caller can retry on a fresh connection, including
a connection closing between pool checkout and stream opening before its monitor
runs. Pool identity, selector state and application authentication use the same
credential and trust snapshots throughout a negotiation.

**Primary and standby UDP ingresses.** When a node has a configured standby UDP
port, a separate node selector tracks ingress preference per runtime, canonical
host, primary/standby port pair, standby configuration generation, credential
digest and trust generation; physical pool entries remain keyed by the actual
dialed port. While the primary ingress is healthy, new sessions never dial
standby. Within a caller's single 10 s stream-acquisition deadline, a cold or
reconnecting dial reserves up to 4 s for the first candidate and gives the
remaining budget to the alternate ingress. When a pooled primary connection is
isolated for stalled ACK progress, new sessions stop using it and try standby
first, with one primary rescue attempt if standby fails and budget remains (covering
faults limited to the old connection's path). Standby becomes preferred only
after both TLS certificate/ALPN verification and application HMAC authentication
succeed, stays preferred while its pooled connection remains healthy (avoiding
flap when the primary port recovers intermittently), probes primary again after
idle pool eviction, and reverses immediately if standby itself faults. TLS,
certificate, hostname, ALPN and application authentication errors on the
primary return immediately without trying standby, and stop the node's other
addresses so a stalled one cannot turn the rejection into a timeout. A standby
that rejects, for example a port never forwarded to this node, does not block
the primary: the session goes on to it, and the rejection is reported only if
the primary fails too. When both UDP ingresses fail, subsequent
rounds for that node are paced with capped jittered backoff (0.5–2 s) without
affecting other nodes or falling back to TCP. Clearing the standby configuration
restores single-port behavior for new sessions.

**Keep-alive.** The client pings every 10 s, so idle sessions and NAT bindings
survive the 30 s idle timeout. A pooled connection with no open or new sessions
for 30–60 s is closed, so an idle client stops pinging.

**Connection isolation.** A connection monitor samples QUIC counters once per
second. After sending an ACK-eliciting frame (including stream data, keep-alive
or `IMMEDIATE_ACK` probes), a client connection that
receives no further authenticated ACKs for the greater of 10 s or eight RTTs
is permanently excluded from the pool. Retransmissions, additional requests
and raw UDP receipt do not extend that deadline. New sessions and callers
still waiting to acquire a stream dial a fresh authenticated connection,
within their original 10 s acquisition deadline. Existing streams remain on
their original connection and may recover if its path recovers; no request or
application byte is replayed. Isolation does not change the selected carrier.

ACK-only traffic and an application waiting for a backend response do not
start an ACK deadline. This is a connection liveness check, not a timeout on
individual requests or a guarantee that every stream is making progress.
Detection takes up to one sampling interval after the deadline; a fully idle
connection first has to send its next keep-alive.

With native route verification, the same samples request an earlier check
after the greater of 2 seconds or 8 RTTs without a required ACK. Active
routes use the existing probe scheduler. When another candidate is eligible,
new sessions also recheck a suspect cached route within its existing setup
budget. If verification fails, only an already authorized candidate can be
tried, before forwarding. The hint leaves the connection and its streams open.

**Server limits.** 64 concurrent handshakes, separate from 128 authenticated
connections, so peers that never authenticate cannot displace clients. Streams
are bounded per connection and by the header admission shared with TCP.
Connection migration is enabled; quinn validates a new path before using it,
so NAT rebinding or a network change keeps sessions. Receive windows are 1 MiB
per stream and 8 MiB per connection, the send window is 8 MiB, and the handshake
buffer is 4 MiB. Unidirectional streams and datagrams are disabled.

**Health probes.** Relay health checks of `quic://` targets dial and
authenticate a fresh connection, then close it. A node with a standby is
dialed on both ingresses at once: the relay gives a check three seconds, less
than a session waits on a silent primary. It is healthy if either answers,
unless the primary rejects the client's certificate check or key, which also
ends every session. A probe does not change which ingress new sessions
prefer and is not counted in the dial statistics. Opening a stream on a pooled
connection would succeed locally and prove nothing.

**Shutdown.** Stopping the client or server closes its connections and waits
at most 3 s for close frames to drain.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Each address times out after about 4 s | UDP is blocked: firewall, security group, or Docker's `/udp` mapping |
| Certificate or name error | The SAN must match the dialed host; add a private CA with `--quic-ca` or `PROXY_QUIC_CA` |
| `QUIC application authentication failed` | `SECRET_KEY` differs between client and server |
| Slow or lossy transfers | Keep GSO off (below) and compare with TCP using the benchmark |

GSO is off by default because the tested path silently dropped offloaded
segments ([validation record](quic-validation.md)). Set `PROXY_QUIC_GSO=true`
only on hosts where it was verified; other values are rejected. CUBIC is the
congestion controller.

Connection establishment and normal closure are logged at `info`; isolation
and abnormal closure at `warn`, including in the app's default native logs.
Each connection has a process-local, monotonically assigned `connection_id`;
server session spans include it as `quic_connection_id`. IDs are independent
on the two endpoints: correlate them using peer/local addresses and time.

`QUIC connection diagnostics` includes the observation (`isolated` or
`closed`), cause and numeric close code, connection age, time since the last
received UDP datagram and authenticated ACK, pending ACK age and budget,
RTT, congestion window, MTU/black-hole detections, sent/lost packets, UDP
bytes/datagrams/I/O, ACK/PING/STREAM frame counts, and flow-control blocking.
The timestamps are sampled estimates. Peer-supplied close text, payloads and
credentials are never included in these events.

- `ack_progress_timeout`: new sessions have stopped using this connection;
  check whether received UDP and ACK counts also stopped progressing.
- `idle_timeout`: Quinn's negotiated idle timeout closed the connection.
- `stateless_reset`, `peer_transport_close` or `transport_error`: compare the
  peer's logs and the numeric error code with the path statistics.
- `local_close` / `peer_application_close`: distinguish a normal shutdown
  (application code zero) from an application rejection.

`RUST_LOG=info,proxy_core::quic=debug` additionally emits these statistics on
stream closure and explicit I/O observations. The monitor does not log each
packet or successful sample, and retains neither pooled sessions nor the UDP
endpoint after their owners release them.

### Benchmark

`scripts/bench/quic_transport.py` compares two running local proxies, one per
carrier, against a controlled origin. It alternates their order, verifies every
byte and never changes system proxy settings. Use fresh proxies for cold-start
numbers, and keep payload, wire protocol and certificate checks identical:

```sh
# Exit server, with a certificate valid for 127.0.0.1:
python3 scripts/bench/quic_origin.py --cert origin.pem --key origin-key.pem
# Client, with the port the origin printed:
python3 scripts/bench/quic_transport.py \
  --tcp-proxy http://127.0.0.1:18080 --quic-proxy http://127.0.0.1:18081 \
  --origin https://127.0.0.1:ORIGIN_PORT --ca origin.pem \
  --mib 8 --rounds 3 --output target/quic-benchmark.json
```

## Tests

```sh
cargo test -p proxy-core quic::
cargo test -p proxy-core --test quic_recovery
cargo test -p proxy-core --test quic_standby_failover
cargo test -p proxy-core --test quic_standby_policy
cargo test -p proxy-server --test quic_transport
cargo test -p proxy-server --test quic_standby_session
```

All use loopback listeners. They cover TLS, ALPN and credential rejection,
stream close semantics, mixed legacy and v3 streams, concurrent transfers,
half-close, reuse and reconnect, control requests, UDP boundaries, live
endpoint switching, health probes, managed SOCKS5, and relays in both carrier
directions. The recovery and standby suites inject single-connection and
whole-port UDP black holes through a dual-ingress forwarder, verifying
isolation, primary-to-standby failover within a single 10 s deadline, primary
rescue when only the old connection failed, dial coalescing, independent caller
cancellation, non-masking of TLS/credential errors, per-node failure pacing,
recovery of existing streams without replay, and clean rollback when standby
configuration is cleared.
