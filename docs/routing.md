# Route graphs and node health

A graph is an ordered list of alternative upstream nodes. For example, if
Hong Kong stops responding, a new connection can use Singapore, with Tokyo
as the last choice. The first reachable candidate carries the whole session.
Traffic does not pass through all three proxies.

## Forwarding quality and automatic access

Open **Website rules → Route graphs**. **Open connections** counts open connections
on each carrier and session version. **Next connection** is the current
prediction for a new stream. The two can differ while existing connections
finish. Open **Route details** to see the selection reason, forwarding
quality, the entry check, DNS choice and per-endpoint counts.

In 2.8.3 with native 0.13.5, a catalogue node defaults to **Automatic**.
The client compares its saved addresses within each priority. A newly verified
v3 path can replace a healthy legacy path before the v3 path has traffic
samples. Degraded paths still rank behind healthy alternatives. On a cold
tie the same node's QUIC address goes first. A working incumbent remains in
use until version or quality evidence justifies a switch. Pinning a carrier
keeps version negotiation on the selected socket.

Leave **Require v3** off to negotiate the best allowed version. An automatic
route rechecks a cold relay on the same authenticated stream within the
original timeout. A confirmed upgrade survives a restart or node switch.
Enabling the switch disallows legacy, including while verification is pending.

A management Ping only confirms the entry. A plain v3 Pong, a relay that
announces only management, or a published port that differs from the saved
one can trigger a [check on the data stream](secure-transport-v3.md#optional-exit-check).
The client verifies the exit on the saved address before sending a destination.
**Probe now** can also check it without opening a destination or counting a flow.

Priority comes first. When an older exit gives no reply, Automatic can try
an approved legacy session on the primary before moving to a v3 backup.
The next priority is used when the primary cannot connect within its
budget or no permitted path remains. A verified v3 minimum, an explicit
restriction, a failed identity check or isolation can prevent a retry.
Only an explicit legacy-only offer is shown as v3 unsupported. When a
relay reports no healthy exit, the client can move on before a header is
sent. It will recheck that report within two seconds on renewed demand.

New graphs avoid isolated alternatives. Existing ungrouped chains keep
their saved order. A classic graph retains its original forwarding behavior
when renamed, reordered or given a different timeout. A catalogue refresh
never inserts new endpoints into a saved graph.

Two attributable timeouts in 15 seconds degrade a path. Three across at least
two destinations and two one-second intervals can isolate it for 30 seconds.
An independent congestion report can corroborate a simultaneous burst.
A single slow site, idle tunnels and Ping alone cannot trigger isolation.
Recovery needs two forwarding successes at least two seconds apart.
New requests may use a different authorized pin. Existing streams keep their
session and no application bytes are replayed.

## Recover after editing in 2.8.0

Choosing **Prefer v3** in the former Access editor with no legacy endpoints
checked could save a v3 requirement. On a relay that only confirmed v3
management, this could block both web requests and protected DNS.

1. In **Website rules → Route graphs**, choose the affected graph. If you
   changed the ordinary upstream, look under the graph heading while that
   upstream is in use.
2. If these endpoints previously forwarded traffic using the older encrypted
   format, select **Restore automatic selection** and confirm the listed
   addresses. Keep the restriction if v3 is mandatory. Recovery never resets
   a learned minimum or authorizes addresses advertised at runtime.
3. If the saved node order has changed elsewhere, open **Edit graph**, check
   the current nodes and save. A mismatched binding cannot select a path.
   Test a new connection and check its **Open connections** label.

The app saves the reviewed graph and its exact endpoint permissions in one
operation. Older controller clients that change the chain separately must
still rebind it. See the [protocol examples](adaptive-access.md) and
[local controller](local-controller.md#adaptive-access).

## Set up a graph in CipherRelay

1. Load the **Nodes** catalogue. In **Website rules → Route graphs**, choose
   **New graph**, then **Add node**. Tap the node to put its known TCP and
   QUIC endpoints at one priority. Expand it to add one carrier at a time.
   For example, add QUIC, then TCP, then a different backup node. **Set
   priority** moves a row. **Add at this priority** lets another node compete
   in that row. A graph holds up to eight exact endpoints.
2. Set a connection timeout per priority. Alternatives on one row share it. Enable **Use as default** to apply it
   to unmatched sites. **Restore normal routing** clears this choice without
   deleting the graph.
3. Add a website rule when a host needs a different graph, a fixed node or
   a direct connection. For example, `*.example.org:443` covers
   `api.example.org:443`. The apex `example.org` needs its own rule.
   Use `*media*` for any hostname containing `media`.
4. Use **Test URL** to see the matched rule, skipped endpoints and next
   candidate without sending traffic, activating the graph or resolving DNS.
   Use **Scheduler** to check every node in an active graph or run an
   immediate check. The proxy must be running to probe.

The native library supplies the live view starting with 0.7.0. The app
keeps the original website editor when paired with an older library.
Existing profiles have no default graph. Adding one is an explicit change.

## Read the route galaxy

CipherRelay uses one 3D galaxy on the dashboard and in **Nodes**.
A single upstream connects directly to the home star in the display. For a
graph, follow the lights from home to the named graph and then to its exits.
Move the pointer across the sky for parallax. Drag to orbit, pinch or scroll
to zoom and select a planet to focus. Closing the details restores the
previous viewing angle. Reset restores the initial view.

Select a graph by its name or sphere to inspect its rules, priority and
counts. The bottom bar lets you choose any graph and locate a numbered pin,
including its exact carrier. The dashboard connection status opens the
displayed upstream or default graph. The traffic row locates the leading exit,
preferring open connections. When a saved address no longer matches the
catalogue, its pin opens the graph details.

- Every path has the same width. More lights on a path indicate higher counts
  of successful selections over the current and previous 59 one-second buckets.
  A selection is one established graph TCP stream. A long-lived stream may
  carry many requests. Zoom and perspective determine apparent planet size.
- An open stream retains its ring until it closes. Lights mark open streams
  and exits selected in the current or preceding two one-second buckets.
  Older selections leave faint lines. Dotted paths show configured alternatives.
- Starting in 2.4.1 the galaxy opens at rest. Lights move while you interact
  with the camera and stop when it settles. Connections, probes and the
  shared one-second traffic sample do not start an animation. Reduced motion
  keeps static paths and counts and disables pointer parallax.
- The inspected chain takes priority. The galaxy shows up to four named graphs
  and 24 exit paths at once. Choose another graph to inspect its chain.
- The flag comes from the matching catalogue node and endpoint. A new address
  for the same ID cannot inherit the old endpoint's counts or flag. An
  unknown location remains unlabelled by country.
- The next candidate in **Website rules** reflects current health. Existing
  connections may still use the previous candidate after recovery. Previews,
  probes, failed attempts, ordinary upstream connections and UDP datagrams do
  not contribute to the graph counts.

The listener tracks open streams through their session lifetime. It stores
only bounded per-pin counters in memory. Renaming or reordering a graph keeps
unchanged pins' counters. Removing or replacing a pin retires its row without
interrupting an established stream. An agent can read the same data through
[REST](local-controller.md#route-graphs-and-health) or [MCP](mcp.md).

## Use one node or change priority

Select a planet, check its TCP or QUIC port, then choose an action.

- **Use this node** selects the ordinary upstream and pauses the default and
  website graphs for new connections. A failed switch leaves the graphs in
  charge. If saving the pause fails, the new upstream is selected and the app
  reports that graph routing is still in effect. Direct and fixed-node rules,
  process bypass and protected DNS retain their priority. Unmatched traffic
  outside graph policy keeps its usual handling.
- **Resume graphs** re-enables both kinds of binding. The pause survives a
  restart and clears when the last graph binding is removed. Existing graph
  streams can still appear while they drain. Pausing the probe schedule is a
  separate setting.
- **Make first choice** moves the exact endpoint to the front or adds it
  there. Other candidates retain their order. A full chain admits only a
  reorder. For a bound graph in single-node mode, the action explicitly
  resumes all graph bindings in the same edit. Promoting a pin never assigns
  a default graph or changes a website rule.

Changing the upstream in **Proxy Configuration** alone leaves graphs enabled.
Older native libraries do not expose the new graph actions.

## What happens on each connection

- The client keeps its existing process bypass, protected DNS and mandatory
  direct policy. TUN restrictions on direct connections still apply. The
  preview covers website policy and reserved destinations. It cannot predict
  process capture, system routes or a later connection failure.
- An exact host beats a wildcard. Longer wildcard suffixes win, then an
  explicit port wins for the same host or suffix. An HTTP(S) URL contributes
  only its hostname and effective port. Neither the path nor the query,
  fragment or TLS contents participate. A bare host used for a preview
  defaults to port 443. A bare host used as a rule covers every port.
- An explicit rule wins over the default graph. Without either, the usual
  direct/automatic/upstream configuration applies. Switching the ordinary
  upstream keeps graph and fixed-node rules intact.
- New HTTP, HTTPS CONNECT and SOCKS5 CONNECT sessions consult the published
  graph. Each available candidate gets its own setup deadline, including any
  required verification. Failures and timeouts advance to the next candidate.
  All unavailable or failed candidates produce a connection error. An exhausted
  graph never switches to direct access or another graph.
- If a pooled QUIC link stops acknowledging data, native verification
  [rechecks it early](quic-transport.md). A new request with an eligible
  alternative can then use the next address in the graph. This works for
  same-priority addresses and explicit QUIC → TCP chains.
- A successful selection pins that stream. No application request is replayed,
  existing connections cannot migrate, and SOCKS5 UDP associations keep
  their existing lifetime and transport. The proxy header has no destination
  acknowledgement. An upstream becoming unresponsive after a cached check
  or a failure beyond the proxy can still interrupt the current request.
- A graph stores the exact addresses shown when saved. Replacing a node in
  the catalogue cannot redirect existing pins. Edit a graph to refresh them.
  Each graph allows distinct endpoints only, including the carrier. The client
  only changes carrier if a separately configured candidate specifies it.

## Shared DNS and process exclusions

An excluded application may ask the operating system to resolve a name. The
resolver can own that socket on behalf of several applications. Excluding the
application leaves those shared queries under TUN protection. If the ordinary
upstream was also the first pin and became unreachable, previous versions
could lose name resolution even after application traffic had switched pins.

Starting with native 0.10.0, new protected port-53 streams on the native
upstream follow the default graph. Direct, fixed-node and site-specific graph
rules cannot override that choice. With a later eligible pin, the current
setup attempt uses the shorter of the graph timeout and 1.5 seconds. This
leaves time for the next pin within the ordered DNS resolver’s 2.5-second
attempt. The resolver order and the graph's normal TCP timeouts stay unchanged.
A successful setup counts once, even if several DNS queries share that stream.

With no default graph, paused graphs or an explicit external upstream, DNS
keeps its ordinary proxy path. If the entire chosen graph fails, the query
fails without switching to direct DNS. Excluded processes’ own sockets still
use [physical DNS](client-usage.md#tun-mode). Existing streams keep their pin.
A failure after setup can still interrupt an in-flight query.

## Probe schedule

On Windows with TUN, graph probes, live fallback attempts and the catalogue
use the same native carrier routing. With 0.9.1, QUIC and TCP connections
affected by Winsock 10049 can temporarily select a physical host route for
the server IP. This route applies to all applications using that IP.
See [route lifetime and diagnostics](client-usage.md#loop-prevention-invariant).
Catalogue tests also require an echo response through the node, so their
success count can differ from the graph's health count.

The listener owns one scheduler for its profile. A graph becomes active on
real use. It stays active while a session is open and for the idle grace
period after the last session ends. A default graph with no traffic costs
no periodic network work. Reading status, opening the UI and running a
manual probe do not extend the grace period.

| Setting | Default | Accepted values |
| --- | --- | --- |
| `enabled` | `true` | Pause or resume periodic probes |
| `mode` | `native` | `native` or `carrier` |
| `interval_s` | 30 | 5–3600 seconds |
| `recheck_s` | 10 | 1 second through `interval_s` |
| `jitter_s` | 3 | 0–30 seconds, added independently to each ticket |
| `max_concurrency` | 4 | 1–16 simultaneous manual and scheduled checks |
| `idle_grace_s` | 300 | 1–86400 seconds |

`native` uses the existing encrypted control Ping with the listener's
configured proxy key. It sends no application data or administrator token.
On a cold or expired endpoint, concurrent connection attempts share the
verification. A positive verification is reused for up to
`2 × interval_s + jitter_s + 3` seconds unless a failure invalidates it.
If peers require a separate control key, explicitly choose `carrier`.
Transport checks establish the selected carrier. A TCP port that accepts
connections without responding can pass that weaker check.

- A failed check or connection marks the endpoint unreachable. The next
  connection skips it until a successful check or expiry. A successful
  recheck restores priority for new connections. Expired health becomes
  unknown, so a stale negative result cannot block a node forever. Negative
  results live for `2 × recheck_s + jitter_s + 3` seconds.
- A manual request queues immediately, even for an idle graph or while
  periodic checks are paused. It preserves an existing periodic deadline.
  A real setup failure can bring that deadline forward. Pausing leaves
  in-flight checks, connection failure handling and cold verification intact.
- Identical node IDs, hosts, ports and carriers share health and one ticket
  across graphs. The scheduler coalesces pending and running checks.
  Each background check has a three-second deadline. A late result cannot
  overwrite the result of a newer attempt.
- The monotonic timing wheel has three levels of 64 slots at a one-second
  resolution. The scheduler wakes for changes or active tickets. After system
  sleep it skips elapsed turns and issues at most one due check per endpoint.
  Stopping the listener cancels its outstanding work. Restarting invalidates
  cached verification and health.
- The last 128 events are kept in memory, newest first. They contain endpoint
  identities, timing, result and recovery information. Health, open session
  counts and timestamps are excluded from the saved configuration.

## Agent example

Enable the [local controller](local-controller.md) and use its `west` and
`east` catalogue example. The following requests assume the `base` and `auth`
shell variables from that guide. The controller accepts catalogue IDs and
carriers. It resolves pins itself. Omit credentials from stored examples.

```sh
curl --noproxy '*' -fsS -H "$auth" "$base/v1/nodes"
curl --noproxy '*' -fsS -X PUT -H "$auth" -H 'Content-Type: application/json' \
  -d '{"id":"daily","name":"Daily","connect_timeout_ms":3000,"make_default":true,
       "chain":[{"node_id":"west","transport":"tcp"},{"node_id":"east","transport":"tcp"}]}' \
  "$base/v1/routes/daily"
curl --noproxy '*' -fsS -X PUT -H "$auth" -H 'Content-Type: application/json' \
  -d '{"id":"work","name":"Work","chain":[{"node_id":"east","transport":"tcp"},
       {"node_id":"west","transport":"quic"}]}' "$base/v1/routes/work"
curl --noproxy '*' -fsS -X PUT -H "$auth" -H 'Content-Type: application/json' \
  -d '{"site":"*.example.org:443","target":{"action":"graph","graph_id":"work"}}' \
  "$base/v1/rules"
curl --noproxy '*' -fsS -H "$auth" -H 'Content-Type: application/json' \
  -d '{"url":"https://api.example.org/path"}' "$base/v1/routes/resolve"
curl --noproxy '*' -fsS -X PATCH -H "$auth" -H 'Content-Type: application/json' \
  -d '{"interval_s":45,"recheck_s":8}' "$base/v1/scheduler"
curl --noproxy '*' -fsS -H "$auth" -H 'Content-Type: application/json' \
  -d '{"graph_id":"work"}' "$base/v1/probes"
curl --noproxy '*' -fsS -H "$auth" "$base/v1/health"
```

To undo this example, delete the website rule, put `{"graph_id":null}` to
`/v1/routes/default` and delete the unused graphs. Restore your original
schedule with `PATCH /v1/scheduler`. [REST operations](local-controller.md#route-graphs-and-health)
and [MCP tools](mcp.md) read and update the same profile as the app.

## Storage and ownership

A profile supports 1024 website rules by default. Change the persisted limit
from the rule count in **Website rules** or through `PUT /v1/rules/limit`.
The profile can hold up to 64 graphs. Graph IDs contain 1–64 ASCII letters,
digits, underscores or hyphens. `default` is reserved.
Names occupy at most 256 UTF-8 bytes. Per-node timeout is 100–10000 ms and
defaults to 3000 ms. A referenced graph cannot be deleted.

`proxy-route-policy` owns site parsing and glob matching. `proxy-routing`
validates the profile, streams it to an atomic replacement file and publishes
the compiled rule order and pinned endpoints. Matching looks up exact hosts
and subdomain suffixes before consulting other globs. Readers keep one
snapshot throughout setup.
`proxy-timing-wheel` has no runtime dependency. `proxy-controller` adapts the
same store to HTTP and MCP. Flutter uses the existing off-thread `site_rules`
operation. No new wire field, C entry point or ownership convention is needed.
