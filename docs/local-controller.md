# Local controller

The CLI and desktop app can expose the same HTTP/1 JSON API on
`127.0.0.1`. It is off by default. The controller has its own port and bearer
token, independent of the proxy listener, LAN subscription URLs and server
control-plane credentials. The same port also serves these operations as MCP
tools at `/mcp`; [connect an agent](mcp.md) to call them without writing HTTP
requests.

## Adaptive access

The same bearer token protects these routes and their MCP equivalents.
The [v1 access policy](adaptive-access.md#策略举例) is separate from the graph
file. Existing switch and graph APIs still take concrete endpoints.

| HTTP | MCP | Behaviour |
| --- | --- | --- |
| `GET /v1/access` | `get_access_status` | Read the current policy and per-service selections, including passive graph observations. No probe or change to activity |
| `PUT /v1/access` | `set_access_policy` | Atomically replace the policy using `expected_generation` and `policy`. Returns the updated status |
| `POST /v1/access/refresh` | `refresh_access` | Queue a bounded recheck of a configured node using `{"node_id":"west"}`. Returns `queued`. Requires a running listener |

Use `expected_chains` in the policy's graph order to check the exact list of
pins. Changing a binding needs a reviewed chain. `reset_minimum` is a list of
node IDs and explicitly clears their stored v3 minima. An edit conflict
returns 409, an invalid policy 400, an unrecognized node 404, an unsupported
carrier or a version below the minimum 422, and an unavailable listener 503.
Samples can change without changing the policy generation.

Since 0.13.3 a candidate can include `v3_supported` for the requested
service, `service_unavailable` when verification found no permitted wire
version, and `legacy_locked` for a learned service minimum. A missing
`v3_supported` means unconfirmed. Check `control_wire` separately.
When present on an ordinary TCP or DNS candidate, `active` gives separate
`v3` and `legacy` counts for actual open streams on the current binding.
For fixed ordinary connections, `fixed_streams` lists the exact `endpoint`
and `active` counts for each open address. It also includes ordinary streams
whose original candidate has left the policy. Reinstating the same node,
endpoint and service moves their counts back to the matching candidate.
Each stream contributes once until it closes. Empty rows, graph streams,
explicit site overrides and probes are excluded.
An automatic upstream can set `pinned_endpoint` to a zero-based index in
`endpoints` to use only that address. Configure the matching ordinary
endpoint. Omit the index and return to the first address to resume
automatic selection. Older clients ignore this field.

An ordinary upstream must match authorized catalogue endpoints. The controller
can preserve or remove local grants. Adding an HTTPS test source, trusting a
dedicated key or enabling server-advertised ports requires local configuration.
`http-proxy-cli --access-status PORT` and `proxy-tui -H HOST --access-controller-port PORT`
read this snapshot from loopback. Both take the token from
`CIPHERRELAY_CONTROLLER_TOKEN`. The separate `http-proxy-admin -H HOST -p PORT access`
command reads one server's offers using its configured control session.

## Enable it

**Desktop** — Open **Website rules → Agent access** or **Subscription → Local control API**, turn the switch on,
and copy the URL and access token, or use **Connect an agent** for an MCP
client. The first start picks a free port and a token. Both persist, and the
API starts again with the app until you turn the switch off. **Issue a new
token** replaces the token; if the saved port is taken, **Use a new port**
picks another. The API reads the Nodes page's catalogue and uses its reported
TCP and QUIC ports. Refresh the Nodes page to discover additional nodes or
transports. You can inspect the catalogue with the proxy stopped. Start the
proxy before switching. This entry is available in Windows, Linux and
non-App-Store macOS desktop builds.

**CLI** — Set `CIPHERRELAY_CONTROLLER_TOKEN` to a dedicated random secret of
32–256 printable ASCII characters without spaces. For example, in a POSIX shell:

```sh
export CIPHERRELAY_CONTROLLER_TOKEN="$(openssl rand -hex 32)"
http-proxy-cli -f config.toml --controller-port 9090
```

Set `controller_port = 9090` in the TOML file to enable it on later launches,
or pass `--controller-port 0` to print a free port at startup. Each CLI launch
begins with the normal configured upstream. Declare the allowed alternatives
in the same file, using at most one address per carrier and ID:

```toml
server_host = "west.example"
server_port = 1081
listen_host = "127.0.0.1"
[controller_nodes]
west = ["tcp://west.example:1081", "quic://west.example:10811"]
east = ["tcp://east.example:1081"]
```

The CLI adds the reserved ID `startup` when the initial endpoint has no matching
entry. CLI selection is available for native upstreams. An external SOCKS/HTTP
upstream uses a different forwarding path.

## Calls

Fetch `GET /v1/openapi.json` to discover the operations and their JSON schemas.
Use the URL and token of the instance you want to control. All routes require
the `Authorization: Bearer` header and a loopback `Host` header. Requests with a
browser Origin are rejected. Keep the token out of URLs, subscription documents,
logs and model prompts.

```sh
base=http://127.0.0.1:9090
auth="Authorization: Bearer $CIPHERRELAY_CONTROLLER_TOKEN"
curl --noproxy '*' -sS -H "$auth" "$base/v1/openapi.json"
curl --noproxy '*' -sS -H "$auth" "$base/v1/nodes"
curl --noproxy '*' -sS -H "$auth" "$base/v1/status"
curl --noproxy '*' -sS -H "$auth" "$base/v1/usage"
curl --noproxy '*' -sS -H "$auth" -H 'Content-Type: application/json' \
  -d '{"node_id":"west","transport":"quic","close_existing":true}' "$base/v1/switch"
```

| Operation | Successful response |
| --- | --- |
| `GET /v1/nodes` | `{"nodes":[{"id":"west","endpoints":[{"host":"west.example","port":1081,"transport":"tcp"},{"host":"west.example","port":10811,"transport":"quic"}]}]}` |
| `GET /v1/status` | `{"running":true,"local_port":1080,"active":{"node_id":"west","endpoint":{"host":"west.example","port":1081,"transport":"tcp"}}}` |
| `GET /v1/usage` | [Daily traffic by node](traffic-usage.md), including the running listener and up to 29 previous local dates. |
| `POST /v1/switch` | The committed status object, in the same shape as `GET /v1/status`. |

`running` describes the local listener. When stopped, `local_port` and
`active` are null. An active desktop endpoint outside the catalogue has a
null `node_id`. This is the ordinary upstream. An explicit website rule or
default graph may select another endpoint. Use `POST /v1/routes/resolve` to
preview a specific destination.

A switch takes an exact node ID and one of its listed transports. It preserves
the local listener. Established connections continue by default. Set
`close_existing: true` to cancel open HTTP and SOCKS sessions (including UDP
associations) on this listener after committing the selection. This also works
when selecting the current node again. A desktop switch updates the normal
saved selection. Windows TUN prepares the selected route before publishing
the endpoint. On other desktop platforms the app can refresh capture around a
host change. In CLI TUN mode outside Windows, switch carriers on the same host
or stop capture before changing hosts.

Errors use `{"error":{"kind":"unknown_node","message":"…"}}`.
Branch on the status and `kind`. A failed or interrupted switch can be reconciled
with a fresh status read before issuing another mutation.

| HTTP | Kinds |
| --- | --- |
| 400 | `invalid_request`, `invalid_rule`, `invalid_rule_limit`, `invalid_graph`, `invalid_policy` |
| 401 | `unauthorized` |
| 404 / 405 | `unknown_node`, `unknown_graph`, `not_found` / `method_not_allowed` |
| 409 | `not_running`, `busy`, `switch_failed`, `route_in_use`, `rule_limit_reached`, `rule_limit_below_count`, `rule_storage` |
| 422 / 503 | `unsupported_transport` / `unavailable` |

## Website rules

Open **Website rules** to add, edit or delete a rule in the desktop app or
Android client. The editor works while the HTTP controller is off. In the
CLI, enable the controller to edit rules. Subsequent launches also load the
saved rules with the controller off.

Each rule selects a direct connection, one catalogue node and carrier, or a
[route graph](routing.md). Saving a node rule pins the displayed host, port and carrier.
Re-save the rule to adopt a changed catalogue endpoint. Editing a rule leaves
the global selection and established tunnels alone. A connection to a selected
node that fails reports a forwarding failure.

- `example.com` matches the exact domain on any port.
- `*.example.com` matches subdomains at any depth. Add a separate entry for the apex.
- `*media*` matches hostnames containing `media`. Use `media*`, `*media.example`
  or `cdn*media*.example` for prefixes, suffixes or multiple pieces. Each `*`
  in a glob matches zero or more characters, including dots. Matching ignores
  host case and trailing dots. A Unicode pattern such as `*bücher*` also
  matches the equivalent Punycode hostname. IP addresses use exact rules.
- `api.example.com:443` limits a rule to that port. Pasting an HTTP(S) URL
  keeps the domain and effective port. Paths and queries are discarded.
- Exact hosts win first, then `*.example.com`-style subdomain rules, then
  other globs. The longest subdomain suffix wins. Among other globs, the
  pattern with more literal characters wins. At equal specificity, prefer a
  port qualifier, then the alphabetically first canonical pattern.
- Rules apply when opening an HTTP, HTTPS CONNECT or SOCKS5 CONNECT stream.
  Matching uses the host the client supplied. A numeric destination can match
  an IP rule; encrypted paths and the domain behind an IP are unavailable.
  SOCKS5 UDP associations retain their existing association-wide routing.
  Process bypass, mandatory direct exceptions and protected DNS keep precedence.

The CLI stores rules next to its TOML profile as `<filename>.sites.json`. The app
uses `website-rules.json` in its support directory. Both files hold the same
policy fields that `GET /v1/rules` returns, including `rules`, `rule_limit`
and optional graph and scheduler settings. Extra file metadata stays in the
file. A running process owns the file and publishes each edit after writing it
atomically. A malformed file prevents startup and preserves the saved data.

Each profile starts with a limit of 1024 rules, including profiles created
before `rule_limit` was added. Choose the rule count in **Website rules** to
change it, or use `GET` and `PUT /v1/rules/limit`. That endpoint returns only
the effective limit. The limit is a positive integer through 4,294,967,295.
A limit below the saved count returns `rule_limit_below_count` and preserves
all rules. A full profile accepts replacements and deletions. Adding a new
rule while full returns `rule_limit_reached`. To configure the CLI while it is
stopped, set the top-level `rule_limit` in its `.sites.json` file.
The file budget is 4 MiB plus 4 KiB per configured slot, including unused slots.

```sh
curl --noproxy '*' -H "$auth" "$base/v1/rules"
curl --noproxy '*' -X PUT -H "$auth" -H 'Content-Type: application/json' \
  -d '{"rule_limit":2048}' "$base/v1/rules/limit"
curl --noproxy '*' -X PUT -H "$auth" -H 'Content-Type: application/json' \
  -d '{"site":"*.example.com:443","target":{"action":"node","node_id":"west","transport":"quic"}}' "$base/v1/rules"
curl --noproxy '*' -X PUT -H "$auth" -H 'Content-Type: application/json' \
  -d '{"site":"*intranet*","target":{"action":"direct"}}' "$base/v1/rules"
curl --noproxy '*' -X DELETE -H "$auth" -H 'Content-Type: application/json' \
  -d '{"site":"*.example.com:443"}' "$base/v1/rules"
```

The operations on `/v1/rules` return the saved configuration. Include the original site
in `previous` on a PUT to rename a rule in the same transaction. Set
`"target":{"action":"graph","graph_id":"work"}` to use a saved graph.
Deleting a rule returns the site to the matching wildcard, default graph or
normal routing policy.

## Route graphs and health

The [routing guide](routing.md) includes a working curl sequence and settings.
All operations share the existing authentication and loopback restrictions.
A JSON request body may occupy up to 16 KiB.

| REST | MCP equivalent | Request and result |
| --- | --- | --- |
| `GET /v1/routes` | `list_route_graphs` | Returns `graphs`, `default_graph`, `graphs_paused` and `activity` |
| `PATCH /v1/routes` | `set_route_graphs_paused` | `{"paused":true}` uses the ordinary upstream for graph destinations. Send `false` to resume. Returns the route list |
| `PATCH /v1/routes/{id}` | `promote_route_node` | `{"id":"daily","node":{"node_id":"west","transport":"quic"},"resume":true}` moves or inserts the pin first. Body ID must match the path. Optional `resume` re-enables all bindings, default false. Returns the route list |
| `PUT /v1/routes/{id}` | `set_route_graph` | Body `id` must match the path. Include `name`, ordered `chain` of `{node_id,transport}`, optional `connect_timeout_ms` and `make_default`. Returns the route list |
| `DELETE /v1/routes/{id}` | `delete_route_graph` | Remove an unreferenced graph. Returns the route list |
| `PUT /v1/routes/default` | `set_default_route` | `{"graph_id":"daily"}` or `{"graph_id":null}`. Returns the route list |
| `POST /v1/routes/resolve` | `resolve_route` | Supply `url` or `host` with optional `port`. Returns the matched rule, target, skipped pins, chosen candidate and protection or exhaustion flags |
| `GET /v1/scheduler` | `get_probe_scheduler` | Listener state, policy, graph activity and node health |
| `PUT /v1/scheduler` | `set_probe_scheduler` with every field | Replace the full policy and return current scheduler state |
| `PATCH /v1/scheduler` | `set_probe_scheduler` | Change only the supplied fields, e.g. `{"enabled":false}`. Returns current scheduler state |
| `GET /v1/health` | `get_node_health` | Return node status, last result, latency, remaining validity, next deadline and queue state |
| `POST /v1/probes` | `run_node_probe` | Choose `{"scope":"active"}`, `{"graph_id":"work"}` or `{"node_id":"west","transport":"tcp"}`. Add `graph_id` to the node selection for that graph's saved pin. Returns counts of `queued` and `coalesced` checks |
| `GET /v1/scheduler/events?limit=20` | `list_probe_events` | Latest events first. Default 20, range 1–128 |

From 0.10.0 a native port-53 preview can return `protected: true` together
with the default graph, skipped pins and a chosen candidate. A website rule
never matches this traffic. The preview describes the routing profile only.
It cannot see process exclusions or a listener’s external upstream override.
Each protected DNS stream set up through a graph counts once in its activity.
See [shared DNS](routing.md#shared-dns-and-process-exclusions).

From 0.9.0, select a single upstream with `POST /v1/switch`, then pause graphs
only if the switch succeeded. These are two operations. Verify both responses.
Direct and fixed-node rules still apply. A preview of a paused graph destination
returns `use_upstream: true` with no target or chosen pin. Removing the last
graph binding clears the pause. Promotion and optional resumption are one
profile edit. A ninth distinct endpoint is rejected without changing the chain.

From 0.8.0, `GET /v1/routes` returns `activity[].flows` and `GET /v1/scheduler`
returns the same data under `graphs[].flows`. Each row includes the exact
pin and its successful selections in the last minute (`routes_60s`) and open
selected streams (`active_connections`). Since 0.9.0, `recent_selection` indicates
a successful selection in the current or preceding two one-second buckets.
From 0.13.3, `active_v3` and `active_legacy` count the open streams by
actual session version. A missing counter means the version breakdown
is unavailable.

```json
{"node_id":"west","host":"192.0.2.8","port":1081,"transport":"tcp","routes_60s":27,"active_connections":2,"active_v3":1,"active_legacy":1,"recent_selection":true}
```

Pins with both counts zero are omitted. An empty array means no observed
selections. A missing field means the library predates these statistics.
Graph `connections` also includes pending attempts and streams on retired pins.
Graph `active` tracks eligibility for scheduled checks, including idle grace.
Neither value measures successful selections. [Reading the counts](routing.md#read-the-route-galaxy).

Nodes must be in the catalogue when creating or replacing a graph. Use a graph
probe to check saved pins after the catalogue changes. A successful probe
request only means the scheduler accepted the work. Read `/v1/health` or
`/v1/scheduler/events` for the result. Probes need a running proxy. Graph and
policy edits work with the desktop listener stopped.

## Composing calls in CodeMode

[Connect the MCP server](mcp.md) to get typed functions for the same operations.
[Using the tools from code](mcp.md#using-the-tools-from-code) shows a complete
example.
