# CipherRelay MCP server

The [local controller](local-controller.md) also speaks the Model Context
Protocol. It serves Streamable HTTP at `http://127.0.0.1:<port>/mcp` on the
same port and with the same bearer token as the REST API. The 19 tools share
the listener's live configuration. See [route graphs and node health](routing.md)
for matching order and [the REST table](local-controller.md#route-graphs-and-health)
for response details.

| Tool | Purpose | Arguments |
| --- | --- | --- |
| `get_proxy_state` | Read listener, ordinary upstream, default graph, nodes and rules | `include_nodes` defaults to `true` |
| `switch_node` | Select the ordinary upstream | `node_id`, optional `transport` and `close_existing` |
| `set_website_rule` | Set or remove one website rule | `site`, `route` (`direct`, `node`, `graph` or `default`), `graph_id` for a graph or `node_id` and optional `transport` for a node, optional `previous` to rename |
| `list_route_graphs` | Read ordered pins, per-pin flows, default graph and `graphs_paused` | `{}` |
| `set_route_graphs_paused` | Use the ordinary upstream for all graph destinations or restore graph routing | `paused` (boolean) |
| `promote_route_node` | Move or add one endpoint at the front without dropping other candidates | Graph `id`, `node` with `node_id` and `transport`, optional `resume` to restore all graph bindings |
| `set_route_graph` | Create or replace a graph | `id`, `name`, `chain` of `{node_id,transport}` and optional `connect_timeout_ms`, `make_default` |
| `set_default_route` | Choose a graph for unmatched sites, or clear it | `graph_id`, explicitly `null` to clear |
| `delete_route_graph` | Remove an unreferenced graph | `id` |
| `resolve_route` | Preview a destination without network activity | `url` or `host` with optional `port` |
| `get_traffic_usage` | Read [daily upload and download bytes per node](traffic-usage.md) for the last 30 local days | `{}` |
| `get_access_status` | Read [adaptive access](local-controller.md#adaptive-access) policy, forwarding quality and verified choices without scheduling probes | `{}` |
| `set_access_policy` | Replace the policy atomically | `expected_generation`, `policy`, optional `expected_chains` (required when rebinding) and `reset_minimum` |
| `refresh_access` | Queue a capability recheck for a configured node while the listener is running | `node_id` |
| `get_probe_scheduler` | Read policy, graph activity, deadlines and health | `{}` |
| `set_probe_scheduler` | Update the supplied settings | Any subset of the [policy fields](routing.md#probe-schedule) |
| `get_node_health` | Read cached node status | `{}` |
| `run_node_probe` | Queue immediate checks | `scope: "active"`, `graph_id` or both `node_id` and `transport`. Include `graph_id` with a node to select the saved pin |
| `list_probe_events` | Read recent checks and connection changes | Optional `limit` from 1 to 128 |

`get_proxy_state`, `switch_node` and `set_website_rule` return the same typed
state. The other tools return the relevant route list, preview, scheduler,
health, traffic usage, access status, refresh receipt, probe receipt or event list.
A typical state response looks like this.

```json
{
  "running": true,
  "local_port": 1080,
  "active": {"node_id": "west", "endpoint": {"host": "west.example", "port": 10811, "transport": "quic"}},
  "nodes": [{"id": "west", "endpoints": [{"host": "west.example", "port": 1081, "transport": "tcp"}, {"host": "west.example", "port": 10811, "transport": "quic"}]}],
  "website_rule_limit": 1024,
  "website_rules": [
    {"site": "*.example.com:443", "route": "node", "node_id": "west", "endpoint": {"host": "west.example", "port": 10811, "transport": "quic"}},
    {"site": "intranet.example.com", "route": "direct"}
  ]
}
```

`nodes` appears only when requested; `switch_node` and `set_website_rule` leave
it out. A refused call is a tool error (`isError: true`) whose text starts with
the same stable kind the REST API uses, for example
`unknown_node: Use a node ID from the node list.` Matching rules for `site` are
the ones described under [website rules](local-controller.md#website-rules).
For example, `*media*` matches hostnames containing `media`, and
`*.example.com` matches subdomains. Pass a concrete destination to
`resolve_route`. To change `website_rule_limit`, use the app setting or
`PUT /v1/rules/limit` with a `rule_limit` field.

## 1. Turn on the API

**Desktop** — Open **Website rules → Agent access** and turn on the local API. The
first start picks a free port and a token. Both stay the same after restarts,
and the API comes back on with the app, so an agent is set up only once.
**Connect an agent** shows the exact setup below with your port and token
filled in, and copies it.

**CLI** — Choose a fixed port and a token of 32–256 printable ASCII characters
without spaces:

```sh
export CIPHERRELAY_CONTROLLER_TOKEN="$(openssl rand -hex 32)"
http-proxy-cli -f config.toml --controller-port 9090
```

## 2. Add it to the agent

Replace `<PORT>` and `<TOKEN>`, or copy the filled-in version from the app.

**Claude Code** — run once:

```sh
claude mcp add --transport http --scope user cipherrelay http://127.0.0.1:<PORT>/mcp --header "Authorization: Bearer <TOKEN>"
```

**Codex** — add to `~/.codex/config.toml`:

```toml
[mcp_servers.cipherrelay]
url = "http://127.0.0.1:<PORT>/mcp"
http_headers = { Authorization = "Bearer <TOKEN>" }
```

To keep the token out of the file, set `CIPHERRELAY_CONTROLLER_TOKEN` in the
environment Codex starts from and use
`bearer_token_env_var = "CIPHERRELAY_CONTROLLER_TOKEN"` instead of
`http_headers`.

**JSON clients** — Cursor (`~/.cursor/mcp.json`), a project's `.mcp.json` and
similar clients take:

```json
{
  "mcpServers": {
    "cipherrelay": {
      "type": "http",
      "url": "http://127.0.0.1:<PORT>/mcp",
      "headers": { "Authorization": "Bearer <TOKEN>" }
    }
  }
}
```

VS Code uses the same entry under `"servers"` instead of `"mcpServers"`.

**Clients that only start local commands** — bridge stdio to HTTP with
[`mcp-remote`](https://www.npmjs.com/package/mcp-remote). Passing the header
through `env` avoids quoting problems with the space in it:

```json
{
  "mcpServers": {
    "cipherrelay": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "http://127.0.0.1:<PORT>/mcp", "--header", "Authorization:${CIPHERRELAY_AUTH}"],
      "env": { "CIPHERRELAY_AUTH": "Bearer <TOKEN>" }
    }
  }
}
```

## 3. Check it

Ask the agent to call `get_proxy_state` with `include_nodes: false`. A result
with `running` and `website_rules` means it is connected. An HTTP 401 means the
token is wrong or was replaced; a refused connection means the API or the CLI
is not running, or the port changed.

## Instructions for an agent installing this

1. Use the controller address and a token stored locally for the client. The
   desktop app's **Connect an agent** action can copy a configuration directly
   into the client. Do not ask for a token in chat.
2. Apply it with the method in step 2 for your client. Prefer an environment
   variable reference where the client supports one. Never print the token in
   chat, commit it or write it to a log.
3. Call `get_proxy_state` with `include_nodes: false` to confirm, then tell the
   user which client now has the `cipherrelay` server.

## Using the tools from code

Code-mode hosts expose typed functions. This example uses a `cipherrelay`
namespace. Run it after choosing the two intended nodes in the catalogue.

```js
const {nodes} = await cipherrelay.get_proxy_state({});
const chain = ['west', 'east'].map(id => {
  const node = nodes.find(n => n.id === id);
  if (!node?.endpoints.some(e => e.transport === 'tcp')) {
    throw new Error('Select two available TCP endpoints');
  }
  return {node_id: id, transport: 'tcp'};
});
await cipherrelay.set_route_graph({id: 'work', name: 'Work', chain});
await cipherrelay.set_website_rule({
  site: '*.example.org:443', route: 'graph', graph_id: 'work'
});
const preview = await cipherrelay.resolve_route({url: 'https://api.example.org/'});
const activity = await cipherrelay.get_probe_scheduler({});
const work = activity.graphs.find(g => g.graph_id === 'work');
const exits = work?.flows;
```

Native 0.8.0 also exposes these rows through `list_route_graphs({}).activity`.
Use `routes_60s` for successful selections and `active_connections` for live
streams on each pinned endpoint. Empty `flows` means neither count is positive.
A missing field indicates an older runtime. The [route galaxy](routing.md#read-the-route-galaxy)
uses the same counters.

Since 0.9.0, `recent_selection` covers the current and preceding two seconds
in one-second buckets. For single-node mode, first call `switch_node`. After
success, call `set_route_graphs_paused({paused: true})`. Check both results.
Direct and fixed-node rules still apply. To restore the saved bindings, use
`set_route_graphs_paused({paused: false})` or promote a pin and resume in one
edit with `promote_route_node({id: 'work', node: chain[0], resume: true})`.

`route: "default"` removes the site's explicit rule. It can still match a
wildcard or the default graph. To restore ordinary routing for unmatched
sites call `set_default_route({graph_id: null})`.

## Security

- The server listens on `127.0.0.1` only. Every request needs the bearer token,
  requests carrying a browser `Origin` are refused, and the `Host` header must
  name a loopback address, which blocks DNS rebinding.
- The app stores the port and token in its preferences, readable by your user
  account. **Issue a new token** on the card replaces it; every configured
  agent then needs the new one.
- Agent configuration files hold the token unless the client reads it from an
  environment variable. Treat them like any other credential file.
