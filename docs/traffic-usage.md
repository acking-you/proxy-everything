# Traffic usage

Open **Usage** in the app. The chart defaults to the last 30 local calendar
days, including today. The 7-day option changes the view while preserving the
other 23 days. Days without recorded traffic contribute zero to the total and
daily average. There is no backfill from logs or earlier versions.

- Tap or drag across the chart to select a day. The date control opens a
  calendar. The adjacent buttons move one day at a time.
- **Daily** ranks nodes by bytes on the selected day. **Period** ranks them
  across the selected 7 or 30 days. Each row shows download, upload, total
  and share of the displayed traffic.
- Open a row for that node's daily history. This is a read-only view. It never
  switches the upstream, runs a probe or changes a rule.

## Counting

The unit is a payload byte successfully forwarded by the local proxy.
Upload goes towards the upstream and download goes towards the application.
The UI uses 1,024 bytes per KB. The API returns integer byte counts.

| Activity | Accounting |
| --- | --- |
| HTTP and SOCKS5 TCP | Count each successful forwarding write. A plain HTTP request includes its forwarded header once. Local CONNECT and SOCKS negotiations are excluded. |
| Native UDP | Count accepted datagram payloads after forwarding. Drop malformed, fragmented and unexpected-source datagrams before accounting. |
| ICMP Echo through a node | Count the forwarded Echo message in each direction. |
| Single node, site pin or route graph | Charge the upstream that actually carried the bytes. Each open session keeps its original endpoint after a switch. Failed attempts, background probes and graph predictions add nothing. |
| Direct, process bypass and direct UDP fallback | Excluded. A local-only session also leaves the profile untouched. |

A connection can contribute to several days. Each successful write belongs to
its local calendar day, including days with a daylight saving transition. The
network provider may count encryption, framing and retransmissions, so its
figures can differ. With a relay chain the client records the immediate
upstream once. Route selection counts on the galaxy are a separate metric.

## Storage and refresh

Each app profile keeps `traffic-usage-v1/YYYY-MM-DD.json` in its application support
directory. Apple Packet Tunnel builds keep it in the provider's support
directory and query the provider even while disconnected. A CLI with the
local controller enabled keeps `<profile>.usage-v1/YYYY-MM-DD.json` beside its settings.
These histories stay separate and local. Each file contains a date, proxy
endpoints, optional catalogue IDs and byte totals. It contains no destination
list, credentials, session keys or payloads.

Normal transfers update memory. The listener checks for changes every 30
seconds and flushes again after sessions drain. Only dates with new traffic
are written. On Unix, including Android, the writer syncs the temporary file
before replacing the dated file, then syncs its parent directory. A directory
sync failure is logged because the rename is already visible. Only the dated
filename is read on restart. A forced exit may lose the most recent
unflushed bytes. Atomic replacement preserves the previous file
on write failure. A warning on the dashboard indicates that the writer will
retry. An unreadable or malformed file is left intact and never blocks the
proxy from starting. If recovery is needed, stop the listener, move the
affected day file aside and reconnect. Other days remain intact.

The active listener, or a subsequent profile open while stopped, removes
days older than the rolling window. No process needs to run while the app
is closed. The visible page reads the current day every ten seconds while
connected. A date change, manual refresh or return to the foreground reloads
the whole window. Press refresh on desktop or pull down on a phone.

## Agent access

Use the authenticated [local controller](local-controller.md) or its
[MCP server](mcp.md). Both `GET /v1/usage` and `get_traffic_usage` with
`{}` return the same read-only snapshot. Empty days are omitted.

```json
{
  "today": "2026-12-14",
  "retained_days": 30,
  "days": [
    {
      "date": "2026-12-14",
      "nodes": [
        {
          "node_id": "west",
          "endpoint": {"host": "west.example", "port": 1081, "transport": "tcp"},
          "upload": 1024,
          "download": 4096
        }
      ]
    }
  ]
}
```

Sum upload and download for a row's total. A pin retains its node ID and
exact endpoint. The ordinary upstream can have just an endpoint. The UI
unifies rows when the current catalogue identifies a matching node, including
its advertised TCP and QUIC carriers. Ambiguous endpoints, removed nodes and
historical addresses stay identifiable without attributing them to a new
owner. After 512 distinct pins on a day, additional pins share a single
`endpoint: null` row called **Other nodes**. Include it in the daily total.
An optional `save_failed: true` reports an outstanding checkpoint error.
