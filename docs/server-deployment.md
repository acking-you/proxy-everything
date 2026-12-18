# Server Deployment Guide

> **Prerequisites**: Open port `1081` (or custom port) in your firewall/security group before deployment.

Optional QUIC runs alongside TCP on a separately configured UDP listener with
verified TLS certificates and application authentication. See
[QUIC deployment and compatibility](quic-transport.md).

## Automatic v3 forwarding

The default server accepts v3 and legacy on its configured listeners.
With CipherRelay 2.8.3 or the 0.13.5 CLI, leave **Require v3** off and
`PROXY_WIRE_PROTOCOL` unset to prefer verified v3 automatically. A manual
TCP or QUIC selection still negotiates the session version.

Upgrade exits before relays and preserve their keys, state directories and
configured listeners. A relay can advertise v3 for the whole group only when
every eligible native target confirms the service. For an incomplete report,
0.13.5 clients can also check the exit that actually accepted the data stream.
This works through an older transparent relay with a 0.13.5 native exit.
A fresh successful check also lets a relay recover a reachable downstream
after a failed startup check. Upgraded relays can explicitly report when
no healthy exit remains. Older relays cannot distinguish that case from
an unverified exit in their management reply.

Version 0.6.20 understands v3 but predates both confirmation methods. A primary
with that exit can still use its approved legacy baseline ahead of a v3 backup.
A strict route needs proof. Check the **forwarding** version in route details
on a new connection after upgrading.
See [relay discovery](adaptive-access.md#经中继转发) and
[version requirements](secure-transport-v3.md#configuration-and-ui).

Docker users can pin `ackingliu/http2-server:0.13.5` on each hop. Check the
[existing state volume](#data-persistence) before replacing a container.

## Table of Contents

- [Automatic v3 forwarding](#automatic-v3-forwarding)
- [Quick Start](#quick-start)
- [Deployment Options](#deployment-options)
- [Configuration](#configuration)
- [Dynamic Relay](#dynamic-relay)
- [Best Practices](#best-practices)
- [Operations](#operations)
- [Troubleshooting](#troubleshooting)

---

## Quick Start

### One-Command Deploy (Docker)

Use the same 32-byte `SECRET_KEY` on the proxy client and native servers.
The quick start generates a key for a new deployment if none is set. Keep it
in your secret store and export the existing key before upgrading or adding
a relay. The later Docker examples inherit it from the environment.

```bash
export SECRET_KEY="${SECRET_KEY:-$(openssl rand -hex 16)}"
# Create data directory and start server
mkdir -p /opt/proxy-data && \
docker run -d --name proxy-server --restart=always \
  -p 1081:1081 \
  -v /opt/proxy-data:/root/.proxy-everything \
  -e PROXY_DATA_DIR=/root/.proxy-everything \
  -e SECRET_KEY \
  ackingliu/http2-server:latest
```

### Using Management Script (Recommended)

```bash
# Install script
curl -fsSL https://raw.githubusercontent.com/acking-you/proxy-everything/dev/scripts/proxy-ctl.sh \
  -o /usr/local/bin/proxy-ctl && chmod +x /usr/local/bin/proxy-ctl

# Initialize and start
proxy-ctl init    # Create config at /etc/proxy-proxy.conf
proxy-ctl start   # Start container
```

---

## Deployment Options

### Docker (Recommended)

```bash
docker run -d --name proxy-server --restart=always \
  -p 1081:1081 \
  -v /opt/proxy-data:/root/.proxy-everything \
  -e PROXY_DATA_DIR=/root/.proxy-everything \
  -e SECRET_KEY \
  ackingliu/http2-server:latest
```

### Binary

Download from [releases](https://github.com/acking-you/proxy-everything/releases):

```bash
export SECRET_KEY='<your-existing-32-byte-key>'
./http-proxy-server -H 0.0.0.0 -p 1081
```

### Systemd Service

See [systemd-deployment.md](./systemd-deployment.md) for detailed instructions.

For multiple instances on one host, use a unique service name per port, for example:

```bash
SERVICE_NAME=proxy-server-1081 PORT=1081 bash install-proxy-server.sh
SERVICE_NAME=proxy-server-1082 PORT=1082 bash install-proxy-server.sh
```

The installer keeps the legacy state path for the default `proxy-server` service.
For any custom `SERVICE_NAME`, it now assigns an isolated state directory under
`/opt/proxy-everything/state/<service-name>` unless you explicitly set
`PROXY_DATA_DIR`.

---

## Configuration

### Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `SECRET_KEY` | Yes | - | Shared 32-byte encryption key |
| `SERVER_PORT` | No | 1081 | Listening port |
| `PROXY_REQUIRE_V3` | No | Off | Set to `1` to reject legacy clients after migration |
| `PROXY_ACCESS_TCP_PORT` | No | TCP listener port | TCP port advertised to clients when port mapping changes the external port |
| `PROXY_ACCESS_QUIC_PORT` | No | QUIC listener port | External UDP port advertised for an enabled QUIC listener |
| `PROXY_DATA_DIR` | No | `~/.proxy-everything` | Override persisted node/relay/SOCKS5 state directory |
| `TURELY_PROXY_SERVER` | No | - | Initial upstream target (auto-added to relay) |
| `CONTROL_SESSION_KEY` | No | - | 32-char key for control protocol encryption |
| `CONTROL_REQUIRE_ENCRYPTION` | No | true | Require encrypted control messages |
| `CONTROL_ADMIN_TOKEN` | No | - | Admin token for privileged operations; required for SOCKS5 management and must differ from the keys |
| `NODE_ID` | No | auto | Stable node identifier |
| `NODE_ADVERTISE_ADDR` | No | auto | Address advertised to other nodes |

### Data Persistence

Server stores configuration in `~/.proxy-everything/` by default. If
`PROXY_DATA_DIR` is set, that directory is used instead. The one-click systemd
installer keeps the legacy path `/opt/proxy-everything/conf/.proxy-everything`
for the default `proxy-server` service and uses
`/opt/proxy-everything/state/<service-name>` for custom service names.

| File | Content |
|------|---------|
| `nodes.json` | Registered nodes and groups |
| `relay.json` | Relay targets and load balancing config |
| `socks5.json` | Managed SOCKS5 bind address, enabled state, and credentials (private) |

For the optional authenticated SOCKS5 listener, see
[managed SOCKS5](managed-socks5.md). Its lifecycle and credentials can be changed
without restarting the native proxy or changing its encryption key.

The Docker image sets `HOME=/http2-server/conf`. Without an override the
server therefore stores its state in `/http2-server/conf/.proxy-everything`.
A mount at `/root/.proxy-everything` alone leaves that state inside the
container. For a new installation, point `PROXY_DATA_DIR` at the mount.

```bash
-v /opt/proxy-data:/root/.proxy-everything \
-e PROXY_DATA_DIR=/root/.proxy-everything
```

---

## Dynamic Relay

The server supports runtime-configurable relay with load balancing.

### Setup via Environment Variable

```bash
# Start with initial upstream - automatically enables relay
docker run -d --name proxy-server --restart=always \
  -p 1081:1081 \
  -v /opt/proxy-data:/root/.proxy-everything \
  -e PROXY_DATA_DIR=/root/.proxy-everything \
  -e SECRET_KEY \
  -e TURELY_PROXY_SERVER=upstream.server:1081 \
  ackingliu/http2-server:latest
```

### Add More Targets at Runtime

Via control protocol (proxy-tui or ControlClient):

```rust
// Add second upstream with higher weight
AddRelayTarget { target: Node { addr: "10.0.0.2:1081", weight: 2 } }

// Switch to weighted load balancing
SetRelayAlgo { algo: Weighted }
```

### Load Balancing Algorithms

| Algorithm | Use Case |
|-----------|----------|
| `RoundRobin` | Equal distribution (default) |
| `Weighted` | Prioritize faster/larger servers |
| `LeastConn` | Route to least busy server |
| `Random` | Simple random selection |

### Node Groups

Organize servers by region or role:

```rust
// Create regional group
CreateGroup { group_id: "asia", name: "Asia Servers" }

// Add servers to group
AddNode { addr: "10.0.0.1:1081" }
AddNodeToGroup { group_id: "asia", node_id: "10.0.0.1:1081" }

// Use group as relay target (all nodes in group participate)
AddRelayTarget { target: GroupRef { group_id: "asia" } }
```

### Configuration File Format

`relay.json` (auto-persisted):

```json
{
  "enabled": true,
  "targets": [
    { "type": "node", "addr": "10.0.0.1:1081", "weight": 1 },
    { "type": "group_ref", "group_id": "asia" },
    {
      "type": "external_proxy",
      "proxy_url": "socks5://relay-user:secret@127.0.0.1:1080",
      "weight": 1
    }
  ],
  "algo": "weighted",
  "health_check_interval_secs": 30
}
```

---

## Best Practices

### Security

1. **Generate strong SECRET_KEY**
   ```bash
   # Generate random 32-char key
   head -c 32 /dev/urandom | base64 | head -c 32
   ```

2. **Enable control encryption** for remote management
   ```bash
   -e CONTROL_SESSION_KEY=another-32-char-key-here!!
   -e CONTROL_REQUIRE_ENCRYPTION=true
   ```

3. **Use admin token** for privileged operations
   ```bash
   -e CONTROL_ADMIN_TOKEN=your-admin-token
   ```

4. **Restrict port access** - Only expose 1081 to trusted IPs if possible

### High Availability

1. **Multi-node relay** - Add multiple upstream targets for failover
   ```rust
   AddRelayTarget { target: Node { addr: "primary:1081", weight: 2 } }
   AddRelayTarget { target: Node { addr: "backup:1081", weight: 1 } }
   SetRelayAlgo { algo: Weighted }
   ```

2. **Use LeastConn** for uneven workloads
   ```rust
   SetRelayAlgo { algo: LeastConn }
   ```

3. **Regional groups** - Organize by geography for latency optimization
   ```rust
   CreateGroup { group_id: "us-west", name: "US West" }
   CreateGroup { group_id: "us-east", name: "US East" }
   ```

### Performance

1. **Always mount data volume** - Prevents config loss and reduces startup time

2. **Set appropriate ulimits** for high connection counts
   ```bash
   docker run --ulimit nofile=65535:65535 ...
   ```

3. **Use host networking** for maximum throughput (advanced)
   ```bash
   docker run --network host -e SERVER_PORT=1081 ...
   ```

### Operations

1. **Start simple, scale later**
   - Begin with `TURELY_PROXY_SERVER` for single upstream
   - Add more targets dynamically as needed
   - Configuration persists across restarts

2. **Monitor with proxy-tui**
   - Real-time connection stats
   - Relay status and health
   - Node management

3. **Regular updates**
   ```bash
   proxy-ctl update  # or docker pull + restart
   ```

---

## Operations

Before any update that replaces a container, confirm the active state directory
and its host volume. If the files are inside the old container, back them up
and restore them to the intended persistent volume before replacement. Keep
the existing keys, relay targets, port mappings and QUIC certificates. A pull
alone leaves the running container on its original image.

### Container Management

```bash
proxy-ctl status          # Check status
proxy-ctl logs 100        # Last 100 log lines
proxy-ctl stop            # Stop server
proxy-ctl restart         # Restart server
proxy-ctl update          # Pull latest image and restart
```

### Remote Update

```bash
# Via SSH
ssh user@server "proxy-ctl update"

# Manual deployment
docker pull ackingliu/http2-server:0.13.5
# Recreate each service with the updated image and its original configuration.
```

---

## Troubleshooting

### Connection Refused

```bash
# Check if container is running
docker ps | grep proxy-server

# Check logs for errors
docker logs proxy-server --tail 50

# Verify port is listening
netstat -tlnp | grep 1081
```

### Config Not Persisting

```bash
# Ensure volume is mounted
docker inspect proxy-server | grep -A5 Mounts

# Check data directory
ls -la /opt/proxy-data/
```

### Relay Not Working

```bash
# Check relay status via logs
docker logs proxy-server | grep -i relay

# Verify relay.json exists and is valid
cat /opt/proxy-data/relay.json
```

### High Memory Usage

```bash
# Check container stats
docker stats proxy-server

# Restart to clear connection state
docker restart proxy-server
```

### SECRET_KEY Mismatch

Client and server must use identical `SECRET_KEY`. Verify both sides:
```bash
# On server
docker inspect proxy-server | grep SECRET_KEY

# On client
echo $SECRET_KEY
```
