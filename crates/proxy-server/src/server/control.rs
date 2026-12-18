//! Control plane handling.

use std::sync::Arc;

use proxy_core::codec::{AsyncReader, AsyncWriter};
use proxy_core::control::{
    ControlCodec, ControlOp, ControlRequest, ControlResponse, ControlResult, QuicEndpoint,
    TopNEntry,
};
use proxy_core::metrics::current_time_ms;
use proxy_core::nodes::NodeInfo;
use proxy_core::util::error_report;
use snafu::ResultExt;

use super::discovery::broadcast_nodes;
use super::{ControlSnafu, Result, ServerContext};

pub(super) async fn handle_control_session(
    mut codec: ControlCodec<
        AsyncReader<tokio::io::ReadHalf<proxy_core::secure_transport::ProxyStream>>,
        AsyncWriter<tokio::io::WriteHalf<proxy_core::secure_transport::ProxyStream>>,
    >,
    ctx: Arc<ServerContext>,
    encrypted: bool,
    connection: Option<proxy_core::quic::ConnectionRef>,
) -> Result<()> {
    while let Some((request, query)) = codec.read_access_request().await.context(ControlSnafu)? {
        if encrypted && let Some(query) = query {
            if query.offers {
                tokio::select! {
                    _ = ctx.cancel.cancelled() => return Ok(()),
                    () = ctx.relay.await_initial_health() => {}
                }
            }
            let answer = ctx.access.answer(
                query,
                ctx.relay.access_snapshot(query.offers),
                ctx.require_secure_transport,
                connection.as_ref(),
            );
            codec.write_pong(&answer).await.context(ControlSnafu)?;
            continue;
        }
        let response = handle_control_request(request, ctx.clone(), encrypted).await;
        codec
            .write_response(&response)
            .await
            .context(ControlSnafu)?;
    }
    Ok(())
}

pub(super) async fn handle_control_request(
    request: ControlRequest,
    ctx: Arc<ServerContext>,
    encrypted: bool,
) -> ControlResponse {
    if !request.op.is_client_readable()
        && let Some(expected) = ctx.admin_token.as_ref()
        && request.token.as_deref() != Some(expected.as_str())
    {
        return ControlResponse {
            ok: false,
            error: Some("unauthorized".to_string()),
            result: None,
        };
    }

    match request.op {
        ControlOp::GetSocks5Endpoint => {
            if !encrypted {
                return failure("SOCKS5 endpoints require an encrypted control session");
            }
            success(ControlResult::Socks5Endpoint {
                endpoint: ctx.socks5.endpoint().await,
            })
        }
        ControlOp::GetQuicEndpoint => success(ControlResult::QuicEndpoint {
            endpoint: ctx.quic_port.map(|port| QuicEndpoint { port }),
        }),
        op @ (ControlOp::GetSocks5Status
        | ControlOp::SetSocks5Enabled { .. }
        | ControlOp::RotateSocks5Key
        | ControlOp::UpdateSocks5Config { .. }
        | ControlOp::ListSocks5Sessions
        | ControlOp::CloseSocks5Sessions { .. }) => manage_socks5(op, ctx, encrypted).await,
        ControlOp::Ping => ControlResponse {
            ok: true,
            error: None,
            result: Some(ControlResult::Pong),
        },
        ControlOp::AddNode { addr } => {
            if ctx.self_node_id.is_none() {
                return ControlResponse {
                    ok: false,
                    error: Some(
                        "NODE_ADVERTISE_ADDR not set and bind address cannot be used for node sync"
                            .to_string(),
                    ),
                    result: None,
                };
            }
            ctx.nodes.unblock_peer(&addr);
            let node = NodeInfo {
                node_id: addr.clone(),
                addr,
                last_seen_ms: current_time_ms(),
            };
            ctx.nodes.upsert_peer(node);
            if let Err(err) = ctx.nodes.save() {
                tracing::warn!("save nodes failed: {}", error_report(&err));
            }
            let ctx_clone = ctx.clone();
            tokio::spawn(async move {
                broadcast_nodes(ctx_clone).await;
            });
            ControlResponse {
                ok: true,
                error: None,
                result: Some(ControlResult::Ack),
            }
        }
        ControlOp::RemoveNode { node_id } => {
            if ctx.self_node_id.as_deref() == Some(node_id.as_str()) {
                return ControlResponse {
                    ok: false,
                    error: Some("cannot remove self node".to_string()),
                    result: None,
                };
            }
            ctx.nodes.block_peer(&node_id);
            if let Err(err) = ctx.nodes.save() {
                tracing::warn!("save nodes failed: {}", error_report(&err));
            }
            let ctx_clone = ctx.clone();
            tokio::spawn(async move {
                broadcast_nodes(ctx_clone).await;
            });
            ControlResponse {
                ok: true,
                error: None,
                result: Some(ControlResult::Ack),
            }
        }
        ControlOp::ListNodes => {
            let nodes = ctx.nodes.list_all_nodes();
            ControlResponse {
                ok: true,
                error: None,
                result: Some(ControlResult::Nodes { nodes }),
            }
        }
        ControlOp::SyncNodes { nodes, blocked } => {
            ctx.nodes.merge_blocked(blocked);
            ctx.nodes.upsert_peers(nodes);
            if let Err(err) = ctx.nodes.save() {
                tracing::warn!("save nodes failed: {}", error_report(&err));
            }
            ControlResponse {
                ok: true,
                error: None,
                result: Some(ControlResult::Ack),
            }
        }
        ControlOp::GetRealtimeStats => {
            let stats = ctx.metrics.get_realtime_snapshot();
            ControlResponse {
                ok: true,
                error: None,
                result: Some(ControlResult::RealtimeStats { stats }),
            }
        }
        ControlOp::GetRecentConnections => {
            let connections = ctx.metrics.get_recent_connections(100);
            ControlResponse {
                ok: true,
                error: None,
                result: Some(ControlResult::Connections { connections }),
            }
        }
        ControlOp::GetTimeBuckets { granularity } => {
            let buckets = ctx.metrics.get_time_buckets(granularity, 60);
            ControlResponse {
                ok: true,
                error: None,
                result: Some(ControlResult::TimeBuckets { buckets }),
            }
        }
        ControlOp::GetTopN { category } => {
            let entries = ctx
                .metrics
                .get_top_n(category, 100)
                .into_iter()
                .map(|(key, stats)| TopNEntry { key, stats })
                .collect();
            ControlResponse {
                ok: true,
                error: None,
                result: Some(ControlResult::TopN { entries }),
            }
        }
        // Group management
        ControlOp::CreateGroup { group_id, name } => {
            if ctx.nodes.create_group(group_id, name) {
                if let Err(err) = ctx.nodes.save() {
                    tracing::warn!("save nodes failed: {}", error_report(&err));
                }
                ControlResponse {
                    ok: true,
                    error: None,
                    result: Some(ControlResult::Ack),
                }
            } else {
                ControlResponse {
                    ok: false,
                    error: Some("group already exists".to_string()),
                    result: None,
                }
            }
        }
        ControlOp::DeleteGroup { group_id } => {
            ctx.nodes.delete_group(&group_id);
            if let Err(err) = ctx.nodes.save() {
                tracing::warn!("save nodes failed: {}", error_report(&err));
            }
            ControlResponse {
                ok: true,
                error: None,
                result: Some(ControlResult::Ack),
            }
        }
        ControlOp::ListGroups => {
            let groups = ctx.nodes.list_groups();
            ControlResponse {
                ok: true,
                error: None,
                result: Some(ControlResult::Groups { groups }),
            }
        }
        ControlOp::AddNodeToGroup { group_id, node_id } => {
            if ctx.nodes.add_node_to_group(&group_id, node_id) {
                if let Err(err) = ctx.nodes.save() {
                    tracing::warn!("save nodes failed: {}", error_report(&err));
                }
                ControlResponse {
                    ok: true,
                    error: None,
                    result: Some(ControlResult::Ack),
                }
            } else {
                ControlResponse {
                    ok: false,
                    error: Some("group not found".to_string()),
                    result: None,
                }
            }
        }
        ControlOp::RemoveNodeFromGroup { group_id, node_id } => {
            ctx.nodes.remove_node_from_group(&group_id, &node_id);
            if let Err(err) = ctx.nodes.save() {
                tracing::warn!("save nodes failed: {}", error_report(&err));
            }
            ControlResponse {
                ok: true,
                error: None,
                result: Some(ControlResult::Ack),
            }
        }
        // Relay configuration
        ControlOp::GetRelayConfig => {
            let config = ctx.relay.get_config();
            ControlResponse {
                ok: true,
                error: None,
                result: Some(ControlResult::RelayConfig { config }),
            }
        }
        ControlOp::SetRelayConfig { config } => {
            ctx.relay.set_config(config);
            ControlResponse {
                ok: true,
                error: None,
                result: Some(ControlResult::Ack),
            }
        }
        ControlOp::SetRelayEnabled { enabled } => {
            ctx.relay.set_enabled(enabled);
            ControlResponse {
                ok: true,
                error: None,
                result: Some(ControlResult::Ack),
            }
        }
        ControlOp::AddRelayTarget { target } => {
            ctx.relay.add_target(target);
            ControlResponse {
                ok: true,
                error: None,
                result: Some(ControlResult::Ack),
            }
        }
        ControlOp::RemoveRelayTarget { index } => {
            if ctx.relay.remove_target(index) {
                ControlResponse {
                    ok: true,
                    error: None,
                    result: Some(ControlResult::Ack),
                }
            } else {
                ControlResponse {
                    ok: false,
                    error: Some("invalid target index".to_string()),
                    result: None,
                }
            }
        }
        ControlOp::SetRelayAlgo { algo } => {
            ctx.relay.set_algo(algo);
            ControlResponse {
                ok: true,
                error: None,
                result: Some(ControlResult::Ack),
            }
        }
        ControlOp::GetRelayStatus => {
            let status = ctx.relay.get_status();
            ControlResponse {
                ok: true,
                error: None,
                result: Some(ControlResult::RelayStatus { status }),
            }
        }
    }
}

fn success(result: ControlResult) -> ControlResponse {
    ControlResponse {
        ok: true,
        error: None,
        result: Some(result),
    }
}

fn failure(error: impl Into<String>) -> ControlResponse {
    ControlResponse {
        ok: false,
        error: Some(error.into()),
        result: None,
    }
}

/// Whether the admin token is a credential proxy users do not already hold.
/// They have the native key and, by default, use it as the control key too.
pub(super) fn admin_token_is_private(
    token: Option<&str>,
    control_session_key: Option<&str>,
) -> bool {
    let Some(token) = token.filter(|token| !token.is_empty()) else {
        return false;
    };
    Some(token) != control_session_key
        && token != proxy_core::config::DEFAULT_SECRET_KEY
        && !proxy_core::config::runtime::with_secret_key(|key, _| key == token.as_bytes())
}

/// SOCKS5 changes open a public port and hand out credentials, so they need an
/// admin token that differs from every key a proxy user holds.
async fn manage_socks5(op: ControlOp, ctx: Arc<ServerContext>, encrypted: bool) -> ControlResponse {
    use super::socks5::{Change, Socks5Manager};

    if !encrypted {
        return failure("SOCKS5 management requires an encrypted control session");
    }
    if !ctx.admin_token_private {
        return failure(
            "SOCKS5 management requires CONTROL_ADMIN_TOKEN on the server, set to a value \
             different from SECRET_KEY and CONTROL_SESSION_KEY",
        );
    }
    let status =
        |result: std::io::Result<_>| result.map(|status| ControlResult::Socks5Status { status });
    let result = match op {
        ControlOp::GetSocks5Status => Ok(ControlResult::Socks5Status {
            status: ctx.socks5.status().await,
        }),
        ControlOp::SetSocks5Enabled { enabled, listen } => {
            status(Socks5Manager::change(ctx, Change::SetEnabled { enabled, listen }).await)
        }
        ControlOp::RotateSocks5Key => status(Socks5Manager::change(ctx, Change::RotateKey).await),
        ControlOp::UpdateSocks5Config { update } => {
            status(Socks5Manager::change(ctx, Change::Update(update)).await)
        }
        ControlOp::ListSocks5Sessions => Ok(ControlResult::Socks5Sessions {
            sessions: ctx.socks5.sessions().await,
        }),
        ControlOp::CloseSocks5Sessions { id, peer } => Ok(ControlResult::Socks5SessionsClosed {
            closed: ctx.socks5.close_sessions(id, peer).await,
        }),
        _ => unreachable!("only SOCKS5 management operations are routed here"),
    };
    match result {
        Ok(result) => success(result),
        Err(error) => failure(error.to_string()),
    }
}
