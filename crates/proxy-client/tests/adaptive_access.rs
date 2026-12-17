//! Native loopback listeners only. No public resolver, system proxy or profile.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use proxy_client::client::{
    ClientConfig, ClientRuntimeConfig, run_client_with_listener_runtime_config,
};
use proxy_core::config::runtime;
use proxy_core::metrics::MetricsStore;
use proxy_core::nodes::NodeStore;
use proxy_core::quic::{EndpointOwner, configure_trust, server_config};
use proxy_core::secure_transport::{ConfiguredWire, WireProtocol, set_wire_protocol};
use proxy_core::upstream::UpstreamAddress;
use proxy_routing::access::{AccessError, Apply, Class, PolicyError};
use proxy_routing::{Decision, Graph, GraphEdit, SiteRules};
use proxy_server::{RelayManager, ServerConfig, run_server_with_listener};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

const CERT: &[u8] = include_bytes!("../../proxy-core/tests/fixtures/quic-cert.pem");
const KEY: &[u8] = include_bytes!("../../proxy-core/tests/fixtures/quic-key.pem");

async fn connect(proxy: SocketAddr, destination: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let address = format!("CONNECT {destination} HTTP/1.1\r\nHost: {destination}\r\n\r\n");
    stream.write_all(address.as_bytes()).await.unwrap();
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        assert!(header.len() < 1024);
        header.push(stream.read_u8().await.unwrap());
    }
    assert!(header.starts_with(b"HTTP/1.1 200"));
    stream
}

async fn exchange(stream: &mut TcpStream, peer: &mut TcpStream, payload: &[u8]) {
    stream.write_all(payload).await.unwrap();
    let mut bytes = vec![0; payload.len()];
    peer.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, payload);
    peer.write_all(payload).await.unwrap();
    stream.read_exact(&mut bytes).await.unwrap();
    assert_eq!(bytes, payload);
}

#[tokio::test]
async fn authenticated_discovery_and_graph_failover_keep_existing_streams_and_version_floors() {
    tokio::time::timeout(Duration::from_secs(30), scenario())
        .await
        .unwrap();
}

async fn scenario() {
    let cache = tempfile::tempdir().unwrap();
    let path = cache.path().join("rules.json");
    let ca = cache.path().join("ca.pem");
    std::fs::write(&ca, CERT).unwrap();
    configure_trust(Some(&ca)).unwrap();
    let quic = Arc::new(EndpointOwner(
        quinn::Endpoint::server(
            server_config(CERT, KEY).unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap(),
    ));
    let udp_port = quic.0.local_addr().unwrap().port();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = listener.local_addr().unwrap().port();
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = echo.local_addr().unwrap();
    let nodes = Arc::new(NodeStore::new(cache.path().join("nodes.json")));
    let config = ServerConfig {
        quic_endpoint: Some(quic),
        metrics: Arc::new(MetricsStore::with_default_config()),
        relay: Arc::new(RelayManager::new(nodes.clone(), cache.path())),
        nodes,
        ..Default::default()
    };
    set_wire_protocol(WireProtocol::Legacy);
    runtime::init_config(
        "quic://127.0.0.1".into(),
        udp_port,
        false,
        Some("a".repeat(32)),
    );
    let cancel = CancellationToken::new();
    let _cancel_on_drop = cancel.clone().drop_guard();
    let tracker = TaskTracker::new();
    let server = tracker.spawn(run_server_with_listener(
        listener,
        config,
        cancel.clone(),
        None,
    ));
    let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = local.local_addr().unwrap();
    let rules = Arc::new(SiteRules::open(path.clone()).unwrap());
    let anchor = UpstreamAddress::from_host("quic://127.0.0.1", udp_port).unwrap();
    let mut update: Apply = serde_json::from_value(json!({
        "expected_generation": 0,
        "policy": {"version":1,"upstream":{"node_id":"dual","mode":"auto","wire":"auto",
            "min_wire":"legacy","legacy_baseline":[0],"allow_advertised_ports":true,
            "endpoints":[anchor],"setup_budget_ms":4000}}
    }))
    .unwrap();
    let client = tracker.spawn(run_client_with_listener_runtime_config(
        local,
        cancel.clone(),
        Some(tracker.clone()),
        Some(ClientRuntimeConfig {
            client: ClientConfig {
                cache_dir: Some(cache.path().to_owned()),
                ..Default::default()
            },
            site_rules: Some(rules.clone()),
            ..Default::default()
        }),
    ));
    let mut fixed = connect(proxy, target).await;
    let (mut fixed_peer, _) = echo.accept().await.unwrap();
    exchange(&mut fixed, &mut fixed_peer, b"manual").await;
    let view = rules.access_status();
    assert_eq!(view.fixed_streams.len(), 1);
    let live = &view.fixed_streams[0];
    assert_eq!(live.endpoint, anchor);
    assert_eq!((live.active.legacy, live.active.v3), (1, 0));
    update.expected_generation = rules.apply_access(update.clone()).unwrap();
    let mut first = connect(proxy, target).await;
    let (mut first_peer, _) = echo.accept().await.unwrap();
    exchange(&mut first, &mut first_peer, b"first").await;
    exchange(&mut fixed, &mut fixed_peer, b"still manual").await;
    let view = rules.access_status();
    assert_eq!(view.fixed_streams[0].active.legacy, 1);
    let selection = view
        .selections
        .iter()
        .find(|s| s.service == Class::Tcp)
        .unwrap();
    assert_eq!(selection.candidates.len(), 2);
    assert_eq!(selection.candidates[0].wire, Some(WireProtocol::V3));
    assert_eq!(selection.candidates[0].v3_supported, Some(true));
    assert_eq!(selection.candidates[0].active.unwrap().v3, 1);
    assert!(selection.candidates[1].active.is_none());
    assert!(selection.candidates[0].downlink);
    assert!(selection.candidates[1].advertised);
    assert_eq!(selection.candidates[1].hop.endpoint.port, tcp_port);
    assert_eq!(WireProtocol::configured().unwrap(), WireProtocol::Legacy);

    // Retiring a candidate changes admission only. The old QUIC session
    // remains open alongside the fixed legacy one at that same address.
    let mut pinned = update.clone();
    let up = pinned.policy.upstream.as_mut().unwrap();
    up.endpoints
        .push(selection.candidates[1].hop.endpoint.clone());
    up.pinned_endpoint = Some(1);
    update.expected_generation = rules.apply_access(pinned).unwrap();
    exchange(&mut first, &mut first_peer, b"while pinned").await;
    let retired = rules.access_status();
    let [open] = retired.fixed_streams.as_slice() else {
        panic!("expected one combined row for the retired address")
    };
    assert_eq!(open.endpoint, anchor);
    assert_eq!((open.active.legacy, open.active.v3), (1, 1));
    assert!(retired.selections[0].candidates[0].active.is_none());
    update.expected_generation = rules.apply_access(update.clone()).unwrap();
    let restored = rules.access_status();
    let active = restored.selections[0].candidates[0].active.unwrap();
    assert_eq!((active.legacy, active.v3), (0, 1));
    assert_eq!(restored.fixed_streams[0].active.v3, 0);
    drop((fixed, fixed_peer));

    let mut control = rules
        .management_client(&anchor, &"a".repeat(32))
        .await
        .unwrap()
        .unwrap();
    assert!(control.ping(None).await.unwrap().ok);
    drop(control);

    stalled_http(&rules, &mut update, proxy, udp_port, tcp_port).await;
    // A stalled control stream on the first pin must not receive user bytes.
    let stuck = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let graph: Graph = serde_json::from_value(
        json!({"id":"daily","name":"Daily","connect_timeout_ms":1600,
        "chain":[{"node_id":"stuck","host":"127.0.0.1","port":stuck.local_addr().unwrap().port()},
                 {"node_id":"dual","host":"127.0.0.1","port":tcp_port}]}),
    )
    .unwrap();
    rules.set_graph(graph.clone(), true).unwrap();
    update.policy.graphs.push(
        serde_json::from_value(json!({"id":"daily","wire":"auto","min_wire":"v3",
        "quality_failover":true,"tiers":[[0,1]]}))
        .unwrap(),
    );
    update.expected_generation = rules.apply_access(update.clone()).unwrap();
    let mut next = connect(proxy, target).await;
    let (mut next_peer, _) = echo.accept().await.unwrap();
    exchange(&mut next, &mut next_peer, b"only once").await;
    exchange(&mut first, &mut first_peer, b"original").await;
    let activity = rules.activity();
    let [flow] = activity[0].flows.as_slice() else {
        panic!("expected one charged graph pin")
    };
    assert_eq!(flow.hop, graph.chain[1]);
    assert_eq!((flow.active_connections, flow.routes_60s), (1, 1));
    assert_eq!((flow.active_v3, flow.active_legacy), (1, 0));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), echo.accept())
            .await
            .is_err()
    );
    drop((first, first_peer, next, next_peer, stuck));
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let view = rules.access_status();
            let ordinary = view
                .selections
                .iter()
                .find(|s| s.graph_id.is_none() && s.service == Class::Tcp)
                .unwrap();
            if view.fixed_streams.is_empty()
                && ordinary.candidates.iter().all(|path| path.active.is_none())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    control_only_relay(&rules, proxy, tcp_port, &tracker, &cancel).await;
    update.expected_generation = rules.access_policy().0;
    cancel.cancel();
    tracker.close();
    tracker.wait().await;
    server.await.unwrap();
    client.await.unwrap();
    drop(rules);
    let rules = SiteRules::open(path).unwrap();
    let up = update.policy.upstream.as_mut().unwrap();
    up.wire = proxy_routing::WireChoice::Legacy;
    up.legacy_baseline.clear();
    assert!(matches!(
        rules.apply_access(update.clone()),
        Err(PolicyError::Minimum)
    ));
    update.policy.graphs.clear();
    update
        .reset_minimum
        .push(serde_json::from_str("\"dual\"").unwrap());
    assert!(rules.apply_access(update).is_ok());
}

// An upgraded relay can authenticate management while its original exit
// cannot advertise v3. Reproduce the saved 2.8.0 defaults before repairing
// the exact graph. No user bytes may reach the exit during discovery.
async fn control_only_relay(
    rules: &SiteRules,
    proxy: SocketAddr,
    exit: u16,
    tasks: &TaskTracker,
    cancel: &CancellationToken,
) {
    let old = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let old_addr = old.local_addr().unwrap();
    let stop = cancel.clone();
    let copies = tasks.clone();
    tasks.spawn(async move {
        loop {
            let incoming = tokio::select! {
                () = stop.cancelled() => break,
                result = old.accept() => result,
            };
            let (mut client, _) = incoming.unwrap();
            let stop = stop.clone();
            copies.spawn(async move {
                tokio::select! {
                    () = stop.cancelled() => (),
                    () = async {
                        let mut prefix = [0; 4];
                        if client.read_exact(&mut prefix).await.is_err() || prefix == proxy_core::secure_transport::MAGIC {
                            return;
                        }
                        let mut server = TcpStream::connect(("127.0.0.1", exit)).await.unwrap();
                        server.write_all(&prefix).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                    } => (),
                }
            });
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let nodes = Arc::new(NodeStore::new(dir.path().join("nodes.json")));
    let relay = Arc::new(RelayManager::new(nodes.clone(), dir.path()));
    relay.set_config(proxy_core::relay::RelayConfig {
        enabled: true,
        targets: vec![proxy_core::relay::UpstreamTarget::node(
            old_addr.to_string(),
        )],
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tasks.spawn(run_server_with_listener(
        listener,
        ServerConfig {
            nodes,
            relay,
            ..Default::default()
        },
        cancel.clone(),
        None,
    ));
    let mut graph: Graph = serde_json::from_value(json!({
        "id":"compat", "name":"Home", "connect_timeout_ms":3000,
        "chain":[{"node_id":"relay","host":"127.0.0.1","port":port}]
    }))
    .unwrap();
    let mut edit: GraphEdit = serde_json::from_value(json!({
        "expected_generation": rules.access_policy().0, "make_default":true,
        "policy":{"id":"compat","quality_failover":true,"wire":"auto","min_wire":"v3"}
    }))
    .unwrap();
    rules.save_graph(graph.clone(), edit).unwrap();
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = echo.local_addr().unwrap();
    for port in [address.port(), address.port(), 53] {
        let Decision::Graph(session) = rules.decide("127.0.0.1", port) else {
            panic!("default graph")
        };
        assert!(matches!(
            rules.access_graph(&session, "127.0.0.1", port).await,
            Some(Err(AccessError::Minimum))
        ));
    }
    let view = rules.access_status();
    for service in [Class::Tcp, Class::Dns] {
        let status = view
            .selections
            .iter()
            .find(|s| s.graph_id.as_ref() == Some(&graph.id) && s.service == service)
            .unwrap();
        assert_eq!(status.selected, None);
        let pin = &status.candidates[0];
        assert!(pin.service_unavailable);
        assert_eq!(pin.control_wire, Some(WireProtocol::V3));
        assert_eq!(pin.v3_supported, None);
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(40), echo.accept())
            .await
            .is_err()
    );
    edit = serde_json::from_value(json!({
        "expected_generation": view.generation, "previous":graph,
        "policy":{"id":"compat","quality_failover":true,"wire":"auto",
        "min_wire":"legacy","legacy_baseline":[0]}
    }))
    .unwrap();
    graph.name = "Repaired".into();
    rules.save_graph(graph.clone(), edit).unwrap();
    let mut stream = connect(proxy, address).await;
    let (mut peer, _) = echo.accept().await.unwrap();
    exchange(&mut stream, &mut peer, b"first and only payload").await;
    let current = rules.access_status();
    let pin = &current
        .selections
        .iter()
        .find(|s| s.graph_id.as_ref() == Some(&graph.id) && s.service == Class::Dns)
        .unwrap()
        .candidates[0];
    assert_eq!(pin.control_wire, Some(WireProtocol::V3));
    assert_eq!(pin.wire, Some(WireProtocol::Legacy));
    assert!(!pin.service_unavailable);
    assert_eq!(current.locked_nodes, view.locked_nodes);
    let activity = rules.activity();
    let flow = &activity
        .iter()
        .find(|g| g.graph_id == graph.id)
        .unwrap()
        .flows[0];
    assert_eq!(
        (flow.active_legacy, flow.active_v3, flow.routes_60s),
        (1, 0, 1)
    );
    drop((stream, peer));
    rules.set_default(None).unwrap();
    rules
        .delete_reviewed_graph(graph, current.generation)
        .unwrap();
}

async fn stalled_http(
    rules: &SiteRules,
    update: &mut Apply,
    proxy: SocketAddr,
    udp_port: u16,
    tcp_port: u16,
) {
    let graph: Graph = serde_json::from_value(json!({
        "id":"browse", "name":"Browse", "connect_timeout_ms":3000,
        "chain":[{"node_id":"dual","host":"127.0.0.1","port":udp_port,"transport":"quic"},
                 {"node_id":"dual","host":"127.0.0.1","port":tcp_port}]
    }))
    .unwrap();
    rules.set_graph(graph.clone(), true).unwrap();
    update.policy.graphs.push(
        serde_json::from_value(json!({
            "id":"browse","quality_failover":true,"wire":"auto","min_wire":"v3"
        }))
        .unwrap(),
    );
    update.expected_generation = rules.apply_access(update.clone()).unwrap();
    let view = || {
        rules
            .access_status()
            .selections
            .into_iter()
            .find(|s| s.graph_id.as_ref() == Some(&graph.id) && s.service == Class::Tcp)
            .unwrap()
    };
    let origins = [
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
    ];
    // Both targets accept the request but withhold their first byte. Spread
    // the third wait across a second bucket while keeping every stream open.
    let mut held = vec![];
    for (i, origin) in [&origins[0], &origins[1], &origins[0]]
        .into_iter()
        .enumerate()
    {
        if i == 2 {
            tokio::time::sleep(Duration::from_millis(1150)).await;
        }
        let address = origin.local_addr().unwrap();
        let mut client = TcpStream::connect(proxy).await.unwrap();
        let request = format!("GET http://{address}/{i} HTTP/1.1\r\nHost: {address}\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let (mut peer, _) = origin.accept().await.unwrap();
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            assert!(bytes.len() < 1024);
            bytes.push(peer.read_u8().await.unwrap());
        }
        held.push((client, peer));
    }
    assert_eq!(rules.activity()[0].flows[0].routes_60s, 3);
    assert_eq!(rules.activity()[0].flows[0].hop, graph.chain[0]);
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let status = view();
            if status.candidates[0].quality.failures == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    rules.refresh_access(&graph.chain[0].node_id).unwrap();
    let mut control = rules
        .management_client(&graph.chain[0].endpoint, &"a".repeat(32))
        .await
        .unwrap()
        .unwrap();
    assert!(control.ping(None).await.unwrap().ok);
    let decision = view();
    assert_eq!(decision.candidates[0].reachable, Some(true));
    assert_eq!(decision.candidates[0].quality.distinct_targets, 2);
    assert_eq!(
        serde_json::to_value(decision.candidates[0].quality.quality).unwrap(),
        "isolated"
    );
    assert_eq!(decision.selected, Some(1));
    let mut next = connect(proxy, origins[0].local_addr().unwrap()).await;
    let (mut peer, _) = origins[0].accept().await.unwrap();
    exchange(&mut next, &mut peer, b"new stream").await;
    assert!(
        rules.activity()[0]
            .flows
            .iter()
            .any(|f| f.hop == graph.chain[1] && f.routes_60s == 1)
    );
    for (mut stream, mut origin) in held {
        let reply = b"HTTP/1.1 204 No Content\r\n\r\n";
        origin.write_all(reply).await.unwrap();
        let mut bytes = [0; 27];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, reply);
    }
    assert_eq!(view().selected, Some(1));
    for origin in origins {
        assert!(
            tokio::time::timeout(Duration::from_millis(50), origin.accept())
                .await
                .is_err()
        );
    }
    update.policy.graphs.clear();
    // Disabling the policy on a live graph would restore the legacy
    // process default. Removing the graph leaves its saved floor intact.
    assert!(matches!(
        rules.apply_access(update.clone()),
        Err(PolicyError::Minimum)
    ));
    rules.set_default(None).unwrap();
    rules.delete_graph(&graph.id).unwrap();
    update.expected_generation = rules.apply_access(update.clone()).unwrap();
}
