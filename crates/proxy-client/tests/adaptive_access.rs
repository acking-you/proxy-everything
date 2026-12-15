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
use proxy_routing::access::{Apply, Class, PolicyError};
use proxy_routing::{Graph, SiteRules};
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
    update.expected_generation = rules.apply_access(update.clone()).unwrap();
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
    let mut first = connect(proxy, target).await;
    let (mut first_peer, _) = echo.accept().await.unwrap();
    exchange(&mut first, &mut first_peer, b"first").await;
    let view = rules.access_status();
    let selection = view
        .selections
        .iter()
        .find(|s| s.service == Class::Tcp)
        .unwrap();
    assert_eq!(selection.candidates.len(), 2);
    assert_eq!(selection.candidates[0].wire, Some(WireProtocol::V3));
    assert!(selection.candidates[0].downlink);
    assert!(selection.candidates[1].advertised);
    assert_eq!(selection.candidates[1].hop.endpoint.port, tcp_port);
    assert_eq!(WireProtocol::configured().unwrap(), WireProtocol::Legacy);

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
    assert!(
        tokio::time::timeout(Duration::from_millis(50), echo.accept())
            .await
            .is_err()
    );
    drop((first, first_peer, next, next_peer, stuck));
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
