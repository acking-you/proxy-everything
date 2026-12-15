use std::time::Duration;

use proxy_core::control::access::Stamp;
use proxy_path_quality::Quality;
use serde_json::json;
use tokio::time::advance;

use super::*;
use crate::{Graph, Site};

fn graph() -> Graph {
    serde_json::from_value(json!({
        "id":"daily","name":"Daily","connect_timeout_ms": 2000,
        "chain":[{"node_id":"dual","host":"edge.example","port":1081,"transport":"quic"},
            {"node_id":"dual","host":"edge.example","port":1081}]
    }))
    .unwrap()
}

fn update() -> Apply {
    serde_json::from_value(json!({
        "expected_generation":0,"policy":{"version":1,
        "graphs":[{"id":"daily","quality_failover":true,"tiers":[[0,1]],"wire":"auto","min_wire":"v3"}]}
    })).unwrap()
}

fn verified(rules: &SiteRules, path: &Candidate) -> discovery::Proof {
    let mut proof = discovery::Proof::base(rules.access.now(), ProbeMode::Native);
    proof.control = Some(WireProtocol::V3);
    proof.data.fill(Some(WireProtocol::V3));
    proof.revision = Some(Stamp::random());
    proof.expires += 300_000;
    path.info.lock().proof = Some(Arc::new(proof.clone()));
    proof
}

fn observe(rules: &SiteRules, path: &Arc<Candidate>, target: u64) -> ObservationGuard {
    ObservationGuard::reserve(
        &rules.access,
        path,
        Class::Tcp,
        WireProtocol::V3,
        Some(target),
        true,
    )
    .unwrap()
    .unwrap()
}

#[tokio::test(start_paused = true)]
async fn ping_and_late_success_cannot_rescue_an_isolated_graph_pin() {
    let dir = tempfile::tempdir().unwrap();
    let rules = SiteRules::open(dir.path().join("rules.json")).unwrap();
    let graph = graph();
    rules.set_graph(graph.clone(), true).unwrap();
    rules.apply_access(update()).unwrap();
    let plan = rules.access.current();
    let group = &plan.graphs[&graph.id];
    let paths = group.candidates.read().clone();
    let first = &paths[0];
    let proof = verified(&rules, first);
    verified(&rules, &paths[1]);
    let site = "www.example:443".parse::<Site>().unwrap();
    let preview = || rules.preview(&site).unwrap().chosen.unwrap();
    let status = || rules.access_status().selections.remove(0);
    let late = observe(&rules, first, 99);
    let tickets = [1, 2, 1].map(|target| observe(&rules, first, target));
    for (i, ticket) in tickets.into_iter().enumerate() {
        if i > 0 {
            advance(Duration::from_secs(1)).await;
        }
        ticket.timeout(false);
        // Ordinary encrypted Pong can refresh reachability but has no data vote.
        first.info.lock().proof = Some(Arc::new(proof.clone()));
        assert_eq!(status().candidates[0].reachable, Some(true));
        assert_eq!(status().selected, Some(usize::from(i > 0)));
    }
    late.success(20);
    assert_eq!(preview(), graph.chain[1]);
    assert_eq!(status().reason, dial::Reason::AlternativeIsolated);
    assert_eq!(status().candidates[0].quality.quality, Quality::Isolated);
    assert_eq!(status().candidates[0].quality.retry_in_ms, Some(30_000));
    assert_eq!(
        rules.access_status().selections[1].selected,
        Some(0),
        "DNS stays independent"
    );
    advance(Duration::from_secs(30)).await;
    assert_eq!(preview(), graph.chain[0]);
    let reserved = observe(&rules, first, 4);
    assert_eq!(preview(), graph.chain[1]);
    drop(reserved);
    observe(&rules, first, 5).success(10);
    assert_eq!(preview(), graph.chain[1]);
    advance(Duration::from_secs(2)).await;
    observe(&rules, first, 6).success(10);
    assert_eq!(status().candidates[0].quality.quality, Quality::Healthy);
    assert_eq!(preview(), graph.chain[0]);
    assert!(rules.activity()[0].flows.is_empty());
    assert_eq!(rules.activity()[0].connections, 0);

    // Saturation skips observations, never blocks a normal stream.
    let _all = rules.access.slots.try_acquire_many(4096).unwrap();
    assert!(
        ObservationGuard::reserve(
            &rules.access,
            first,
            Class::Tcp,
            WireProtocol::V3,
            Some(0),
            true
        )
        .unwrap()
        .is_none()
    );
    assert_eq!(rules.access_status().observations_skipped, 1);
}

#[tokio::test(start_paused = true)]
async fn controlled_validation_never_extends_the_traffic_idle_window() {
    let dir = tempfile::tempdir().unwrap();
    let rules = SiteRules::open(dir.path().join("rules.json")).unwrap();
    let peer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut graph = graph();
    graph.chain[1].endpoint =
        UpstreamAddress::from_host("127.0.0.1", peer.local_addr().unwrap().port()).unwrap();
    rules.set_graph(graph.clone(), true).unwrap();
    let mut input = update();
    input.policy.test_source = Some(TestSource {
        url: "https://test.example/check".into(),
        sha256: "00".repeat(32),
    });
    rules.apply_access(input).unwrap();
    let plan = rules.access.current();
    let path = plan.graphs[&graph.id].candidates.read()[1].clone();
    verified(&rules, &path);
    let mut policy = rules.snapshot().scheduler();
    policy.idle_grace_s = 12;
    assert!(matches!(rules.access_job(policy), (None, false)));
    observe(&rules, &path, 0).success(10);
    advance(Duration::from_secs(10)).await;
    let capacity = rules.access.slots.available_permits();
    {
        let job = rules.access_job(policy).0.unwrap();
        let mut validation = std::pin::pin!(job.run(&rules, policy));
        // Poll through reservation without racing the paused clock against
        // the OS scheduling the local TCP handshake.
        assert!(futures::poll!(validation.as_mut()).is_pending());
        assert_eq!(rules.access.slots.available_permits(), capacity - 1);
        advance(Duration::from_secs(2)).await;
        assert!(matches!(rules.access_job(policy), (None, false)));
    }
    // Cancelling a pending test and completing one use the same drop guard.
    assert!(matches!(rules.access_job(policy), (None, false)));
    advance(Duration::from_secs(10)).await;
    assert!(matches!(rules.access_job(policy), (None, false)));
    assert_eq!(rules.access.slots.available_permits(), capacity);
}

#[tokio::test(start_paused = true)]
async fn response_optimization_needs_two_complete_windows_and_respects_identity() {
    let dir = tempfile::tempdir().unwrap();
    let rules = SiteRules::open(dir.path().join("rules.json")).unwrap();
    let graph = graph();
    rules.set_graph(graph.clone(), true).unwrap();
    rules.apply_access(update()).unwrap();
    let plan = rules.access.current();
    let group = &plan.graphs[&graph.id];
    let paths = group.candidates.read().clone();
    let mut a = verified(&rules, &paths[0]);
    let mut b = verified(&rules, &paths[1]);
    group.selected(Class::Tcp, 0, dial::Reason::SavedOrder, rules.access.now());
    for expected in [0, 1] {
        advance(Duration::from_secs(15)).await;
        for i in 0..5 {
            observe(&rules, &paths[0], i).success(100);
            observe(&rules, &paths[1], i).success(75);
        }
        group.compare(&paths, rules.access.now(), false);
        let view = rules.access_status();
        assert_eq!(view.selections[0].selected, Some(expected));
    }
    let now = rules.access.now();
    a.management.push(paths[1].hop.endpoint.clone());
    b.management.push(paths[0].hop.endpoint.clone());
    paths[0].info.lock().proof = Some(Arc::new(a.clone()));
    paths[1].info.lock().proof = Some(Arc::new(b.clone()));
    paths[0].failed(&AccessError::Deadline, now);
    assert_eq!(
        group.management(&paths, now),
        None,
        "distinct control instances"
    );
    b.revision = a.revision;
    paths[1].info.lock().proof = Some(Arc::new(b));
    assert_eq!(group.management(&paths, now), Some(1));
    observe(&rules, &paths[0], 7).invalid_record();
    assert!(paths[0].snapshot(Class::Tcp, now).identity_failure);
    assert!(group.management(&paths, now).is_none());
    assert!(
        group
            .order(&rules.access, &paths, Class::Tcp, now)
            .0
            .is_empty()
    );
}

#[tokio::test(start_paused = true)]
async fn local_contention_and_stale_results_cannot_disqualify_a_current_pin() {
    let dir = tempfile::tempdir().unwrap();
    let rules = SiteRules::open(dir.path().join("rules.json")).unwrap();
    let graph = graph();
    rules.set_graph(graph.clone(), true).unwrap();
    rules.apply_access(update()).unwrap();
    let plan = rules.access.current();
    let group = &plan.graphs[&graph.id];
    let pin = group.candidates.read()[0].clone();
    verified(&rules, &pin);
    let exclusive = pin.checking.lock().await;
    assert!(matches!(
        rules
            .probe_access(&pin.hop, rules.snapshot().scheduler())
            .await,
        Some(Err(AccessError::Unavailable))
    ));
    drop(exclusive);
    assert_eq!(
        pin.snapshot(Class::Tcp, rules.access.now()).reachable,
        Some(true)
    );
    let old = observe(&rules, &pin, 5);
    {
        // The old stream remains alive while the replacement connection
        // finishes its last transfer. Only its own traffic warrants a sample.
        let mut info = pin.info.lock();
        let channel = info
            .channels
            .get_mut(&(Class::Tcp, WireProtocol::V3))
            .unwrap();
        let old_link = channel.attach(1);
        channel.detach();
        let current = channel.attach(2);
        assert!(channel.needs_sample(rules.access.now()));
        drop(current);
        assert!(!channel.needs_sample(rules.access.now()));
        drop(old_link);
        info.invalidate();
    }
    verified(&rules, &pin);
    old.invalid_record();
    assert!(pin.available(rules.access.now()));
    let now = rules.access.now();
    pin.advertised_until.store(now + 500, Ordering::Release);
    assert_eq!(pin.snapshot(Class::Tcp, now).expires_in_ms, Some(500));
    assert!(pin.snapshot(Class::Tcp, now + 500).wire.is_none());
    rules.access.reset_checks(plan.checks.limit);
    assert!(!rules.access.valid(&plan));
    assert!(
        rules.access_status().selections[0].candidates[0]
            .wire
            .is_none()
    );
}

#[tokio::test]
async fn edits_bind_exact_chains_and_failed_persistence_does_not_adopt_v3() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.json");
    let rules = SiteRules::open(path.clone()).unwrap();
    let mut graph = graph();
    rules.set_graph(graph.clone(), true).unwrap();
    for tiers in [
        json!([[1], [0]]),
        json!([[0, 0]]),
        json!([[0], []]),
        json!([[0]]),
    ] {
        let mut input = update();
        input.policy.graphs[0].tiers = serde_json::from_value(tiers).unwrap();
        assert!(matches!(
            rules.apply_access(input),
            Err(PolicyError::Invalid { .. })
        ));
    }
    let mut input = update();
    input.expected_generation = rules.apply_access(input.clone()).unwrap();
    graph.chain.swap(0, 1);
    rules.set_graph(graph.clone(), true).unwrap();
    assert!(!rules.access_status().selections[0].bound);
    assert!(
        rules
            .preview(&"host.example:443".parse().unwrap())
            .unwrap()
            .exhausted
    );
    assert!(matches!(
        rules.apply_access(input.clone()),
        Err(PolicyError::Conflict)
    ));
    let inactive = rules.access.current();
    let old_group = &inactive.graphs[&graph.id];
    input.expected_chains = Some(vec![old_group.initial.clone()]);
    input.expected_generation = rules.apply_access(input.clone()).unwrap();
    assert!(!rules.access_status().selections[0].bound);
    let stale = rules.access.current();
    assert!(Arc::ptr_eq(old_group, &stale.graphs[&graph.id]));
    input.expected_chains = Some(vec![graph.chain.clone()]);
    rules.apply_access(input).unwrap();
    let plan = rules.access.current();
    assert!(!Arc::ptr_eq(old_group, &plan.graphs[&graph.id]));
    assert!(rules.access_status().selections[0].bound);
    let policy_path = path.with_extension("access.json");
    let original = std::fs::read(&policy_path).unwrap();
    let snapshot = SiteRules::open_snapshot(&path, &dir.path().join("temporary.json")).unwrap();
    snapshot
        .access
        .promote(&snapshot.access.current(), &graph.chain[0], Class::Dns)
        .await
        .unwrap();
    assert!(
        snapshot
            .access
            .journal
            .requires_v3(&graph.chain[0], Class::Tcp)
    );
    assert_eq!(std::fs::read(&policy_path).unwrap(), original);
    std::fs::remove_file(&policy_path).unwrap();
    std::fs::create_dir(&policy_path).unwrap();
    assert!(matches!(
        rules
            .access
            .promote(&plan, &graph.chain[0], Class::Dns)
            .await,
        Err(PolicyError::Storage { .. })
    ));
    assert!(
        !rules
            .access
            .journal
            .requires_v3(&graph.chain[0], Class::Tcp)
    );
    assert!(matches!(
        rules
            .access
            .promote(&stale, &graph.chain[0], Class::Dns)
            .await,
        Err(PolicyError::Conflict)
    ));
}

#[tokio::test]
async fn a_sibling_upgrade_retires_cached_offers_and_queued_legacy_checks() {
    use tokio::time::{Instant, timeout};
    let dir = tempfile::tempdir().unwrap();
    let rules = SiteRules::open(dir.path().join("rules.json")).unwrap();
    let peer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut graph = graph();
    graph.chain[0].endpoint.host = "127.0.0.1".into();
    graph.chain[1].endpoint =
        UpstreamAddress::from_host("127.0.0.1", peer.local_addr().unwrap().port()).unwrap();
    rules.set_graph(graph.clone(), true).unwrap();
    let mut input = update();
    input.policy.graphs[0].min_wire = Some(WireProtocol::Legacy);
    input.policy.graphs[0].wire = Some(WireChoice::Legacy);
    rules.apply_access(input).unwrap();
    let store = &rules.access;
    let plan = store.current();
    let group = &plan.graphs[&graph.id];
    let pin = group.candidates.read()[1].clone();
    let mut proof = discovery::Proof::base(store.now(), ProbeMode::Native);
    proof.control = Some(WireProtocol::Legacy);
    proof.data.fill(Some(WireProtocol::Legacy));
    pin.info.lock().proof = Some(Arc::new(proof));

    // A different graph or the ordinary upstream adopted v3 on this identity.
    // An already issued snapshot stays immutable for an existing session.
    let before = pin.info.lock().proof.clone().unwrap();
    store
        .promote(&plan, &graph.chain[0], Class::Dns)
        .await
        .unwrap();
    assert_eq!(before.wire(Class::Tcp), Some(WireProtocol::Legacy));
    assert_eq!(pin.observed_wire(Class::Tcp, store.now()), None);
    assert_eq!(pin.observed_wire(Class::Dns, store.now()), None);
    assert_eq!(
        pin.observed_wire(Class::Udp, store.now()),
        Some(WireProtocol::Legacy)
    );
    assert_eq!(
        pin.observed_wire(Class::Control, store.now()),
        Some(WireProtocol::Legacy)
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    let permits = [
        plan.checks.enter(&pin.hop.node_id, deadline).await.unwrap(),
        plan.checks.enter(&pin.hop.node_id, deadline).await.unwrap(),
    ];
    let mut pending = std::pin::pin!(pin.verify(
        store,
        &plan,
        group,
        discovery::Check::new(ProbeMode::Native, true)
    ));
    assert!(futures::poll!(pending.as_mut()).is_pending());
    store
        .promote(&plan, &graph.chain[0], Class::Control)
        .await
        .unwrap();
    drop(permits);
    assert!(matches!(pending.await, Err(AccessError::Minimum)));
    assert_eq!(pin.observed_wire(Class::Control, store.now()), None);
    assert!(
        timeout(Duration::from_millis(50), peer.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn stalled_upgrade_keeps_only_an_explicit_old_baseline_within_the_dial_budget() {
    use proxy_core::codec::{AsyncReader, AsyncWriter};
    use proxy_core::control::{
        CONTROL_HOST, ControlCodec, ControlOp, ControlResponse, ControlResult,
    };
    use proxy_core::secure_transport::MAGIC;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    let dir = tempfile::tempdir().unwrap();
    let rules = SiteRules::open(dir.path().join("rules.json")).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let endpoint = UpstreamAddress::from_host("127.0.0.1", address.port()).unwrap();
    let mut update: Apply = serde_json::from_value(json!({
        "expected_generation":0, "policy":{"version":1,"upstream":{
            "node_id":"old","mode":"auto","wire":"auto","min_wire":"legacy",
            "legacy_baseline":[0],"endpoints":[endpoint],"setup_budget_ms":600
        }}
    }))
    .unwrap();
    let old_peer = || async {
        let mut stalled = None;
        let mut headers = Vec::new();
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut magic = [0; 4];
            stream.read_exact(&mut magic).await.unwrap();
            if magic == MAGIC {
                assert!(stalled.replace(stream).is_none());
                continue;
            }
            let size = stream.read_u32().await.unwrap();
            assert_eq!(
                u32::from_be_bytes(magic),
                proxy_core::protocol::get_check_sum(size)
            );
            assert!(size <= 1024);
            let mut bytes = vec![0; size as usize];
            stream.read_exact(&mut bytes).await.unwrap();
            let header: proxy_core::ProxyHeader = serde_json::from_slice(
                proxy_core::crypto::configured_cryption()
                    .unwrap()
                    .decrypt_with_tag(&mut bytes)
                    .unwrap(),
            )
            .unwrap();
            if header.host == CONTROL_HOST {
                let (r, w) = stream.into_split();
                let mut codec = ControlCodec::new(
                    AsyncReader::new(r),
                    AsyncWriter::new(w),
                    header.key.as_deref(),
                )
                .unwrap();
                let ping = codec.read_request().await.unwrap().unwrap();
                assert!(matches!(ping.op, ControlOp::Ping));
                assert!(ping.token.is_none());
                codec
                    .write_response(&ControlResponse {
                        ok: true,
                        error: None,
                        result: Some(ControlResult::Pong),
                    })
                    .await
                    .unwrap();
            }
            headers.push(header.host.to_string());
        }
        assert!(stalled.is_some());
        assert_eq!(headers, [CONTROL_HOST, "site.example"]);
    };
    let dial = || async {
        rules
            .access_upstream(&endpoint, "site.example", 443, Class::Tcp)
            .await
            .unwrap()
    };
    for limit in [4, 1] {
        rules
            .update_scheduler(|p| p.max_concurrency = limit)
            .unwrap();
        update.expected_generation = rules.apply_access(update.clone()).unwrap();
        let (selected, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(dial(), old_peer())
        })
        .await
        .unwrap();
        assert_eq!(selected.unwrap().wire, WireProtocol::Legacy);
    }

    let up = update.policy.upstream.as_mut().unwrap();
    up.min_wire = WireProtocol::V3;
    up.legacy_baseline.clear();
    rules.apply_access(update).unwrap();
    let strict_peer = async {
        let (mut v3, _) = listener.accept().await.unwrap();
        let mut magic = [0; 4];
        v3.read_exact(&mut magic).await.unwrap();
        assert_eq!(magic, MAGIC);
        drop(v3);
    };
    let (result, ()) = timeout(Duration::from_secs(2), async {
        tokio::join!(dial(), strict_peer)
    })
    .await
    .unwrap();
    assert!(result.is_err());
    assert!(
        timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );

    // Carrier-only mode must never emit a hidden discovery request.
    let plan = rules.access.current();
    let group = plan.ordinary.as_ref().unwrap();
    let first = group.candidates.read()[0].clone();
    first
        .verify(
            &rules.access,
            &plan,
            group,
            discovery::Check::new(ProbeMode::Carrier, true),
        )
        .await
        .unwrap();
    let (mut bare, _) = listener.accept().await.unwrap();
    assert_eq!(bare.read(&mut [0; 1]).await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn passive_graph_history_does_not_reorder_authorize_or_probe() {
    let dir = tempfile::tempdir().unwrap();
    let rules = SiteRules::open(dir.path().join("rules.json")).unwrap();
    let graph = graph();
    rules.set_graph(graph.clone(), true).unwrap();
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream = tokio::net::TcpStream::connect(socket.local_addr().unwrap())
        .await
        .unwrap()
        .into();
    for host in ["one.example", "two.example", "one.example"] {
        let crate::Decision::Graph(session) = rules.decide(host, 443) else {
            panic!("graph")
        };
        assert!(rules.access_graph(&session, host, 443).await.is_none());
        let attempt = session.candidates().next().unwrap();
        let ticket = rules.observe_fixed(&attempt, host, 443, &stream).unwrap();
        attempt.finish(crate::Outcome::Reachable);
        ticket.timeout(false);
        advance(Duration::from_secs(1)).await;
    }
    let view = rules.access_status();
    assert!(view.policy.graphs.is_empty());
    assert_eq!(view.selections.len(), 1);
    let selection = &view.selections[0];
    assert_eq!(selection.selected, Some(0));
    assert_eq!(selection.candidates[0].quality.quality, Quality::Isolated);
    assert_eq!(selection.candidates[0].reachable, Some(true));
    assert_eq!(selection.candidates[0].control_wire, None);
    assert!(rules.access_job(rules.snapshot().scheduler()).0.is_none());
    assert_eq!(
        rules
            .preview(&"one.example:443".parse().unwrap())
            .unwrap()
            .chosen,
        Some(graph.chain[0].clone())
    );
}
