use std::time::Duration;

use proxy_core::control::access::Stamp;
use proxy_path_quality::Quality;
use serde_json::json;
use tokio::time::advance;

use super::*;

#[derive(Clone, Default)]
struct Profile {
    graphs: Vec<Graph>,
    policy: ProbePolicy,
}

impl Routes for Profile {
    fn pins(&self, id: &GraphId) -> Option<impl Iterator<Item = &Hop>> {
        self.graphs
            .iter()
            .find(|graph| &graph.id == id)
            .map(|graph| graph.chain.iter())
    }

    fn graphs_paused(&self) -> bool {
        false
    }

    fn scheduler(&self) -> ProbePolicy {
        self.policy
    }
}

fn open(path: &Path) -> Arc<Store> {
    Store::open(path, path, ProbePolicy::default().max_concurrency).unwrap()
}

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

fn verified(rules: &Arc<Store>, path: &Candidate) -> discovery::Proof {
    let mut proof = discovery::Proof::base(rules.now(), ProbeMode::Native);
    proof.control = Some(WireProtocol::V3);
    proof.data.fill(Some(WireProtocol::V3));
    proof.revision = Some(Stamp::random());
    proof.expires += 300_000;
    path.info.lock().proof = Some(Arc::new(proof.clone()));
    proof
}

fn observe(rules: &Arc<Store>, path: &Arc<Candidate>, target: u64) -> ObservationGuard {
    ObservationGuard::reserve(
        rules,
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
async fn automatic_ties_prefer_quic_but_version_quality_and_explicit_order_win() {
    let dir = tempfile::tempdir().unwrap();
    let rules = open(&dir.path().join("rules.json"));
    let mut graph = graph();
    graph.chain.reverse();
    let mut policy = update().policy.graphs.remove(0);
    policy.min_wire = Some(WireProtocol::Legacy);
    policy.legacy_baseline = vec![0, 1];
    let group = Group::new(
        Some(graph.id.clone()),
        graph.chain.clone(),
        None,
        Some(&policy),
    );
    let paths = group.candidates.read().clone();
    let choice = || {
        let (order, reason) = group.order(&rules, &paths, Class::Tcp, rules.now());
        (order[0], reason)
    };
    assert_eq!(choice(), (1, Reason::PreferredQuic));
    group.selected(Class::Tcp, 0, Reason::FasterResponse, rules.now());
    assert_eq!(choice(), (0, Reason::FasterResponse));
    let mut legacy = verified(&rules, &paths[0]);
    legacy.data.fill(Some(WireProtocol::Legacy));
    paths[0].info.lock().proof = Some(Arc::new(legacy));
    for target in [1, 2] {
        ObservationGuard::reserve(
            &rules,
            &paths[0],
            Class::Tcp,
            WireProtocol::Legacy,
            Some(target),
            true,
        )
        .unwrap()
        .unwrap()
        .success(25);
        advance(Duration::from_secs(2)).await;
    }
    assert_eq!(
        paths[0].snapshot(Class::Tcp, rules.now()).quality.quality,
        Quality::Healthy
    );
    verified(&rules, &paths[1]);
    assert_eq!(choice(), (1, Reason::HigherVersion));
    observe(&rules, &paths[1], 3).timeout(false);
    advance(Duration::from_secs(1)).await;
    observe(&rules, &paths[1], 4).timeout(false);
    assert_eq!(
        paths[1].snapshot(Class::Tcp, rules.now()).quality.quality,
        Quality::Degraded
    );
    assert_eq!(choice().0, 0);

    policy.tiers.clear();
    let ordered = Group::new(
        Some(graph.id.clone()),
        graph.chain.clone(),
        None,
        Some(&policy),
    );
    let paths = ordered.candidates.read();
    verified(&rules, &paths[1]);
    assert_eq!(
        ordered.order(&rules, &paths, Class::Tcp, rules.now()).0[0],
        0
    );
}

#[tokio::test(start_paused = true)]
async fn ping_and_late_success_cannot_rescue_an_isolated_graph_pin() {
    let dir = tempfile::tempdir().unwrap();
    let rules = open(&dir.path().join("rules.json"));
    let graph = graph();
    let profile = Profile {
        graphs: vec![graph.clone()],
        ..Profile::default()
    };
    rules.apply_access(&profile, update()).unwrap();
    let plan = rules.current();
    let group = &plan.graphs[&graph.id];
    let paths = group.candidates.read().clone();
    let first = &paths[0];
    let proof = verified(&rules, first);
    verified(&rules, &paths[1]);
    let preview = || {
        graph.chain[rules
            .access_order(&graph.id, graph.chain.iter(), 443)
            .unwrap()[0]]
            .clone()
    };
    let status = || rules.access_status(&profile, |_| true).selections.remove(0);
    let blocked = rules.access_status(&profile, |hop| hop != &first.hop);
    for selection in blocked.selections {
        assert_eq!(selection.candidates[0].reachable, Some(false));
        assert_eq!(selection.selected, Some(1));
        assert_eq!(selection.reason, Reason::AlternativeUnavailable);
    }
    assert_eq!(status().selected, Some(0));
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
    assert_eq!(status().reason, Reason::AlternativeIsolated);
    assert_eq!(status().candidates[0].quality.quality, Quality::Isolated);
    assert_eq!(status().candidates[0].quality.retry_in_ms, Some(30_000));
    assert_eq!(
        rules.access_status(&profile, |_| true).selections[1].selected,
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

    // Saturation skips observations, never blocks a normal stream.
    let _all = rules.slots.try_acquire_many(4096).unwrap();
    assert!(
        ObservationGuard::reserve(&rules, first, Class::Tcp, WireProtocol::V3, Some(0), true)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        rules.access_status(&profile, |_| true).observations_skipped,
        1
    );
}

#[tokio::test(start_paused = true)]
async fn controlled_validation_never_extends_the_traffic_idle_window() {
    let dir = tempfile::tempdir().unwrap();
    let rules = open(&dir.path().join("rules.json"));
    let peer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut graph = graph();
    graph.chain[1].endpoint =
        UpstreamAddress::from_host("127.0.0.1", peer.local_addr().unwrap().port()).unwrap();
    let profile = Profile {
        graphs: vec![graph.clone()],
        ..Profile::default()
    };
    let mut input = update();
    input.policy.test_source = Some(TestSource {
        url: "https://test.example/check".into(),
        sha256: "00".repeat(32),
    });
    rules.apply_access(&profile, input).unwrap();
    let plan = rules.current();
    let path = plan.graphs[&graph.id].candidates.read()[1].clone();
    verified(&rules, &path);
    let mut policy = profile.policy;
    policy.idle_grace_s = 12;
    assert!(matches!(rules.access_job(&profile, policy), (None, false)));
    observe(&rules, &path, 0).success(10);
    advance(Duration::from_secs(10)).await;
    let capacity = rules.slots.available_permits();
    {
        let job = rules.access_job(&profile, policy).0.unwrap();
        let mut validation = std::pin::pin!(job.run(&rules, &profile, policy));
        // Poll through reservation without racing the paused clock against
        // the OS scheduling the local TCP handshake.
        assert!(futures::poll!(validation.as_mut()).is_pending());
        assert_eq!(rules.slots.available_permits(), capacity - 1);
        advance(Duration::from_secs(2)).await;
        assert!(matches!(rules.access_job(&profile, policy), (None, false)));
    }
    // Cancelling a pending test and completing one use the same drop guard.
    assert!(matches!(rules.access_job(&profile, policy), (None, false)));
    advance(Duration::from_secs(10)).await;
    assert!(matches!(rules.access_job(&profile, policy), (None, false)));
    assert_eq!(rules.slots.available_permits(), capacity);
}

#[tokio::test(start_paused = true)]
async fn response_optimization_needs_two_complete_windows_and_respects_identity() {
    let dir = tempfile::tempdir().unwrap();
    let rules = open(&dir.path().join("rules.json"));
    let graph = graph();
    let profile = Profile {
        graphs: vec![graph.clone()],
        ..Profile::default()
    };
    rules.apply_access(&profile, update()).unwrap();
    let plan = rules.current();
    let group = &plan.graphs[&graph.id];
    let paths = group.candidates.read().clone();
    let mut a = verified(&rules, &paths[0]);
    let mut b = verified(&rules, &paths[1]);
    group.selected(Class::Tcp, 0, Reason::SavedOrder, rules.now());
    for expected in [0, 1] {
        advance(Duration::from_secs(15)).await;
        for i in 0..5 {
            observe(&rules, &paths[0], i).success(100);
            observe(&rules, &paths[1], i).success(75);
        }
        group.compare(&paths, rules.now(), false);
        let view = rules.access_status(&profile, |_| true);
        assert_eq!(view.selections[0].selected, Some(expected));
    }
    let now = rules.now();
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
    assert!(group.order(&rules, &paths, Class::Tcp, now).0.is_empty());
}

#[tokio::test(start_paused = true)]
async fn graphs_sharing_a_link_wake_at_its_actual_report_deadline() {
    let checks = checks::Checks::new(None, &[], 1);
    let mut first = Info::default();
    let mut second = Info::default();
    let slot = first.sampling_window(&checks, 7).unwrap();
    let before_expiry = checks::SAMPLE_INTERVAL - Duration::from_micros(100);
    advance(before_expiry).await;
    let shared = second.sampling_window(&checks, 7).unwrap();
    assert!(Arc::ptr_eq(&slot, &shared));
    assert_eq!(first.next_sample, second.next_sample);
    assert!(!Arc::ptr_eq(&slot, &checks.window(8).unwrap()));
    advance(Duration::from_micros(100)).await;
    assert_eq!(first.next_sample, Some(Instant::now()));
    let fresh = first.sampling_window(&checks, 7).unwrap();
    assert!(!Arc::ptr_eq(&fresh, &slot));
    assert!(Arc::ptr_eq(
        &fresh,
        &second.sampling_window(&checks, 7).unwrap()
    ));
}

#[tokio::test(start_paused = true)]
async fn local_contention_and_stale_results_cannot_disqualify_a_current_pin() {
    let dir = tempfile::tempdir().unwrap();
    let rules = open(&dir.path().join("rules.json"));
    let graph = graph();
    let profile = Profile {
        graphs: vec![graph.clone()],
        ..Profile::default()
    };
    rules.apply_access(&profile, update()).unwrap();
    let plan = rules.current();
    let group = &plan.graphs[&graph.id];
    let pin = group.candidates.read()[0].clone();
    verified(&rules, &pin);
    let exclusive = pin.checking.lock().await;
    let now = rules.now();
    let cached = pin
        .verify(
            &rules,
            &plan,
            group,
            discovery::Check::for_dial(ProbeMode::Native, Duration::from_millis(250), true),
        )
        .await
        .unwrap();
    assert_eq!(cached.wire(Class::Tcp), Some(WireProtocol::V3));
    assert_eq!(
        rules.now(),
        now,
        "a cached dial waited for proactive discovery"
    );
    assert!(matches!(
        rules
            .probe_access(|| Arc::new(profile.clone()), &pin.hop, profile.policy)
            .await,
        Some(Err(AccessError::Unavailable))
    ));
    drop(exclusive);
    assert_eq!(pin.snapshot(Class::Tcp, rules.now()).reachable, Some(true));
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
        let observers = info.observers(rules.now());
        drop(current);
        assert!(info.observers(rules.now()).is_empty());
        let later = info
            .channels
            .entry((Class::Dns, WireProtocol::V3))
            .or_default()
            .attach(2);
        assert!(info.congestion(&observers, rules.now()));
        for (class, expected) in [(Class::Tcp, true), (Class::Dns, false)] {
            let state = &info.channels[&(class, WireProtocol::V3)];
            assert_eq!(
                state.shared.gate.lock().snapshot(rules.now()).congested,
                expected
            );
        }
        let state = info
            .channels
            .get_mut(&(Class::Tcp, WireProtocol::V3))
            .unwrap();
        state.detach();
        let rebound = state.attach(2);
        assert!(!info.congestion(&observers, rules.now()));
        drop((old_link, later, rebound));
        info.invalidate();
    }
    verified(&rules, &pin);
    old.invalid_record();
    assert!(pin.available(rules.now()));
    let now = rules.now();
    pin.advertised_until.store(now + 500, Ordering::Release);
    assert_eq!(pin.snapshot(Class::Tcp, now).expires_in_ms, Some(500));
    assert!(pin.snapshot(Class::Tcp, now + 500).wire.is_none());
    let mut short = discovery::Proof::base(now, ProbeMode::Native);
    short.expires = now + 2_000;
    advance(Duration::from_secs(2)).await;
    assert!(matches!(
        short.validate(&rules, &plan),
        Err(AccessError::Unavailable)
    ));
    rules.reset_checks(plan.checks.limit);
    assert!(matches!(
        short.validate(&rules, &plan),
        Err(AccessError::Stale)
    ));
    assert!(
        rules.access_status(&profile, |_| true).selections[0].candidates[0]
            .wire
            .is_none()
    );
}

#[tokio::test]
async fn edits_bind_exact_chains_and_failed_persistence_does_not_adopt_v3() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.json");
    let rules = open(&path);
    let mut graph = graph();
    let profile = Profile {
        graphs: vec![graph.clone()],
        ..Profile::default()
    };
    for tiers in [
        json!([[1], [0]]),
        json!([[0, 0]]),
        json!([[0], []]),
        json!([[0]]),
    ] {
        let mut input = update();
        input.policy.graphs[0].tiers = serde_json::from_value(tiers).unwrap();
        assert!(matches!(
            rules.apply_access(&profile, input),
            Err(PolicyError::Invalid { .. })
        ));
    }
    let mut input = update();
    input.expected_generation = rules.apply_access(&profile, input.clone()).unwrap();
    graph.chain.swap(0, 1);
    let profile = Profile {
        graphs: vec![graph.clone()],
        ..Profile::default()
    };
    assert!(!rules.access_status(&profile, |_| true).selections[0].bound);
    assert!(
        rules
            .access_order(&graph.id, graph.chain.iter(), 443)
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        rules.apply_access(&profile, input.clone()),
        Err(PolicyError::Conflict)
    ));
    let inactive = rules.current();
    let old_group = &inactive.graphs[&graph.id];
    input.expected_chains = Some(vec![old_group.initial.clone()]);
    input.expected_generation = rules.apply_access(&profile, input.clone()).unwrap();
    assert!(!rules.access_status(&profile, |_| true).selections[0].bound);
    let stale = rules.current();
    assert!(Arc::ptr_eq(old_group, &stale.graphs[&graph.id]));
    input.expected_chains = Some(vec![graph.chain.clone()]);
    rules.apply_access(&profile, input).unwrap();
    let plan = rules.current();
    assert!(!Arc::ptr_eq(old_group, &plan.graphs[&graph.id]));
    assert!(rules.access_status(&profile, |_| true).selections[0].bound);
    let policy_path = path.with_extension("access.json");
    let original = std::fs::read(&policy_path).unwrap();
    let snapshot = Store::open(
        &path,
        &dir.path().join("temporary.json"),
        profile.policy.max_concurrency,
    )
    .unwrap();
    let upgraded = plan.graphs[&graph.id].candidates.read()[0].clone();
    snapshot
        .promote(&snapshot.current(), &upgraded, Class::Dns)
        .await
        .unwrap();
    assert!(snapshot.journal.requires_v3(&upgraded, Class::Tcp));
    assert_eq!(std::fs::read(&policy_path).unwrap(), original);
    std::fs::remove_file(&policy_path).unwrap();
    std::fs::create_dir(&policy_path).unwrap();
    assert!(matches!(
        rules.promote(&plan, &upgraded, Class::Dns).await,
        Err(PolicyError::Storage { .. })
    ));
    assert!(!rules.journal.requires_v3(&upgraded, Class::Tcp));
    assert!(matches!(
        rules.promote(&stale, &upgraded, Class::Dns).await,
        Err(PolicyError::Conflict)
    ));
}

#[tokio::test]
async fn a_sibling_upgrade_retires_cached_offers_and_queued_legacy_checks() {
    use tokio::time::{Instant, timeout};
    let dir = tempfile::tempdir().unwrap();
    let rules = open(&dir.path().join("rules.json"));
    let peer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut graph = graph();
    graph.chain[0].endpoint.host = "127.0.0.1".into();
    graph.chain[1].endpoint =
        UpstreamAddress::from_host("127.0.0.1", peer.local_addr().unwrap().port()).unwrap();
    let profile = Profile {
        graphs: vec![graph.clone()],
        ..Profile::default()
    };
    let mut input = update();
    input.policy.graphs[0].min_wire = Some(WireProtocol::Legacy);
    input.policy.graphs[0].wire = Some(WireChoice::Legacy);
    rules.apply_access(&profile, input).unwrap();
    let store = &rules;
    let plan = store.current();
    let group = &plan.graphs[&graph.id];
    let pin = group.candidates.read()[1].clone();
    let upgraded = group.candidates.read()[0].clone();
    let mut proof = discovery::Proof::base(store.now(), ProbeMode::Native);
    proof.control = Some(WireProtocol::Legacy);
    proof.data.fill(Some(WireProtocol::Legacy));
    pin.info.lock().proof = Some(Arc::new(proof));

    // A different graph or the ordinary upstream adopted v3 on this identity.
    // An already issued snapshot stays immutable for an existing session.
    let before = pin.info.lock().proof.clone().unwrap();
    store.promote(&plan, &upgraded, Class::Dns).await.unwrap();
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
        .promote(&plan, &upgraded, Class::Control)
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
    use proxy_core::control::access::{Offer, Role, Service};
    use proxy_core::control::{
        CONTROL_HOST, ControlCodec, ControlOp, ControlResponse, ControlResult,
    };
    use proxy_core::secure_transport::MAGIC;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    let dir = tempfile::tempdir().unwrap();
    let rules = open(&dir.path().join("rules.json"));
    let mut profile = Profile::default();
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
    let old_peer = |advertise| {
        let listener = &listener;
        let endpoint = &endpoint;
        async move {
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
                    let (ping, query) = codec.read_access_request().await.unwrap().unwrap();
                    assert!(matches!(ping.op, ControlOp::Ping));
                    assert!(ping.token.is_none());
                    if advertise {
                        let offer = Offer {
                            carrier: endpoint.carrier,
                            port: endpoint.port.try_into().unwrap(),
                            wire: WireProtocol::Legacy,
                            services: vec![Service::Control, Service::Tcp],
                            features: Vec::new(),
                        };
                        codec
                            .write_pong(&query.unwrap().answer(
                                Stamp::random(),
                                Role::Exit,
                                vec![offer],
                                None,
                            ))
                            .await
                            .unwrap();
                    } else {
                        codec
                            .write_response(&ControlResponse {
                                ok: true,
                                error: None,
                                result: Some(ControlResult::Pong),
                            })
                            .await
                            .unwrap();
                    }
                }
                headers.push(header.host.to_string());
            }
            assert!(stalled.is_some());
            assert_eq!(headers, [CONTROL_HOST, "site.example"]);
        }
    };
    let dial = || async {
        rules
            .access_upstream(
                ProbeMode::Native,
                &endpoint,
                "site.example",
                443,
                Class::Tcp,
            )
            .await
            .unwrap()
    };
    for limit in [4, 1] {
        profile.policy.max_concurrency = limit;
        rules.reset_checks(limit);
        let manual = limit == 1;
        if manual {
            let up = update.policy.upstream.as_mut().unwrap();
            up.pinned_endpoint = Some(1);
            assert!(rules.apply_access(&profile, update.clone()).is_err());
            let up = update.policy.upstream.as_mut().unwrap();
            let mut alternative = endpoint.clone();
            alternative.carrier = proxy_core::upstream::Carrier::Quic;
            up.endpoints.insert(0, alternative);
            up.legacy_baseline = vec![1];
            up.allow_advertised_ports = true;
        }
        update.expected_generation = rules.apply_access(&profile, update.clone()).unwrap();
        if manual {
            // Simulate a manual switch before the second write reaches disk.
            let other = &update.policy.upstream.as_ref().unwrap().endpoints[0];
            assert!(matches!(
                rules
                    .access_upstream(ProbeMode::Native, other, "site.example", 443, Class::Tcp)
                    .await,
                Some(Err(AccessError::Minimum))
            ));
            assert!(matches!(
                rules
                    .management_client(ProbeMode::Native, other, "test")
                    .await,
                Some(Err(AccessError::Minimum))
            ));
        }
        let (selected, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(dial(), old_peer(manual))
        })
        .await
        .unwrap();
        assert_eq!(selected.unwrap().wire, WireProtocol::Legacy);
        let view = rules.access_status(&profile, |_| true);
        for selection in view
            .selections
            .iter()
            .filter(|s| matches!(s.service, Class::Tcp | Class::Dns))
        {
            let [pin] = selection.candidates.as_slice() else {
                panic!("manual pin escaped")
            };
            assert_eq!(pin.hop.endpoint, endpoint);
            // An ordinary legacy Pong, even after a v3 timeout, is inconclusive.
            assert_eq!(pin.v3_supported, manual.then_some(false));
        }
    }

    let up = update.policy.upstream.as_mut().unwrap();
    up.min_wire = WireProtocol::V3;
    up.legacy_baseline.clear();
    update.expected_generation = rules.apply_access(&profile, update.clone()).unwrap();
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
    let plan = rules.current();
    let group = plan.ordinary.as_ref().unwrap();
    let first = group.candidates.read()[0].clone();
    first
        .verify(
            &rules,
            &plan,
            group,
            discovery::Check::new(ProbeMode::Carrier, true),
        )
        .await
        .unwrap();
    let (mut bare, _) = listener.accept().await.unwrap();
    assert_eq!(bare.read(&mut [0; 1]).await.unwrap(), 0);
    update.policy.upstream.as_mut().unwrap().pinned_endpoint = None;
    rules.apply_access(&profile, update).unwrap();
    assert_eq!(
        rules.access_status(&profile, |_| true).selections[0]
            .candidates
            .len(),
        2
    );
}

#[tokio::test(start_paused = true)]
async fn renewed_ports_keep_history_and_withdrawals_revoke_in_flight_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir.path().join("rules.json"));
    let input = serde_json::from_value(json!({
        "expected_generation":0, "policy":{"version":1,"upstream":{
            "node_id":"edge","mode":"auto","wire":"auto","min_wire":"v3",
            "endpoints":[{"host":"edge.example","port":1081}],
            "allow_advertised_ports":true,"setup_budget_ms":3000
        }}
    }))
    .unwrap();
    store.apply_access(&Profile::default(), input).unwrap();
    let plan = store.current();
    let group = plan.ordinary.as_ref().unwrap();
    let first = group.candidates.read()[0].clone();
    let ports = (1082..=1090)
        .map(|port| UpstreamAddress::from_host("edge.example", port).unwrap())
        .collect::<Vec<_>>();
    let now = store.now();
    group.announce(&first, &ports, now + 100, now);
    let old = group.candidates.read().clone();
    assert_eq!(old.len(), MAX_HOPS);
    let path = &old[1];
    verified(&store, path);
    group.selected(Class::Tcp, 1, Reason::HigherVersion, now);
    group.announce(&first, &ports, now + 200, now);
    assert!(path.available(now + 101));
    assert!(Arc::ptr_eq(&old, &group.candidates.read()));
    assert_eq!(
        group.order(&store, &old, Class::Tcp, now).0.first(),
        Some(&1)
    );
    group.announce(&first, &ports[1..], now + 200, now);
    assert!(matches!(
        path.authorize_probe(&store, &plan, Class::Tcp, WireProtocol::V3),
        Err(AccessError::Stale)
    ));
    assert!(group.chosen.lock().is_empty());
    let current = group.candidates.read();
    assert_eq!(current.len(), MAX_HOPS);
    assert!(Arc::ptr_eq(&current[0], &first));
    assert!(Arc::ptr_eq(&current[1], &old[2]));
    assert!(first.available(now + 201));
    assert!(!current[1].available(now + 201));
}
