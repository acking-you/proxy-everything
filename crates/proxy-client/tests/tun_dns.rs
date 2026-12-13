//! Exercise DNS upgrades through packet capture and SOCKS on loopback only.
//! No real adapter, routing table, system DNS or user cache is accessed.
use std::time::Duration;

use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
use proxy_client::client::tun::TunConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tun2proxy::{ArgUdpStrategy, Args, ProxyParameters, VirtualDnsState};

const CLIENT: [u8; 4] = [10, 77, 0, 2];
const PORTAL: [u8; 4] = [10, 77, 0, 1];
const QUERY: &[u8] =
    b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x04test\x00\x00\x01\x00\x01";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_dns_retries_and_id_collisions_survive_one_tcp_relay() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let args = Args {
            setup: false,
            proxy: ProxyParameters::try_from(
                format!("socks5://{}", listener.local_addr().unwrap()).as_str(),
            )
            .unwrap(),
            dns: TunConfig::new(Vec::<String>::new()).unwrap().dns_mode(),
            dns_addr: "192.0.2.53".parse().unwrap(),
            udp_strategy: ArgUdpStrategy::Block,
            ..Args::default()
        };
        // A TUN read contains one packet; a plain DuplexStream can concatenate
        // back-to-back writes and would lose retransmissions in the test itself.
        let (packets, mut input) = tokio::sync::mpsc::unbounded_channel();
        let reader = tokio_util::io::StreamReader::new(futures::stream::poll_fn(move |cx| {
            input
                .poll_recv(cx)
                .map(|packet| packet.map(Ok::<std::io::Cursor<Vec<u8>>, std::io::Error>))
        }));
        let (mut host, output) = tokio::io::duplex(65536);
        let device = tokio::io::join(reader, output);
        let cancel = CancellationToken::new();
        let _guard = cancel.clone().drop_guard();
        let tunnel = tokio::spawn(tun2proxy::run_with_system_managed_network(
            device,
            1500,
            args,
            cancel.clone(),
            None,
        ));
        let upstream = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 2];
            stream.read_exact(&mut greeting).await.unwrap();
            let mut methods = vec![0; greeting[1] as usize];
            stream.read_exact(&mut methods).await.unwrap();
            stream.write_all(&[5, 0]).await.unwrap();
            let mut connect = [0; 10];
            stream.read_exact(&mut connect).await.unwrap();
            assert_eq!(connect, [5, 1, 0, 1, 192, 0, 2, 53, 0, 53]);
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let mut requests = Vec::new();
            for _ in 0..2 {
                let len = stream.read_u16().await.unwrap();
                let mut request = vec![0; len as usize];
                stream.read_exact(&mut request).await.unwrap();
                requests.push(request);
            }
            assert_ne!(requests[0][..2], requests[1][..2]);
            assert_eq!(&requests[0][2..], &QUERY[2..]);
            assert_eq!(requests[1][13], b'a');
            // Fragment the reversed responses to also exercise TCP framing.
            for mut response in requests.into_iter().rev() {
                response[2..4].copy_from_slice(&[0x81, 0x80]);
                stream.write_u16(response.len() as u16).await.unwrap();
                for chunk in response.chunks(3) {
                    stream.write_all(chunk).await.unwrap();
                }
            }
        };
        let client = async {
            let mut other = QUERY.to_vec();
            other[13] = b'a';
            for query in [QUERY, QUERY, other.as_slice()] {
                let mut bytes = Vec::new();
                PacketBuilder::ipv4(CLIENT, PORTAL, 64)
                    .udp(43000, 53)
                    .write(&mut bytes, query)
                    .unwrap();
                packets.send(std::io::Cursor::new(bytes)).unwrap();
            }
            for expected in [other.as_slice(), QUERY] {
                let reply = packet(&mut host).await;
                let Some(TransportSlice::Udp(udp)) =
                    SlicedPacket::from_ip(&reply).unwrap().transport
                else {
                    panic!("expected a UDP DNS reply");
                };
                assert_eq!(udp.destination_port(), 43000);
                assert_eq!(&udp.payload()[..2], &QUERY[..2]);
                assert_eq!(&udp.payload()[12..], &expected[12..]);
            }
        };
        tokio::join!(upstream, client);
        cancel.cancel();
        tunnel.await.unwrap().unwrap();
    })
    .await
    .expect("DNS retry/collision regression timed out");
}

#[test]
fn real_tun_uses_ordered_fallback_without_changing_direct_fallback() {
    let config = TunConfig::new(Vec::<String>::new()).unwrap();
    assert_eq!(config.dns_server.to_string(), "223.5.5.5");
    assert_eq!(
        config
            .proxied_dns_servers()
            .into_iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>(),
        vec![
            "223.5.5.5",
            "119.29.29.29",
            "223.6.6.6",
            "8.8.8.8",
            "1.1.1.1"
        ]
    );
    assert_eq!(config.direct_dns_fallback().to_string(), "223.5.5.5");
    assert_eq!(config.dns_mode(), tun2proxy::ArgDns::OverTcp);

    for resolver in ["223.5.5.5", "1.1.1.1", "2001:db8::53"] {
        let resolver = resolver.parse().unwrap();
        let configured = config.clone().with_dns_server(resolver);
        assert_eq!(configured.dns_server, resolver);
        assert_eq!(configured.proxied_dns_servers(), vec![resolver]);
        assert_eq!(configured.direct_dns_fallback(), resolver);
        let reset = configured.with_dns_server_override(None);
        assert_eq!(reset.dns_server, config.dns_server);
        assert_eq!(reset.proxied_dns_servers(), config.proxied_dns_servers());
        assert_eq!(reset.direct_dns_fallback(), config.direct_dns_fallback());
    }
}

#[test]
fn proxied_and_direct_resolvers_keep_their_roles() {
    // (explicit resolver, fake-IP, primary proxied resolver, full proxied chain, direct fallback)
    let cases: [(_, _, _, &[&str], _); 6] = [
        (
            None,
            false,
            "223.5.5.5",
            &[
                "223.5.5.5",
                "119.29.29.29",
                "223.6.6.6",
                "8.8.8.8",
                "1.1.1.1",
            ],
            "223.5.5.5",
        ),
        (None, true, "223.5.5.5", &["223.5.5.5"], "223.5.5.5"),
        (Some("1.1.1.1"), false, "1.1.1.1", &["1.1.1.1"], "1.1.1.1"),
        (
            Some("10.20.30.53"),
            false,
            "10.20.30.53",
            &["10.20.30.53"],
            "10.20.30.53",
        ),
        (
            Some("10.20.30.53"),
            true,
            "10.20.30.53",
            &["10.20.30.53"],
            "10.20.30.53",
        ),
        // Explicit single-resolver pin skips the default fallback list.
        (
            Some("223.5.5.5"),
            false,
            "223.5.5.5",
            &["223.5.5.5"],
            "223.5.5.5",
        ),
    ];
    for (explicit, fake_ip, proxied, chain, direct) in cases {
        let config = TunConfig::new(Vec::<String>::new())
            .unwrap()
            .with_fake_ip(fake_ip)
            .with_dns_server_override(explicit.map(|server| server.parse().unwrap()));
        assert_eq!(
            config.proxied_dns_addr().to_string(),
            proxied,
            "proxied resolver for {explicit:?}, fake_ip={fake_ip}"
        );
        assert_eq!(
            config
                .proxied_dns_servers()
                .into_iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>(),
            chain,
            "proxied fallback chain for {explicit:?}, fake_ip={fake_ip}"
        );
        assert_eq!(
            config.direct_dns_fallback().to_string(),
            direct,
            "direct fallback for {explicit:?}, fake_ip={fake_ip}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_fallback_chain_recovers_from_failed_primary_and_hot_switches() {
    use tun2proxy::TunDnsResolver;

    tokio::time::timeout(Duration::from_secs(10), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = TunConfig::new(Vec::<String>::new()).unwrap();
        let resolver = TunDnsResolver::new(config.proxied_dns_servers()).unwrap();
        let args = Args {
            setup: false,
            proxy: ProxyParameters::try_from(
                format!("socks5://{}", listener.local_addr().unwrap()).as_str(),
            )
            .unwrap(),
            dns: config.dns_mode(),
            dns_addr: config.proxied_dns_addr(),
            proxied_dns: Some(resolver.clone()),
            udp_strategy: ArgUdpStrategy::Block,
            ..Args::default()
        };
        let (mut host, device) = tokio::io::duplex(65536);
        let cancel = CancellationToken::new();
        let _guard = cancel.clone().drop_guard();
        let tunnel = tokio::spawn(tun2proxy::run_with_system_managed_network(
            device,
            1500,
            args,
            cancel.clone(),
            None,
        ));

        let upstream = async {
            // Attempt 1: primary 223.5.5.5 fails SOCKS5 CONNECT.
            let (mut failed, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 2];
            failed.read_exact(&mut greeting).await.unwrap();
            let mut methods = vec![0; greeting[1] as usize];
            failed.read_exact(&mut methods).await.unwrap();
            failed.write_all(&[5, 0]).await.unwrap();
            let mut connect = [0; 10];
            failed.read_exact(&mut connect).await.unwrap();
            assert_eq!(connect, [5, 1, 0, 1, 223, 5, 5, 5, 0, 53]);
            failed
                .write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            drop(failed);

            // Attempt 2: automatic sequential fallback connects to 119.29.29.29.
            let (mut second, _) = listener.accept().await.unwrap();
            second.read_exact(&mut greeting).await.unwrap();
            let mut methods = vec![0; greeting[1] as usize];
            second.read_exact(&mut methods).await.unwrap();
            second.write_all(&[5, 0]).await.unwrap();
            second.read_exact(&mut connect).await.unwrap();
            assert_eq!(connect, [5, 1, 0, 1, 119, 29, 29, 29, 0, 53]);
            second
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let len = second.read_u16().await.unwrap() as usize;
            let mut query = vec![0; len];
            second.read_exact(&mut query).await.unwrap();
            query[2..4].copy_from_slice(&[0x81, 0x80]);
            second.write_u16(query.len() as u16).await.unwrap();
            second.write_all(&query).await.unwrap();

            // Attempt 3: after live quick-switch to Cloudflare 1.1.1.1, next query uses 1.1.1.1.
            let (mut switched, _) = listener.accept().await.unwrap();
            switched.read_exact(&mut greeting).await.unwrap();
            let mut methods = vec![0; greeting[1] as usize];
            switched.read_exact(&mut methods).await.unwrap();
            switched.write_all(&[5, 0]).await.unwrap();
            switched.read_exact(&mut connect).await.unwrap();
            assert_eq!(connect, [5, 1, 0, 1, 1, 1, 1, 1, 0, 53]);
            switched
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let len = switched.read_u16().await.unwrap() as usize;
            let mut query = vec![0; len];
            switched.read_exact(&mut query).await.unwrap();
            query[2..4].copy_from_slice(&[0x81, 0x80]);
            switched.write_u16(query.len() as u16).await.unwrap();
            switched.write_all(&query).await.unwrap();
        };

        let client = async {
            assert_eq!(udp_dns(&mut host).await[3], 0x80);
            resolver.set_servers(["1.1.1.1".parse().unwrap()]).unwrap();
            assert_eq!(udp_dns(&mut host).await[3], 0x80);
        };

        tokio::join!(upstream, client);
        cancel.cancel();
        tunnel.await.unwrap().unwrap();
    })
    .await
    .expect("fallback chain + live switch timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_listener_forces_dns_through_remote_without_forcing_other_traffic() {
    use std::sync::Arc;

    #[cfg(feature = "auto-proxy")]
    use proxy_client::client::auto_proxy::PROXY_CACHE;
    use proxy_client::client::{
        ClientConfig, ClientRuntimeConfig, run_client_with_listener_runtime_config,
    };
    use proxy_client::site_rules::{Graph, Hop, Outcome, ProbeMode, Rule, SiteRules, Target};
    use proxy_core::codec::{AsyncReader, AsyncWriter};
    use proxy_core::config::runtime;
    use proxy_core::protocol::{FrameReader, FrameWriter, ProxyHeader};
    use proxy_core::upstream::UpstreamAddress;
    use tokio_util::task::TaskTracker;

    tokio::time::timeout(Duration::from_secs(10), async {
        let dir = tempfile::tempdir().unwrap();
        let remote = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local.local_addr().unwrap();
        runtime::init_config(
            "127.0.0.1".into(),
            remote.local_addr().unwrap().port(),
            true,
            None,
        );
        let cancel = CancellationToken::new();
        let _guard = cancel.clone().drop_guard();
        let tracker = TaskTracker::new();
        let rules = Arc::new(SiteRules::open(dir.path().join("rules.json")).unwrap());
        tracker.spawn(run_client_with_listener_runtime_config(
            local,
            cancel.clone(),
            Some(tracker.clone()),
            Some(ClientRuntimeConfig {
                client: ClientConfig {
                    enable_auto_proxy: true,
                    enable_udp: false,
                    cache_dir: Some(dir.path().to_path_buf()),
                },
                site_rules: Some(rules.clone()),
                ..Default::default()
            }),
        ));

        let default_dns = TunConfig::new(Vec::<String>::new())
            .unwrap()
            .dns_server
            .to_string();
        let exchange = async |resolver: &str| {
            // Model an auto-proxy direct decision for this resolver.
            // The listener connects only to the mock remote, which decodes and answers DNS.
            #[cfg(feature = "auto-proxy")]
            PROXY_CACHE.insert(resolver.to_owned(), false);
            let peer = async {
                for _ in 0..2 {
                    let (mut stream, _) = remote.accept().await.unwrap();
                    let mut prefix = [0; 8];
                    stream.read_exact(&mut prefix).await.unwrap();
                    let length = u32::from_be_bytes(prefix[4..].try_into().unwrap()) as usize;
                    assert!(length < 4096);
                    let mut header = vec![0; length];
                    stream.read_exact(&mut header).await.unwrap();
                    let mut cipher = proxy_core::crypto::configured_cryption().unwrap();
                    let header: ProxyHeader =
                        serde_json::from_slice(cipher.decrypt_with_tag(&mut header).unwrap())
                            .unwrap();
                    assert_eq!(header.host, resolver);
                    assert_eq!(header.port, 53);
                    assert!(
                        header.key.is_some(),
                        "TCP DNS uses the default session codec"
                    );
                    let (reader, writer) = stream.into_split();
                    let mut reader =
                        FrameReader::new(AsyncReader::new(reader), header.key.as_deref(), 4096)
                            .unwrap();
                    let mut writer =
                        FrameWriter::new(AsyncWriter::new(writer), header.key.as_deref(), 4096)
                            .unwrap();
                    let mut answer = Vec::new();
                    while answer.len() < 2 + QUERY.len() {
                        answer.extend_from_slice(reader.read().await.unwrap().unwrap());
                    }
                    assert_eq!(
                        u16::from_be_bytes(answer[..2].try_into().unwrap()) as usize,
                        QUERY.len()
                    );
                    assert_eq!(&answer[2..], QUERY);
                    answer[4..6].copy_from_slice(&[0x81, 0x80]);
                    writer.prepare().unwrap().extend_from_slice(&answer);
                    writer.send().await.unwrap();
                }
            };
            let args = Args {
                setup: false,
                proxy: ProxyParameters::try_from(format!("socks5://{local_addr}").as_str())
                    .unwrap(),
                dns: TunConfig::new(Vec::<String>::new()).unwrap().dns_mode(),
                dns_addr: resolver.parse().unwrap(),
                udp_strategy: ArgUdpStrategy::Block,
                ..Args::default()
            };
            let (mut host, device) = tokio::io::duplex(65536);
            let tunnel_cancel = cancel.child_token();
            let tunnel = tracker.spawn(tun2proxy::run_with_system_managed_network(
                device,
                1500,
                args,
                tunnel_cancel.clone(),
                None,
            ));
            let application = async {
                assert_eq!(udp_dns(&mut host).await[3], 0x80);
                let mut framed = (QUERY.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(QUERY);
                assert_eq!(
                    tcp_exchange(&mut host, PORTAL, 53, 43001, &framed).await[5],
                    0x80
                );
            };
            tokio::join!(peer, application);
            tunnel_cancel.cancel();
            tunnel.await.unwrap().unwrap();
            #[cfg(feature = "auto-proxy")]
            PROXY_CACHE.remove(resolver);
        };
        exchange(&default_dns).await;

        // The ordinary upstream and the default graph's first pin can be
        // the same stalled QUIC peer. A shared OS resolver must still work.
        let stalled = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let primary = stalled.local_addr().unwrap();
        let pin = |id: &str, addr: String| Hop {
            node_id: id.to_owned().try_into().unwrap(),
            endpoint: UpstreamAddress::parse(&addr).unwrap(),
        };
        let graph = Graph {
            id: "dns".to_owned().try_into().unwrap(),
            name: "Local".into(),
            chain: vec![
                pin("primary", format!("quic://{primary}")),
                pin("secondary", remote.local_addr().unwrap().to_string()),
            ],
            connect_timeout_ms: 10_000,
        };
        rules
            .update_scheduler(|policy| {
                policy.enabled = false;
                policy.mode = ProbeMode::Carrier;
            })
            .unwrap();
        rules
            .set(Rule {
                site: "127.0.0.2:53".parse().unwrap(),
                target: Target::Direct,
            })
            .unwrap();
        rules.set_graph(graph.clone(), true).unwrap();
        runtime::set_server_endpoint("quic://127.0.0.1".into(), primary.port());
        exchange("127.0.0.2").await;
        let status = rules.status();
        assert_eq!(status.nodes[0].outcome, Some(Outcome::Timeout));
        let flows = &status.graphs[0].flows;
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].hop, graph.chain[1]);
        assert_eq!(flows[0].routes_60s, 2);
        let preview = rules.preview(&"127.0.0.2:53".parse().unwrap()).unwrap();
        assert!(preview.protected && preview.matched_rule.is_none());
        assert_eq!(preview.skipped, graph.chain[..1]);
        assert_eq!(preview.chosen.as_ref(), graph.chain.get(1));
        rules.set_graphs_paused(true).unwrap();
        runtime::set_server_endpoint("127.0.0.1".into(), remote.local_addr().unwrap().port());
        exchange("::1").await;
        assert_eq!(rules.activity()[0].flows[0].routes_60s, 2);

        #[cfg(feature = "auto-proxy")]
        {
            rules.set_default(None).unwrap();
            // A non-DNS connection to the same direct-cached host still uses the
            // direct listener. DNS protection is specific to port 53.
            // macOS does not assign 127.0.0.2 to lo0 without an explicit alias.
            let direct = TcpListener::bind("[::1]:0").await.unwrap();
            PROXY_CACHE.insert("::1".into(), false);
            let mut stream = tokio::net::TcpStream::connect(local_addr).await.unwrap();
            stream.write_all(&[5, 1, 0]).await.unwrap();
            let mut method = [0; 2];
            stream.read_exact(&mut method).await.unwrap();
            let mut request = vec![5, 1, 0, 4];
            request.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
            request.extend_from_slice(&direct.local_addr().unwrap().port().to_be_bytes());
            stream.write_all(&request).await.unwrap();
            let (_direct_stream, _) = direct.accept().await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(30), remote.accept())
                    .await
                    .is_err()
            );
            PROXY_CACHE.remove("::1");
        }
        cancel.cancel();
        tracker.close();
        tracker.wait().await;
    })
    .await
    .expect("real listener DNS routing timed out");
}

async fn packet(stream: &mut DuplexStream) -> Vec<u8> {
    let mut header = [0; 20];
    stream.read_exact(&mut header).await.unwrap();
    let length = u16::from_be_bytes([header[2], header[3]]) as usize;
    let mut result = vec![0; length];
    result[..20].copy_from_slice(&header);
    stream.read_exact(&mut result[20..]).await.unwrap();
    result
}

async fn udp_dns(stream: &mut DuplexStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    PacketBuilder::ipv4(CLIENT, PORTAL, 64)
        .udp(43000, 53)
        .write(&mut bytes, QUERY)
        .unwrap();
    stream.write_all(&bytes).await.unwrap();
    loop {
        let reply = packet(stream).await;
        if let Some(TransportSlice::Udp(udp)) = SlicedPacket::from_ip(&reply).unwrap().transport {
            assert_eq!(udp.destination_port(), 43000);
            return udp.payload().to_vec();
        }
    }
}

async fn tcp_exchange(
    stream: &mut DuplexStream,
    destination: [u8; 4],
    port: u16,
    source_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut bytes = Vec::new();
    PacketBuilder::ipv4(CLIENT, destination, 64)
        .tcp(source_port, port, 100, 65535)
        .syn()
        .write(&mut bytes, &[])
        .unwrap();
    stream.write_all(&bytes).await.unwrap();
    let ack = loop {
        let reply = packet(stream).await;
        if let Some(TransportSlice::Tcp(tcp)) = SlicedPacket::from_ip(&reply).unwrap().transport
            && tcp.destination_port() == source_port
            && tcp.syn()
            && tcp.ack()
        {
            break tcp.sequence_number().wrapping_add(1);
        }
    };
    bytes.clear();
    PacketBuilder::ipv4(CLIENT, destination, 64)
        .tcp(source_port, port, 101, 65535)
        .ack(ack)
        .write(&mut bytes, payload)
        .unwrap();
    stream.write_all(&bytes).await.unwrap();
    let mut received = Vec::new();
    loop {
        let reply = packet(stream).await;
        if let Some(TransportSlice::Tcp(tcp)) = SlicedPacket::from_ip(&reply).unwrap().transport
            && tcp.destination_port() == source_port
            && !tcp.payload().is_empty()
        {
            received.extend_from_slice(tcp.payload());
            if port != 53
                || (received.len() >= 2
                    && received.len()
                        >= 2 + u16::from_be_bytes([received[0], received[1]]) as usize)
            {
                return received;
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabling_fake_ip_proxies_udp_and_tcp_dns_and_preserves_cached_domains() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut args = Args {
            setup: false,
            proxy: ProxyParameters::try_from(
                format!("socks5://{}", listener.local_addr().unwrap()).as_str(),
            )
            .unwrap(),
            dns: TunConfig::new(Vec::<String>::new())
                .unwrap()
                .with_fake_ip(true)
                .dns_mode(),
            dns_addr: "192.0.2.53".parse().unwrap(),
            // DNS must work even when ordinary UDP forwarding is disabled.
            udp_strategy: ArgUdpStrategy::Block,
            ..Args::default()
        };

        // First run models the old release, with a persistent Fake-IP answer.
        let state = VirtualDnsState::default();
        state.enable_persistence_in(dir.path()).await.unwrap();
        let (mut host, device) = tokio::io::duplex(65536);
        let cancel = CancellationToken::new();
        let _cancel_guard = cancel.clone().drop_guard();
        let old = tokio::spawn(tun2proxy::run_with_system_managed_network(
            device,
            1500,
            args.clone(),
            cancel.clone(),
            Some(state),
        ));
        let answer = udp_dns(&mut host).await;
        assert_eq!(&answer[..2], &QUERY[..2]);
        let fake_ip: [u8; 4] = answer[answer.len() - 4..].try_into().unwrap();
        assert_eq!(&fake_ip[..2], &[198, 19]);
        cancel.cancel();
        old.await.unwrap().unwrap();
        let journal = dir.path().join("tun-virtual-dns-v1.jsonl");
        let previous = std::fs::read(&journal).unwrap();

        // Upgrade reloads the mapping but disables creation of new Fake-IPs.
        let state = VirtualDnsState::default();
        assert_eq!(state.enable_persistence_in(dir.path()).await.unwrap(), 1);
        args.dns = TunConfig::new(Vec::<String>::new()).unwrap().dns_mode();
        let (mut host, device) = tokio::io::duplex(65536);
        let cancel = CancellationToken::new();
        let _cancel_guard = cancel.clone().drop_guard();
        let upgraded = tokio::spawn(tun2proxy::run_with_system_managed_network(
            device,
            1500,
            args,
            cancel.clone(),
            Some(state),
        ));

        // A deterministic SOCKS server verifies destinations; it never dials
        // them. Both DNS queries must use TCP CONNECT to the upstream resolver.
        let socks = tokio::spawn(async move {
            for request in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut greeting = [0; 2];
                stream.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting[0], 5);
                let mut methods = vec![0; greeting[1] as usize];
                stream.read_exact(&mut methods).await.unwrap();
                stream.write_all(&[5, 0]).await.unwrap();
                let mut header = [0; 4];
                stream.read_exact(&mut header).await.unwrap();
                assert_eq!(&header[..3], &[5, 1, 0]);
                if request < 2 {
                    assert_eq!(header[3], 1);
                    let mut destination = [0; 6];
                    stream.read_exact(&mut destination).await.unwrap();
                    assert_eq!(destination, [192, 0, 2, 53, 0, 53]);
                } else {
                    assert_eq!(header[3], 3);
                    let length = stream.read_u8().await.unwrap() as usize;
                    let mut domain = vec![0; length];
                    stream.read_exact(&mut domain).await.unwrap();
                    assert_eq!(domain, b"example.test");
                    assert_eq!(stream.read_u16().await.unwrap(), 443);
                }
                stream
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                if request < 2 {
                    let length = stream.read_u16().await.unwrap() as usize;
                    let mut query = vec![0; length];
                    stream.read_exact(&mut query).await.unwrap();
                    assert_eq!(query, QUERY);
                    query[2] = 0x81;
                    query[3] = 0x80;
                    query[7] = 2;
                    query.extend_from_slice(
                        b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xcb\x00\x71\x07",
                    );
                    // Both UDP and native TCP replies must strip AAAA when
                    // no IPv6 capture routes exist, while keeping the A answer.
                    query.extend_from_slice(b"\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00\x3c\x00\x10");
                    query.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
                    stream.write_u16(query.len() as u16).await.unwrap();
                    stream.write_all(&query).await.unwrap();
                } else {
                    stream.write_all(b"cached-domain-ok").await.unwrap();
                }
            }
        });
        let real = udp_dns(&mut host).await;
        assert_eq!(&real[real.len() - 4..], &[203, 0, 113, 7]);
        let mut framed = (QUERY.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(QUERY);
        let real = tcp_exchange(&mut host, PORTAL, 53, 43001, &framed).await;
        assert_eq!(&real[real.len() - 4..], &[203, 0, 113, 7]);
        assert_eq!(
            tcp_exchange(&mut host, fake_ip, 443, 43002, &[]).await,
            b"cached-domain-ok"
        );
        socks.await.unwrap();
        cancel.cancel();
        upgraded.await.unwrap().unwrap();
        assert_eq!(
            std::fs::read(journal).unwrap(),
            previous,
            "real DNS must not allocate new Fake-IPs"
        );
    })
    .await
    .expect("packet DNS upgrade timed out");
}
