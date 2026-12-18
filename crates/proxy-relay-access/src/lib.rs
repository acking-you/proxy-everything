//! Capabilities for one listener pair. Only relay health workers contact
//! downstream nodes. Control requests never trigger recursive network I/O.
use std::collections::HashMap;
use std::num::NonZeroU16;
use std::time::Duration;

use proxy_core::ProxyTransport;
use proxy_core::control::ControlClient;
use proxy_core::control::access::{
    Feature, Offer, Query, RELAY_RECHECK_DELAYS, Reply, Role, Service, Stamp,
};
use proxy_core::quic::ConnectionRef;
use proxy_core::relay::{ExternalProxyKind, RelayRoute, ResolvedTarget};
use proxy_core::secure_transport::WireProtocol;
use proxy_core::upstream::{Carrier, UpstreamAddress};
use tokio::time::Instant;

const SERVICES: [Service; 3] = [Service::Tcp, Service::UdpAssociate, Service::IcmpEcho];
const MAX_TARGETS: usize = 64;

pub struct Listeners {
    ports: [(Carrier, Option<NonZeroU16>); 2],
}

impl Listeners {
    pub fn new(tcp: Option<u16>, quic: Option<u16>) -> Self {
        fn port(name: &str, bound: Option<u16>) -> Option<NonZeroU16> {
            let port = bound?;
            match std::env::var(name) {
                Ok(value) => value.parse().ok(),
                Err(std::env::VarError::NotPresent) => NonZeroU16::new(port),
                Err(_) => None,
            }
        }
        Self {
            ports: [
                (Carrier::Tcp, port("PROXY_ACCESS_TCP_PORT", tcp)),
                (Carrier::Quic, port("PROXY_ACCESS_QUIC_PORT", quic)),
            ],
        }
    }

    pub fn answer(
        &self,
        query: Query,
        snapshot: Snapshot,
        require_v3: bool,
        connection: Option<&ConnectionRef>,
    ) -> Reply {
        let mut offers = Vec::with_capacity(if query.offers { 4 } else { 0 });
        if query.offers {
            for (carrier, port) in self.ports {
                let Some(port) = port else { continue };
                for wire in [WireProtocol::V3, WireProtocol::Legacy] {
                    if require_v3 && wire == WireProtocol::Legacy {
                        continue;
                    }
                    let mut features = Vec::with_capacity(2);
                    features.push(Feature::GetQuicEndpoint);
                    if carrier == Carrier::Quic {
                        features.push(Feature::DownlinkV1);
                    }
                    let mut services = Vec::with_capacity(4);
                    services.push(Service::Control);
                    services.extend(SERVICES.into_iter().filter(|&s| snapshot.allows(wire, s)));
                    offers.push(Offer {
                        carrier,
                        port,
                        wire,
                        services,
                        features,
                    });
                }
            }
        }
        let sample = if query.downlink {
            connection.and_then(ConnectionRef::downlink)
        } else {
            None
        };
        let mut reply = query.answer(snapshot.revision, snapshot.role, offers, sample);
        reply.ttl_s = snapshot.ttl;
        reply.path_depth = snapshot.depth;
        reply.no_healthy_exit = snapshot.no_healthy_exit;
        reply
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct Services {
    legacy: u8,
    v3: u8,
}

impl Services {
    const ALL: Self = Self {
        legacy: Self::DATA,
        v3: Self::DATA,
    };
    const DATA: u8 = bit(Service::Tcp) | bit(Service::UdpAssociate) | bit(Service::IcmpEcho);
    const UNKNOWN: Self = Self { legacy: 0, v3: 0 };
    // No data bits: a mapped port cannot contribute to a relay guarantee.
    const UNMATCHED_PORT: u8 = 1 << 4;

    fn mask(self, wire: WireProtocol) -> u8 {
        match wire {
            WireProtocol::Legacy => self.legacy,
            WireProtocol::V3 => self.v3,
        }
    }

    fn intersect(&mut self, other: Self) {
        self.legacy &= other.legacy;
        self.v3 &= other.v3;
    }

    fn external(kind: ExternalProxyKind) -> Self {
        let mask = match kind {
            ExternalProxyKind::Socks5 => bit(Service::Tcp) | bit(Service::UdpAssociate),
            ExternalProxyKind::Http => bit(Service::Tcp),
        };
        Self {
            legacy: mask,
            v3: mask,
        }
    }
}

const fn bit(service: Service) -> u8 {
    match service {
        Service::Tcp => 1,
        Service::UdpAssociate => 2,
        Service::IcmpEcho => 4,
        Service::Control => 8,
    }
}

pub struct Snapshot {
    role: Role,
    revision: Stamp,
    depth: u8,
    ttl: u16,
    no_healthy_exit: bool,
    services: Services,
}

impl Snapshot {
    /// Health is short-lived and cannot replace or extend a capability grant.
    pub fn withdraw_unavailable(&mut self) {
        self.no_healthy_exit = true;
        self.services = Services::UNKNOWN;
        self.ttl = self.ttl.min(2);
    }

    fn allows(&self, wire: WireProtocol, service: Service) -> bool {
        self.services.mask(wire) & bit(service) != 0
    }
}

pub struct Peer {
    revision: Stamp,
    depth: u8,
    services: Services,
    until: Instant,
    role: Role,
}

pub async fn verify(addr: &str) -> Option<Peer> {
    let endpoint = UpstreamAddress::parse(addr).ok()?;
    let start = Instant::now();
    let key = proxy_core::config::runtime::with_secret_key(|key, _| {
        std::str::from_utf8(key).ok().map(str::to_owned)
    })?;
    let mut client = ControlClient::discover_at(&endpoint, WireProtocol::V3, key)
        .await
        .ok()?;
    let mut reply = client.access(Query::discover()).await.ok()??;
    // Keep a pending inner relay from costing a maintenance interval per
    // hop. Follow-ups reuse this authenticated stream inside the worker's timeout.
    for wait in RELAY_RECHECK_DELAYS {
        if !reply.relay_pending(&endpoint) {
            break;
        }
        tokio::time::sleep(wait).await;
        reply = client.access(Query::discover()).await.ok()??;
    }
    Peer::from_reply(&endpoint, &reply, start)
}

impl Peer {
    fn from_reply(endpoint: &UpstreamAddress, reply: &Reply, start: Instant) -> Option<Self> {
        if reply.role == Role::Unknown || reply.path_depth >= 8 {
            return None;
        }
        let mask = |wire| {
            if reply.no_healthy_exit {
                return 0;
            }
            if reply.unmatched_port(endpoint, wire) {
                return Services::UNMATCHED_PORT;
            }
            reply
                .offer(endpoint, wire)
                .map_or(0, |o| o.services.iter().fold(0, |bits, s| bits | bit(*s)))
        };
        Some(Peer {
            revision: reply.revision,
            role: reply.role,
            depth: reply.path_depth + 1,
            services: Services {
                legacy: mask(WireProtocol::Legacy),
                v3: mask(WireProtocol::V3),
            },
            until: start + Duration::from_secs(reply.ttl_s.into()),
        })
    }
}

/// Targets are exactly those configured by the relay operator. Unknown peers
/// may still carry fixed traffic, but cannot provide an upgrade guarantee.
pub struct Catalog {
    enabled: bool,
    revision: Stamp,
    generation: u64,
    native: HashMap<String, Option<Peer>>,
    external: Option<Services>,
    overflow: bool,
    requested: Option<Instant>,
    last_refresh: Option<Instant>,
}

impl Default for Catalog {
    fn default() -> Self {
        Self {
            enabled: false,
            revision: Stamp::random(),
            generation: 0,
            native: HashMap::new(),
            external: None,
            overflow: false,
            requested: None,
            last_refresh: None,
        }
    }
}

impl Catalog {
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn replace(&mut self, enabled: bool, targets: &[ResolvedTarget], reconfigured: bool) {
        let mut native = HashMap::new();
        let mut external = None;
        let overflow = targets.len() > MAX_TARGETS;
        for target in targets.iter().take(MAX_TARGETS) {
            match &target.route {
                RelayRoute::ProxyServer { addr } => {
                    native.insert(addr.to_owned(), None);
                }
                RelayRoute::ExternalProxy(proxy) => {
                    external
                        .get_or_insert(Services::ALL)
                        .intersect(Services::external(proxy.kind));
                }
            }
        }
        // Operator edits also cover a change to an external proxy's address
        // or credentials. Do not duplicate those credentials in this catalog.
        if !reconfigured
            && self.enabled == enabled
            && self.overflow == overflow
            && self.native.len() == native.len()
            && self.native.keys().all(|k| native.contains_key(k))
            && self.external == external
        {
            return;
        }
        self.enabled = enabled;
        self.overflow = overflow;
        self.revision = Stamp::random();
        self.generation = self.generation.wrapping_add(1);
        self.native = native;
        self.external = external;
        self.last_refresh = None;
    }

    pub fn refresh_due(&self, now: Instant) -> bool {
        self.enabled
            && !self.overflow
            && !self.native.is_empty()
            && self
                .requested
                .is_some_and(|t| now.duration_since(t) < Duration::from_secs(300))
            && self
                .last_refresh
                .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(15))
    }

    pub fn refresh(&mut self, now: Instant) -> Option<(u64, Vec<String>)> {
        if !self.refresh_due(now) {
            return None;
        }
        self.last_refresh = Some(now);
        Some((
            self.generation,
            self.native
                .iter()
                .filter(|(_, p)| {
                    p.as_ref()
                        .is_none_or(|p| p.until <= now + Duration::from_secs(90))
                })
                .map(|(id, _)| id.clone())
                .collect(),
        ))
    }

    pub fn current(&self, generation: u64) -> bool {
        self.generation == generation && self.enabled
    }

    pub fn record(&mut self, generation: u64, addr: &str, peer: Option<Peer>) {
        if self.generation != generation {
            return;
        }
        if let Some(prev) = self.native.get_mut(addr) {
            let capabilities = |p: &Peer| (p.revision, p.role, p.services, p.depth);
            if prev.as_ref().map(capabilities) != peer.as_ref().map(capabilities) {
                self.revision = Stamp::random();
            }
            *prev = peer;
        }
    }

    pub fn snapshot(&mut self, now: Instant, request: bool) -> Snapshot {
        let mut result = Snapshot {
            revision: self.revision,
            role: Role::Exit,
            ttl: 300,
            no_healthy_exit: false,
            services: Services::ALL,
            depth: 0,
        };
        if !self.enabled {
            return result;
        }
        if request {
            self.requested = Some(now);
        }
        result.role = if self.external.is_some() && self.native.is_empty() {
            Role::External
        } else {
            Role::Relay
        };
        if let Some(services) = self.external {
            result.services.intersect(services);
        }
        if self.overflow || (self.native.is_empty() && self.external.is_none()) {
            result.services = Services::UNKNOWN;
        }
        for slot in self.native.values_mut() {
            if slot
                .as_ref()
                .is_some_and(|p| p.until <= now + Duration::from_secs(1))
            {
                *slot = None;
                self.revision = Stamp::random();
                result.revision = self.revision;
            }
            let Some(peer) = slot.as_ref() else {
                result.services = Services::UNKNOWN;
                result.ttl = result.ttl.min(10);
                continue;
            };
            result.ttl = result
                .ttl
                .min(peer.until.duration_since(now).as_secs() as u16);
            result.depth = result.depth.max(peer.depth);
            result.services.intersect(peer.services);
        }
        result
    }

    pub fn accepts(
        &self,
        target: &ResolvedTarget,
        wire: WireProtocol,
        service: Option<ProxyTransport>,
        now: Instant,
    ) -> bool {
        let mask = match &target.route {
            RelayRoute::ExternalProxy(proxy) => Services::external(proxy.kind).mask(wire),
            RelayRoute::ProxyServer { addr } => {
                let Some(peer) = self
                    .native
                    .get(addr)
                    .and_then(Option::as_ref)
                    .filter(|p| p.until > now)
                else {
                    return true;
                };
                let offered = peer.services.mask(wire);
                // A control-only relay may have an unverified fixed route.
                // Absence of this wire in an authenticated offer is different:
                // a v3-only peer must never receive a legacy session.
                if offered == Services::UNMATCHED_PORT
                    || peer.role == Role::Relay && offered == bit(Service::Control)
                {
                    return true;
                }
                offered & Services::DATA
            }
        };
        match service {
            Some(ProxyTransport::Tcp) => mask & bit(Service::Tcp) != 0,
            Some(ProxyTransport::UdpAssociate) => mask & bit(Service::UdpAssociate) != 0,
            Some(ProxyTransport::IcmpEcho) => mask & bit(Service::IcmpEcho) != 0,
            None => mask != 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(route: RelayRoute) -> ResolvedTarget {
        ResolvedTarget {
            id: route.stable_id(),
            addr: route.display_addr(),
            route,
            weight: 1,
            healthy: true,
        }
    }

    #[test]
    fn a_missing_wire_is_not_a_control_only_fixed_route() {
        let now = Instant::now();
        let address = "edge.example:1081";
        let endpoint = UpstreamAddress::parse(address).unwrap();
        let route = target(RelayRoute::ProxyServer {
            addr: address.into(),
        });
        let mut catalog = Catalog::default();
        catalog.replace(true, std::slice::from_ref(&route), true);
        let offer = |wire, services| Offer {
            carrier: endpoint.carrier,
            port: NonZeroU16::new(endpoint.port).unwrap(),
            wire,
            services,
            features: vec![],
        };
        let mut offers = vec![offer(
            WireProtocol::V3,
            vec![Service::Control, Service::Tcp],
        )];
        for allow_fixed in [false, true] {
            let reply =
                Query::discover().answer(Stamp::random(), Role::Relay, offers.clone(), None);
            catalog.record(
                catalog.generation,
                address,
                Peer::from_reply(&endpoint, &reply, now),
            );
            assert!(catalog.accepts(&route, WireProtocol::V3, None, now));
            assert!(!catalog.accepts(
                &route,
                WireProtocol::V3,
                Some(ProxyTransport::UdpAssociate),
                now
            ));
            assert_eq!(
                catalog.accepts(&route, WireProtocol::Legacy, Some(ProxyTransport::Tcp), now),
                allow_fixed
            );
            // Neither case supplies an end-to-end guarantee for discovery.
            assert!(
                !catalog
                    .snapshot(now, false)
                    .allows(WireProtocol::Legacy, Service::Tcp)
            );
            offers.push(offer(WireProtocol::Legacy, vec![Service::Control]));
        }
    }

    #[test]
    fn a_mapped_port_allows_a_data_check_without_inheriting_another_sockets_services() {
        let now = Instant::now();
        let addr = "edge.example:11112";
        let route = target(RelayRoute::ProxyServer { addr: addr.into() });
        let mut catalog = Catalog::default();
        catalog.replace(true, std::slice::from_ref(&route), true);
        let endpoint = UpstreamAddress::parse(addr).unwrap();
        let reply = Query::discover().answer(
            Stamp::random(),
            Role::Exit,
            vec![Offer {
                carrier: endpoint.carrier,
                port: NonZeroU16::new(1081).unwrap(),
                wire: WireProtocol::V3,
                services: vec![Service::Control, Service::Tcp],
                features: Vec::new(),
            }],
            None,
        );
        catalog.record(
            catalog.generation,
            addr,
            Peer::from_reply(&endpoint, &reply, now),
        );
        assert!(
            !catalog
                .snapshot(now, true)
                .allows(WireProtocol::V3, Service::Tcp)
        );
        assert!(catalog.accepts(&route, WireProtocol::V3, None, now));
        assert!(!catalog.accepts(&route, WireProtocol::Legacy, None, now));
    }

    #[test]
    fn relay_guarantees_cover_every_target_and_expire_with_the_earliest_peer() {
        let now = Instant::now();
        let mut catalog = Catalog::default();
        let routes = ["one.example:1081", "two.example:1081"]
            .map(|s| target(RelayRoute::ProxyServer { addr: s.into() }));
        let peer = |services, seconds| {
            Some(Peer {
                revision: Stamp::random(),
                role: Role::Exit,
                services,
                depth: 1,
                until: now + Duration::from_secs(seconds),
            })
        };
        catalog.replace(true, &routes, true);
        assert!(catalog.refresh(now).is_none());
        let unknown = catalog.snapshot(now, true);
        assert!(!unknown.allows(WireProtocol::V3, Service::Tcp));
        let (generation, pending) = catalog.refresh(now).unwrap();
        assert_eq!(pending.len(), 2);
        assert!(catalog.refresh(now).is_none());
        catalog.record(generation, &routes[0].addr, peer(Services::ALL, 60));
        assert!(
            !catalog
                .snapshot(now, false)
                .allows(WireProtocol::V3, Service::Tcp)
        );
        let old = Services { legacy: 1, v3: 0 };
        catalog.record(generation, &routes[1].addr, peer(old, 27));
        let mixed = catalog.snapshot(now, false);
        assert_eq!(mixed.ttl, 27);
        assert_eq!(mixed.services, old);
        assert!(!catalog.accepts(&routes[1], WireProtocol::V3, None, now));
        assert!(catalog.accepts(
            &routes[1],
            WireProtocol::Legacy,
            Some(ProxyTransport::Tcp),
            now
        ));
        let expired = catalog.snapshot(now + Duration::from_secs(28), false);
        assert_eq!(expired.services, Services::UNKNOWN);
        assert_ne!(expired.revision, mixed.revision);
        catalog.replace(true, &routes[..1], false);
        catalog.record(generation, &routes[0].addr, peer(Services::ALL, 60));
        assert_eq!(catalog.snapshot(now, false).services, Services::UNKNOWN);

        let external = target(RelayRoute::ExternalProxy(
            proxy_core::relay::ExternalProxyTarget::parse("http://proxy.example:8080").unwrap(),
        ));
        catalog.replace(true, std::slice::from_ref(&external), true);
        let http = catalog.snapshot(now, true);
        assert_eq!(http.role, Role::External);
        assert!(http.allows(WireProtocol::V3, Service::Tcp));
        assert!(!http.allows(WireProtocol::Legacy, Service::UdpAssociate));
        assert!(!catalog.accepts(
            &external,
            WireProtocol::Legacy,
            Some(ProxyTransport::IcmpEcho),
            now
        ));
        catalog.replace(true, &[external], true);
        assert_ne!(catalog.snapshot(now, false).revision, http.revision);
    }
}
