//! The real network behind the `auto` policy: the built-in DNS-over-HTTPS
//! resolvers, the plaintext witnesses and the platform resolver.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use futures::future::BoxFuture;
use tokio::time::Instant;

use super::{Authenticated, Backend, Scope};
use crate::dns::policy::{ENCRYPTED_PRESET, QueryShape, Resolver, parse_https};
use crate::dns::udp::{self, Sighting};
use crate::dns::wire::{Family, Layout, Query, QueryName};
use crate::dns::{ExchangeError, Resolution};

/// DNS-over-HTTPS servers of mainland operators (AliDNS and DNSPod), by
/// address like the global ones, and alternating for the same reason.
const MAINLAND_PRESET: [&str; 4] = [
    "https://223.5.5.5/dns-query",
    "https://1.12.12.12/dns-query",
    "https://223.6.6.6/dns-query",
    "https://120.53.53.53/dns-query",
];

/// Plaintext resolvers beyond the border filter that also answer the
/// two-question query (CircumVolve Table 2).
pub(super) const WITNESSES: [SocketAddr; 2] = [
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
];

/// The platform resolver, as the caller provides it.
pub(crate) type SystemResolver = fn(String) -> BoxFuture<'static, std::io::Result<Vec<IpAddr>>>;

/// The real network: DNS-over-HTTPS resolvers and plaintext witnesses.
pub(crate) struct Network {
    pub(super) resolvers: Vec<Resolver>,
    described: Vec<Authenticated>,
    witnesses: Vec<SocketAddr>,
    watch: udp::Watch,
    https_client: fn() -> Result<reqwest::Client, ExchangeError>,
    system: SystemResolver,
    captured: fn() -> bool,
}

impl Network {
    /// The built-in resolvers, global and mainland alternating so that the
    /// first hedge already crosses to the other kind.
    pub(crate) fn builtin(system: SystemResolver) -> Self {
        let preset = |urls: [&str; 4], scope| {
            urls.map(|url| {
                let resolver = parse_https(url).expect("the built-in resolver URLs are valid");
                (resolver, scope)
            })
        };
        let global = preset(ENCRYPTED_PRESET, Scope::Global);
        let mainland = preset(MAINLAND_PRESET, Scope::Mainland);
        Self::new(
            global
                .into_iter()
                .zip(mainland)
                .flat_map(|(global, mainland)| [global, mainland])
                .collect(),
            WITNESSES.to_vec(),
            udp::Watch::DEFAULT,
            crate::dns::doh::shared_client,
            system,
            crate::dns::plaintext_is_captured,
        )
    }

    pub(in crate::dns) fn new(
        resolvers: Vec<(Resolver, Scope)>,
        witnesses: Vec<SocketAddr>,
        watch: udp::Watch,
        https_client: fn() -> Result<reqwest::Client, ExchangeError>,
        system: SystemResolver,
        captured: fn() -> bool,
    ) -> Self {
        let described = resolvers
            .iter()
            .map(|(resolver, scope)| Authenticated {
                label: Arc::from(resolver.to_string()),
                scope: *scope,
            })
            .collect();
        Self {
            resolvers: resolvers
                .into_iter()
                .map(|(resolver, _)| resolver)
                .collect(),
            described,
            witnesses,
            watch,
            https_client,
            system,
            captured,
        }
    }
}

impl Backend for Network {
    fn resolvers(&self) -> &[Authenticated] {
        &self.described
    }

    async fn ask(
        &self,
        index: usize,
        name: &QueryName,
        deadline: Instant,
    ) -> Result<Resolution, ExchangeError> {
        let resolver = self
            .resolvers
            .get(index)
            .expect("the cascade only asks indices this network lists");
        crate::dns::lookup(
            resolver,
            name,
            udp::Timing::DEFAULT,
            &self.https_client,
            deadline,
        )
        .await
    }

    fn system(&self, host: &str) -> impl Future<Output = std::io::Result<Vec<IpAddr>>> + Send {
        (self.system)(host.to_owned())
    }

    fn can_witness(&self) -> bool {
        !(self.captured)()
    }

    async fn witness(&self, name: &QueryName, shape: QueryShape) -> Vec<Sighting> {
        let exchanges = self.witnesses.iter().map(|server| async move {
            let query = Query::new(name, Family::V4, rand::random(), Layout::Plain(shape));
            udp::sight(*server, &query, self.watch).await
        });
        futures::future::join_all(exchanges).await
    }
}
