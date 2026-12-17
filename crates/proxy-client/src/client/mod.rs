//! Local listener and protocol dispatch. Route decisions, forwarding,
//! and errors live in their owning modules; native sessions are always encrypted.

#[cfg(feature = "auto-proxy")]
pub mod auto_proxy;
mod connection;
pub use connection::*;
use connection::{connect_pinned, resolve_with_usage};
mod forward;
mod progress;
pub use forward::*;
pub mod http;
mod icmp;
#[cfg(target_os = "macos")]
pub mod macos_dns_restore;
#[cfg(target_os = "macos")]
pub mod macos_tun;
pub mod packet_routing;
#[cfg(feature = "network-extension")]
pub mod packet_tunnel;
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
mod process_bypass;
pub mod socks;
pub mod tun;
mod udp;
pub mod usage;
#[cfg(target_os = "windows")]
mod windows_apps;
#[cfg(target_os = "windows")]
mod windows_icon;
use std::fmt::Debug;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[cfg(feature = "auto-proxy")]
use auto_proxy::{RouteSelector, run_auto_proxy_by_country};
use proxy_core::relay::ExternalProxyTarget;
use proxy_core::util::{GracefulShutdownManager, GracefulShutdownManagerImpl, error_report};
use snafu::ResultExt;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
#[cfg(target_os = "windows")]
pub use windows_icon::executable_icon_png;

use self::http::HttpProxierProvider;
use self::socks::SocksProxierProvider;
use crate::site_rules::{Decision, GraphSession, Outcome, SiteRules};

mod error;
pub use error::ClientError;
use error::*;

pub type Result<T> = std::result::Result<T, ClientError>;

/// Leave room for another pin within tun2proxy's 2.5 s resolver deadline.
const DNS_SETUP_BEFORE_FALLBACK: Duration = Duration::from_millis(1500);

/// Runtime configuration for client
#[derive(Debug, Clone, Default)]
pub struct ClientConfig {
    pub enable_auto_proxy: bool,
    /// Accept RFC 1928 UDP ASSOCIATE requests on the local SOCKS5 listener.
    pub enable_udp: bool,
    pub cache_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Default)]
pub struct ProcessBypassConfig {
    pub processes: tun2proxy::ProcessBypass,
    pub virtual_dns: tun::TunVirtualDnsState,
    /// Custom resolver used after preferred and physical-adapter resolvers.
    pub dns_fallback: Option<std::net::IpAddr>,
}

#[derive(Debug, Clone, Default)]
pub struct ClientRuntimeConfig {
    pub client: ClientConfig,
    pub upstream_proxy: Option<ExternalProxyTarget>,
    /// Optional device-wide TUN capture routed through the local SOCKS5 listener.
    pub tun: Option<tun::TunConfig>,
    /// Runtime override used when an independently managed TUN session is
    /// enabled after the local listener has started. While set, every accepted
    /// connection uses the remote proxy so client-owned direct sockets cannot
    /// be captured and fed back into the listener.
    pub force_proxy: Option<Arc<AtomicBool>>,
    /// User-selected process rules, shared with a separately managed TUN.
    /// The mandatory self bypass is never a local-proxy direct rule.
    pub process_bypass: Option<ProcessBypassConfig>,
    /// Only for OS-hosted sockets that are exempt from the tunnel in the kernel.
    pub packet_routing: Option<Arc<packet_routing::PacketRouter>>,
    /// Per-website routes, consulted when a stream opens.
    pub site_rules: Option<Arc<SiteRules>>,
    /// Optional per-profile counters for successfully forwarded payloads.
    pub usage: Option<Arc<proxy_usage::History>>,
    /// Lets the owner close the sessions this listener has accepted so far.
    pub drain: Option<ListenerDrain>,
}

impl From<ClientConfig> for ClientRuntimeConfig {
    fn from(client: ClientConfig) -> Self {
        Self {
            client,
            ..Default::default()
        }
    }
}

/// Closes every local connection accepted before the latest [`Self::drain`],
/// UDP associations included, while the listener keeps accepting.
#[derive(Clone, Debug, Default)]
pub struct ListenerDrain(Arc<std::sync::Mutex<CancellationToken>>);

impl ListenerDrain {
    pub fn drain(&self) {
        let mut current = self.0.lock().unwrap_or_else(|p| p.into_inner());
        std::mem::take(&mut *current).cancel();
    }

    fn generation(&self) -> CancellationToken {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

pub trait Forwarder {
    fn forward(self) -> impl std::future::Future<Output = Result<()>> + Send;
}

#[derive(Debug, Clone, Copy)]
pub struct HeaderContext<'a> {
    header: &'a [u8],
}

pub struct ProxyContext<'a> {
    /// Limit untrusted client input, not the outbound TCP connection.
    handshake_deadline: tokio::time::Instant,
    /// header buffer for response [only http proxy use]
    buffer: &'a [u8],
    #[cfg(feature = "auto-proxy")]
    sender: Option<&'a RouteSelector>,
    /// Force all connections to go through proxy, bypassing auto-proxy rules.
    force_proxy: bool,
    /// Optional external upstream proxy used instead of the encrypted proxy server.
    upstream_proxy: Option<&'a ExternalProxyTarget>,
    site_rules: Option<&'a SiteRules>,
    usage: usage::HistoryRef<'a>,
    graph: &'a std::sync::OnceLock<GraphSession>,
    /// False only while a dynamic TUN override forces every outbound socket
    /// through the proxy because no process-bypass relay excludes this process.
    allow_direct: bool,
    /// Honour [`proxy_core::config::FORCED_DIRECT_HOSTS`]. Disabled only while a
    /// TUN session owns the routes, where a direct socket from this process
    /// would be captured back into the local listener.
    honor_forced_direct: bool,
    /// Whether the local listener accepts SOCKS5 UDP ASSOCIATE requests.
    enable_udp: bool,
    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    direct_interface: Option<&'a process_bypass::DirectRoute>,
    /// TODO: let this stream abstract
    stream: TcpStream,
}

pub trait ForwarderProvider {
    type Item: Forwarder;

    fn try_new(header_context: HeaderContext<'_>) -> Result<Self>
    where
        Self: std::marker::Sized;

    fn try_build_forwarder(
        self,
        proxy_context: ProxyContext<'_>,
    ) -> impl std::future::Future<Output = Result<Self::Item>> + Send;
}

impl ProxyContext<'_> {
    /// Open the stream a website rule asks for, or None to use the default route.
    async fn site_rule_connection(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Option<ServerConnection>> {
        // Native DNS may use only the default graph, never a website rule.
        // An explicit external DNS upstream stays authoritative.
        if (port == 53 && self.upstream_proxy.is_some())
            || (port != 53
                && self.honor_forced_direct
                && proxy_core::config::is_forced_direct_host(host))
        {
            return Ok(None);
        }
        let Some(rules) = self.site_rules else {
            return Ok(None);
        };
        match rules.decide(host, port) {
            Decision::Default => Ok(None),
            // Replacing a graph with a single node must not turn a proxied
            // destination into a geo-based direct connection.
            Decision::Upstream => resolve_with_usage(
                host,
                port,
                #[cfg(feature = "auto-proxy")]
                None,
                self.upstream_proxy,
                self.honor_forced_direct,
                self.site_rules,
                self.usage,
            )
            .await
            .map(Some),
            Decision::Unavailable => Err(ClientError::RouteUnavailable),
            Decision::Direct if !self.allow_direct => Ok(None),
            Decision::Direct => Ok(Some(ServerConnection {
                stream: get_tcp_stream(host, port, "website rule: direct").await?,
                need_proxy: false,
                msg_key: None,
                observation: None,
                session: None,
                meter: None,
            })),
            Decision::Node(hop) => connect_pinned(host, port, &hop, self.usage).await.map(Some),
            Decision::Graph(session) => {
                let graph = self.graph.get_or_init(|| session);
                if let Some(selected) = rules.access_graph(graph, host, port).await {
                    return Ok(Some(ServerConnection::selected(
                        selected.context(AccessSnafu)?,
                        self.usage,
                    )));
                }
                let mut last_error = None;
                // Native setup negotiates only the session and destination.
                // Frontends send the caller's first byte after returning here.
                for attempt in graph.candidates() {
                    let hop = attempt.hop();
                    let timeout = if port == 53 && attempt.has_fallback() {
                        graph.timeout().min(DNS_SETUP_BEFORE_FALLBACK)
                    } else {
                        graph.timeout()
                    };
                    let result = tokio::time::timeout(timeout, async {
                        attempt.check().await.context(RouteCheckSnafu)?;
                        connect_pinned(host, port, hop, self.usage).await
                    })
                    .await;
                    let outcome = match result {
                        Ok(Ok(mut connection)) => {
                            connection.observation =
                                rules.observe_fixed(&attempt, host, port, &connection.stream);
                            attempt.connected(connection.native_wire());
                            return Ok(Some(connection));
                        }
                        Ok(Err(error)) => {
                            let outcome = match &error {
                                ClientError::RouteCheck { source } if source.timed_out() => {
                                    Outcome::Timeout
                                }
                                ClientError::Transport {
                                    source: proxy_core::transport::TransportError::Io { source, .. },
                                    ..
                                } if source.kind() == std::io::ErrorKind::TimedOut => {
                                    Outcome::Timeout
                                }
                                _ => Outcome::ConnectionFailed,
                            };
                            last_error = Some(error);
                            outcome
                        }
                        Err(_) => {
                            last_error = Some(ClientError::Io {
                                uri: Some(get_uri(host, port)),
                                detail: "route graph connection deadline exceeded",
                                source: std::io::ErrorKind::TimedOut.into(),
                            });
                            Outcome::Timeout
                        }
                    };
                    tracing::debug!(graph = graph.id().as_str(), node = %hop.node_id, carrier = ?hop.endpoint.carrier, ?outcome, "route candidate failed");
                    attempt.finish(outcome);
                }
                Err(last_error.unwrap_or(ClientError::RouteUnavailable))
            }
        }
    }

    async fn connect(&self, host: &str, port: u16) -> Result<ServerConnection> {
        #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
        if let Some(iface) = self.direct_interface {
            let stream = process_bypass::connect(host, port, iface)
                .await
                .context(IoSnafu {
                    uri: Some(format!("{host}:{port}")),
                    detail: "process-bypass direct connection",
                })?;
            return Ok(ServerConnection {
                stream: stream.into(),
                need_proxy: false,
                msg_key: None,
                observation: None,
                session: None,
                meter: None,
            });
        }
        if let Some(connection) = self.site_rule_connection(host, port).await? {
            return Ok(connection);
        }
        resolve_with_usage(
            host,
            port,
            #[cfg(feature = "auto-proxy")]
            self.sender,
            self.upstream_proxy,
            self.honor_forced_direct,
            self.site_rules,
            self.usage,
        )
        .await
    }
}

pub struct ClientProxyContext {
    stream: TcpStream,
    #[cfg(feature = "auto-proxy")]
    sender: Option<RouteSelector>,
    force_proxy: bool,
    upstream_proxy: Option<ExternalProxyTarget>,
    site_rules: Option<Arc<SiteRules>>,
    usage: Option<Arc<proxy_usage::History>>,
    allow_direct: bool,
    honor_forced_direct: bool,
    enable_udp: bool,
    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    process_matcher: Option<Arc<process_bypass::LocalPolicy>>,
}

async fn handle_proxy(
    proxy_context: ProxyContext<'_>,
    provider: impl ForwarderProvider,
    permit: tokio::sync::SemaphorePermit<'_>,
) -> Result<()> {
    let proxier = provider.try_build_forwarder(proxy_context).await?;
    drop(permit);
    proxier.forward().await
}

const CLIENT_SETUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
static CLIENT_SETUP_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(256);

fn setup_timeout() -> ClientError {
    ClientError::Io {
        uri: None,
        detail: "local proxy handshake timed out",
        source: std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "proxy setup deadline exceeded",
        ),
    }
}

async fn read_initial_header(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let first = stream.read_u8().await?;
    let mut header = vec![first];
    if first == 5 {
        let methods = stream.read_u8().await?;
        header.push(methods);
        header.resize(2 + usize::from(methods), 0);
        stream.read_exact(&mut header[2..]).await?;
        return Ok(header);
    }
    proxy_core::transport::read_http_header(stream, &mut header, MAX_HTTP_HEADER_BYTES).await?;
    Ok(header)
}

#[tracing::instrument(skip_all)]
pub async fn handle_client(mut context: ClientProxyContext) -> Result<()> {
    let permit = CLIENT_SETUP_SLOTS
        .try_acquire()
        .map_err(|_| ClientError::Io {
            uri: None,
            detail: "local proxy setup capacity exhausted",
            source: std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "too many pending handshakes",
            ),
        })?;
    let deadline = tokio::time::Instant::now() + CLIENT_SETUP_TIMEOUT;
    let header_buf = tokio::time::timeout_at(deadline, read_initial_header(&mut context.stream))
        .await
        .map_err(|_| setup_timeout())?
        .context(IoSnafu {
            uri: None,
            detail: "Read First Header Error",
        })?;
    let header = header_buf.as_slice();
    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    let policy = if let Some(matcher) = &context.process_matcher {
        match (context.stream.peer_addr(), context.stream.local_addr()) {
            (Ok(peer), Ok(local)) => matcher.matcher.match_tcp(peer, local).await,
            _ => None,
        }
    } else {
        None
    };
    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    let direct_interface = context.process_matcher.as_ref().and_then(|matcher| {
        policy
            .as_ref()
            .is_some_and(tun2proxy::SessionPolicy::bypass)
            .then(|| {
                process_bypass::DirectRoute::new(matcher.virtual_dns.clone(), matcher.dns_fallback)
            })
    });
    let header_context = HeaderContext { header };
    let graph = std::sync::OnceLock::new();
    let proxy_context = ProxyContext {
        graph: &graph,
        handshake_deadline: deadline,
        buffer: header,
        #[cfg(feature = "auto-proxy")]
        sender: context.sender.as_ref(),
        force_proxy: context.force_proxy,
        upstream_proxy: context.upstream_proxy.as_ref(),
        site_rules: context.site_rules.as_deref(),
        usage: context.usage.as_ref(),
        allow_direct: context.allow_direct,
        honor_forced_direct: context.honor_forced_direct,
        enable_udp: context.enable_udp,
        #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
        direct_interface: direct_interface.as_ref(),
        stream: context.stream,
    };

    let relay = async {
        if header.first() == Some(&5) {
            handle_proxy(
                proxy_context,
                SocksProxierProvider::try_new(header_context)?,
                permit,
            )
            .await
        } else {
            handle_proxy(
                proxy_context,
                HttpProxierProvider::try_new(header_context)?,
                permit,
            )
            .await
        }
    };
    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    if let Some(policy) = policy {
        tokio::pin!(relay);
        return tokio::select! {
            result = &mut relay => result,
            _ = policy.wait_for_routing_change() => {
                tracing::info!("local proxy connection closed after process policy changed");
                Ok(())
            }
        };
    }
    relay.await
}

#[cfg(feature = "auto-proxy")]
const DEFAULT_CHAN_CAP: usize = 1024;

static NEXT_CONNECTION_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[tracing::instrument(skip_all, fields(
    connection_id = NEXT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed),
    peer = ?context.stream.peer_addr().ok(),
))]
async fn client_proxy_background_task(context: ClientProxyContext) {
    if let Err(error) = handle_client(context).await {
        tracing::error!(error = %error_report(&error), "proxy connection failed");
    }
}

/// Run client with a pre-bound listener and cancellation token.
///
/// This is the core client loop. Use `start_client` for production with
/// graceful shutdown, or call this directly for testing/custom setups.
pub async fn run_client_with_listener(
    listener: TcpListener,
    cancel_token: CancellationToken,
    tracker: Option<TaskTracker>,
    config: Option<ClientConfig>,
) {
    run_client_with_listener_runtime_config(listener, cancel_token, tracker, config.map(Into::into))
        .await
}

/// Whether per-host auto-proxy decisions apply to this listener.
///
/// TUN mode deliberately does *not* appear here. A direct socket opened by this
/// process is captured by the tunnel, recognised as belonging to a bypassed
/// process — the current executable is always in the bypass list — and relayed
/// out through the physical interface rather than back into this listener. The
/// same relay maps the fake virtual-DNS destination back to the real address, so
/// a direct decision can actually connect. TUN mode used to force everything
/// through the proxy because neither of those existed yet.
///
/// An upstream proxy does rule auto-proxy out: every connection is forwarded to a
/// third party, so there is no direct decision left to make.
fn auto_proxy_applies(enable_auto_proxy: bool, has_upstream_proxy: bool) -> bool {
    cfg!(feature = "auto-proxy") && enable_auto_proxy && !has_upstream_proxy
}

pub async fn run_client_with_listener_runtime_config(
    listener: TcpListener,
    cancel_token: CancellationToken,
    tracker: Option<TaskTracker>,
    config: Option<ClientRuntimeConfig>,
) {
    let enable_auto_proxy = config
        .as_ref()
        .map(|c| c.client.enable_auto_proxy)
        .unwrap_or(true);
    let upstream_proxy = config.as_ref().and_then(|c| c.upstream_proxy.clone());
    let tun_config = config.as_ref().and_then(|c| c.tun.clone());
    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    let process_matcher = config
        .as_ref()
        .and_then(|c| c.process_bypass.clone())
        .or_else(|| {
            tun_config.as_ref().map(|c| ProcessBypassConfig {
                processes: c.bypass.user_process_bypass(),
                virtual_dns: c.virtual_dns_state.clone(),
                dns_fallback: Some(c.direct_dns_fallback()),
            })
        })
        .map(|config| {
            Arc::new(process_bypass::LocalPolicy {
                matcher: tun2proxy::LocalProcessMatcher::new(config.processes),
                virtual_dns: config.virtual_dns,
                dns_fallback: config
                    .dns_fallback
                    .unwrap_or(tun::DEFAULT_DIRECT_TUN_DNS_FALLBACK),
            })
        });
    let force_proxy_controller = config.as_ref().and_then(|c| c.force_proxy.clone());
    let site_rules = config.as_ref().and_then(|c| c.site_rules.clone());
    let usage = config.as_ref().and_then(|c| c.usage.clone());
    let drain = config.as_ref().and_then(|c| c.drain.clone());
    let enable_udp = config
        .as_ref()
        .map(|c| c.client.enable_udp)
        .unwrap_or(false);
    let tun_active = tun_config.is_some();
    let enable_auto_proxy = auto_proxy_applies(enable_auto_proxy, upstream_proxy.is_some());
    let force_proxy = !enable_auto_proxy;
    #[cfg(feature = "auto-proxy")]
    let cache_dir = config.as_ref().and_then(|c| c.client.cache_dir.clone());
    let upstream_proxy_display = upstream_proxy.as_ref().map(|proxy| proxy.display_url());
    tracing::info!(
        local_addr = ?listener.local_addr().ok(),
        enable_auto_proxy,
        enable_udp,
        force_proxy,
        dynamic_force_proxy = force_proxy_controller.is_some(),
        website_rules = site_rules.as_ref().map(|rules| rules.snapshot().rules().len()),
        tun_enabled = tun_config.is_some(),
        upstream_proxy = ?upstream_proxy_display,
        "client listener configured"
    );

    let tun_task = tun_config.map(|tun_config| {
        let token = cancel_token.clone();
        let local_port = listener.local_addr().map(|address| address.port());
        async move {
            let local_port = match local_port {
                Ok(port) => port,
                Err(error) => {
                    tracing::error!(%error, "cannot determine local listener port for TUN mode");
                    return;
                }
            };
            match tun::run(local_port, tun_config, token.clone()).await {
                Ok(sessions) => {
                    tracing::info!(
                        sessions_at_shutdown = sessions,
                        "TUN traffic capture stopped"
                    );
                }
                Err(error) => {
                    tracing::error!(%error, "TUN traffic capture failed");
                    // Do not leave the application claiming to proxy device
                    // traffic after TUN setup or its relay loop has failed.
                    token.cancel();
                }
            }
        }
    });
    if let Some(task) = tun_task {
        if let Some(ref tracker) = tracker {
            tracker.spawn(task);
        } else {
            tokio::spawn(task);
        }
    }

    #[cfg(feature = "auto-proxy")]
    let sender: Option<RouteSelector> = if enable_auto_proxy {
        #[cfg(feature = "network-extension")]
        if let Some(router) = config.as_ref().and_then(|c| c.packet_routing.clone()) {
            Some(RouteSelector::Packet(router))
        } else {
            start_online_routing(cache_dir, cancel_token.clone(), tracker.as_ref())
        }
        #[cfg(not(feature = "network-extension"))]
        start_online_routing(cache_dir, cancel_token.clone(), tracker.as_ref())
    } else {
        None
    };

    // Dropping this future on listener shutdown also cancels all pending probes.
    let scheduler = async {
        if let Some(rules) = &site_rules {
            rules.drive().await;
        }
        std::future::pending::<()>().await
    };
    let checkpoints = usage::checkpoints(usage.as_ref());
    tokio::pin!(scheduler, checkpoints);
    loop {
        tokio::select! {
            _ = &mut scheduler => break,
            _ = &mut checkpoints => break,
            ret = listener.accept() => {
                let (stream, _) = match ret {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        tracing::warn!(%error, "local proxy accept failed; retrying");
                        // Resource exhaustion can make accept fail immediately.
                        // Yield before retrying so forwarding tasks can drain.
                        tokio::select! {
                            _ = cancel_token.cancelled() => break,
                            _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => continue,
                        }
                    }
                };
                let token = cancel_token.clone();
                let generation = drain.as_ref().map(ListenerDrain::generation);
                let force_proxy_override = force_proxy_controller
                    .as_ref()
                    .is_some_and(|controller| controller.load(Ordering::Acquire));
                #[cfg(feature = "auto-proxy")]
                let sender = if force_proxy_override {
                    None
                } else {
                    sender.clone()
                };
                let tun_owns_routes = tun_active || force_proxy_override;
                // `force_proxy` now comes from the auto-proxy setting and the
                // dynamic controller alone. TUN owning the routes no longer
                // implies it: process bypass keeps this listener's own direct
                // sockets out of the tunnel.
                let force_proxy = force_proxy || force_proxy_override;
                let task = client_proxy_background_task(ClientProxyContext {
                    stream,
                    #[cfg(feature = "auto-proxy")]
                    sender,
                    force_proxy,
                    upstream_proxy: upstream_proxy.clone(),
                    site_rules: site_rules.clone(),
                    usage: usage.clone(),
                    allow_direct: !force_proxy_override,
                    // Left as-is under TUN. This path calls the same
                    // `get_tcp_stream` as auto-proxy's direct decision, so the
                    // bypass relay would repair its destination too and enabling
                    // it should work — but that is a separate behaviour change to
                    // a compiled-in list, so it stays off until asked for.
                    // See `proxy_core::config::FORCED_DIRECT_HOSTS`.
                    honor_forced_direct: !tun_owns_routes,
                    enable_udp,
                    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
                    process_matcher: process_matcher.clone(),
                });
                let wrapped_task = async move {
                    tokio::pin!(task);
                    let drained = async {
                        match generation {
                            Some(generation) => generation.cancelled_owned().await,
                            None => std::future::pending().await,
                        }
                    };
                    tokio::select! {
                        _ = token.cancelled() => {}
                        _ = drained => {}
                        _ = &mut task => {}
                    }
                };
                if let Some(ref t) = tracker {
                    t.spawn(wrapped_task);
                } else {
                    tokio::spawn(wrapped_task);
                }
            }
            _ = cancel_token.cancelled() => {
                break;
            }
        }
    }
}

/// Start client with optional runtime configuration.
///
/// This is useful when callers want to explicitly toggle auto-proxy behavior
/// without relying on environment variables.
#[tracing::instrument]
pub async fn start_client_with_config(
    host: impl AsRef<str> + Debug,
    port: u16,
    config: Option<ClientConfig>,
) -> Result<()> {
    start_client_with_runtime_config(host, port, config.map(Into::into)).await
}

#[tracing::instrument(skip(config))]
pub async fn start_client_with_runtime_config(
    host: impl AsRef<str> + Debug,
    port: u16,
    config: Option<ClientRuntimeConfig>,
) -> Result<()> {
    let listener = TcpListener::bind((host.as_ref(), port))
        .await
        .context(IoSnafu {
            uri: None,
            detail: "Client listener error",
        })?;
    serve_client_until_shutdown(listener, config).await
}

/// Serve a bound listener until a shutdown signal or a failed TUN session,
/// then wait for its connections.
pub async fn serve_client_until_shutdown(
    listener: TcpListener,
    config: Option<ClientRuntimeConfig>,
) -> Result<()> {
    let mut manager = GracefulShutdownManagerImpl::new();
    if !manager.spawn_graceful_signals() {
        RegisterSignalSnafu {}.fail()?
    }
    let cancel_token = manager.cancellation_token();
    let tracker = manager.tracker().clone();

    let usage = config.as_ref().and_then(|c| c.usage.clone());
    run_client_with_listener_runtime_config(listener, cancel_token, Some(tracker), config).await;

    // TUN setup can cancel the listener independently of the signal handler.
    manager.tracker().close();
    tracing::info!("graceful shutdown, waiting for tasks to complete...");
    manager.wait().await;
    if let Some(history) = usage {
        usage::flush(history).await;
    }
    proxy_core::quic::shutdown_clients().await;
    Ok(())
}

#[tracing::instrument]
pub async fn start_client(host: impl AsRef<str> + Debug, port: u16) -> Result<()> {
    start_client_with_config(host, port, None).await
}

#[cfg(test)]
mod tests;

#[cfg(feature = "auto-proxy")]
fn start_online_routing(
    cache_dir: Option<PathBuf>,
    cancel_token: CancellationToken,
    tracker: Option<&TaskTracker>,
) -> Option<RouteSelector> {
    let (tx, rx) = kanal::bounded_async(DEFAULT_CHAN_CAP);
    let token = cancel_token;

    let task = async move {
        tokio::select! {
            _ = token.cancelled() => {}
            _ = run_auto_proxy_by_country(rx, cache_dir) => {}
        }
    };
    if let Some(t) = tracker {
        t.spawn(task);
    } else {
        tokio::spawn(task);
    }
    Some(RouteSelector::Online(tx))
}
