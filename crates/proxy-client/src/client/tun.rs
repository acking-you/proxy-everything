//! TUN-mode integration backed by `tun2proxy`.
//!
//! TUN packets are forwarded to the client's already-bound SOCKS5 listener on
//! `127.0.0.1`. The current executable is always process-bypassed, and every
//! resolved remote proxy address receives an explicit physical route before
//! the catch-all TUN routes are installed. Both protections are required: a
//! best-effort socket-to-process lookup alone is not a sufficient loop barrier.

use std::collections::BTreeSet as IpSet;
#[cfg(any(target_os = "windows", target_os = "macos"))]
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;
#[cfg(target_os = "android")]
use std::net::Ipv4Addr;
#[cfg(unix)]
use std::os::fd::{IntoRawFd, OwnedFd};

#[cfg(windows)]
use proxy_core::secure_transport::{ConfiguredWire, WireProtocol};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use tun2proxy::{ArgDns, ArgUdpStrategy, Args, ProxyParameters};
pub use tun2proxy::{
    NetworkTeardownError as TunNetworkTeardownError, ProcessBypass,
    VirtualDnsState as TunVirtualDnsState,
};

// Desktop browsers and Android applications can create hundreds of concurrent
// TCP and QUIC flows. Keep tun2proxy's standalone default conservative while
// giving the embedded client enough headroom for a full-device workload.
const EMBEDDED_TUN_MAX_SESSIONS: usize = 1024;

pub const DEFAULT_TUN_DNS_SERVER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(223, 5, 5, 5));
/// Legacy last-resort resolver for the physical/bypass route.
pub const DEFAULT_DIRECT_TUN_DNS_FALLBACK: IpAddr = DEFAULT_TUN_DNS_SERVER;
/// Ordered sequential fallback resolvers reached through the proxy when no
/// single TUN DNS server is explicitly pinned.
pub const DEFAULT_TUN_DNS_FALLBACK_SERVERS: [IpAddr; 5] = [
    IpAddr::V4(std::net::Ipv4Addr::new(223, 5, 5, 5)),
    IpAddr::V4(std::net::Ipv4Addr::new(119, 29, 29, 29)),
    IpAddr::V4(std::net::Ipv4Addr::new(223, 6, 6, 6)),
    IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
    IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
];

pub fn default_dns_server() -> IpAddr {
    DEFAULT_TUN_DNS_SERVER
}

/// Compute the ordered upstream DNS resolvers reached through the proxy.
pub fn proxied_dns_servers_for(override_server: Option<IpAddr>, fake_ip: bool) -> Vec<IpAddr> {
    if fake_ip {
        return vec![override_server.unwrap_or(DEFAULT_DIRECT_TUN_DNS_FALLBACK)];
    }
    match override_server {
        Some(explicit) => vec![explicit],
        None => DEFAULT_TUN_DNS_FALLBACK_SERVERS.to_vec(),
    }
}

// Halved from ipstack's 16 KiB default. Every admitted session holds one for
// its whole life, and `tcp_timeout` deliberately keeps idle sessions around for
// ten minutes, so this buffer multiplies by the concurrent session count rather
// than by the active one. A relay hands data straight to the upstream socket,
// so it does not need a large receive window of its own.
const EMBEDDED_TUN_TCP_READ_BUFFER: usize = 8 * 1024;

#[cfg(target_os = "android")]
const ANDROID_VIRTUAL_DNS_PORTAL: IpAddr = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2));

struct TunLogBridge;

static TUN_LOG_BRIDGE: TunLogBridge = TunLogBridge;

impl log::Log for TunLogBridge {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        // ipstack emits multiple trace records for every packet. Never bridge
        // those into Flutter: a multicast or retransmit storm can otherwise
        // enqueue millions of cross-isolate callbacks and starve forwarding.
        metadata.level() <= log::Level::Debug
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let target = record.target();
        match record.level() {
            log::Level::Error => tracing::error!(log_target = target, "{}", record.args()),
            log::Level::Warn => tracing::warn!(log_target = target, "{}", record.args()),
            log::Level::Info => tracing::info!(log_target = target, "{}", record.args()),
            log::Level::Debug => tracing::debug!(log_target = target, "{}", record.args()),
            log::Level::Trace => tracing::trace!(log_target = target, "{}", record.args()),
        }
    }

    fn flush(&self) {}
}

pub(crate) fn install_tun_log_bridge() {
    // `tun2proxy` uses the `log` facade while proxy-everything uses tracing.
    // Installing this once preserves its detailed device, routing, session,
    // and error logs in both the CLI console and Flutter's FFI log callback.
    if log::set_logger(&TUN_LOG_BRIDGE).is_ok() {
        // Debug includes routing and process-matching decisions without the
        // per-packet volume reserved for trace-level diagnostics.
        log::set_max_level(log::LevelFilter::Debug);
    }
}

/// Receives effective bypass lists for a TUN session running in another process.
///
/// Only macOS needs this. Its TUN session lives in the root helper because a
/// utun device requires privileges the GUI does not have, so updating the shared
/// [`ProcessBypass`] in this process would change nothing on its own.
#[cfg(target_os = "macos")]
pub type BypassSink = std::sync::Arc<dyn Fn(Vec<String>) + Send + Sync>;

#[cfg(target_os = "macos")]
pub type DnsSink = std::sync::Arc<dyn Fn(Vec<IpAddr>) + Send + Sync>;

/// Runtime controller for the process-bypass and proxied-DNS policies of an
/// active TUN session.
///
/// Clones share the same underlying state. Updating one clone changes the
/// routing decision for new TCP and UDP sessions without restarting the TUN
/// device. Established sessions whose decision changes are closed by
/// `tun2proxy`, causing the application to reconnect on the selected route.
#[derive(Clone)]
pub struct TunBypassController {
    processes: ProcessBypass,
    user_processes: ProcessBypass,
    self_process: String,
    proxied_dns: tun2proxy::TunDnsResolver,
    #[cfg(windows)]
    upstream_routes: tun2proxy::WindowsRouteBypass,
    /// Forwards each update to an out-of-process TUN session, when there is one.
    ///
    /// Shared across clones like `processes` is. The FFI keeps its own clone of
    /// this controller while the helper session holds another, and a sink visible
    /// to only one of them would silently drop every UI-driven update.
    #[cfg(target_os = "macos")]
    sink: std::sync::Arc<std::sync::Mutex<Option<BypassSink>>>,
    #[cfg(target_os = "macos")]
    dns_sink: std::sync::Arc<std::sync::Mutex<Option<DnsSink>>>,
}

// `BypassSink` holds a closure, which has no useful `Debug`, so derive is out.
impl std::fmt::Debug for TunBypassController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("TunBypassController");
        debug
            .field("processes", &self.processes)
            .field("self_process", &self.self_process);
        #[cfg(target_os = "macos")]
        debug.field(
            "has_sink",
            &self.sink.lock().map(|sink| sink.is_some()).unwrap_or(false),
        );
        debug.finish()
    }
}

impl TunBypassController {
    /// Build a controller and enforce the current executable in the initial
    /// effective bypass list.
    pub fn new(user_processes: impl IntoIterator<Item = String>) -> io::Result<Self> {
        let self_process = current_process_name()?;
        let proxied_dns = tun2proxy::TunDnsResolver::new(DEFAULT_TUN_DNS_FALLBACK_SERVERS)?;
        let controller = Self {
            processes: ProcessBypass::default(),
            user_processes: ProcessBypass::default(),
            self_process,
            proxied_dns,
            #[cfg(windows)]
            upstream_routes: tun2proxy::WindowsRouteBypass::default(),
            #[cfg(target_os = "macos")]
            sink: std::sync::Arc::new(std::sync::Mutex::new(None)),
            #[cfg(target_os = "macos")]
            dns_sink: std::sync::Arc::new(std::sync::Mutex::new(None)),
        };
        controller.set_user_processes(user_processes);
        Ok(controller)
    }

    /// Route future updates to a TUN session owned by another process.
    ///
    /// Attach this before reading [`Self::effective_processes`] for the initial
    /// handoff. Doing so in that order means an update racing the handoff is
    /// either already included in the list that is sent, or queued by the sink
    /// and delivered right after it — never dropped.
    ///
    /// Takes `&self` because the sink is shared by every clone: the caller that
    /// starts the session and the FFI clone the UI later updates are different
    /// values, and both must see it.
    #[cfg(target_os = "macos")]
    pub(crate) fn attach_sink(&self, sink: BypassSink) {
        match self.sink.lock() {
            Ok(mut current) => *current = Some(sink),
            Err(poisoned) => *poisoned.into_inner() = Some(sink),
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn attach_dns_sink(&self, sink: DnsSink) {
        match self.dns_sink.lock() {
            Ok(mut current) => *current = Some(sink),
            Err(poisoned) => *poisoned.into_inner() = Some(sink),
        }
    }

    /// Replace the ordered proxied TUN DNS resolvers of an active session.
    pub fn set_proxied_dns_servers(&self, servers: Vec<IpAddr>) -> io::Result<()> {
        self.proxied_dns.set_servers(servers.iter().copied())?;
        tracing::info!(
            proxied_dns_servers = ?self.proxied_dns.servers(),
            "TUN proxied DNS policy updated"
        );
        #[cfg(target_os = "macos")]
        {
            let sink = match self.dns_sink.lock() {
                Ok(sink) => sink.clone(),
                Err(poisoned) => poisoned.into_inner().clone(),
            };
            if let Some(sink) = sink {
                sink(servers);
            }
        }
        Ok(())
    }

    pub fn set_proxied_dns_override(
        &self,
        override_server: Option<IpAddr>,
        fake_ip: bool,
    ) -> io::Result<()> {
        self.set_proxied_dns_servers(proxied_dns_servers_for(override_server, fake_ip))
    }

    pub fn proxied_dns_resolver(&self) -> tun2proxy::TunDnsResolver {
        self.proxied_dns.clone()
    }

    /// Replace the user-controlled part of the bypass list.
    ///
    /// The current executable is appended after replacement and therefore
    /// cannot be removed by CLI, FFI, or UI callers.
    pub fn set_user_processes(&self, user_processes: impl IntoIterator<Item = String>) {
        let mut effective = user_processes.into_iter().collect::<Vec<_>>();
        self.user_processes.set_names(effective.iter().cloned());
        effective.push(self.self_process.clone());
        self.processes.set_names(effective);
        let names = self.processes.names();
        tracing::info!(
            self_process = %self.self_process,
            bypass_processes = ?names,
            "TUN process bypass policy updated"
        );
        // The in-process list stays authoritative for the CLI and for the
        // readiness path; the sink mirrors it into a helper when one is running.
        // Clone the sink out before calling it so the lock is not held across a
        // caller-supplied closure.
        #[cfg(target_os = "macos")]
        {
            let sink = match self.sink.lock() {
                Ok(sink) => sink.clone(),
                Err(poisoned) => poisoned.into_inner().clone(),
            };
            if let Some(sink) = sink {
                sink(names);
            }
        }
    }

    /// Normalized process names currently used by the TUN matcher, including
    /// the mandatory current executable.
    pub fn effective_processes(&self) -> Vec<String> {
        self.processes.names()
    }

    pub(crate) fn process_bypass(&self) -> ProcessBypass {
        self.processes.clone()
    }

    /// Shared explicit rules for local HTTP/SOCKS clients, without the loop guard.
    pub fn user_process_bypass(&self) -> ProcessBypass {
        self.user_processes.clone()
    }

    /// Prepare a live Windows node switch while the old upstream keeps serving
    /// traffic. Use the same resolver/cache as relay connections, install all
    /// its host routes first, then probe TCP without publishing the endpoint.
    #[cfg(windows)]
    pub async fn prepare_upstream(
        &self,
        host: &str,
        port: u16,
        udp_enabled: bool,
    ) -> io::Result<tun2proxy::WindowsPreparedBypass> {
        let started = std::time::Instant::now();
        tracing::info!(
            host,
            port,
            phase = "resolve",
            "preparing live TUN upstream switch"
        );
        let endpoint = proxy_core::upstream::UpstreamAddress::from_host(host, port)
            .map_err(proxy_core::upstream::address_error)?;
        let addresses = proxy_core::transport::resolve_endpoint_addresses(&endpoint.host).await?;
        tracing::info!(
            host,
            port,
            phase = "bypass",
            ?addresses,
            "preparing live TUN upstream switch"
        );
        let prepared = self
            .upstream_routes
            .prepare_addresses(addresses.to_vec())
            .await?;
        let probe = async {
            tracing::info!(
                host,
                port,
                phase = "connect",
                "preparing live TUN upstream switch"
            );
            let stream = match endpoint.carrier {
                proxy_core::upstream::Carrier::Tcp => {
                    proxy_core::transport::connect_tcp_addresses(&addresses, endpoint.port)
                        .await?
                        .into()
                }
                proxy_core::upstream::Carrier::Quic => {
                    proxy_core::upstream::CarrierStream::Quic(Box::new(
                        proxy_core::quic::connect_addresses(
                            &endpoint.host,
                            endpoint.port,
                            &addresses,
                        )
                        .await?,
                    ))
                }
            };
            tracing::info!(host, port, carrier = ?stream.carrier(), local = ?stream.local_addr().ok(), peer = ?stream.peer_addr().ok(), "live TUN upstream reachability confirmed");
            if udp_enabled {
                tracing::info!(
                    host,
                    port,
                    phase = "udp_preflight",
                    "preparing live TUN upstream switch"
                );
                let session = proxy_core::session::NativeSession::from_stream_with_protocol(
                    "",
                    0,
                    proxy_core::ProxyTransport::UdpAssociate,
                    stream,
                    WireProtocol::configured()?,
                )
                .await
                .map_err(io::Error::other)?;
                super::udp::confirm_native_udp(session, host, port)
                    .await
                    .map_err(io::Error::other)?;
            }
            Ok::<_, io::Error>(())
        };
        // This is a UI reachability probe, not the relay's TCP retry policy.
        // Never publish a node whose probe failed or outlived this operation.
        let seconds = if udp_enabled { 12 } else { 5 };
        tokio::time::timeout(std::time::Duration::from_secs(seconds), probe)
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("new upstream readiness probe exceeded {seconds} seconds"),
                )
            })??;
        tracing::info!(
            host,
            port,
            udp_enabled,
            elapsed_ms = started.elapsed().as_millis(),
            "live TUN upstream preparation confirmed"
        );
        Ok(prepared)
    }
}

/// Settings for routing local device traffic through the client SOCKS5 port.
#[derive(Clone, Debug)]
pub struct TunConfig {
    pub bypass: TunBypassController,
    /// Fake-IP allocations shared by every route generation of this logical
    /// TUN session. Reusing them is required for application DNS caches to
    /// remain valid during an upstream hot switch.
    pub virtual_dns_state: TunVirtualDnsState,
    /// Allocate synthetic DNS addresses only when explicitly enabled.
    pub fake_ip: bool,
    /// Primary resolver reached through the proxy for DNS queries to the TUN portal.
    pub dns_server: IpAddr,
    dns_server_override: Option<IpAddr>,
    explicit_proxied_dns_servers: Option<Vec<IpAddr>>,
    direct_dns_fallback: IpAddr,
    pub ipv6_enabled: bool,
    pub mtu: u16,
    /// Require a successful end-to-end SOCKS5 UDP readiness check before
    /// changing system routes.
    pub udp_enabled: bool,
    /// Relay non-DNS UDP directly when SOCKS5 UDP is disabled. When false,
    /// captured non-DNS UDP is blocked instead.
    pub udp_direct_fallback: bool,
    /// Remote proxy endpoint whose resolved addresses must never enter TUN.
    pub remote_endpoint: Option<(String, u16)>,
    /// Directory for virtual-DNS persistence. Only used when the TUN session
    /// runs outside this process and therefore cannot inherit
    /// `virtual_dns_state`.
    pub cache_dir: Option<std::path::PathBuf>,
}

impl TunConfig {
    pub fn new(user_processes: impl IntoIterator<Item = String>) -> io::Result<Self> {
        Ok(Self {
            bypass: TunBypassController::new(user_processes)?,
            virtual_dns_state: TunVirtualDnsState::default(),
            fake_ip: false,
            dns_server: DEFAULT_TUN_DNS_SERVER,
            dns_server_override: None,
            explicit_proxied_dns_servers: None,
            direct_dns_fallback: DEFAULT_DIRECT_TUN_DNS_FALLBACK,
            ipv6_enabled: false,
            mtu: tun2proxy::DEFAULT_MTU,
            udp_enabled: false,
            udp_direct_fallback: false,
            remote_endpoint: None,
            cache_dir: None,
        })
    }

    /// Add the proxy-everything server endpoint as a route-level bypass.
    ///
    /// The local SOCKS5 listener opens its own connection to this endpoint. If
    /// that connection is captured, it returns to the same listener and loops.
    pub fn with_remote_endpoint(mut self, host: impl Into<String>, port: u16) -> Self {
        self.remote_endpoint = Some((host.into(), port));
        self
    }

    /// Reuse fake-IP allocations owned by the surrounding client handle.
    pub fn with_virtual_dns_state(mut self, state: TunVirtualDnsState) -> Self {
        self.virtual_dns_state = state;
        self
    }

    /// Use Fake-IP DNS instead of real answers resolved through the proxy.
    pub fn with_fake_ip(mut self, enabled: bool) -> Self {
        self.fake_ip = enabled;
        self
    }

    /// DNS strategy for captured traffic that does not match process bypass.
    /// Explicitly bypassed DNS uses the physical interface independently.
    pub fn dns_mode(&self) -> ArgDns {
        if self.fake_ip {
            ArgDns::Virtual
        } else {
            // Direct DNS can return unusable destinations even when subsequent
            // connections are proxied. Only explicitly bypassed DNS may use the
            // physical interface; a shared OS resolver is not a bypass match.
            ArgDns::OverTcp
        }
    }

    pub fn with_dns_server(self, server: IpAddr) -> Self {
        self.with_dns_server_override(Some(server))
    }

    /// An explicit resolver also retains its existing role as a last-resort direct fallback.
    pub fn with_dns_server_override(mut self, server: Option<IpAddr>) -> Self {
        self.dns_server_override = server;
        self.explicit_proxied_dns_servers = None;
        self.dns_server = server.unwrap_or(DEFAULT_TUN_DNS_SERVER);
        self.direct_dns_fallback = server.unwrap_or(DEFAULT_DIRECT_TUN_DNS_FALLBACK);
        self
    }

    pub fn with_proxied_dns_servers(mut self, servers: Vec<IpAddr>) -> Self {
        if let Some(&first) = servers.first() {
            self.dns_server = first;
            self.explicit_proxied_dns_servers = Some(servers);
        }
        self
    }

    pub fn direct_dns_fallback(&self) -> IpAddr {
        self.direct_dns_fallback
    }

    /// Primary address tun2proxy resolves through the proxy.
    pub fn proxied_dns_addr(&self) -> IpAddr {
        if self.fake_ip {
            self.direct_dns_fallback
        } else {
            self.dns_server
        }
    }

    /// Ordered upstream resolvers tun2proxy resolves through the proxy.
    pub fn proxied_dns_servers(&self) -> Vec<IpAddr> {
        if let Some(servers) = &self.explicit_proxied_dns_servers
            && !servers.is_empty()
        {
            return servers.clone();
        }
        proxied_dns_servers_for(self.dns_server_override, self.fake_ip)
    }

    #[cfg(target_os = "macos")]
    pub fn with_direct_dns_fallback(mut self, fallback: IpAddr) -> Self {
        self.direct_dns_fallback = fallback;
        self
    }

    /// Proxy non-DNS UDP through SOCKS5 when enabled. When disabled, keep DNS
    /// available through proxied TCP (or the opt-in virtual resolver). Other
    /// captured UDP is blocked unless direct fallback is explicitly enabled.
    pub fn with_udp_enabled(mut self, enabled: bool) -> Self {
        self.udp_enabled = enabled;
        self
    }

    /// Choose whether disabling SOCKS5 UDP falls back to direct UDP or blocks
    /// captured non-DNS UDP entirely.
    pub fn with_udp_direct_fallback(mut self, enabled: bool) -> Self {
        self.udp_direct_fallback = enabled;
        self
    }

    /// Enable IPv6 DNS answers and the managed desktop IPv6 default route.
    /// A platform-owned device keeps its own capture routes and can still
    /// deliver IPv6 packets independently of this DNS policy.
    pub fn with_ipv6_enabled(mut self, enabled: bool) -> Self {
        self.ipv6_enabled = enabled;
        self
    }

    /// Override the TUN MTU supplied by the platform interface owner.
    pub fn with_mtu(mut self, mtu: u16) -> Self {
        self.mtu = mtu;
        self
    }

    /// Directory an out-of-process TUN session persists its fake-IP mappings in.
    pub fn with_cache_dir(mut self, directory: impl Into<std::path::PathBuf>) -> Self {
        self.cache_dir = Some(directory.into());
        self
    }
}

#[cfg(unix)]
type PlatformTunFd = Option<OwnedFd>;
#[cfg(not(unix))]
type PlatformTunFd = Option<()>;

/// Return the current executable's file name in the same normalized form used
/// by `tun2proxy` process matching.
pub fn current_process_name() -> io::Result<String> {
    let executable = std::env::current_exe()?;
    let file_name = executable.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "current executable has no file name: {}",
                executable.display()
            ),
        )
    })?;
    let name = tun2proxy::normalize_process_name(&file_name.to_string_lossy());
    if name.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "current executable has an empty process name",
        ));
    }
    Ok(name)
}

/// One grouped executable row for the Windows application picker.
#[derive(Clone, Debug, serde::Serialize)]
pub struct RunningProcessInfo {
    /// Normalized executable basename used by the TUN policy.
    pub name: String,
    /// Original-cased executable basename presented by the process picker.
    pub display_name: String,
    /// Installed-app names that can also be used to find this executable.
    pub aliases: Vec<String>,
    /// Whether Windows app registration or a Start Menu shortcut advertises it.
    pub installed: bool,
    /// All live PIDs with this executable basename.
    pub pids: Vec<u32>,
    /// Distinct executable paths visible to the current security token.
    pub executable_paths: Vec<String>,
    /// Per-PID parent relationship used to render Task Manager-style trees.
    pub instances: Vec<RunningProcessInstance>,
    /// Base64-encoded 32x32 PNG extracted from the executable by Windows Shell.
    pub icon_png_base64: Option<String>,
}

/// One live process instance within an executable-name group.
#[derive(Clone, Debug, serde::Serialize)]
pub struct RunningProcessInstance {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub executable_path: Option<String>,
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
#[derive(Default)]
struct RunningProcessGroup {
    display_name: String,
    /// Alternate names and registration state come from Windows app
    /// registration, which has no macOS equivalent.
    #[cfg(target_os = "windows")]
    aliases: BTreeSet<String>,
    #[cfg(target_os = "windows")]
    installed: bool,
    pids: BTreeSet<u32>,
    executable_paths: BTreeSet<String>,
    instances: Vec<RunningProcessInstance>,
}

/// List live and registered executables with context for the Windows picker.
#[cfg(target_os = "windows")]
pub fn running_processes() -> Vec<RunningProcessInfo> {
    use base64::Engine;

    let system = sysinfo::System::new_all();
    let mut grouped = BTreeMap::<String, RunningProcessGroup>::new();
    for process in system.processes().values() {
        let raw_name = process.name().to_string_lossy();
        let name = tun2proxy::normalize_process_name(&raw_name);
        if name.is_empty() {
            continue;
        }
        let display_name = process_display_name(&raw_name);
        let pid = process.pid().as_u32();
        let executable_path = process
            .exe()
            .map(|path| path.to_string_lossy().into_owned());
        let group = grouped.entry(name).or_insert_with(|| RunningProcessGroup {
            display_name,
            ..RunningProcessGroup::default()
        });
        group.pids.insert(pid);
        if let Some(path) = &executable_path {
            group.executable_paths.insert(path.clone());
        }
        group.instances.push(RunningProcessInstance {
            pid,
            // ToolHelp retains a creator PID after exit. Keep the picker in
            // sync with the socket matcher when Windows has reused that PID.
            parent_pid: process
                .parent()
                .and_then(|pid| system.process(pid))
                .filter(|parent| {
                    parent.start_time() <= process.start_time() || process.start_time() == 0
                })
                .map(|parent| parent.pid().as_u32()),
            executable_path,
        });
    }
    if let Ok(current) = current_process_name() {
        let pid = std::process::id();
        let group = grouped
            .entry(current.clone())
            .or_insert_with(|| RunningProcessGroup {
                display_name: process_display_name(&current),
                ..RunningProcessGroup::default()
            });
        if group.display_name.is_empty() {
            group.display_name = current;
        }
        if group.pids.insert(pid) {
            let executable_path = std::env::current_exe()
                .ok()
                .map(|path| path.to_string_lossy().into_owned());
            if let Some(path) = &executable_path {
                group.executable_paths.insert(path.clone());
            }
            group.instances.push(RunningProcessInstance {
                pid,
                parent_pid: None,
                executable_path,
            });
        }
    }
    for installed in super::windows_apps::installed_processes() {
        let group = grouped
            .entry(installed.name)
            .or_insert_with(|| RunningProcessGroup {
                display_name: installed.display_name.clone(),
                ..RunningProcessGroup::default()
            });
        if group.display_name.is_empty() {
            group.display_name = installed.display_name;
        }
        group.aliases.extend(installed.aliases);
        group.executable_paths.extend(installed.executable_paths);
        group.installed = true;
    }
    grouped
        .into_iter()
        .map(|(name, mut group)| {
            group.instances.sort_by_key(|instance| instance.pid);
            let executable_paths = group.executable_paths.into_iter().collect::<Vec<_>>();
            // Avoid extracting hundreds of Shell icons eagerly for dormant
            // installed applications. Live rows retain their icons; dormant
            // rows are still searchable by name, alias, and executable path.
            let icon_png_base64 = (!group.pids.is_empty())
                .then(|| {
                    executable_paths.first().and_then(|path| {
                        super::windows_icon::executable_icon_png(std::path::Path::new(path))
                    })
                })
                .flatten()
                .map(|icon| base64::engine::general_purpose::STANDARD.encode(icon));
            RunningProcessInfo {
                name,
                display_name: group.display_name,
                aliases: group.aliases.into_iter().collect(),
                installed: group.installed,
                pids: group.pids.into_iter().collect(),
                executable_paths,
                instances: group.instances,
                icon_png_base64,
            }
        })
        .collect()
}

#[cfg(target_os = "windows")]
fn process_display_name(name: &str) -> String {
    let trimmed = name.trim();
    trimmed
        .get(..trimmed.len().saturating_sub(4))
        .filter(|_| trimmed.to_ascii_lowercase().ends_with(".exe"))
        .unwrap_or(trimmed)
        .to_string()
}

/// List live executables owned by the current user for the macOS picker.
///
/// Only this user's processes are offered. `proc_pidpath` needs root to read
/// another user's process, and the GUI deliberately stays unprivileged, so
/// including system-owned rows would produce entries with no resolvable name.
/// Those processes are also not the ones a user wants to route around.
///
/// There are no icons or installed-application rows here. macOS keeps its icons
/// inside `.app` bundles rather than in the executable, and a dormant app has no
/// pid to enumerate, so the list is live processes only.
#[cfg(target_os = "macos")]
pub fn running_processes() -> Vec<RunningProcessInfo> {
    let current_uid = unsafe { libc::getuid() };
    let mut grouped = BTreeMap::<String, RunningProcessGroup>::new();

    for pid in live_pids() {
        // Skip other users' processes before the more expensive path lookup.
        let Some(info) = process_bsdinfo(pid) else {
            continue;
        };
        if info.pbi_uid != current_uid {
            continue;
        }
        let Some(executable_path) = executable_path(pid) else {
            continue;
        };
        let Some(raw_name) = std::path::Path::new(&executable_path)
            .file_name()
            .and_then(|name| name.to_str())
        else {
            continue;
        };
        let name = tun2proxy::normalize_process_name(raw_name);
        if name.is_empty() {
            continue;
        }

        let group = grouped.entry(name).or_insert_with(|| RunningProcessGroup {
            display_name: raw_name.to_string(),
            ..RunningProcessGroup::default()
        });
        group.pids.insert(pid);
        group.executable_paths.insert(executable_path.clone());
        group.instances.push(RunningProcessInstance {
            pid,
            // Present so the UI can render the same launcher/child trees it does
            // on Windows; selecting a parent covers its descendants because the
            // matcher walks the ancestor chain.
            parent_pid: (info.pbi_ppid != 0).then_some(info.pbi_ppid),
            executable_path: Some(executable_path),
        });
    }

    grouped
        .into_iter()
        .map(|(name, mut group)| {
            group.instances.sort_by_key(|instance| instance.pid);
            RunningProcessInfo {
                name,
                display_name: group.display_name,
                aliases: Vec::new(),
                installed: false,
                pids: group.pids.into_iter().collect(),
                executable_paths: group.executable_paths.into_iter().collect(),
                instances: group.instances,
                icon_png_base64: None,
            }
        })
        .collect()
}

/// Every PID currently visible to this process.
#[cfg(target_os = "macos")]
fn live_pids() -> Vec<u32> {
    // SAFETY: a null buffer asks only for the required size, which is the
    // documented way to size the real call.
    let needed = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return Vec::new();
    }
    // Processes can start between sizing and reading, so ask for headroom rather
    // than truncating the table on a busy system.
    let capacity = needed as usize * 2;
    let mut pids = vec![0i32; capacity];
    let size = (capacity * std::mem::size_of::<i32>()) as libc::c_int;
    // SAFETY: the buffer is valid for `size` bytes and the call writes at most
    // that many, returning the byte count actually used.
    let written = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), size) };
    if written <= 0 {
        return Vec::new();
    }
    pids.truncate(written as usize);
    pids.into_iter()
        .filter(|pid| *pid > 0)
        .map(|pid| pid as u32)
        .collect()
}

/// Read the BSD info block of `pid`, carrying its owning uid and parent.
#[cfg(target_os = "macos")]
fn process_bsdinfo(pid: u32) -> Option<libc::proc_bsdinfo> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: the destination is a correctly sized, writable `proc_bsdinfo` and
    // the flavor matches it. A short write is rejected below.
    let written = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if written != size {
        return None;
    }
    // SAFETY: the call reported a complete write of the struct.
    Some(unsafe { info.assume_init() })
}

/// Resolve the full executable path of `pid`.
#[cfg(target_os = "macos")]
fn executable_path(pid: u32) -> Option<String> {
    let mut buffer = vec![0u8; 4 * libc::PATH_MAX as usize];
    // SAFETY: the buffer is valid for `buffer.len()` bytes and the call writes at
    // most that many, returning the count used.
    let length = unsafe {
        libc::proc_pidpath(
            pid as libc::c_int,
            buffer.as_mut_ptr().cast(),
            buffer.len() as u32,
        )
    };
    if length <= 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&buffer[..length as usize]).into_owned())
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn running_processes() -> Vec<RunningProcessInfo> {
    Vec::new()
}

/// List unique live and registered executable names for the process picker.
///
/// Implemented on Windows and macOS. Linux returns an empty list even though
/// `tun2proxy` matches processes there: manually configured names still work, but
/// no enumeration is wired up for it.
#[cfg(any(target_os = "windows", target_os = "macos"))]
pub fn running_process_names() -> Vec<String> {
    running_processes()
        .into_iter()
        .map(|process| process.name)
        .collect()
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn running_process_names() -> Vec<String> {
    Vec::new()
}

/// Whether the current Windows process has the administrator token required
/// to create the adapter and change system routes.
#[cfg(target_os = "windows")]
pub fn is_elevated() -> io::Result<bool> {
    tun2proxy::windows_elevation::is_elevated()
}

/// Relaunch the current Windows GUI through UAC for a TUN handoff.
#[cfg(target_os = "windows")]
pub fn relaunch_elevated_for_tun() -> io::Result<()> {
    tun2proxy::windows_elevation::relaunch_gui_elevated(["--enable-tun".into()])
}

/// Start the TUN device and route it to the already-bound local SOCKS5 port.
pub async fn run(
    local_port: u16,
    config: TunConfig,
    shutdown_token: CancellationToken,
) -> io::Result<usize> {
    run_with_ready(local_port, config, shutdown_token, None).await
}

/// Start TUN capture and optionally report when adapter and route setup is
/// complete. The readiness signal is used by FFI/UI callers to avoid showing a
/// successful state while Windows setup is still pending or has already failed.
pub async fn run_with_ready(
    local_port: u16,
    config: TunConfig,
    shutdown_token: CancellationToken,
    ready: Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
) -> io::Result<usize> {
    #[cfg(target_os = "macos")]
    let journal = match super::macos_dns_restore::DnsJournal::begin() {
        Ok(journal) => journal,
        Err(error) => {
            if let Some(ready) = ready {
                let _ = ready.send(Err(error.to_string()));
            }
            return Err(error);
        }
    };
    let result = run_with_ready_inner(local_port, config, shutdown_token, ready, None).await;
    #[cfg(target_os = "macos")]
    if let Err(source) = journal.restore() {
        // Keep a route teardown failure terminal. A journaled settings failure can be
        // retried from the journal after the privileged worker exits.
        if result.as_ref().is_err_and(|e| {
            e.get_ref()
                .is_some_and(|e| e.is::<TunNetworkTeardownError>())
        }) {
            return result;
        }
        return Err(io::Error::other(
            super::macos_dns_restore::PendingDnsRestore { source },
        ));
    }
    result
}

/// Forward an Android/iOS TUN interface that was established by the platform
/// VPN API. The supplied descriptor is owned by this call and remains open for
/// the complete forwarding lifetime.
#[cfg(unix)]
pub async fn run_with_ready_on_fd(
    local_port: u16,
    config: TunConfig,
    tun_fd: OwnedFd,
    shutdown_token: CancellationToken,
    ready: Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
) -> io::Result<usize> {
    run_with_ready_inner(local_port, config, shutdown_token, ready, Some(tun_fd)).await
}

async fn run_with_ready_inner(
    local_port: u16,
    config: TunConfig,
    shutdown_token: CancellationToken,
    mut ready: Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
    tun_fd: PlatformTunFd,
) -> io::Result<usize> {
    install_tun_log_bridge();
    if config.udp_enabled
        && let Err(error) = validate_local_socks5_udp(local_port).await
    {
        if let Some(ready) = ready.take() {
            let _ = ready.send(Err(error.to_string()));
        }
        return Err(error);
    }
    let proxy = ProxyParameters::try_from(format!("socks5://127.0.0.1:{local_port}").as_str())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let platform_owned_tun = tun_fd.is_some();
    let proxied_dns_servers = config.proxied_dns_servers();
    config
        .bypass
        .set_proxied_dns_servers(proxied_dns_servers.clone())?;
    #[cfg(windows)]
    let (_egress, physical_egress) = {
        let routes = config.bypass.upstream_routes.clone();
        proxy_core::transport::WindowsEndpointEgress::begin_with_routes(move |address, reply| {
            routes.request_endpoint_route(address, reply)
        })?
    };
    let mut args = Args {
        proxy,
        // Android's VpnService already owns addresses, routes, DNS, and the
        // per-application policy. Desktop platforms remain managed here.
        setup: !platform_owned_tun,
        // DNS stays inside the proxy even when ordinary UDP is disabled.
        // tun2proxy handles explicitly bypassed DNS on the physical interface.
        dns: config.dns_mode(),
        dns_addr: config.proxied_dns_addr(),
        direct_dns_fallback: Some(config.direct_dns_fallback()),
        proxied_dns: Some(config.bypass.proxied_dns_resolver()),
        udp_strategy: tun_udp_strategy(config.udp_enabled, config.udp_direct_fallback),
        ipv6_enabled: config.ipv6_enabled,
        mtu: config.mtu,
        max_sessions: EMBEDDED_TUN_MAX_SESSIONS,
        tcp_read_buffer_size: EMBEDDED_TUN_TCP_READ_BUFFER,
        bypass_process: config.bypass.effective_processes(),
        #[cfg(windows)]
        upstream_bypass: Some(
            config
                .bypass
                .upstream_routes
                .clone()
                .with_physical_egress(physical_egress),
        ),
        ..Args::default()
    };

    // Keep synchronized with ProxyVpnService.VIRTUAL_DNS. Android probes each
    // VPN DNS address with opportunistic DNS-over-TLS; tun2proxy must fail that
    // private portal probe locally so netd immediately uses plain DNS.
    #[cfg(target_os = "android")]
    if platform_owned_tun {
        args.virtual_dns_portals.push(ANDROID_VIRTUAL_DNS_PORTAL);
    }

    let route_bypass = if platform_owned_tun {
        Vec::new()
    } else {
        resolve_remote_addresses(config.remote_endpoint.as_ref()).await?
    };
    // From here to the end of the session tun2proxy answers this process's
    // own port-53 traffic through its physical DNS relay, whatever server a
    // query names. A platform VPN keeps this process's sockets off the tunnel
    // instead, so nothing of the kind happens there.
    let _dns_capture = (!platform_owned_tun).then(proxy_core::dns::PlaintextDnsCapture::begin);
    for address in &route_bypass {
        args.bypass.push(
            address
                .to_string()
                .parse()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
        );
    }

    #[cfg(unix)]
    if let Some(tun_fd) = tun_fd {
        args.tun_fd = Some(tun_fd.into_raw_fd());
        args.close_fd_on_drop = Some(true);
    }

    tracing::info!(
        local_port,
        tun_proxy = %format_args!("socks5://127.0.0.1:{local_port}"),
        mtu = config.mtu,
        ipv6_enabled = config.ipv6_enabled,
        udp_strategy = ?args.udp_strategy,
        dns = ?args.dns,
        dns_addr = %args.dns_addr,
        proxied_dns_servers = ?proxied_dns_servers,
        direct_dns_fallback = %config.direct_dns_fallback(),
        virtual_dns_portals = ?args.virtual_dns_portals,
        route_bypass = ?route_bypass,
        bypass_processes = ?args.bypass_process,
        platform_owned_tun,
        "starting TUN traffic capture with mandatory loop prevention"
    );

    args.icmp_echo = true;
    match ready {
        Some(ready) => {
            tun2proxy::general_run_async_with_process_bypass_and_ready_and_virtual_dns(
                args,
                config.mtu,
                cfg!(target_os = "macos"),
                shutdown_token,
                config.bypass.process_bypass(),
                ready,
                config.virtual_dns_state,
            )
            .await
        }
        None => {
            tun2proxy::general_run_async_with_process_bypass_and_virtual_dns(
                args,
                config.mtu,
                cfg!(target_os = "macos"),
                shutdown_token,
                config.bypass.process_bypass(),
                config.virtual_dns_state,
            )
            .await
        }
    }
}

/// Choose the UDP policy for a TUN session.
///
/// A direct relay must leave through the physical interface, or the TUN catch-all
/// route captures it again and the datagram loops back into the tunnel.
/// `tun2proxy` arranges that by binding the relay socket, which is implemented on
/// every desktop platform, so `Direct` is available wherever the caller asks for
/// it.
fn tun_udp_strategy(udp_enabled: bool, udp_direct_fallback: bool) -> ArgUdpStrategy {
    if udp_enabled {
        return ArgUdpStrategy::Proxy;
    }
    if udp_direct_fallback {
        return ArgUdpStrategy::Direct;
    }
    ArgUdpStrategy::Block
}

/// Verify the complete TUN UDP path before Wintun changes the default route.
///
/// A successful SOCKS5 UDP ASSOCIATE reply means the local listener reached the
/// remote proxy server and received its readiness byte. No user datagram is
/// sent and closing the TCP control connection immediately releases the probe.
async fn validate_local_socks5_udp(local_port: u16) -> io::Result<()> {
    const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(12);
    let probe = async {
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", local_port)).await?;
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut method = [0_u8; 2];
        stream.read_exact(&mut method).await?;
        if method != [0x05, 0x00] {
            return Err(io::Error::other(format!(
                "local SOCKS5 listener rejected the TUN UDP preflight authentication: \
                 {method:02x?}"
            )));
        }

        // UDP ASSOCIATE for an unspecified endpoint lets the TUN relay pin the
        // first real datagram source later. The probe stops after the reply.
        stream
            .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        let mut reply = [0_u8; 4];
        if let Err(error) = stream.read_exact(&mut reply).await {
            if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "UDP preflight failed: the remote proxy closed the association before \
                     readiness. Upgrade and restart http-proxy-server with the same release as \
                     this client, or disable SOCKS5 UDP for TCP-only operation",
                ));
            }
            return Err(error);
        }
        if reply[0] != 0x05 {
            return Err(io::Error::other(format!(
                "UDP preflight received invalid SOCKS version {:#x}",
                reply[0]
            )));
        }
        if reply[1] != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "UDP preflight was rejected with SOCKS5 status {:#x}; verify remote UDP \
                     support, firewall policy, and any upstream SOCKS5 UDP relay",
                    reply[1]
                ),
            ));
        }
        tracing::info!(
            local_port,
            "TUN UDP preflight confirmed end-to-end association readiness"
        );
        Ok(())
    };

    tokio::time::timeout(PROBE_TIMEOUT, probe)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "UDP preflight timed out before the remote proxy confirmed association readiness",
            )
        })?
}

async fn resolve_remote_addresses(endpoint: Option<&(String, u16)>) -> io::Result<Vec<IpAddr>> {
    // tun2proxy answers a bypassed process's port-53 traffic with its own
    // physical DNS relay, whatever server the query was addressed to.
    if let Ok(policy) = proxy_core::transport::endpoint_dns()
        && policy.has_plaintext_resolvers()
    {
        tracing::warn!(
            %policy,
            "udp:// endpoint resolvers are answered by the TUN's physical DNS relay while TUN \
             is active; use https:// resolvers with TUN"
        );
    }
    let Some((host, port)) = endpoint else {
        return Ok(Vec::new());
    };
    let endpoint = proxy_core::upstream::UpstreamAddress::from_host(host, *port)
        .map_err(proxy_core::upstream::address_error)?;
    // The bypass routes must cover the addresses the carriers dial, which
    // come from the same endpoint cache.
    let addresses = proxy_core::transport::resolve_endpoint_addresses(&endpoint.host)
        .await?
        .iter()
        .copied()
        .filter(|address| !address.is_loopback() && !address.is_unspecified())
        .collect::<IpSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if addresses.is_empty() && endpoint.host.parse::<IpAddr>().is_err() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("remote proxy endpoint {host}:{port} resolved to no routable address"),
        ));
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The picker is only useful if it can actually see this user's applications
    /// without privileges, and if every row it offers is a name the TUN policy
    /// would accept.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_picker_lists_this_users_processes_with_usable_names() {
        let processes = running_processes();
        assert!(
            !processes.is_empty(),
            "the picker must find live processes for the current user"
        );

        for process in &processes {
            assert_eq!(
                process.name,
                tun2proxy::normalize_process_name(&process.name),
                "picker rows must already be normalized so a selection matches"
            );
            assert!(
                !process.pids.is_empty(),
                "a listed row must have a live pid"
            );
            assert_eq!(
                process.pids.len(),
                process.instances.len(),
                "every pid needs an instance row for the process tree"
            );
        }

        // The test binary itself is running, so it must appear.
        let current = current_process_name().unwrap();
        assert!(
            processes.iter().any(|process| process.name == current),
            "`{current}` is running but was not listed"
        );
    }

    #[test]
    fn current_process_cannot_be_removed_from_bypass_policy() {
        let controller = TunBypassController::new(["browser.exe".to_string()]).unwrap();
        let current = current_process_name().unwrap();
        assert!(controller.effective_processes().contains(&current));

        controller.set_user_processes(["curl.exe".to_string()]);
        let updated = controller.effective_processes();
        assert!(updated.contains(&current));
        assert!(updated.contains(&"curl".to_string()));
        assert!(!updated.contains(&"browser".to_string()));
    }

    #[test]
    fn tun_udp_policy_selects_proxy_direct_or_block() {
        let config = TunConfig::new([]).unwrap();
        assert_eq!(
            tun_udp_strategy(config.udp_enabled, config.udp_direct_fallback),
            ArgUdpStrategy::Block
        );
        assert_eq!(tun_udp_strategy(true, true), ArgUdpStrategy::Proxy);
        assert_eq!(tun_udp_strategy(true, false), ArgUdpStrategy::Proxy);

        // Every desktop platform can bind the direct relay to the physical
        // interface, so the fallback is honoured rather than downgraded.
        assert_eq!(tun_udp_strategy(false, true), ArgUdpStrategy::Direct);
    }

    #[test]
    fn tun_log_bridge_rejects_per_packet_trace_events() {
        use log::Log;

        let trace = log::Metadata::builder()
            .level(log::Level::Trace)
            .target("ipstack")
            .build();
        let debug = log::Metadata::builder()
            .level(log::Level::Debug)
            .target("tun2proxy")
            .build();

        assert!(!TUN_LOG_BRIDGE.enabled(&trace));
        assert!(TUN_LOG_BRIDGE.enabled(&debug));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn detailed_process_list_groups_the_current_executable_and_pid() {
        let current = current_process_name().unwrap();
        let process = running_processes()
            .into_iter()
            .find(|process| process.name == current)
            .expect("current executable must be listed");
        assert!(process.pids.contains(&std::process::id()));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn process_display_name_preserves_game_name_casing() {
        assert_eq!(
            process_display_name("League of Legends.EXE"),
            "League of Legends"
        );
        assert_eq!(
            process_display_name("RiotClientServices"),
            "RiotClientServices"
        );
    }

    #[tokio::test]
    async fn remote_proxy_ip_becomes_a_route_bypass() {
        let addresses = resolve_remote_addresses(Some(&("203.0.113.10".to_string(), 1081)))
            .await
            .unwrap();
        assert_eq!(addresses, vec!["203.0.113.10".parse::<IpAddr>().unwrap()]);
        assert!(
            resolve_remote_addresses(Some(&("quic://127.0.0.1".into(), 10811)))
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn udp_preflight_explains_a_legacy_remote_eof() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut hello = [0_u8; 3];
            stream.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello, [0x05, 0x01, 0x00]);
            stream.write_all(&[0x05, 0x00]).await.unwrap();
            let mut associate = [0_u8; 10];
            stream.read_exact(&mut associate).await.unwrap();
            assert_eq!(associate[1], 0x03);
            // A pre-UDP proxy server closes here without a readiness-backed
            // SOCKS5 response, matching the failure seen against old servers.
        });

        let error = validate_local_socks5_udp(port).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(
            error
                .to_string()
                .contains("Upgrade and restart http-proxy-server")
        );
        server.await.unwrap();
    }
}
