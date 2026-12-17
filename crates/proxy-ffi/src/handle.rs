//! ProxyHandle and lifecycle management.

use std::ffi::{CStr, CString, c_char, c_int};
use std::future::Future;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::{io, ptr};

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
use proxy_client::cli_config::SystemProxyGuard;
#[cfg(target_os = "android")]
use proxy_client::client::tun::run_with_ready_on_fd;
use proxy_client::client::tun::{
    TunBypassController, TunConfig, TunVirtualDnsState, current_process_name, run_with_ready,
    running_process_names, running_processes,
};
use proxy_client::client::{
    ClientConfig, ClientRuntimeConfig, ListenerDrain, run_client_with_listener_runtime_config,
};
use proxy_core::util::error_report;
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::logging::send_log;
use crate::types::{
    ProxyConfig, ProxyConfigV2, ProxyConfigV3, ProxyConfigV4, ProxyConfigV5, ProxyConfigV7,
    ProxyConfigV8, ProxyResult,
};

const LOOPBACK_LISTEN_HOST: &str = "127.0.0.1";
const LAN_LISTEN_HOST: &str = "0.0.0.0";

/// How long to wait for adapter and route setup that needs no user interaction.
const TUN_READY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// How long a stop waits for TUN route/DNS restoration or the listener task.
/// Expiry is a retryable stop failure; ownership of the worker is retained.
const STOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// How long to wait when setup is gated on an authorization prompt.
///
/// The macOS helper cannot report readiness until the user has answered the
/// administrator dialog, so the unattended bound would expire while that dialog
/// is still on screen. Callers run this off the UI thread, so the switch simply
/// stays pending until the user responds.
#[cfg(target_os = "macos")]
const PRIVILEGED_TUN_READY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// Opaque handle to the proxy client.
pub struct ProxyHandle {
    pub(crate) runtime: Runtime,
    pub(crate) cancel_token: Option<CancellationToken>,
    pub(crate) drain: ListenerDrain,
    local_only: bool,
    listener_task: Option<tokio::task::JoinHandle<()>>,
    pub(crate) running: Arc<AtomicBool>,
    pub(crate) local_port: u16,
    pub(crate) http_client: Mutex<Option<reqwest::Client>>,
    tun_bypass: Arc<Mutex<Option<TunBypassController>>>,
    local_process_bypass: proxy_client::client::tun::ProcessBypass,
    tun_lifecycle: Mutex<TunLifecycle>,
    tun_running: Arc<AtomicBool>,
    tun_generation: Arc<AtomicU64>,
    tun_virtual_dns: TunVirtualDnsState,
    force_proxy: Arc<AtomicBool>,
    remote_endpoint: Mutex<Option<(String, u16)>>,
    last_error: Arc<Mutex<Option<String>>>,
    udp_enabled: AtomicBool,
    tun_udp_direct_fallback: AtomicBool,
    tun_fake_ip: AtomicBool,
    tun_dns_server: Mutex<Option<IpAddr>>,
    /// Retained so an out-of-process TUN session can persist its own fake-IP
    /// mappings; the in-process state is loaded from here at startup.
    cache_dir: Mutex<Option<PathBuf>>,
    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    system_proxy_guard: Arc<Mutex<Option<SystemProxyGuard>>>,
}

#[derive(Clone, Copy, Debug)]
struct TunOutboundPolicy {
    force_proxy: bool,
}

#[derive(Default)]
struct TunLifecycle {
    cancel_token: Option<CancellationToken>,
    stopped: Option<tokio::sync::oneshot::Receiver<io::Result<()>>>,
    failure: Option<io::Error>,
}

impl TunLifecycle {
    async fn stop(&mut self, timeout: Option<std::time::Duration>) -> Result<bool, String> {
        #[cfg(target_os = "macos")]
        if self
            .failure
            .as_ref()
            .and_then(io::Error::get_ref)
            .is_some_and(|e| e.is::<proxy_client::client::macos_dns_restore::PendingDnsRestore>())
        {
            proxy_client::client::macos_tun::recover_dns()
                .await
                .map_err(|e| e.to_string())?;
            self.failure = None;
        }
        if let Some(error) = &self.failure {
            return Err(error.to_string());
        }
        let active = self.cancel_token.is_some() || self.stopped.is_some();
        if let Some(token) = &self.cancel_token {
            token.cancel();
        }
        if let Some(stopped) = &mut self.stopped {
            let result = match timeout {
                Some(timeout) => tokio::time::timeout(timeout, stopped).await.map_err(|_| {
                    "Timed out waiting for TUN route and DNS cleanup to finish".to_string()
                })?,
                None => stopped.await,
            };
            self.stopped = None;
            if let Err(error) = result.unwrap_or_else(|_| {
                Err(io::Error::other(
                    "TUN worker ended without confirming route and DNS cleanup",
                ))
            }) {
                let message = error.to_string();
                self.failure = Some(error);
                return Err(message);
            }
        }
        self.cancel_token = None;
        Ok(active)
    }
}

/// Create a new proxy handle.
///
/// # Safety
/// Returns a pointer to ProxyHandle that must be freed with `proxy_destroy`.
#[unsafe(no_mangle)]
pub extern "C" fn proxy_create() -> *mut ProxyHandle {
    crate::init_process_policy();
    let runtime = match crate::runtime::build() {
        Ok(rt) => rt,
        Err(e) => {
            send_log(4, &format!("Failed to create runtime: {}", e));
            return ptr::null_mut();
        }
    };

    Box::into_raw(Box::new(ProxyHandle {
        runtime,
        cancel_token: None,
        drain: ListenerDrain::default(),
        local_only: false,
        listener_task: None,
        running: Arc::new(AtomicBool::new(false)),
        local_port: 0,
        http_client: Mutex::new(None),
        tun_bypass: Arc::new(Mutex::new(None)),
        local_process_bypass: proxy_client::client::tun::ProcessBypass::default(),
        tun_lifecycle: Mutex::new(TunLifecycle::default()),
        tun_running: Arc::new(AtomicBool::new(false)),
        tun_generation: Arc::new(AtomicU64::new(0)),
        tun_virtual_dns: TunVirtualDnsState::default(),
        force_proxy: Arc::new(AtomicBool::new(false)),
        remote_endpoint: Mutex::new(None),
        last_error: Arc::new(Mutex::new(None)),
        udp_enabled: AtomicBool::new(false),
        tun_udp_direct_fallback: AtomicBool::new(false),
        tun_fake_ip: AtomicBool::new(false),
        tun_dns_server: Mutex::new(None),
        cache_dir: Mutex::new(None),
        #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
        system_proxy_guard: Arc::new(Mutex::new(None)),
    }))
}

/// Start the proxy with the given configuration.
///
/// # Safety
/// - `handle` must be a valid pointer from `proxy_create`
/// - `config` fields must be valid C strings
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_start(
    handle: *mut ProxyHandle,
    config: *const ProxyConfig,
) -> ProxyResult {
    if handle.is_null() || config.is_null() {
        return ProxyResult::InvalidParam;
    }

    let config = unsafe { &*config };
    proxy_start_inner(
        handle,
        config,
        StartOptions {
            negotiate_upstream: false,
            local_only: false,
            enable_udp: false,
            enable_tun: false,
            tun_udp_direct_fallback: false,
            allow_lan: false,
            tun_bypass_processes: Vec::new(),
            wire_protocol: proxy_core::secure_transport::WireProtocol::Legacy,
            tun_fake_ip: true,
        },
    )
}

/// Start the proxy with the version 2 configuration.
///
/// The versioned entry point adds explicit SOCKS5 UDP control without changing
/// the layout consumed by legacy `proxy_start` callers.
///
/// # Safety
/// - `handle` must be a valid pointer from `proxy_create`
/// - `config` fields must be valid C strings
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_start_v2(
    handle: *mut ProxyHandle,
    config: *const ProxyConfigV2,
) -> ProxyResult {
    if handle.is_null() || config.is_null() {
        return ProxyResult::InvalidParam;
    }

    let config = unsafe { &*config };
    let legacy_config = ProxyConfig {
        server_host: config.server_host,
        server_port: config.server_port,
        local_port: config.local_port,
        session_key: config.session_key,
        auto_proxy: config.auto_proxy,
        reverse_geo: config.reverse_geo,
        cache_dir: config.cache_dir,
        need_codec_ips: config.need_codec_ips,
        force_codec: config.force_codec,
        set_system_proxy: config.set_system_proxy,
    };
    proxy_start_inner(
        handle,
        &legacy_config,
        StartOptions {
            negotiate_upstream: false,
            local_only: false,
            enable_udp: config.enable_udp != 0,
            enable_tun: false,
            tun_udp_direct_fallback: false,
            allow_lan: false,
            tun_bypass_processes: Vec::new(),
            wire_protocol: proxy_core::secure_transport::WireProtocol::Legacy,
            tun_fake_ip: true,
        },
    )
}

/// Start the proxy with the version 3 configuration.
///
/// This additive entry point enables local TUN capture while preserving the
/// V1 and V2 ABI. The current executable is forcibly added to the process
/// bypass policy to prevent the proxy's outbound traffic from looping back
/// through its own TUN interface.
///
/// # Safety
/// - `handle` must be a valid pointer from `proxy_create`
/// - `config` fields must be valid C strings
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_start_v3(
    handle: *mut ProxyHandle,
    config: *const ProxyConfigV3,
) -> ProxyResult {
    if handle.is_null() || config.is_null() {
        return ProxyResult::InvalidParam;
    }

    let config = unsafe { &*config };
    let legacy_config = ProxyConfig {
        server_host: config.server_host,
        server_port: config.server_port,
        local_port: config.local_port,
        session_key: config.session_key,
        auto_proxy: config.auto_proxy,
        reverse_geo: config.reverse_geo,
        cache_dir: config.cache_dir,
        need_codec_ips: config.need_codec_ips,
        force_codec: config.force_codec,
        set_system_proxy: config.set_system_proxy,
    };
    let bypass_processes = match parse_process_names(config.tun_bypass_processes) {
        Ok(names) => names,
        Err(result) => return result,
    };
    proxy_start_inner(
        handle,
        &legacy_config,
        StartOptions {
            negotiate_upstream: false,
            local_only: false,
            enable_udp: config.enable_udp != 0,
            enable_tun: config.enable_tun != 0,
            tun_udp_direct_fallback: false,
            allow_lan: false,
            tun_bypass_processes: bypass_processes,
            wire_protocol: proxy_core::secure_transport::WireProtocol::Legacy,
            tun_fake_ip: true,
        },
    )
}

/// Start the proxy with the version 4 configuration.
///
/// V4 adds a TUN-only policy for non-DNS UDP when SOCKS5 UDP is disabled.
/// Older entry points keep direct fallback enabled for compatibility.
///
/// # Safety
/// - `handle` must be a valid pointer from `proxy_create`
/// - `config` fields must be valid C strings
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_start_v4(
    handle: *mut ProxyHandle,
    config: *const ProxyConfigV4,
) -> ProxyResult {
    if handle.is_null() || config.is_null() {
        return ProxyResult::InvalidParam;
    }

    let config = unsafe { &*config };
    let legacy_config = ProxyConfig {
        server_host: config.server_host,
        server_port: config.server_port,
        local_port: config.local_port,
        session_key: config.session_key,
        auto_proxy: config.auto_proxy,
        reverse_geo: config.reverse_geo,
        cache_dir: config.cache_dir,
        need_codec_ips: config.need_codec_ips,
        force_codec: config.force_codec,
        set_system_proxy: config.set_system_proxy,
    };
    let bypass_processes = match parse_process_names(config.tun_bypass_processes) {
        Ok(names) => names,
        Err(result) => return result,
    };
    proxy_start_inner(
        handle,
        &legacy_config,
        StartOptions {
            negotiate_upstream: false,
            local_only: false,
            enable_udp: config.enable_udp != 0,
            enable_tun: config.enable_tun != 0,
            tun_udp_direct_fallback: config.tun_udp_direct_fallback != 0,
            allow_lan: false,
            tun_bypass_processes: bypass_processes,
            wire_protocol: proxy_core::secure_transport::WireProtocol::Legacy,
            tun_fake_ip: true,
        },
    )
}

/// Start the proxy with the version 5 configuration.
///
/// V5 allows the local HTTP/SOCKS5 listener to be exposed on all IPv4
/// interfaces. Older entry points remain loopback-only.
///
/// # Safety
/// - `handle` must be a valid pointer from `proxy_create`
/// - `config` fields must be valid C strings
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_start_v5(
    handle: *mut ProxyHandle,
    config: *const ProxyConfigV5,
) -> ProxyResult {
    if handle.is_null() || config.is_null() {
        return ProxyResult::InvalidParam;
    }

    let config = unsafe { &*config };
    let legacy_config = ProxyConfig {
        server_host: config.server_host,
        server_port: config.server_port,
        local_port: config.local_port,
        session_key: config.session_key,
        auto_proxy: config.auto_proxy,
        reverse_geo: config.reverse_geo,
        cache_dir: config.cache_dir,
        need_codec_ips: config.need_codec_ips,
        force_codec: config.force_codec,
        set_system_proxy: config.set_system_proxy,
    };
    let bypass_processes = match parse_process_names(config.tun_bypass_processes) {
        Ok(names) => names,
        Err(result) => return result,
    };
    proxy_start_inner(
        handle,
        &legacy_config,
        StartOptions {
            negotiate_upstream: false,
            local_only: false,
            enable_udp: config.enable_udp != 0,
            enable_tun: config.enable_tun != 0,
            tun_udp_direct_fallback: config.tun_udp_direct_fallback != 0,
            allow_lan: config.allow_lan != 0,
            tun_bypass_processes: bypass_processes,
            wire_protocol: proxy_core::secure_transport::WireProtocol::Legacy,
            tun_fake_ip: true,
        },
    )
}

/// Start with an explicit wire version. Unknown versions fail before side effects.
///
/// # Safety
/// Pointers must be valid for the same lifetime as `proxy_start_v5`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_start_v7(
    handle: *mut ProxyHandle,
    config: *const ProxyConfigV7,
) -> ProxyResult {
    if handle.is_null() || config.is_null() {
        return ProxyResult::InvalidParam;
    }
    let config = unsafe { &*config };
    let Ok(protocol) =
        proxy_core::secure_transport::WireProtocol::from_version(config.wire_protocol)
    else {
        return ProxyResult::InvalidParam;
    };
    start_with_protocol(handle, &config.base, protocol, true, false, false)
}

/// Start with an explicit TUN DNS policy. V1-V7 keep their historical Fake-IP behavior.
///
/// # Safety
/// Pointers must be valid for the same lifetime as `proxy_start_v5`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_start_v8(
    handle: *mut ProxyHandle,
    config: *const ProxyConfigV8,
) -> ProxyResult {
    if handle.is_null() || config.is_null() {
        return ProxyResult::InvalidParam;
    }
    start_v8(handle, unsafe { &*config }, false, false)
}

pub(crate) fn start_v8(
    handle: *mut ProxyHandle,
    config: &ProxyConfigV8,
    local_only: bool,
    negotiate_upstream: bool,
) -> ProxyResult {
    let Ok(protocol) =
        proxy_core::secure_transport::WireProtocol::from_version(config.base.wire_protocol)
    else {
        return ProxyResult::InvalidParam;
    };
    if !matches!(config.tun_fake_ip, 0 | 1) {
        return ProxyResult::InvalidParam;
    }
    start_with_protocol(
        handle,
        &config.base.base,
        protocol,
        config.tun_fake_ip != 0,
        local_only,
        negotiate_upstream,
    )
}

/// Set the resolver IP used by TUN sessions. Null or an empty string resets
/// the ordered sequential fallback policy. When a TUN session is already
/// active, its portal DNS resolver policy updates in place without restarting
/// the adapter or routes. The caller retains ownership of `server`.
///
/// # Safety
/// `handle` must come from `proxy_create`; `server` must be null or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_set_tun_dns_server(
    handle: *mut ProxyHandle,
    server: *const c_char,
) -> ProxyResult {
    if handle.is_null() {
        return ProxyResult::InvalidParam;
    }
    let handle = unsafe { &*handle };
    let server = if server.is_null() {
        None
    } else {
        let Ok(value) = unsafe { CStr::from_ptr(server) }.to_str() else {
            return ProxyResult::InvalidParam;
        };
        let trimmed = value.trim();
        if trimmed.is_empty() {
            None
        } else {
            let Ok(server) = trimmed.parse::<IpAddr>() else {
                return ProxyResult::InvalidParam;
            };
            Some(server)
        }
    };
    let Ok(mut stored) = handle.tun_dns_server.lock() else {
        return ProxyResult::RuntimeError;
    };
    *stored = server;
    drop(stored);

    if let Ok(tun_bypass) = handle.tun_bypass.lock()
        && let Some(controller) = tun_bypass.as_ref()
        && let Err(error) =
            controller.set_proxied_dns_override(server, handle.tun_fake_ip.load(Ordering::Acquire))
    {
        record_error(
            handle,
            &format!("Failed to update active TUN DNS resolver: {error}"),
        );
        return ProxyResult::RuntimeError;
    }
    clear_last_error(handle);
    ProxyResult::Ok
}

fn start_with_protocol(
    handle: *mut ProxyHandle,
    config: &ProxyConfigV5,
    protocol: proxy_core::secure_transport::WireProtocol,
    tun_fake_ip: bool,
    local_only: bool,
    negotiate_upstream: bool,
) -> ProxyResult {
    let legacy_config = ProxyConfig {
        server_host: config.server_host,
        server_port: config.server_port,
        local_port: config.local_port,
        session_key: config.session_key,
        auto_proxy: config.auto_proxy,
        reverse_geo: config.reverse_geo,
        cache_dir: config.cache_dir,
        need_codec_ips: config.need_codec_ips,
        force_codec: config.force_codec,
        set_system_proxy: config.set_system_proxy,
    };
    let bypass_processes = match parse_process_names(config.tun_bypass_processes) {
        Ok(names) => names,
        Err(result) => return result,
    };
    proxy_start_inner(
        handle,
        &legacy_config,
        StartOptions {
            negotiate_upstream,
            local_only,
            enable_udp: config.enable_udp != 0,
            enable_tun: config.enable_tun != 0,
            tun_udp_direct_fallback: config.tun_udp_direct_fallback != 0,
            allow_lan: config.allow_lan != 0,
            tun_bypass_processes: bypass_processes,
            wire_protocol: protocol,
            tun_fake_ip,
        },
    )
}

fn parse_process_names(value: *const c_char) -> Result<Vec<String>, ProxyResult> {
    if value.is_null() {
        return Ok(Vec::new());
    }
    let value = unsafe { CStr::from_ptr(value) }
        .to_str()
        .map_err(|_| ProxyResult::InvalidParam)?;
    let value = value.trim();
    if value.is_empty() {
        return Ok(Vec::new());
    }
    if value.starts_with('[') {
        return serde_json::from_str::<Vec<String>>(value).map_err(|_| ProxyResult::InvalidParam);
    }
    // Accept comma-separated input as a convenience for native callers that
    // adopted the V3 preview before the JSON contract was finalized.
    Ok(value
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect())
}

struct StartOptions {
    negotiate_upstream: bool,
    local_only: bool,
    enable_udp: bool,
    enable_tun: bool,
    tun_udp_direct_fallback: bool,
    allow_lan: bool,
    tun_bypass_processes: Vec<String>,
    wire_protocol: proxy_core::secure_transport::WireProtocol,
    tun_fake_ip: bool,
}

fn proxy_start_inner(
    handle: *mut ProxyHandle,
    config: &ProxyConfig,
    options: StartOptions,
) -> ProxyResult {
    let StartOptions {
        negotiate_upstream,
        local_only,
        enable_udp,
        enable_tun,
        tun_udp_direct_fallback,
        allow_lan,
        tun_bypass_processes,
        wire_protocol,
        tun_fake_ip,
    } = options;
    let enable_tun = enable_tun && !local_only;
    let allow_lan = allow_lan && !local_only;
    // System-hosted tunnel builds must reject desktop capture even if an old
    // UI/config reaches FFI.
    if cfg!(feature = "network-extension")
        && (local_only || enable_tun || config.set_system_proxy != 0)
    {
        return ProxyResult::InvalidParam;
    }

    if config.server_host.is_null() {
        return ProxyResult::InvalidParam;
    }

    let handle = unsafe { &mut *handle };

    if handle.running.load(Ordering::SeqCst) {
        return ProxyResult::AlreadyRunning;
    }

    if local_only {
        // A previous session keeps its token until all system cleanup succeeds.
        // Starting a loopback listener must never perform that recovery implicitly.
        if handle.cancel_token.is_some() {
            record_error(
                handle,
                "Stop and restore the previous session before starting a local-only listener",
            );
            return ProxyResult::RuntimeError;
        }
    } else if unsafe { proxy_stop(handle) } == ProxyResult::RuntimeError {
        return ProxyResult::RuntimeError;
    }

    // Parse config
    let server_host = match unsafe { CStr::from_ptr(config.server_host) }.to_str() {
        Ok(s) => s.to_string(),
        Err(_) => return ProxyResult::InvalidParam,
    };

    // session_key is optional, use default if null
    let session_key = if config.session_key.is_null() {
        None
    } else {
        match unsafe { CStr::from_ptr(config.session_key) }.to_str() {
            Ok(s) if s.len() == 32 => Some(s.to_string()),
            Ok(s) => {
                send_log(4, &format!("Session key must be 32 bytes, got {}", s.len()));
                return ProxyResult::InvalidParam;
            }
            Err(_) => return ProxyResult::InvalidParam,
        }
    };

    // cache_dir is optional
    let cache_dir = if config.cache_dir.is_null() {
        None
    } else {
        match unsafe { CStr::from_ptr(config.cache_dir) }.to_str() {
            Ok(s) if !s.is_empty() => Some(PathBuf::from(s)),
            _ => None,
        }
    };

    // A rules file that cannot be read stops the start: proxying a site the
    // user sent direct, or the reverse, would be a silent policy change.
    let site_rules = match cache_dir
        .as_deref()
        .map(crate::site_rules::open)
        .transpose()
    {
        Ok(rules) => rules,
        Err(error) => {
            record_error(handle, &error_report(&error));
            return ProxyResult::RuntimeError;
        }
    };
    // A local-only session leaves the user's persistent profile untouched.
    let usage = if let Some(cache_dir) = &cache_dir
        && !local_only
    {
        if let Err(error) = crate::disk_log::configure(&cache_dir.join("logs")) {
            send_log(
                4,
                &format!("Failed to initialize native disk logging: {error}"),
            );
        }
        match handle
            .runtime
            .block_on(handle.tun_virtual_dns.enable_persistence_in(cache_dir))
        {
            Ok(entries) => tracing::info!(
                entries,
                cache_dir = %cache_dir.display(),
                "loaded persistent TUN virtual DNS mappings"
            ),
            Err(error) => tracing::warn!(
                cache_dir = %cache_dir.display(),
                %error,
                "TUN virtual DNS mappings will not survive a process restart"
            ),
        }
        crate::usage::open(cache_dir)
            .inspect_err(|error| {
                tracing::warn!(error = %error_report(error), "traffic history unavailable");
            })
            .ok()
    } else {
        None
    };
    let temporary_cache = match local_only.then(tempfile::tempdir).transpose() {
        Ok(directory) => directory,
        Err(error) => {
            record_error(
                handle,
                &format!("Cannot create the temporary listener cache: {error}"),
            );
            return ProxyResult::RuntimeError;
        }
    };
    let cache_dir = temporary_cache
        .as_ref()
        .map(|directory| directory.path().to_owned())
        .or(cache_dir);
    if let Ok(mut stored) = handle.cache_dir.lock() {
        *stored = cache_dir.clone();
    }

    let server_port = config.server_port;
    let local_port = config.local_port;
    let reverse_geo = config.reverse_geo != 0;
    let enable_auto_proxy = config.auto_proxy != 0;
    let set_system_proxy = !local_only && config.set_system_proxy != 0;
    let listen_host = local_listen_host(allow_lan);

    proxy_core::secure_transport::set_wire_protocol(wire_protocol);
    // Initialize runtime config directly (no env vars needed)
    proxy_core::config::runtime::init_config(
        server_host.clone(),
        server_port,
        reverse_geo,
        session_key.clone(),
    );
    if let Some(rules) = &site_rules {
        rules.set_default_negotiation(negotiate_upstream && !local_only);
    }

    let dns_server = match handle.tun_dns_server.lock() {
        Ok(server) => *server,
        Err(_) => return ProxyResult::RuntimeError,
    };
    handle
        .local_process_bypass
        .set_names(tun_bypass_processes.iter().cloned());
    let tun_config = if enable_tun {
        match TunConfig::new(tun_bypass_processes) {
            Ok(config) => Some(
                config
                    .with_udp_enabled(enable_udp)
                    .with_udp_direct_fallback(tun_udp_direct_fallback)
                    .with_fake_ip(tun_fake_ip)
                    .with_dns_server_override(dns_server)
                    .with_virtual_dns_state(handle.tun_virtual_dns.clone())
                    .with_remote_endpoint(server_host.clone(), server_port),
            ),
            Err(error) => {
                send_log(
                    4,
                    &format!("Failed to initialize TUN process bypass: {error}"),
                );
                return ProxyResult::RuntimeError;
            }
        }
    } else {
        None
    };

    // Build ClientRuntimeConfig for listener and optional TUN options.
    let client_config = ClientRuntimeConfig {
        client: ClientConfig {
            enable_auto_proxy,
            enable_udp,
            cache_dir,
        },
        upstream_proxy: None,
        // All FFI entry points use the same owned TUN lifecycle below. Passing
        // this into the listener would spawn a detached TUN task that stop and
        // destroy cannot wait for.
        tun: None,
        force_proxy: Some(Arc::clone(&handle.force_proxy)),
        process_bypass: Some(proxy_client::client::ProcessBypassConfig {
            processes: handle.local_process_bypass.clone(),
            virtual_dns: handle.tun_virtual_dns.clone(),
            dns_fallback: dns_server,
        }),
        packet_routing: None,
        site_rules,
        usage: usage.clone(),
        drain: Some(handle.drain.clone()),
    };

    // Bind listener synchronously before reporting start success.
    // This prevents false-positive "running" state when the port is already in use.
    let listener = match handle
        .runtime
        .block_on(async { TcpListener::bind((listen_host, local_port)).await })
    {
        Ok(listener) => listener,
        Err(e) => {
            send_log(
                4,
                &format!(
                    "Failed to bind listener on {}:{}: {}",
                    listen_host,
                    local_port,
                    error_report(&e)
                ),
            );
            return ProxyResult::ConnectionFailed;
        }
    };

    let local_port = match listener.local_addr() {
        Ok(address) => address.port(),
        Err(error) => {
            record_error(
                handle,
                &format!("Cannot read the bound listener address: {error}"),
            );
            return ProxyResult::RuntimeError;
        }
    };
    // Set system proxy only after local listener is confirmed available.
    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    {
        let Ok(mut guard) = handle.system_proxy_guard.lock() else {
            send_log(4, "Failed to lock the system proxy cleanup guard");
            return ProxyResult::RuntimeError;
        };
        *guard = if set_system_proxy {
            match SystemProxyGuard::try_new(local_port) {
                Ok(guard) => Some(guard),
                Err(error) => {
                    record_error(handle, &format!("Failed to enable system proxy: {error}"));
                    return ProxyResult::RuntimeError;
                }
            }
        } else {
            None
        };
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    let _ = set_system_proxy;

    let cancel_token = CancellationToken::new();
    handle.cancel_token = Some(cancel_token.clone());
    handle.running.store(true, Ordering::SeqCst);
    handle.local_port = local_port;
    handle.udp_enabled.store(enable_udp, Ordering::Release);
    handle.tun_fake_ip.store(tun_fake_ip, Ordering::Release);
    handle
        .tun_udp_direct_fallback
        .store(tun_udp_direct_fallback, Ordering::Release);
    if let Ok(mut endpoint) = handle.remote_endpoint.lock() {
        *endpoint = Some((server_host.clone(), server_port));
    }
    handle.force_proxy.store(false, Ordering::Release);
    handle.tun_running.store(false, Ordering::Release);
    let running_flag = Arc::clone(&handle.running);
    let tun_bypass_cleanup = Arc::clone(&handle.tun_bypass);
    let tun_running_cleanup = Arc::clone(&handle.tun_running);
    let force_proxy_cleanup = Arc::clone(&handle.force_proxy);
    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    let system_proxy_cleanup = Arc::clone(&handle.system_proxy_guard);
    if let Ok(mut http_client) = handle.http_client.lock() {
        *http_client = None;
    }
    if let Ok(mut tun_bypass) = handle.tun_bypass.lock() {
        *tun_bypass = None;
    }

    // Built before `server_host` moves into the listener task.
    let tun_start = tun_config.map(|config| {
        let ready_message = tun_ready_message(local_port, &server_host, server_port);
        (config, ready_message)
    });

    // Spawn proxy task using existing client logic
    handle.local_only = local_only;
    handle.listener_task = Some(handle.runtime.spawn(async move {
        let _temporary_cache = temporary_cache;
        let connections = TaskTracker::new();
        tracing::info!(
            local_port,
            remote_host = %server_host,
            remote_port = server_port,
            reverse_geo,
            enable_auto_proxy,
            enable_udp,
            enable_tun,
            tun_udp_direct_fallback,
            allow_lan,
            listen_host,
            native_encryption = true,
            "proxy started"
        );

        run_client_with_listener_runtime_config(
            listener,
            cancel_token.clone(),
            Some(connections.clone()),
            Some(client_config),
        )
        .await;

        connections.close();
        connections.wait().await;
        if let Some(history) = usage {
            proxy_client::client::usage::flush(history).await;
        }
        if let Ok(mut tun_bypass) = tun_bypass_cleanup.lock() {
            *tun_bypass = None;
        }
        tun_running_cleanup.store(false, Ordering::Release);
        force_proxy_cleanup.store(false, Ordering::Release);
        // `proxy_stop` and `proxy_destroy` restore `system_proxy_guard` outside
        // the listener task's join timeout so OS proxy restoration never runs on
        // an async worker against `STOP_TIMEOUT` or executes twice on error.
        #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
        if !cancel_token.is_cancelled()
            && let Ok(mut guard) = system_proxy_cleanup.lock()
            && guard.as_mut().is_none_or(|lease| lease.restore().is_ok())
        {
            *guard = None;
        }
        running_flag.store(false, Ordering::SeqCst);
        tracing::info!("Proxy stopped");
    }));

    if let Some((config, ready_message)) = tun_start {
        let result = start_configured_tun(handle, config, ready_message);
        if result != ProxyResult::Ok {
            // Stop a partial combined start through the same ordered cleanup.
            // A cleanup failure retains the listener so callers can retry.
            let _ = unsafe { proxy_stop(handle) };
        }
        return result;
    }
    ProxyResult::Ok
}

fn local_listen_host(allow_lan: bool) -> &'static str {
    if allow_lan {
        LAN_LISTEN_HOST
    } else {
        LOOPBACK_LISTEN_HOST
    }
}

/// Atomically replace the remote proxy endpoint without rebinding the local
/// HTTP/SOCKS5 listener.
///
/// On Windows, a live TUN first confirms the new endpoint's physical bypass
/// and carrier reachability. Only then is the endpoint published; failure leaves
/// the previous endpoint and capture running. Other desktop TUN platforms can
/// switch carrier/port on the same host; a changed host requires a route refresh.
/// Existing sessions retain their carrier. A bare host selects TCP; a
/// `quic://host` selects QUIC for subsequent negotiations.
///
/// This call can wait for DNS, routes and a reachability probe. Run it off the
/// UI thread and serialize it with other lifecycle calls on this handle.
///
/// # Safety
/// - `handle` must be a valid pointer from `proxy_create`
/// - `server_host` must be a valid, non-empty UTF-8 C string
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_switch_upstream(
    handle: *mut ProxyHandle,
    server_host: *const c_char,
    server_port: u16,
) -> ProxyResult {
    if handle.is_null() || server_host.is_null() || server_port == 0 {
        return ProxyResult::InvalidParam;
    }
    let handle = unsafe { &*handle };
    clear_last_error(handle);
    if !handle.running.load(Ordering::Acquire) {
        record_error(
            handle,
            "Start the local proxy listener before switching its upstream endpoint",
        );
        return ProxyResult::NotRunning;
    }
    let endpoint = match unsafe { CStr::from_ptr(server_host) }
        .to_str()
        .ok()
        .and_then(|host| proxy_core::upstream::UpstreamAddress::from_host(host, server_port).ok())
    {
        Some(endpoint) => endpoint,
        None => return ProxyResult::InvalidParam,
    };
    let server_host = endpoint.qualified_host();
    let server_port = endpoint.port;
    #[cfg(not(windows))]
    if handle.tun_running.load(Ordering::Acquire) {
        // DNS names are case-insensitive; only a different name needs new routes.
        let same_host = handle.remote_endpoint.lock().ok().is_some_and(|previous| {
            previous
                .as_ref()
                .and_then(|(host, port)| {
                    proxy_core::upstream::UpstreamAddress::from_host(host, *port).ok()
                })
                .is_some_and(|previous| previous.host.eq_ignore_ascii_case(&endpoint.host))
        });
        if !same_host {
            record_error(
                handle,
                "Stop TUN capture before changing its upstream host so route bypass can be \
                 refreshed",
            );
            return ProxyResult::RuntimeError;
        }
    }

    #[cfg(windows)]
    let prepared = if handle.tun_running.load(Ordering::Acquire) {
        let bypass = handle
            .tun_bypass
            .lock()
            .ok()
            .and_then(|bypass| bypass.clone());
        let Some(bypass) = bypass else {
            record_error(
                handle,
                "Active TUN has no upstream bypass controller; previous upstream retained",
            );
            return ProxyResult::RuntimeError;
        };
        let generation = handle.tun_generation.load(Ordering::Acquire);
        let prepared = match handle.runtime.block_on(bypass.prepare_upstream(
            &server_host,
            server_port,
            handle.udp_enabled.load(Ordering::Acquire),
        )) {
            Ok(prepared) => prepared,
            Err(error) => {
                record_error(
                    handle,
                    &format!(
                        "Live upstream switch failed; previous upstream retained: {}",
                        error_report(&error)
                    ),
                );
                return ProxyResult::RuntimeError;
            }
        };
        if !handle.tun_running.load(Ordering::Acquire)
            || handle.tun_generation.load(Ordering::Acquire) != generation
        {
            record_error(
                handle,
                "TUN session changed during upstream preparation; endpoint was not switched",
            );
            return ProxyResult::RuntimeError;
        }
        Some(prepared)
    } else {
        None
    };
    let mut endpoint = match handle.remote_endpoint.lock() {
        Ok(endpoint) => endpoint,
        Err(_) => {
            record_error(handle, "Failed to lock the active upstream endpoint");
            return ProxyResult::RuntimeError;
        }
    };
    let previous = endpoint.clone();

    #[cfg(windows)]
    if let Some(prepared) = prepared
        && let Err(error) = prepared.commit()
    {
        record_error(
            handle,
            &format!("Failed to commit upstream bypass: {}", error_report(&error)),
        );
        return ProxyResult::RuntimeError;
    }

    // Client connection paths load this host/port pair from one ArcSwap
    // snapshot, so accepts racing this call see either complete generation.
    proxy_core::config::runtime::set_server_endpoint(server_host.clone(), server_port);
    *endpoint = Some((server_host.clone(), server_port));
    if let Ok(mut http_client) = handle.http_client.lock() {
        *http_client = None;
    }

    tracing::info!(
        previous_host = previous.as_ref().map(|(host, _)| host.as_str()),
        previous_port = previous.as_ref().map(|(_, port)| *port),
        remote_host = %server_host,
        remote_port = server_port,
        tun_preserved = handle.tun_running.load(Ordering::Acquire),
        "proxy upstream switched without rebinding the local listener"
    );
    ProxyResult::Ok
}

/// Start TUN capture after the local HTTP/SOCKS5 listener is confirmed active.
///
/// Captured packets are always forwarded to `socks5://127.0.0.1:<local_port>`.
/// Two invariants keep client-owned outbound connections from returning to the
/// local listener: the remote proxy endpoint gets an explicit route bypass, and
/// the current executable stays in the process bypass list, which relays its
/// direct sockets out through the physical interface.
///
/// Auto-proxy is left to the user's setting. It used to be suppressed here
/// because desktop TUN could not exclude this process; process bypass now does
/// exactly that, and it also restores the real destination behind a fake
/// virtual-DNS address so a direct decision can connect.
///
/// # Safety
/// - `handle` must be a valid pointer from `proxy_create`
/// - `processes` must be null or a valid UTF-8 JSON string array
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_start_tun(
    handle: *mut ProxyHandle,
    processes: *const c_char,
) -> ProxyResult {
    if cfg!(feature = "network-extension") {
        return ProxyResult::InvalidParam;
    }

    if handle.is_null() {
        return ProxyResult::InvalidParam;
    }
    let processes = match parse_process_names(processes) {
        Ok(names) => names,
        Err(result) => return result,
    };
    let handle = unsafe { &*handle };
    clear_last_error(handle);
    if handle.local_only {
        record_error(
            handle,
            "Stop the local-only listener before enabling traffic capture",
        );
        return ProxyResult::InvalidParam;
    }
    if !handle.running.load(Ordering::Acquire) || handle.local_port == 0 {
        record_error(
            handle,
            "Start the local proxy listener before enabling TUN mode",
        );
        return ProxyResult::NotRunning;
    }
    if handle.tun_running.load(Ordering::Acquire) {
        return ProxyResult::AlreadyRunning;
    }

    #[cfg(target_os = "windows")]
    match proxy_client::client::tun::is_elevated() {
        Ok(true) => {}
        Ok(false) => {
            record_error(
                handle,
                "TUN mode requires administrator privileges; request UAC elevation first",
            );
            return ProxyResult::RuntimeError;
        }
        Err(error) => {
            record_error(
                handle,
                &format!("Failed to inspect Windows elevation state: {error}"),
            );
            return ProxyResult::RuntimeError;
        }
    }

    let endpoint = match handle.remote_endpoint.lock() {
        Ok(endpoint) => endpoint.clone(),
        Err(_) => return ProxyResult::RuntimeError,
    };
    let Some((remote_host, remote_port)) = endpoint else {
        record_error(
            handle,
            "Remote proxy endpoint is unavailable for mandatory TUN route bypass",
        );
        return ProxyResult::RuntimeError;
    };
    let dns_server = match handle.tun_dns_server.lock() {
        Ok(server) => *server,
        Err(_) => return ProxyResult::RuntimeError,
    };
    let config = match TunConfig::new(processes) {
        Ok(config) => config
            .with_udp_enabled(handle.udp_enabled.load(Ordering::Acquire))
            .with_udp_direct_fallback(handle.tun_udp_direct_fallback.load(Ordering::Acquire))
            .with_fake_ip(handle.tun_fake_ip.load(Ordering::Acquire))
            .with_dns_server_override(dns_server)
            .with_virtual_dns_state(handle.tun_virtual_dns.clone())
            .with_remote_endpoint(remote_host.clone(), remote_port),
        Err(error) => {
            record_error(
                handle,
                &format!("Failed to initialize TUN process bypass: {error}"),
            );
            return ProxyResult::RuntimeError;
        }
    };

    let ready_message = tun_ready_message(handle.local_port, &remote_host, remote_port);
    start_configured_tun(handle, config, ready_message)
}

fn tun_ready_message(local_port: u16, remote_host: &str, remote_port: u16) -> String {
    format!(
        "TUN ready: device traffic -> socks5://127.0.0.1:{local_port}; remote endpoint \
         {remote_host}:{remote_port} bypasses TUN"
    )
}

fn start_configured_tun(
    handle: &ProxyHandle,
    config: TunConfig,
    ready_message: String,
) -> ProxyResult {
    handle
        .local_process_bypass
        .set_names(config.bypass.user_process_bypass().names());
    // Desktop TUN keeps the user's auto-proxy setting. This process is always in
    // the TUN bypass list, so a direct socket it opens is relayed out through the
    // physical interface rather than looping back into this listener, and the
    // relay restores the real destination behind the fake virtual-DNS address.
    // Turning auto-proxy off still forces everything through the proxy.
    #[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
    let outbound_policy = TunOutboundPolicy { force_proxy: false };
    // Elsewhere there is no source-process matcher (`tun2proxy`'s `process`
    // module is not compiled), so nothing keeps this process's direct sockets out
    // of the tunnel and they would loop. Android does not reach here — it has its
    // own entry point, and `VpnService` excludes the package before routing.
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    let outbound_policy = TunOutboundPolicy { force_proxy: true };

    // macOS cannot create a utun device or change routes without root, and it
    // has no way to elevate a running GUI. An authorized helper process owns the
    // session instead, so the wait has to cover an interactive password prompt.
    #[cfg(target_os = "macos")]
    if proxy_client::client::macos_tun::requires_privileged_helper() {
        // The runner checks route conflicts and helper availability together,
        // returning every setup error through the same readiness/cleanup path.
        let config = match handle.cache_dir.lock() {
            Ok(cache_dir) => match cache_dir.as_ref() {
                Some(directory) => config.with_cache_dir(directory.clone()),
                None => config,
            },
            Err(_) => config,
        };
        return start_tun_runtime(
            handle,
            config,
            outbound_policy,
            proxy_client::client::macos_tun::run_with_privileged_helper,
            PRIVILEGED_TUN_READY_TIMEOUT,
            ready_message,
        );
    }

    start_tun_runtime(
        handle,
        config,
        outbound_policy,
        run_with_ready,
        TUN_READY_TIMEOUT,
        ready_message,
    )
}

/// Start forwarding an Android `VpnService` interface.
///
/// The Java service retains its `ParcelFileDescriptor`; native code duplicates
/// it synchronously and owns only the duplicate. Android's per-application VPN
/// policy must exclude this package (or omit it from an allow-list) so the
/// local proxy's upstream sockets cannot loop back into the TUN. Because that
/// exclusion is enforced by Android before routing, the local listener keeps
/// its configured auto-proxy/direct decisions while VPN capture is active.
///
/// # Safety
/// - `handle` must be a valid pointer returned by `proxy_create`
/// - `tun_fd` must name a live TUN descriptor in the current process
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_start_android_tun(
    handle: *mut ProxyHandle,
    tun_fd: c_int,
    mtu: u16,
) -> ProxyResult {
    use std::os::fd::{FromRawFd, OwnedFd};

    if handle.is_null() || tun_fd < 0 || !(1280..=9000).contains(&mtu) {
        return ProxyResult::InvalidParam;
    }
    let handle = unsafe { &*handle };
    clear_last_error(handle);
    if !handle.running.load(Ordering::Acquire) || handle.local_port == 0 {
        record_error(
            handle,
            "Start the local proxy listener before enabling Android VPN capture",
        );
        return ProxyResult::NotRunning;
    }
    if handle.tun_running.load(Ordering::Acquire) {
        return ProxyResult::AlreadyRunning;
    }

    let duplicated = unsafe { libc::dup(tun_fd) };
    if duplicated < 0 {
        let error = io::Error::last_os_error();
        record_error(
            handle,
            &format!("Failed to duplicate Android VPN TUN descriptor: {error}"),
        );
        return ProxyResult::RuntimeError;
    }
    let owned_fd = unsafe { OwnedFd::from_raw_fd(duplicated) };

    let dns_server = match handle.tun_dns_server.lock() {
        Ok(server) => *server,
        Err(_) => return ProxyResult::RuntimeError,
    };
    let config = match TunConfig::new(Vec::<String>::new()) {
        Ok(config) => config
            .with_udp_enabled(handle.udp_enabled.load(Ordering::Acquire))
            .with_udp_direct_fallback(handle.tun_udp_direct_fallback.load(Ordering::Acquire))
            .with_fake_ip(handle.tun_fake_ip.load(Ordering::Acquire))
            .with_dns_server_override(dns_server)
            // VpnService still captures ::/0 to prevent bypass. Capturing IPv6
            // does not establish that the selected exit can forward it: legacy
            // TCP has no destination-connect acknowledgement, so its local SYN
            // ACK can win Happy Eyeballs before the exit rejects IPv6 at TLS.
            // Keep TunConfig's IPv4 DNS default, like the desktop frontends.
            .with_mtu(mtu)
            .with_virtual_dns_state(handle.tun_virtual_dns.clone()),
        Err(error) => {
            record_error(
                handle,
                &format!("Failed to initialize Android TUN forwarding: {error}"),
            );
            return ProxyResult::RuntimeError;
        }
    };

    let local_port = handle.local_port;
    start_tun_runtime(
        handle,
        config,
        // VpnService excludes this package before routing. Preserve the same
        // auto-proxy decisions used when an external TUN forwards here.
        TunOutboundPolicy { force_proxy: false },
        move |port, config, shutdown_token, ready| {
            run_with_ready_on_fd(port, config, owned_fd, shutdown_token, ready)
        },
        TUN_READY_TIMEOUT,
        format!("Android VPN ready: IPv4/IPv6 device traffic -> socks5://127.0.0.1:{local_port}"),
    )
}

fn start_tun_runtime<Runner, RunnerFuture>(
    handle: &ProxyHandle,
    config: TunConfig,
    outbound_policy: TunOutboundPolicy,
    runner: Runner,
    ready_timeout: std::time::Duration,
    ready_message: String,
) -> ProxyResult
where
    Runner: FnOnce(
            u16,
            TunConfig,
            CancellationToken,
            Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
        ) -> RunnerFuture
        + Send
        + 'static,
    RunnerFuture: Future<Output = io::Result<usize>> + Send + 'static,
{
    if stop_tun_runtime(handle, Some(STOP_TIMEOUT)).is_err() {
        return ProxyResult::RuntimeError;
    }
    let Some(proxy_token) = handle.cancel_token.as_ref() else {
        handle.force_proxy.store(false, Ordering::Release);
        return ProxyResult::NotRunning;
    };
    // TUN may be stopped independently, but it must never outlive the local
    // listener it forwards into. Cancelling the proxy parent token therefore
    // always cancels this child as well.
    let shutdown_token = proxy_token.child_token();
    if let Ok(mut lifecycle) = handle.tun_lifecycle.lock() {
        lifecycle.cancel_token = Some(shutdown_token.clone());
    } else {
        return ProxyResult::RuntimeError;
    }
    handle
        .force_proxy
        .store(outbound_policy.force_proxy, Ordering::Release);
    tracing::info!(?outbound_policy, "applying TUN outbound routing policy");
    if let Ok(mut bypass) = handle.tun_bypass.lock() {
        *bypass = Some(config.bypass.clone());
    } else {
        handle.force_proxy.store(false, Ordering::Release);
        if let Ok(mut lifecycle) = handle.tun_lifecycle.lock() {
            lifecycle.cancel_token = None;
        }
        return ProxyResult::RuntimeError;
    }

    let local_port = handle.local_port;
    let generation = handle.tun_generation.fetch_add(1, Ordering::AcqRel) + 1;
    let generation_state = Arc::clone(&handle.tun_generation);
    let running = Arc::clone(&handle.tun_running);
    let force_proxy = Arc::clone(&handle.force_proxy);
    let bypass_cleanup = Arc::clone(&handle.tun_bypass);
    let last_error = Arc::clone(&handle.last_error);
    let (setup_sender, setup_receiver) = tokio::sync::oneshot::channel();
    let (caller_sender, caller_receiver) = tokio::sync::oneshot::channel();
    let (stopped_sender, stopped_receiver) = tokio::sync::oneshot::channel();
    if let Ok(mut lifecycle) = handle.tun_lifecycle.lock() {
        lifecycle.stopped = Some(stopped_receiver);
    } else {
        shutdown_token.cancel();
        handle.force_proxy.store(false, Ordering::Release);
        if let Ok(mut bypass) = handle.tun_bypass.lock() {
            *bypass = None;
        }
        return ProxyResult::RuntimeError;
    }
    handle.runtime.spawn(async move {
        let ready_running = Arc::clone(&running);
        let ready_generation = Arc::clone(&generation_state);
        let ready_cancel = shutdown_token.clone();
        let readiness_task = tokio::spawn(async move {
            let readiness = setup_receiver.await.unwrap_or_else(|_| {
                Err("TUN setup task ended without reporting readiness".to_string())
            });
            let setup_succeeded = readiness.is_ok();
            if setup_succeeded
                && !ready_cancel.is_cancelled()
                && ready_generation.load(Ordering::Acquire) == generation
            {
                ready_running.store(true, Ordering::Release);
            }
            let _ = caller_sender.send(readiness);
            setup_succeeded
        });

        let result = runner(local_port, config, shutdown_token, Some(setup_sender)).await;
        let setup_succeeded = readiness_task.await.unwrap_or(false);
        let cleanup_failed = result.as_ref().is_err_and(|error| {
            error.get_ref().is_some_and(|inner| {
                #[cfg(target_os = "macos")]
                if inner.is::<proxy_client::client::macos_dns_restore::PendingDnsRestore>() {
                    return true;
                }
                inner.is::<proxy_client::client::tun::TunNetworkTeardownError>()
            })
        });
        // A stop followed immediately by a new start can leave the old async
        // task finishing after the replacement has begun. Only the current
        // generation may clear shared state for loop prevention.
        if !cleanup_failed && generation_state.load(Ordering::Acquire) == generation {
            running.store(false, Ordering::Release);
            force_proxy.store(false, Ordering::Release);
            if let Ok(mut bypass) = bypass_cleanup.lock() {
                *bypass = None;
            }
        }
        match &result {
            Ok(sessions) => {
                tracing::info!(
                    sessions_at_shutdown = sessions,
                    "TUN traffic capture stopped"
                )
            }
            Err(error)
                if setup_succeeded && generation_state.load(Ordering::Acquire) == generation =>
            {
                let message = format!("TUN traffic capture failed after startup: {error}");
                match last_error.lock() {
                    Ok(mut current) => *current = Some(message.clone()),
                    Err(poisoned) => *poisoned.into_inner() = Some(message.clone()),
                }
                tracing::error!(%error, "TUN traffic capture failed")
            }
            Err(error) => tracing::error!(%error, "TUN traffic capture setup failed"),
        }
        let _ = stopped_sender.send(if cleanup_failed {
            result.map(|_| ())
        } else {
            Ok(())
        });
    });

    let readiness = handle
        .runtime
        .block_on(async { tokio::time::timeout(ready_timeout, caller_receiver).await });
    match readiness {
        Ok(Ok(Ok(()))) => {
            send_log(2, &ready_message);
            ProxyResult::Ok
        }
        Ok(Ok(Err(error))) => fail_tun_start(handle, &error),
        Ok(Err(_)) => fail_tun_start(handle, "TUN readiness channel closed unexpectedly"),
        Err(_) => fail_tun_start(handle, "Timed out waiting for TUN adapter and route setup"),
    }
}

/// Explain a bare permission error from TUN setup.
///
/// The operating system reports only "Operation not permitted" when a process
/// may not create the interface, which says nothing about what to do next. The
/// message is not rewritten, only extended, so the original detail survives.
fn explain_tun_permission_error(error: &str) -> Option<String> {
    let looks_like_permission_error = error.contains("Operation not permitted")
        || error.contains("os error 1")
        || error.contains("permission denied")
        || error.contains("Permission denied");
    if !looks_like_permission_error {
        return None;
    }

    #[cfg(target_os = "linux")]
    {
        Some(format!(
            "{error}. Creating the TUN interface and changing routes needs root or the \
             CAP_NET_ADMIN capability; run this application with the required privileges."
        ))
    }
    #[cfg(target_os = "macos")]
    {
        Some(format!(
            "{error}. Creating the utun interface and changing routes needs root; the privileged \
             helper must be authorized for TUN mode to start."
        ))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = error;
        None
    }
}

fn fail_tun_start(handle: &ProxyHandle, error: &str) -> ProxyResult {
    let detail = explain_tun_permission_error(error).unwrap_or_else(|| error.to_string());
    let cleanup = stop_tun_runtime(handle, Some(STOP_TIMEOUT));
    let message = match cleanup {
        Ok(_) => format!("Failed to start TUN mode: {detail}"),
        Err(cleanup) => format!("Failed to start TUN mode: {detail}; {cleanup}"),
    };
    record_error(handle, &message);
    ProxyResult::RuntimeError
}

fn clear_last_error(handle: &ProxyHandle) {
    match handle.last_error.lock() {
        Ok(mut error) => *error = None,
        Err(poisoned) => *poisoned.into_inner() = None,
    }
}

fn record_error(handle: &ProxyHandle, message: &str) {
    match handle.last_error.lock() {
        Ok(mut error) => *error = Some(message.to_string()),
        Err(poisoned) => *poisoned.into_inner() = Some(message.to_string()),
    }
    send_log(4, message);
}

/// Stop only TUN capture while keeping the local HTTP/SOCKS5 listener active.
///
/// # Safety
/// `handle` must be a valid pointer from `proxy_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_stop_tun(handle: *mut ProxyHandle) -> ProxyResult {
    if handle.is_null() {
        return ProxyResult::InvalidParam;
    }
    let handle = unsafe { &*handle };
    match stop_tun_runtime(handle, Some(STOP_TIMEOUT)) {
        Ok(false) => ProxyResult::NotRunning,
        Ok(true) => {
            send_log(
                2,
                "TUN cleanup finished; local proxy listener remains active",
            );
            ProxyResult::Ok
        }
        Err(_) => ProxyResult::RuntimeError,
    }
}

/// Check whether TUN adapter and route setup has completed successfully.
///
/// # Safety
/// `handle` must be a valid pointer from `proxy_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_is_tun_running(handle: *const ProxyHandle) -> c_int {
    if handle.is_null() {
        return 0;
    }
    let handle = unsafe { &*handle };
    i32::from(handle.tun_running.load(Ordering::Acquire))
}

/// Return whether the current process can change Windows TUN routes without a
/// UAC relaunch. Non-Windows platforms return true because their elevation
/// mechanism is not managed by the Flutter Windows client.
#[unsafe(no_mangle)]
pub extern "C" fn proxy_is_elevated() -> c_int {
    #[cfg(target_os = "windows")]
    {
        proxy_client::client::tun::is_elevated().map_or(-1, i32::from)
    }
    #[cfg(not(target_os = "windows"))]
    {
        1
    }
}

/// Put back a system proxy that a previous run took over but never released.
///
/// `Drop` handles ordinary shutdown, but nothing runs when the process is
/// killed from Task Manager, crashes, or is cut short by a logoff, and the
/// machine can be left pointing at a listener that no longer exists. Only an
/// abandoned lease is replayed during recovery. On Windows this export also
/// releases the process's own lease at session end.
///
/// Returns 1 when leftover settings were restored, 0 otherwise. Safe to call
/// repeatedly and when nothing was left behind.
#[unsafe(no_mangle)]
pub extern "C" fn proxy_restore_system_proxy() -> c_int {
    if cfg!(feature = "network-extension") {
        return 0;
    }

    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    {
        // Older Windows runners use this export for WM_ENDSESSION too.
        #[cfg(windows)]
        if proxy_client::system_proxy::release_process_proxy().unwrap_or(false) {
            return 1;
        }
        let restored = proxy_client::cli_config::restore_orphaned_system_proxy();
        if restored {
            send_log(3, "Restored a system proxy left behind by a previous run");
        }
        i32::from(restored)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        0
    }
}

/// Relaunch the current Windows GUI with `--enable-tun` through ShellExecute's
/// `runas` verb. The new process is a GUI process, so no terminal window is
/// created. The caller remains alive when UAC is cancelled.
#[unsafe(no_mangle)]
pub extern "C" fn proxy_relaunch_elevated_for_tun() -> ProxyResult {
    #[cfg(target_os = "windows")]
    {
        match proxy_client::client::tun::relaunch_elevated_for_tun() {
            Ok(()) => ProxyResult::Ok,
            Err(error) => {
                send_log(4, &format!("Failed to request TUN elevation: {error}"));
                ProxyResult::RuntimeError
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        ProxyResult::InvalidParam
    }
}

/// Wait for a cancelled TUN session to finish restoring routes and DNS.
///
/// Teardown is what puts the system resolver and default route back. Returning
/// before it completes lets the caller exit the process while a privileged helper
/// is still mid-restore, which leaves the machine pointing at the tunnel's DNS.
/// A timed-out receiver stays owned by the handle, so another stop can wait for
/// the same worker and a restart cannot overlap its route restoration.
fn stop_tun_runtime(
    handle: &ProxyHandle,
    timeout: Option<std::time::Duration>,
) -> Result<bool, String> {
    let result = match handle.tun_lifecycle.lock() {
        Ok(mut lifecycle) => handle.runtime.block_on(lifecycle.stop(timeout)),
        Err(_) => Err("TUN lifecycle lock poisoned".to_string()),
    };
    match &result {
        Ok(_) => {
            handle.tun_generation.fetch_add(1, Ordering::AcqRel);
            handle.tun_running.store(false, Ordering::Release);
            handle.force_proxy.store(false, Ordering::Release);
            if let Ok(mut bypass) = handle.tun_bypass.lock() {
                *bypass = None;
            }
        }
        Err(error) => record_error(handle, error),
    }
    result
}

/// Stop the proxy.
///
/// Blocks until a running TUN session has restored the system routes and DNS, so
/// a caller that exits immediately afterwards cannot cut the restore short.
///
/// # Safety
/// `handle` must be a valid pointer from `proxy_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_stop(handle: *mut ProxyHandle) -> ProxyResult {
    if handle.is_null() {
        return ProxyResult::InvalidParam;
    }

    let handle = unsafe { &mut *handle };

    // Keep the listener and bypass policy alive until TUN has restored routes.
    // A timeout is a retryable stop failure, never permission to destroy them.
    if stop_tun_runtime(handle, Some(STOP_TIMEOUT)).is_err() {
        return ProxyResult::RuntimeError;
    }

    if let Some(token) = &handle.cancel_token {
        token.cancel();
    }
    let mut worker_failed = false;
    if let Some(task) = &mut handle.listener_task {
        match handle
            .runtime
            .block_on(async { tokio::time::timeout(STOP_TIMEOUT, task).await })
        {
            Err(_) => {
                record_error(handle, "Timed out waiting for the local listener to stop");
                return ProxyResult::RuntimeError;
            }
            Ok(Err(error)) => {
                record_error(handle, &format!("Local listener task failed: {error}"));
                worker_failed = true;
            }
            Ok(Ok(())) => {}
        }
        handle.listener_task = None;
    }

    handle
        .runtime
        .block_on(proxy_core::quic::shutdown_clients());
    crate::disk_log::flush();

    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    {
        let Ok(mut guard) = handle.system_proxy_guard.lock() else {
            return ProxyResult::RuntimeError;
        };
        if let Some(lease) = guard.as_mut()
            && let Err(error) = lease.restore()
        {
            record_error(
                handle,
                &format!("System proxy restoration pending: {error:#}"),
            );
            return ProxyResult::RuntimeError;
        }
        *guard = None;
    }
    if handle.cancel_token.take().is_some() {
        handle.running.store(false, Ordering::SeqCst);
        handle.tun_running.store(false, Ordering::Release);
        handle.force_proxy.store(false, Ordering::Release);
        if let Ok(mut endpoint) = handle.remote_endpoint.lock() {
            *endpoint = None;
        }
        if let Ok(mut http_client) = handle.http_client.lock() {
            *http_client = None;
        }
        if let Ok(mut tun_bypass) = handle.tun_bypass.lock() {
            *tun_bypass = None;
        }

        if worker_failed {
            ProxyResult::RuntimeError
        } else {
            ProxyResult::Ok
        }
    } else {
        ProxyResult::NotRunning
    }
}

/// Replace the user-selected process bypass list of an active TUN session.
///
/// The current executable remains mandatory even when `processes` is null or
/// empty. Established relays whose decision changes are closed so their source
/// application reconnects through the newly selected route.
///
/// # Safety
/// - `handle` must be a valid pointer from `proxy_create`
/// - `processes` must be null or a valid UTF-8 JSON string array
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_set_tun_bypass_processes(
    handle: *mut ProxyHandle,
    processes: *const c_char,
) -> ProxyResult {
    if handle.is_null() {
        return ProxyResult::InvalidParam;
    }
    let processes = match parse_process_names(processes) {
        Ok(names) => names,
        Err(result) => return result,
    };
    let handle = unsafe { &*handle };
    if !handle.running.load(Ordering::SeqCst) {
        return ProxyResult::NotRunning;
    }
    let tun_bypass = match handle.tun_bypass.lock() {
        Ok(tun_bypass) => tun_bypass,
        Err(_) => return ProxyResult::RuntimeError,
    };
    if let Some(controller) = tun_bypass.as_ref() {
        controller.set_user_processes(processes.iter().cloned());
    }
    handle.local_process_bypass.set_names(processes);
    clear_last_error(handle);
    ProxyResult::Ok
}

/// Return live and registered Windows executable names as a JSON string.
///
/// The caller must release the returned pointer with `proxy_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn proxy_list_tun_processes() -> *mut c_char {
    if cfg!(feature = "network-extension") {
        return CString::new("[]").expect("literal").into_raw();
    }

    crate::init_process_policy();
    let json = match serde_json::to_string(&running_process_names()) {
        Ok(json) => json,
        Err(error) => {
            send_log(
                4,
                &format!("Failed to serialize running process list: {error}"),
            );
            return ptr::null_mut();
        }
    };
    CString::new(json).map_or(ptr::null_mut(), CString::into_raw)
}

/// Return grouped live and registered application details as JSON.
///
/// This is additive to `proxy_list_tun_processes`, which retains its original
/// string-array ABI for existing native consumers. The caller must release the
/// returned pointer with `proxy_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn proxy_list_tun_processes_v2() -> *mut c_char {
    if cfg!(feature = "network-extension") {
        return CString::new("[]").expect("literal").into_raw();
    }

    crate::init_process_policy();
    let json = match serde_json::to_string(&running_processes()) {
        Ok(json) => json,
        Err(error) => {
            send_log(
                4,
                &format!("Failed to serialize detailed running process list: {error}"),
            );
            return ptr::null_mut();
        }
    };
    CString::new(json).map_or(ptr::null_mut(), CString::into_raw)
}

/// Return the normalized executable name that is always excluded from TUN.
///
/// The caller must release the returned pointer with `proxy_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn proxy_get_tun_self_process() -> *mut c_char {
    crate::init_process_policy();
    current_process_name()
        .ok()
        .and_then(|name| CString::new(name).ok())
        .map_or(ptr::null_mut(), CString::into_raw)
}

/// Return the most recent detailed error associated with this handle.
///
/// Result codes remain stable for ABI compatibility; this additive accessor
/// lets UI clients display the native operation and OS detail instead of a
/// generic `RuntimeError`. The caller must use `proxy_free_string`.
///
/// # Safety
/// `handle` must be null or a valid pointer returned by `proxy_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_get_last_error(handle: *const ProxyHandle) -> *mut c_char {
    crate::init_process_policy();
    if handle.is_null() {
        return ptr::null_mut();
    }
    let handle = unsafe { &*handle };
    let error = match handle.last_error.lock() {
        Ok(error) => error.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    };
    error
        .and_then(|error| CString::new(error).ok())
        .map_or(ptr::null_mut(), CString::into_raw)
}

/// Destroy the proxy handle and free resources.
///
/// # Safety
/// `handle` must be a valid pointer from `proxy_create` and must not be used after this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_destroy(handle: *mut ProxyHandle) {
    if !handle.is_null() {
        let handle = unsafe { Box::from_raw(handle) };
        // Destruction cannot return a retryable error through this ABI. Wait
        // for the cancelled worker before dropping the runtime it cleans up on.
        let _ = stop_tun_runtime(&handle, None);
        if let Some(token) = &handle.cancel_token {
            token.cancel();
        }
        drop(handle);
    }
}

/// Check if proxy is running.
///
/// # Safety
/// `handle` must be a valid pointer from `proxy_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_is_running(handle: *const ProxyHandle) -> c_int {
    if handle.is_null() {
        return 0;
    }
    let handle = unsafe { &*handle };
    if handle.running.load(Ordering::SeqCst) {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn timed_out_tun_cleanup_retains_ownership_until_retry_finishes() {
        let token = CancellationToken::new();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let mut lifecycle = TunLifecycle {
            cancel_token: Some(token.clone()),
            stopped: Some(receiver),
            ..Default::default()
        };
        assert!(lifecycle.stop(Some(STOP_TIMEOUT)).await.is_err());
        assert!(token.is_cancelled());
        assert!(lifecycle.stopped.is_some());
        assert!(lifecycle.cancel_token.is_some());
        sender.send(Ok(())).unwrap();
        assert!(lifecycle.stop(None).await.unwrap());
        assert!(!lifecycle.stop(None).await.unwrap());
    }

    #[tokio::test]
    async fn a_closed_worker_channel_never_claims_successful_cleanup() {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        drop(sender);
        let mut lifecycle = TunLifecycle {
            stopped: Some(receiver),
            ..Default::default()
        };
        assert!(lifecycle.stop(None).await.is_err());
        assert!(lifecycle.stop(None).await.is_err());
    }

    #[tokio::test]
    async fn a_network_restore_error_blocks_replacement_and_is_not_reported_as_stopped() {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let mut lifecycle = TunLifecycle {
            stopped: Some(receiver),
            ..Default::default()
        };
        sender
            .send(Err(io::Error::other("route restoration failed")))
            .unwrap();
        assert_eq!(
            lifecycle.stop(None).await.unwrap_err(),
            "route restoration failed"
        );
        assert_eq!(
            lifecycle.stop(None).await.unwrap_err(),
            "route restoration failed"
        );
    }

    #[test]
    fn destruction_keeps_the_listener_alive_until_tun_cleanup_finishes() {
        let pointer = proxy_create();
        assert!(!pointer.is_null());
        let handle = unsafe { &mut *pointer };
        let proxy_token = CancellationToken::new();
        let tun_token = proxy_token.child_token();
        handle.cancel_token = Some(proxy_token.clone());
        handle.running.store(true, Ordering::Release);
        let (sender, receiver) = tokio::sync::oneshot::channel();
        *handle.tun_lifecycle.lock().unwrap() = TunLifecycle {
            cancel_token: Some(tun_token.clone()),
            stopped: Some(receiver),
            ..Default::default()
        };
        let cleaned = Arc::new(AtomicBool::new(false));
        let worker_cleaned = Arc::clone(&cleaned);
        let worker_proxy = proxy_token.clone();
        handle.runtime.spawn(async move {
            tun_token.cancelled().await;
            assert!(!worker_proxy.is_cancelled());
            worker_cleaned.store(true, Ordering::Release);
            sender.send(Ok(())).unwrap();
        });
        unsafe { proxy_destroy(pointer) };
        assert!(cleaned.load(Ordering::Acquire));
        assert!(proxy_token.is_cancelled());
    }

    #[test]
    fn failed_start_waits_for_the_cancelled_tun_worker_to_finish() {
        let pointer = proxy_create();
        assert!(!pointer.is_null());
        let handle = unsafe { &mut *pointer };
        handle.cancel_token = Some(CancellationToken::new());
        handle.local_port = 12345;
        let cleaned = Arc::new(AtomicBool::new(false));
        let worker_cleaned = Arc::clone(&cleaned);
        let result = start_tun_runtime(
            handle,
            TunConfig::new(Vec::new()).unwrap(),
            TunOutboundPolicy { force_proxy: true },
            move |_, _, cancel, ready| async move {
                ready
                    .unwrap()
                    .send(Err("simulated setup failure".to_string()))
                    .unwrap();
                cancel.cancelled().await;
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                worker_cleaned.store(true, Ordering::Release);
                Err(io::Error::other("simulated setup failure"))
            },
            std::time::Duration::from_secs(1),
            "unused".to_string(),
        );
        assert_eq!(result, ProxyResult::RuntimeError);
        assert!(cleaned.load(Ordering::Acquire));
        assert!(!handle.force_proxy.load(Ordering::Acquire));
        unsafe { proxy_destroy(pointer) };
    }

    #[test]
    fn stop_joins_the_listener_before_its_handle_can_be_reused() {
        let pointer = proxy_create();
        assert!(!pointer.is_null());
        let handle = unsafe { &mut *pointer };
        let token = CancellationToken::new();
        handle.cancel_token = Some(token.clone());
        handle.running.store(true, Ordering::Release);
        let cleaned = Arc::new(AtomicBool::new(false));
        let worker_cleaned = Arc::clone(&cleaned);
        handle.listener_task = Some(handle.runtime.spawn(async move {
            token.cancelled().await;
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            worker_cleaned.store(true, Ordering::Release);
        }));
        assert_eq!(unsafe { proxy_stop(pointer) }, ProxyResult::Ok);
        assert!(cleaned.load(Ordering::Acquire));
        assert!(unsafe { &*pointer }.listener_task.is_none());
        unsafe { proxy_destroy(pointer) };
    }

    #[test]
    fn network_cleanup_failure_reaches_ffi_without_cancelling_the_listener() {
        let pointer = proxy_create();
        assert!(!pointer.is_null());
        let handle = unsafe { &mut *pointer };
        let listener = CancellationToken::new();
        handle.cancel_token = Some(listener.clone());
        handle.local_port = 12345;
        handle.running.store(true, Ordering::Release);
        assert_eq!(
            start_tun_runtime(
                handle,
                TunConfig::new(Vec::new()).unwrap(),
                TunOutboundPolicy { force_proxy: true },
                |_, _, cancel, ready| async move {
                    ready.unwrap().send(Ok(())).unwrap();
                    cancel.cancelled().await;
                    Err(io::Error::other(
                        proxy_client::client::tun::TunNetworkTeardownError {
                            cleanup: io::Error::other("simulated route restoration failure"),
                            forwarding: None,
                        },
                    ))
                },
                std::time::Duration::from_secs(1),
                "simulated ready".to_string(),
            ),
            ProxyResult::Ok
        );
        assert_eq!(unsafe { proxy_stop(pointer) }, ProxyResult::RuntimeError);
        assert!(!listener.is_cancelled());
        let handle = unsafe { &*pointer };
        assert!(handle.tun_running.load(Ordering::Acquire));
        assert!(handle.force_proxy.load(Ordering::Acquire));
        assert!(
            handle
                .last_error
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .contains("simulated route restoration failure")
        );
        unsafe { proxy_destroy(pointer) };
    }

    #[test]
    fn dns_resolver_setter_validates_and_preserves_existing_policy() {
        let handle = proxy_create();
        assert!(!handle.is_null());
        unsafe {
            assert!(!(*handle).tun_fake_ip.load(Ordering::Acquire));
            assert_eq!(*(*handle).tun_dns_server.lock().unwrap(), None);
            for server in ["223.5.5.5", "10.20.30.53", "2001:db8::53"] {
                let server = CString::new(server).unwrap();
                assert_eq!(
                    proxy_set_tun_dns_server(handle, server.as_ptr()),
                    ProxyResult::Ok
                );
                assert_eq!(
                    (*handle)
                        .tun_dns_server
                        .lock()
                        .unwrap()
                        .unwrap()
                        .to_string(),
                    server.to_str().unwrap()
                );
            }
            let invalid = CString::new("resolver.example").unwrap();
            assert_eq!(
                proxy_set_tun_dns_server(handle, invalid.as_ptr()),
                ProxyResult::InvalidParam
            );
            assert_eq!(
                (*handle)
                    .tun_dns_server
                    .lock()
                    .unwrap()
                    .unwrap()
                    .to_string(),
                "2001:db8::53"
            );
            assert_eq!(
                proxy_set_tun_dns_server(handle, ptr::null()),
                ProxyResult::Ok
            );
            assert_eq!(*(*handle).tun_dns_server.lock().unwrap(), None);
            (*handle).running.store(true, Ordering::Release);
            let live = CString::new("1.1.1.1").unwrap();
            assert_eq!(
                proxy_set_tun_dns_server(handle, live.as_ptr()),
                ProxyResult::Ok
            );
            assert_eq!(
                (*handle)
                    .tun_dns_server
                    .lock()
                    .unwrap()
                    .unwrap()
                    .to_string(),
                "1.1.1.1"
            );
            assert_eq!(
                proxy_set_tun_dns_server(handle, ptr::null()),
                ProxyResult::Ok
            );
            assert_eq!(*(*handle).tun_dns_server.lock().unwrap(), None);
            (*handle).running.store(false, Ordering::Release);
            proxy_destroy(handle);
        }
    }

    #[cfg(feature = "network-extension")]
    #[test]
    fn packet_tunnel_build_rejects_privileged_tun_before_touching_handle_or_system() {
        assert_eq!(
            unsafe { proxy_start_tun(ptr::null_mut(), ptr::null()) },
            ProxyResult::InvalidParam
        );
        assert_eq!(proxy_restore_system_proxy(), 0);
        for value in [proxy_list_tun_processes(), proxy_list_tun_processes_v2()] {
            assert_eq!(unsafe { CStr::from_ptr(value) }.to_bytes(), b"[]");
            unsafe { crate::logging::proxy_free_string(value) };
        }
    }

    #[test]
    fn lan_exposure_is_explicit_and_legacy_safe() {
        assert_eq!(local_listen_host(false), "127.0.0.1");
        assert_eq!(local_listen_host(true), "0.0.0.0");
    }

    #[test]
    fn unrelated_tun_errors_are_reported_verbatim() {
        assert!(explain_tun_permission_error("remote proxy endpoint is unavailable").is_none());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_bare_permission_error_gains_the_missing_next_step() {
        // This is the exact wording the operating system produces, and on its
        // own it tells the user nothing about what to do.
        let explained =
            explain_tun_permission_error("Operation not permitted (os error 1)").unwrap();
        assert!(explained.contains("Operation not permitted (os error 1)"));
        assert!(explained.contains("root"));
    }

    #[test]
    fn process_name_parser_accepts_json_and_legacy_comma_separated_values() {
        assert!(parse_process_names(ptr::null()).unwrap().is_empty());

        let value = CString::new(" browser.exe, , downloader ").unwrap();
        assert_eq!(
            parse_process_names(value.as_ptr()).unwrap(),
            vec!["browser.exe".to_string(), "downloader".to_string()]
        );

        let json = CString::new(r#"["name,with,commas.exe","browser"]"#).unwrap();
        assert_eq!(
            parse_process_names(json.as_ptr()).unwrap(),
            vec!["name,with,commas.exe".to_string(), "browser".to_string()]
        );
    }

    #[cfg(not(feature = "network-extension"))]
    #[test]
    fn tun_cannot_start_before_local_listener() {
        let handle = proxy_create();
        assert!(!handle.is_null());
        assert_eq!(
            unsafe { proxy_start_tun(handle, ptr::null()) },
            ProxyResult::NotRunning
        );
        assert_eq!(unsafe { proxy_is_tun_running(handle) }, 0);
        let error = unsafe { proxy_get_last_error(handle) };
        assert!(!error.is_null());
        assert!(
            unsafe { CStr::from_ptr(error) }
                .to_string_lossy()
                .contains("Start the local proxy listener")
        );
        unsafe { crate::logging::proxy_free_string(error) };
        assert_eq!(unsafe { proxy_stop_tun(handle) }, ProxyResult::NotRunning);
        unsafe { proxy_destroy(handle) };
    }

    #[test]
    fn upstream_switch_requires_running_listener_and_confirmed_bypass() {
        let handle = proxy_create();
        assert!(!handle.is_null());
        let host = CString::new("new.example").unwrap();
        let original_runtime_endpoint = proxy_core::config::runtime::server_endpoint();

        assert_eq!(
            unsafe { proxy_switch_upstream(handle, host.as_ptr(), 2081) },
            ProxyResult::NotRunning
        );

        let state = unsafe { &*handle };
        state.running.store(true, Ordering::Release);
        state.tun_running.store(true, Ordering::Release);
        assert_eq!(
            unsafe { proxy_switch_upstream(handle, host.as_ptr(), 2081) },
            ProxyResult::RuntimeError
        );
        assert!(state.remote_endpoint.lock().unwrap().is_none());
        assert!(state.tun_running.load(Ordering::Acquire));

        state.tun_running.store(false, Ordering::Release);
        assert_eq!(
            unsafe { proxy_switch_upstream(handle, host.as_ptr(), 2081) },
            ProxyResult::Ok
        );
        assert_eq!(
            state.remote_endpoint.lock().unwrap().as_ref(),
            Some(&("new.example".to_string(), 2081))
        );
        let runtime_endpoint = proxy_core::config::runtime::server_endpoint();
        assert_eq!(runtime_endpoint.host, "new.example");
        assert_eq!(runtime_endpoint.port, 2081);

        proxy_core::config::runtime::set_server_endpoint(
            original_runtime_endpoint.host.clone(),
            original_runtime_endpoint.port,
        );
        state.running.store(false, Ordering::Release);
        unsafe { proxy_destroy(handle) };
    }
}
