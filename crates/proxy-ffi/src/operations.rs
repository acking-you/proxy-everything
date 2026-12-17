//! Blocking control operations run on the shared native worker pool, without
//! creating a Dart isolate (and copying its object graph) for each request.
use std::collections::HashSet;
use std::ffi::{CStr, CString, c_char};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use proxy_core::dns::{EndpointDnsPolicy, EndpointDnsSpec, ParsePolicyError};
use proxy_core::util::error_report;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::handle::ProxyHandle;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum Request {
    Start {
        config: StartConfig,
    },
    SwitchUpstream {
        server_host: String,
        server_port: u16,
    },
    StartTun {
        processes: Vec<String>,
    },
    StartAndroidTun {
        tun_fd: i32,
        mtu: u16,
    },
    StopTun,
    RestoreSystemSettings,
    Stop,
    Destroy,
    Latency {
        test_url: Option<String>,
        timeout_ms: u32,
    },
    Nodes {
        directory: Option<std::path::PathBuf>,
        server_host: String,
        server_port: u16,
        session_key: Option<String>,
        timeout_ms: u32,
    },
    Groups {
        directory: Option<std::path::PathBuf>,
        server_host: String,
        server_port: u16,
        session_key: Option<String>,
        timeout_ms: u32,
    },
    Socks5Endpoint {
        directory: Option<std::path::PathBuf>,
        server_host: String,
        server_port: u16,
        session_key: Option<String>,
        timeout_ms: u32,
    },
    QuicEndpoints {
        directory: Option<std::path::PathBuf>,
        nodes: Vec<NodeAddress>,
        session_key: Option<String>,
        timeout_ms: u32,
        #[serde(default)]
        concurrency: u32,
    },
    HttpLatency {
        proxy_port: u16,
        test_url: String,
        timeout_ms: u32,
    },
    ConfigureLogs {
        directory: std::path::PathBuf,
    },
    FlushLogs,
    /// Runs on the async runtime and holds no blocking worker while it waits.
    LocalController(crate::local_controller::Request),
    CloseListenerSessions,
    TrafficUsage {
        directory: std::path::PathBuf,
        known_today: Option<String>,
    },
    AccessStatusV1 {
        directory: std::path::PathBuf,
    },
    AccessApplyV1 {
        directory: std::path::PathBuf,
        update: proxy_client::site_rules::access::Apply,
    },
    AccessRefreshV1 {
        directory: std::path::PathBuf,
        node_id: proxy_client::site_rules::NodeId,
    },
    SiteRules {
        directory: std::path::PathBuf,
        #[serde(flatten)]
        change: crate::site_rules::Change,
    },
    StartSubscription {
        port: u16,
        config: proxy_ui_services::subscription::Config,
    },
    StopSubscription {
        id: u64,
    },
    Processes,
    EndpointDns(EndpointDnsRequest),
    #[cfg(all(
        any(target_os = "macos", target_os = "windows"),
        not(feature = "mac-app-store")
    ))]
    AppProxies(crate::app_proxies::Request),
}

#[derive(Deserialize)]
struct NodeAddress {
    host: String,
    port: u16,
}

#[derive(Deserialize)]
struct StartConfig {
    server_host: String,
    server_port: u16,
    local_port: u16,
    session_key: Option<String>,
    cache_directory: String,
    auto_proxy: bool,
    udp_enabled: bool,
    #[serde(default)]
    udp_direct_fallback: bool,
    tun_enabled: bool,
    tun_fake_ip: bool,
    tun_dns_server: Option<String>,
    #[serde(default)]
    tun_dns_automatic: bool,
    tun_bypass_processes: Vec<String>,
    reverse_geo: bool,
    secure_transport: bool,
    #[serde(default)]
    negotiate_upstream: bool,
    set_system_proxy: bool,
    allow_lan: bool,
    #[serde(default)]
    local_only: bool,
    /// How node hostnames are resolved: the text form, or its entries. A UI
    /// that sends none keeps the process policy: the last one a start or the
    /// `endpoint_dns` operation set, else `ENDPOINT_DNS`, else the default.
    #[serde(default)]
    endpoint_dns: Option<EndpointDnsSpec>,
}

/// Reads or changes how node hostnames are resolved, as `{"action": ...}`.
/// The policy is the process's, not a handle's: node lists, latency tests and
/// probes resolve under it too, before any proxy is started.
#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum EndpointDnsRequest {
    Get,
    /// Reports what `policy` would be, without applying it.
    Check {
        policy: EndpointDnsSpec,
    },
    /// Without a policy, goes back to `ENDPOINT_DNS`, else the default.
    Set {
        #[serde(default)]
        policy: Option<EndpointDnsSpec>,
    },
}

/// `{"policy", "automatic", "systemOnly", "systemFallback"}`. `policy` is
/// the display form, which leaves out resolver URL paths and query strings:
/// what the UI stored is the only copy of a token in them.
fn describe_endpoint_dns(policy: &EndpointDnsPolicy) -> Value {
    json!({
        "policy": policy.to_string(),
        "automatic": policy.is_automatic(),
        "systemOnly": policy.is_system_only(),
        "systemFallback": policy.has_system_fallback(),
    })
}

/// Applies the policy a start request names. The policy is the process's:
/// a start that names none keeps the one in effect, which the `endpoint_dns`
/// operation may have set and another running handle may be resolving under.
fn apply_start_endpoint_dns(policy: Option<EndpointDnsPolicy>) {
    if let Some(policy) = policy {
        proxy_core::transport::set_endpoint_dns(policy);
    }
}

fn endpoint_dns(request: EndpointDnsRequest) -> Result<Value, String> {
    let invalid = |error: ParsePolicyError| format!("Invalid endpoint DNS policy: {error}");
    let policy = match request {
        EndpointDnsRequest::Check { policy } => policy.parse().map_err(invalid)?,
        EndpointDnsRequest::Set { policy } => {
            proxy_core::transport::apply_endpoint_dns(policy.as_ref()).map_err(invalid)?;
            proxy_core::transport::endpoint_dns().map_err(invalid)?
        }
        EndpointDnsRequest::Get => proxy_core::transport::endpoint_dns().map_err(invalid)?,
    };
    Ok(describe_endpoint_dns(&policy))
}

impl Request {
    fn borrows_handle(&self) -> bool {
        #[cfg(all(
            any(target_os = "macos", target_os = "windows"),
            not(feature = "mac-app-store")
        ))]
        if matches!(self, Self::AppProxies(_)) {
            return false;
        }
        !matches!(
            self,
            Self::Nodes { .. }
                | Self::Groups { .. }
                | Self::Socks5Endpoint { .. }
                | Self::QuicEndpoints { .. }
                | Self::HttpLatency { .. }
                | Self::RestoreSystemSettings
                | Self::ConfigureLogs { .. }
                | Self::FlushLogs
                | Self::TrafficUsage { .. }
                | Self::AccessStatusV1 { .. }
                | Self::AccessApplyV1 { .. }
                | Self::AccessRefreshV1 { .. }
                | Self::SiteRules { .. }
                | Self::LocalController(_)
                | Self::StartSubscription { .. }
                | Self::StopSubscription { .. }
                | Self::Processes
                | Self::EndpointDns(_)
        )
    }
}

#[derive(Default)]
struct Active {
    jobs: usize,
    handles: HashSet<usize>,
}
fn active() -> &'static Mutex<Active> {
    static ACTIVE: OnceLock<Mutex<Active>> = OnceLock::new();
    ACTIVE.get_or_init(Mutex::default)
}

type Callback = extern "C" fn(u64, *mut c_char);

/// Start a control operation; returns zero if malformed, busy or unavailable.
/// Every accepted request returns one JSON callback, freed by proxy_free_string.
///
/// # Safety
/// `request` must be a NUL-terminated UTF-8 string during this call. If the
/// operation borrows a handle, it must remain alive and exclusively borrowed
/// until the callback (Destroy consumes it). Getters also must not race this
/// borrow. The callback must accept calls from a native worker thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn proxy_operation_start_v1(
    handle: *mut ProxyHandle,
    request: *const c_char,
    callback: Option<Callback>,
) -> u64 {
    let handle_address = handle as usize;
    std::panic::catch_unwind(|| {
        let Some(callback) = callback else { return 0 };
        if request.is_null() {
            return 0;
        }
        let bytes = unsafe { CStr::from_ptr(request) }.to_bytes();
        if bytes.len() > 1024 * 1024 {
            return 0;
        }
        let Ok(request) = serde_json::from_slice::<Request>(bytes) else {
            return 0;
        };
        let address = if request.borrows_handle() {
            if handle_address == 0 {
                return 0;
            }
            handle_address
        } else {
            0
        };
        let Some(runtime) = crate::runtime::control() else {
            return 0;
        };
        static NEXT: AtomicU64 = AtomicU64::new(1);
        // Controller calls park on the async runtime, not in the worker pool,
        // so a waiting `next` can never starve other operations or a stop.
        let request = match request {
            Request::LocalController(request) => {
                use futures::FutureExt;
                let id = NEXT.fetch_add(1, Ordering::Relaxed);
                runtime.spawn(async move {
                    let result = std::panic::AssertUnwindSafe(request.execute())
                        .catch_unwind()
                        .await;
                    respond(
                        callback,
                        id,
                        result.map(|result| result.map_err(|error| error_report(&error))),
                    );
                });
                return id;
            }
            request => request,
        };
        let Ok(mut state) = active().lock() else {
            return 0;
        };
        if state.jobs >= 32 || (address != 0 && !state.handles.insert(address)) {
            return 0;
        }
        state.jobs += 1;
        drop(state);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        runtime.spawn_blocking(move || {
            let result = std::panic::catch_unwind(|| execute(address as *mut ProxyHandle, request));
            let mut state = active().lock().unwrap_or_else(|error| error.into_inner());
            state.jobs -= 1;
            state.handles.remove(&address);
            drop(state);
            respond(callback, id, result);
        });
        id
    })
    .unwrap_or(0)
}

fn respond(callback: Callback, id: u64, result: std::thread::Result<Result<Value, String>>) {
    let response = match result {
        Ok(Ok(data)) => json!({"type": "complete", "data": data}),
        Ok(Err(error)) => json!({"type": "failed", "message": error}),
        Err(_) => json!({"type": "failed", "message": "Native control operation failed"}),
    };
    let message = CString::new(response.to_string()).expect("serde_json escapes NUL in strings");
    callback(id, message.into_raw());
}

fn string(value: String) -> Result<CString, String> {
    CString::new(value).map_err(|_| "Embedded NUL in control request".into())
}
fn optional(value: Option<String>) -> Result<Option<CString>, String> {
    value.map(string).transpose()
}
fn tun_dns_override(automatic: bool, server: Option<String>) -> Option<String> {
    if automatic { None } else { server }
}

fn pointer(value: &Option<CString>) -> *const c_char {
    value
        .as_ref()
        .map_or(std::ptr::null(), |value| value.as_ptr())
}
fn text(pointer: *const c_char) -> String {
    if pointer.is_null() {
        return String::new();
    }
    // Only used with strings owned by our synchronous FFI return values.
    unsafe { CStr::from_ptr(pointer) }
        .to_string_lossy()
        .into_owned()
}

fn execute(handle: *mut ProxyHandle, request: Request) -> Result<Value, String> {
    // SAFETY: start copies arguments and retains the caller's exclusive borrow
    // until this function finishes. The caller cannot destroy it concurrently.
    let code = unsafe {
        match request {
            Request::Start { config } => {
                // An invalid policy fails the start instead of leaving
                // another one in effect.
                let endpoint_dns = config
                    .endpoint_dns
                    .as_ref()
                    .map(EndpointDnsSpec::parse)
                    .transpose()
                    .map_err(|error| format!("Invalid endpoint DNS policy: {error}"))?;
                let host = string(config.server_host)?;
                let key = optional(config.session_key)?;
                let directory = string(config.cache_directory)?;
                let processes =
                    string(serde_json::to_string(&config.tun_bypass_processes).unwrap())?;
                let dns = optional(tun_dns_override(
                    config.tun_dns_automatic,
                    config.tun_dns_server,
                ))?;
                let result = crate::proxy_set_tun_dns_server(handle, pointer(&dns));
                if result != crate::ProxyResult::Ok {
                    return Ok(json!({"code": result as i32}));
                }
                let ffi = crate::types::ProxyConfigV8 {
                    base: crate::types::ProxyConfigV7 {
                        base: crate::types::ProxyConfigV5 {
                            server_host: host.as_ptr(),
                            server_port: config.server_port,
                            local_port: config.local_port,
                            session_key: pointer(&key),
                            auto_proxy: config.auto_proxy.into(),
                            reverse_geo: config.reverse_geo.into(),
                            cache_dir: directory.as_ptr(),
                            need_codec_ips: std::ptr::null(),
                            force_codec: 1,
                            set_system_proxy: config.set_system_proxy.into(),
                            enable_udp: config.udp_enabled.into(),
                            enable_tun: config.tun_enabled.into(),
                            tun_bypass_processes: processes.as_ptr(),
                            tun_udp_direct_fallback: config.udp_direct_fallback.into(),
                            allow_lan: config.allow_lan.into(),
                        },
                        wire_protocol: if config.secure_transport { 3 } else { 0 },
                    },
                    tun_fake_ip: config.tun_fake_ip.into(),
                };
                // Once nothing above can refuse the request, and before the
                // proxy can dial the node.
                apply_start_endpoint_dns(endpoint_dns);
                crate::handle::start_v8(
                    handle,
                    &ffi,
                    config.local_only,
                    config.negotiate_upstream && !config.secure_transport,
                )
            }
            Request::SwitchUpstream {
                server_host,
                server_port,
            } => crate::proxy_switch_upstream(handle, string(server_host)?.as_ptr(), server_port),
            Request::StartTun { processes } => crate::proxy_start_tun(
                handle,
                string(serde_json::to_string(&processes).unwrap())?.as_ptr(),
            ),
            Request::StartAndroidTun { tun_fd, mtu } => {
                #[cfg(target_os = "android")]
                {
                    crate::proxy_start_android_tun(handle, tun_fd, mtu)
                }
                #[cfg(not(target_os = "android"))]
                {
                    let _ = (tun_fd, mtu);
                    return Err("Android TUN is unavailable on this platform".into());
                }
            }
            Request::RestoreSystemSettings => {
                #[cfg(all(
                    any(target_os = "macos", target_os = "windows", target_os = "linux"),
                    not(feature = "network-extension")
                ))]
                return crate::runtime::control()
                    .ok_or("control runtime unavailable")?
                    .block_on(proxy_client::system_proxy::restore_system_settings())
                    .map(|restored| json!({"restored": restored}))
                    .map_err(|error| format!("{error:#}"));
                #[cfg(not(all(
                    any(target_os = "macos", target_os = "windows", target_os = "linux"),
                    not(feature = "network-extension")
                )))]
                return Err("Desktop system recovery is unavailable in this build".into());
            }
            Request::StopTun => crate::proxy_stop_tun(handle),
            Request::Stop => crate::proxy_stop(handle),
            Request::Destroy => {
                crate::proxy_destroy(handle);
                crate::ProxyResult::Ok
            }
            Request::Latency {
                test_url,
                timeout_ms,
            } => {
                let result =
                    crate::proxy_test_latency(handle, pointer(&optional(test_url)?), timeout_ms);
                let response = json!({"success": result.success == 1, "latencyMs": result.latency_ms, "error": text(result.error)});
                crate::proxy_free_string(result.error);
                return Ok(response);
            }
            Request::Nodes {
                directory,
                server_host,
                server_port,
                session_key,
                timeout_ms,
            } => {
                let profile = management_profile(directory)?;
                let mut result = crate::nodes::fetch(
                    server_host,
                    server_port,
                    Some(catalogue_key(session_key)),
                    timeout_ms,
                    profile.as_deref(),
                );
                let nodes = (0..result.count).map(|index| {
                let node = &*result.nodes.add(index);
                json!({"nodeId": text(node.node_id), "addr": text(node.addr), "lastSeenMs": node.last_seen_ms,
                    "country": text(node.country), "region": text(node.region)})
            }).collect::<Vec<_>>();
                let response = json!({"success": result.success == 1, "nodes": nodes, "error": text(result.error)});
                crate::proxy_free_nodes_result(&mut result);
                return Ok(response);
            }
            Request::Groups {
                directory,
                server_host,
                server_port,
                session_key,
                timeout_ms,
            } => {
                let profile = management_profile(directory)?;
                let mut result = crate::groups::fetch(
                    server_host,
                    server_port,
                    Some(catalogue_key(session_key)),
                    timeout_ms,
                    profile.as_deref(),
                );
                let groups = (0..result.count).map(|index| {
                let group = &*result.groups.add(index);
                let ids = (0..group.node_ids_count).map(|index| text(*group.node_ids.add(index))).collect::<Vec<_>>();
                json!({"groupId": text(group.group_id), "name": text(group.name), "nodeIds": ids, "createdAtMs": group.created_at_ms})
            }).collect::<Vec<_>>();
                let response = json!({"success": result.success == 1, "groups": groups, "error": text(result.error)});
                crate::proxy_free_groups_result(&mut result);
                return Ok(response);
            }
            Request::Socks5Endpoint {
                directory,
                server_host,
                server_port,
                session_key,
                timeout_ms,
            } => {
                return crate::runtime::control()
                    .ok_or("Native runtime unavailable")?
                    .block_on(socks5_endpoint(
                        management_profile(directory)?,
                        server_host,
                        server_port,
                        session_key,
                        timeout_ms,
                    ));
            }
            Request::QuicEndpoints {
                directory,
                nodes,
                session_key,
                timeout_ms,
                concurrency,
            } => {
                return crate::runtime::control()
                    .ok_or("Native runtime unavailable")?
                    .block_on(quic_endpoints(
                        management_profile(directory)?,
                        nodes,
                        session_key,
                        timeout_ms,
                        concurrency,
                    ));
            }
            Request::HttpLatency {
                proxy_port,
                test_url,
                timeout_ms,
            } => {
                let result = crate::runtime::control()
                    .ok_or("Native runtime unavailable")?
                    .block_on(async {
                        let client = proxy_core::util::http_client_builder()
                            .no_proxy()
                            .proxy(
                                reqwest::Proxy::all(format!("http://127.0.0.1:{proxy_port}"))
                                    .map_err(|error| error.to_string())?,
                            )
                            .timeout(std::time::Duration::from_millis(
                                timeout_ms.clamp(1, 60_000) as u64,
                            ))
                            .build()
                            .map_err(|error| error.to_string())?;
                        let started = std::time::Instant::now();
                        let mut response = client
                            .get(test_url)
                            .send()
                            .await
                            .map_err(|error| error.without_url().to_string())?
                            .error_for_status()
                            .map_err(|error| error.without_url().to_string())?;
                        while response
                            .chunk()
                            .await
                            .map_err(|error| error.without_url().to_string())?
                            .is_some()
                        {}
                        Ok::<_, String>(started.elapsed().as_millis() as u64)
                    });
                return result.map(|latency| json!({"latencyMs": latency}));
            }
            Request::ConfigureLogs { directory } => {
                crate::disk_log::configure(&directory).map_err(|error| error.to_string())?;
                return Ok(json!({}));
            }
            Request::FlushLogs => {
                crate::disk_log::flush_result().map_err(|error| error.to_string())?;
                return Ok(json!({}));
            }
            Request::TrafficUsage {
                directory,
                known_today,
            } => {
                let usage = crate::usage::open(&directory).map_err(|error| error.to_string())?;
                return serde_json::to_value(usage.snapshot_since(known_today.as_deref()))
                    .map_err(|error| error.to_string());
            }
            Request::AccessStatusV1 { ref directory }
            | Request::AccessApplyV1 { ref directory, .. }
            | Request::AccessRefreshV1 { ref directory, .. } => {
                use proxy_client::controller::ApiError;
                let rules = crate::site_rules::open(directory).map_err(|error| {
                    tracing::warn!(error=%error_report(&error), "access profile unavailable");
                    ApiError::RuleStorage.to_string()
                })?;
                let result = match request {
                    Request::AccessApplyV1 { update, .. } => rules
                        .apply_access(update)
                        .map(|_| json!(rules.access_status())),
                    Request::AccessRefreshV1 { node_id, .. } => rules
                        .refresh_access(&node_id)
                        .map(|queued| json!({"queued":queued})),
                    _ => Ok(json!(rules.access_status())),
                };
                return Ok(match result {
                    Ok(state) => json!({"Ok": state}),
                    Err(error) => json!({"Err": ApiError::from(error)}),
                });
            }
            Request::SiteRules { directory, change } => {
                return Ok(match crate::site_rules::apply(&directory, change) {
                    Ok(state) => Value::Object([("Ok".to_owned(), state)].into_iter().collect()),
                    Err(kind) => json!({"Err": kind}),
                });
            }
            Request::CloseListenerSessions => {
                if (*handle).running.load(Ordering::Acquire) {
                    (*handle).drain.drain();
                    crate::ProxyResult::Ok
                } else {
                    crate::ProxyResult::NotRunning
                }
            }
            Request::LocalController(_) => {
                unreachable!("start dispatches controller requests to the async runtime")
            }
            Request::StartSubscription { port, config } => {
                let mut servers = subscriptions()
                    .lock()
                    .map_err(|_| "Subscription registry unavailable")?;
                if servers.len() >= 8 {
                    return Err("Too many subscription servers".into());
                }
                let server = crate::runtime::control()
                    .ok_or("Native runtime unavailable")?
                    .block_on(proxy_ui_services::subscription::Server::start(
                        ([0, 0, 0, 0], port).into(),
                        config,
                    ))
                    .map_err(|error| error.to_string())?;
                let port = server.address().port();
                static NEXT: AtomicU64 = AtomicU64::new(1);
                let id = NEXT.fetch_add(1, Ordering::Relaxed);
                servers.insert(id, server);
                return Ok(json!({"id": id, "port": port}));
            }
            Request::StopSubscription { id } => {
                let server = subscriptions()
                    .lock()
                    .map_err(|_| "Subscription registry unavailable")?
                    .remove(&id);
                if let Some(server) = server {
                    crate::runtime::control()
                        .ok_or("Native runtime unavailable")?
                        .block_on(server.stop());
                }
                return Ok(json!({}));
            }
            #[cfg(all(
                any(target_os = "macos", target_os = "windows"),
                not(feature = "mac-app-store")
            ))]
            Request::AppProxies(request) => return crate::app_proxies::execute(request),
            Request::EndpointDns(request) => return endpoint_dns(request),
            Request::Processes => {
                if cfg!(feature = "network-extension") {
                    return Ok(json!({"processes": []}));
                }
                crate::init_process_policy();
                // Icons can make this snapshot large. Do not serialize through
                // the legacy C-string API only to parse and serialize it again.
                return Ok(json!({"processes": proxy_client::client::tun::running_processes()}));
            }
        }
    };
    Ok(json!({"code": code as i32}))
}

type ManagementProfile = Option<std::sync::Arc<proxy_client::site_rules::SiteRules>>;

fn management_profile(directory: Option<std::path::PathBuf>) -> Result<ManagementProfile, String> {
    directory
        .map(|dir| crate::site_rules::open(&dir))
        .transpose()
        .map_err(|error| error_report(&error))
}

/// A node's SOCKS5 link, read with the same key as its node catalogue.
/// `available` is false while the node is not serving SOCKS5.
async fn socks5_endpoint(
    rules: ManagementProfile,
    host: String,
    port: u16,
    session_key: Option<String>,
    timeout_ms: u32,
) -> Result<Value, String> {
    let key = catalogue_key(session_key);
    let endpoint = tokio::time::timeout(operation_timeout(timeout_ms), async {
        let mut client =
            crate::site_rules::control_client(rules.as_deref(), &host, port, Some(key)).await?;
        client
            .get_socks5_endpoint()
            .await
            .map_err(|source| proxy_client::site_rules::access::AccessError::Control { source })
    })
    .await
    .map_err(|_| "Connection timeout".to_string())?
    .map_err(|error| proxy_core::util::error_report(&error))?;
    Ok(match endpoint {
        Some(endpoint) => json!({
            "available": true,
            "url": endpoint.url(&host),
            "username": endpoint.username,
            "host": endpoint.resolved_host(&host),
            "port": endpoint.port,
            "udp": endpoint.udp,
        }),
        None => json!({"available": false}),
    })
}

/// Most nodes asked in one `quic_endpoints` batch, as for probe batches.
const MAX_QUIC_ENDPOINT_NODES: usize = 4096;

/// Each node's QUIC endpoint, in input order, asked `concurrency` at a time (0
/// means 16, at most 64). A node's deadline starts when it is admitted. Every
/// entry is `{"available":true,"port","address"}` for a QUIC listener,
/// `{"available":false}` when the node has none, or `{"available":false,"error"}`
/// when it could not be asked: unreachable, or older than the operation.
async fn quic_endpoints(
    rules: ManagementProfile,
    nodes: Vec<NodeAddress>,
    session_key: Option<String>,
    timeout_ms: u32,
    concurrency: u32,
) -> Result<Value, String> {
    if nodes.len() > MAX_QUIC_ENDPOINT_NODES {
        return Err(format!(
            "At most {MAX_QUIC_ENDPOINT_NODES} nodes can be asked at once"
        ));
    }
    let key: std::sync::Arc<str> = catalogue_key(session_key).into();
    let timeout = operation_timeout(timeout_ms);
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(match concurrency {
        0 => 16,
        limit => limit.min(64) as usize,
    }));
    let asks = nodes
        .into_iter()
        .map(|node| {
            let (key, slots, rules) = (key.clone(), slots.clone(), rules.clone());
            tokio::spawn(async move {
                let _slot = slots.acquire_owned().await;
                quic_endpoint(rules, &node, &key, timeout).await
            })
        })
        .collect::<Vec<_>>();
    let mut endpoints = Vec::with_capacity(asks.len());
    for ask in asks {
        endpoints.push(
            ask.await
                .unwrap_or_else(|error| json!({"available": false, "error": error.to_string()})),
        );
    }
    Ok(json!({"endpoints": endpoints}))
}

async fn quic_endpoint(
    rules: ManagementProfile,
    node: &NodeAddress,
    key: &str,
    timeout: std::time::Duration,
) -> Value {
    let asked = tokio::time::timeout(timeout, async {
        let mut client = crate::site_rules::control_client(
            rules.as_deref(),
            &node.host,
            node.port,
            Some(key.into()),
        )
        .await?;
        client
            .get_quic_endpoint()
            .await
            .map_err(|source| proxy_client::site_rules::access::AccessError::Control { source })
    })
    .await
    .map_err(|_| "Connection timeout".to_string())
    .and_then(|asked| asked.map_err(|error| proxy_core::util::error_report(&error)));
    describe_quic_endpoint(&node.host, asked)
}

fn describe_quic_endpoint(
    host: &str,
    asked: Result<Option<proxy_core::control::QuicEndpoint>, String>,
) -> Value {
    match asked.and_then(|endpoint| {
        endpoint
            .map(|endpoint| endpoint.upstream(host).map_err(|error| error.to_string()))
            .transpose()
    }) {
        Ok(Some(address)) => json!({
            "available": true,
            "port": address.port,
            "address": format!("{}:{}", address.qualified_host(), address.port),
        }),
        Ok(None) => json!({"available": false}),
        Err(error) => json!({"available": false, "error": error}),
    }
}

/// The key a node's catalogue is read with: the configured session key, or the
/// default key when none is set.
fn catalogue_key(session_key: Option<String>) -> String {
    session_key
        .filter(|key| !key.is_empty())
        .unwrap_or_else(|| proxy_core::config::DEFAULT_SECRET_KEY.to_string())
}

fn operation_timeout(timeout_ms: u32) -> std::time::Duration {
    std::time::Duration::from_millis(u64::from(if timeout_ms == 0 {
        crate::latency::DEFAULT_TIMEOUT_MS
    } else {
        timeout_ms
    }))
}

fn subscriptions()
-> &'static Mutex<std::collections::HashMap<u64, proxy_ui_services::subscription::Server>> {
    static SERVERS: OnceLock<
        Mutex<std::collections::HashMap<u64, proxy_ui_services::subscription::Server>>,
    > = OnceLock::new();
    SERVERS.get_or_init(Mutex::default)
}

#[cfg(test)]
#[cfg(all(
    any(target_os = "macos", target_os = "windows"),
    not(feature = "mac-app-store")
))]
mod tests {
    use super::*;

    #[test]
    fn usage_reads_the_live_profile_and_its_checkpoint_without_a_handle() {
        let directory = tempfile::tempdir().unwrap();
        let history = crate::usage::open(directory.path()).unwrap();
        let read = |known_today: Option<&str>| {
            let request: Request = serde_json::from_value(json!({
                "operation": "traffic_usage", "directory": directory.path(),
                "known_today": known_today
            }))
            .unwrap();
            assert!(!request.borrows_handle());
            execute(std::ptr::null_mut(), request).unwrap()
        };
        let empty = read(None);
        assert_eq!(empty["days"], json!([]));
        let endpoint =
            proxy_core::upstream::UpstreamAddress::parse("quic://edge.example:1081").unwrap();
        history.meter(endpoint, None).record(103, 234);
        let live = read(empty["today"].as_str());
        let node = &live["days"][0]["nodes"][0];
        assert_eq!(node["endpoint"]["transport"], "quic");
        assert_eq!(
            (node["upload"].as_u64(), node["download"].as_u64()),
            (Some(103), Some(234))
        );
        history.flush().unwrap();
        drop(history);
        assert_eq!(read(None), live);

        #[cfg(feature = "network-extension")]
        {
            let path = CString::new(directory.path().to_str().unwrap()).unwrap();
            // SAFETY: the disconnected path accepts null, both strings live through the call.
            let raw = unsafe {
                crate::packet_tunnel::proxy_packet_tunnel_traffic_usage(
                    std::ptr::null(),
                    path.as_ptr(),
                    c"".as_ptr(),
                )
            };
            assert!(!raw.is_null());
            // SAFETY: the extension returns one owned JSON string.
            let snapshot = unsafe { CStr::from_ptr(raw) }.to_bytes();
            let stored: Value = serde_json::from_slice(snapshot).unwrap();
            unsafe { crate::proxy_free_string(raw) };
            assert_eq!(stored, live);
        }
    }

    #[test]
    fn ui_requests_reach_the_app_proxy_service_without_a_handle() {
        let request: super::Request = serde_json::from_value(json!({
            "operation": "app_proxies",
            "action": "save",
            "entry": {
                "name": "Codex Proxy Launcher",
                "appPath": "/Applications/Codex.app",
                "mode": "chromium",
                "port": 10801,
                "bypassRules": ["*oa*"],
                "applicationId": "com.openai.codex",
            },
        }))
        .unwrap();
        assert!(!request.borrows_handle());
        let super::Request::AppProxies(crate::app_proxies::Request::Save { entry }) = request
        else {
            panic!("not an app proxy save");
        };
        assert_eq!(entry.port, 10801);
        assert!(
            serde_json::from_value::<super::Request>(json!({
                "operation": "app_proxies",
                "action": "delete_everything",
            }))
            .is_err()
        );
    }
}

#[cfg(test)]
mod endpoint_dns_tests {
    use super::*;

    #[test]
    fn the_endpoint_dns_operation_parses_and_does_not_borrow_a_handle() {
        let get: Request =
            serde_json::from_value(json!({"operation": "endpoint_dns", "action": "get"})).unwrap();
        assert!(!get.borrows_handle());
        assert!(matches!(get, Request::EndpointDns(EndpointDnsRequest::Get)));

        let check: Request = serde_json::from_value(json!({
            "operation": "endpoint_dns",
            "action": "check",
            "policy": "encrypted,system",
        }))
        .unwrap();
        let Request::EndpointDns(EndpointDnsRequest::Check { policy }) = check else {
            panic!("expected check");
        };
        assert_eq!(policy.parse().unwrap(), "encrypted,system".parse().unwrap());

        let set: Request = serde_json::from_value(json!({
            "operation": "endpoint_dns",
            "action": "set",
            "policy": ["auto"],
        }))
        .unwrap();
        let Request::EndpointDns(EndpointDnsRequest::Set {
            policy: Some(policy),
        }) = set
        else {
            panic!("expected set with a policy");
        };
        assert_eq!(policy.parse().unwrap(), EndpointDnsPolicy::auto());

        let clear: Request =
            serde_json::from_value(json!({"operation": "endpoint_dns", "action": "set"})).unwrap();
        assert!(matches!(
            clear,
            Request::EndpointDns(EndpointDnsRequest::Set { policy: None })
        ));

        assert!(
            serde_json::from_value::<Request>(json!({
                "operation": "endpoint_dns",
                "action": "rotate",
            }))
            .is_err()
        );
    }

    #[test]
    fn start_keeps_endpoint_dns_optional_and_accepts_text_or_entries() {
        let mut body = json!({
            "operation": "start",
            "config": {
                "server_host": "proxy.test",
                "server_port": 1081,
                "local_port": 1080,
                "cache_directory": "/tmp",
                "auto_proxy": false,
                "udp_enabled": true,
                "tun_enabled": false,
                "tun_fake_ip": false,
                "tun_dns_server": "223.5.5.5",
                "tun_bypass_processes": [],
                "reverse_geo": false,
                "secure_transport": false,
                "set_system_proxy": false,
                "allow_lan": false,
            },
        });
        let Request::Start { config } = serde_json::from_value(body.clone()).unwrap() else {
            panic!("not a start request");
        };
        assert!(config.endpoint_dns.is_none());
        assert!(!config.udp_direct_fallback);

        body["config"]["udp_direct_fallback"] = json!(true);
        body["config"]["endpoint_dns"] = json!("encrypted");
        let Request::Start { config } = serde_json::from_value(body.clone()).unwrap() else {
            panic!("not a start request");
        };
        assert!(config.udp_direct_fallback);
        assert_eq!(
            config.endpoint_dns.unwrap().parse().unwrap(),
            EndpointDnsPolicy::encrypted()
        );

        body["config"]["endpoint_dns"] = json!(["https://doh.example/q?token=a,b", "system"]);
        let Request::Start { config } = serde_json::from_value(body).unwrap() else {
            panic!("not a start request");
        };
        let policy = config.endpoint_dns.unwrap().parse().unwrap();
        assert!(policy.has_system_fallback());
        assert!(!policy.has_plaintext_resolvers());
        assert!(!policy.is_automatic());
    }

    #[test]
    fn check_reports_a_policy_without_applying_it_and_set_replaces_it() {
        let before = proxy_core::transport::endpoint_dns().unwrap();
        struct Restore(EndpointDnsPolicy);
        impl Drop for Restore {
            fn drop(&mut self) {
                proxy_core::transport::set_endpoint_dns(self.0.clone());
            }
        }
        let _restore = Restore(before.clone());

        let checked = endpoint_dns(EndpointDnsRequest::Check {
            policy: EndpointDnsSpec::Text("encrypted,system".into()),
        })
        .unwrap();
        assert_eq!(checked["automatic"], false);
        assert_eq!(checked["systemOnly"], false);
        assert_eq!(checked["systemFallback"], true);
        assert!(checked["policy"].as_str().unwrap().ends_with(",system"));
        assert_eq!(proxy_core::transport::endpoint_dns().unwrap(), before);

        let set = endpoint_dns(EndpointDnsRequest::Set {
            policy: Some(EndpointDnsSpec::Entries(vec!["auto".into()])),
        })
        .unwrap();
        assert_eq!(set["automatic"], true);
        assert_eq!(
            proxy_core::transport::endpoint_dns().unwrap(),
            EndpointDnsPolicy::auto()
        );
        assert_eq!(
            endpoint_dns(EndpointDnsRequest::Get).unwrap()["policy"],
            "auto"
        );

        let error = endpoint_dns(EndpointDnsRequest::Set {
            policy: Some(EndpointDnsSpec::Text("system,encrypted".into())),
        })
        .unwrap_err();
        assert!(error.starts_with("Invalid endpoint DNS policy:"), "{error}");
        assert_eq!(
            proxy_core::transport::endpoint_dns().unwrap(),
            EndpointDnsPolicy::auto()
        );

        // A start that names no policy keeps the one this operation set;
        // one that names a policy replaces it.
        let strict = EndpointDnsPolicy::encrypted();
        endpoint_dns(EndpointDnsRequest::Set {
            policy: Some(strict.to_spec()),
        })
        .unwrap();
        apply_start_endpoint_dns(None);
        assert_eq!(proxy_core::transport::endpoint_dns().unwrap(), strict);
        apply_start_endpoint_dns(Some(EndpointDnsPolicy::auto()));
        assert_eq!(
            proxy_core::transport::endpoint_dns().unwrap(),
            EndpointDnsPolicy::auto()
        );
    }
}

#[cfg(test)]
mod dns_start_config_tests {
    use super::*;

    #[test]
    fn native_start_accepts_automatic_and_keeps_legacy_dns_override() {
        let mut value = json!({
            "server_host": "localhost", "server_port": 1081, "local_port": 1080,
            "cache_directory": "/", "auto_proxy": true, "udp_enabled": false,
            "udp_direct_fallback": false, "tun_enabled": true, "tun_fake_ip": false,
            "tun_bypass_processes": [], "reverse_geo": false, "secure_transport": false,
            "set_system_proxy": false, "allow_lan": false
        });
        let automatic: StartConfig = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(
            tun_dns_override(automatic.tun_dns_automatic, automatic.tun_dns_server),
            None
        );
        value["tun_dns_server"] = "223.5.5.5".into();
        let saved: StartConfig = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(
            tun_dns_override(saved.tun_dns_automatic, saved.tun_dns_server).as_deref(),
            Some("223.5.5.5"),
        );
        value["tun_dns_automatic"] = true.into();
        let compatible: StartConfig = serde_json::from_value(value).unwrap();
        assert_eq!(
            tun_dns_override(compatible.tun_dns_automatic, compatible.tun_dns_server),
            None
        );
    }
}

#[cfg(test)]
mod quic_endpoint_tests {
    use super::*;

    #[test]
    fn the_ui_request_parses_and_does_not_borrow_the_handle() {
        let request: Request = serde_json::from_value(json!({
            "operation": "quic_endpoints",
            "nodes": [{"host": "proxy.example", "port": 1081}],
            "session_key": null,
            "timeout_ms": 5000,
        }))
        .unwrap();
        assert!(!request.borrows_handle());
        assert!(matches!(
            request,
            Request::QuicEndpoints { concurrency: 0, .. }
        ));
    }

    #[test]
    fn answers_name_the_quic_address_of_the_host_that_was_asked() {
        let endpoint = proxy_core::control::QuicEndpoint { port: 10811 };
        assert_eq!(
            describe_quic_endpoint("proxy.example", Ok(Some(endpoint))),
            json!({"available": true, "port": 10811, "address": "quic://proxy.example:10811"})
        );
        assert_eq!(
            describe_quic_endpoint("2001:db8::1", Ok(Some(endpoint)))["address"],
            "quic://[2001:db8::1]:10811"
        );
        assert_eq!(
            describe_quic_endpoint("proxy.example", Ok(None)),
            json!({"available": false})
        );
        assert_eq!(
            describe_quic_endpoint("proxy.example", Err("unknown variant".into())),
            json!({"available": false, "error": "unknown variant"})
        );
    }

    #[tokio::test]
    async fn every_node_answers_once_in_order() {
        // A port nobody listens on refuses at once.
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let nodes = (0..3)
            .map(|_| NodeAddress {
                host: "127.0.0.1".into(),
                port: closed,
            })
            .collect();
        let result = quic_endpoints(None, nodes, None, 2000, 2).await.unwrap();
        let endpoints = result["endpoints"].as_array().unwrap();
        assert_eq!(endpoints.len(), 3);
        for endpoint in endpoints {
            assert_eq!(endpoint["available"], false);
            assert!(
                endpoint["error"]
                    .as_str()
                    .is_some_and(|error| !error.is_empty())
            );
        }
        assert_eq!(
            quic_endpoints(None, Vec::new(), None, 0, 0).await.unwrap(),
            json!({"endpoints": []})
        );
        let too_many = (0..=MAX_QUIC_ENDPOINT_NODES)
            .map(|_| NodeAddress {
                host: "127.0.0.1".into(),
                port: closed,
            })
            .collect();
        assert!(quic_endpoints(None, too_many, None, 0, 0).await.is_err());
    }
}

#[cfg(test)]
mod access_tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    #[test]
    fn access_operations_share_the_profile_and_return_one_owned_response_per_accepted_request() {
        static REPORT: OnceLock<mpsc::Sender<(u64, Value)>> = OnceLock::new();
        extern "C" fn callback(id: u64, response: *mut c_char) {
            // SAFETY: each accepted request delivers exactly one owned C string.
            let bytes = unsafe { CStr::from_ptr(response) }.to_bytes();
            let value = serde_json::from_slice(bytes).unwrap_or(Value::Null);
            unsafe { crate::proxy_free_string(response) };
            if let Some(tx) = REPORT.get() {
                let _ = tx.send((id, value));
            }
        }
        let (tx, rx) = mpsc::channel();
        REPORT.set(tx).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let rules = crate::site_rules::open(directory.path()).unwrap();
        let send = |mut request: Value| {
            request["directory"] = json!(directory.path());
            let raw = CString::new(request.to_string()).unwrap();
            // SAFETY: profile operations accept a null handle, and raw is
            // valid for this call. The callback lives for the entire process.
            let id = unsafe {
                proxy_operation_start_v1(std::ptr::null_mut(), raw.as_ptr(), Some(callback))
            };
            assert_ne!(id, 0);
            let (actual, reply) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(actual, id);
            assert_eq!(reply["type"], "complete");
            reply["data"].clone()
        };
        let view = json!({"operation":"access_status_v1"});
        assert_eq!(send(view.clone())["Ok"]["generation"], 0);
        let apply = json!({"operation":"access_apply_v1","update":{"expected_generation":0,"policy":{"version":1}}});
        assert_eq!(send(apply.clone())["Ok"]["generation"], 1);
        assert_eq!(rules.access_policy().0, 1);
        assert_eq!(send(apply)["Err"], "access_conflict");
        assert_eq!(
            send(json!({"operation":"access_refresh_v1","node_id":"edge"}))["Err"],
            "unavailable"
        );
        drop(rules);
        assert_eq!(send(view)["Ok"]["generation"], 1);
        assert!(rx.try_recv().is_err());
    }
}
