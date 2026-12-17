mod controller;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use clap::{CommandFactory, FromArgMatches, Parser};
use comfy_table::{Cell, Color, Table, presets};
use proxy_client::cli_config::{
    Config, DEFAULT_CONFIG_TEMPLATE, SystemProxyGuard, find_config, get_data_dir,
    get_default_config_path, resolve_quic_standby_rules,
};
use proxy_client::client::tun::{TunConfig, TunVirtualDnsState, running_process_names};
use proxy_client::client::{ClientConfig, ClientRuntimeConfig, serve_client_until_shutdown};
use proxy_client::site_rules::SiteRules;
use proxy_core::config::{CLIENT_PORT, SERVER_PORT, init_tracing};
use proxy_core::dns::{EndpointDnsPolicy, ParsePolicyError};
use proxy_core::relay::ExternalProxyTarget;
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(author = "L_B__", version, about, long_about = None)]
struct Cli {
    /// Enable the loopback control API on this port (0 picks a free port).
    #[arg(long)]
    controller_port: Option<u16>,
    /// Read access decisions from a running loopback controller and exit.
    #[arg(long, value_name = "PORT", conflicts_with = "apply_access")]
    access_status: Option<u16>,
    /// Atomically apply a local access policy update (JSON Apply) at startup.
    #[arg(long, value_name = "FILE", conflicts_with = "local_only")]
    apply_access: Option<PathBuf>,
    /// Native upstream carrier. Each new session uses the selected carrier.
    #[arg(long, value_parser = ["tcp", "quic"])]
    transport: Option<String>,
    /// Additional PEM CA for QUIC; default trust is the Mozilla root store.
    #[arg(long, env = "PROXY_QUIC_CA")]
    quic_ca: Option<PathBuf>,
    /// Standby UDP port for the configured QUIC server node.
    #[arg(long, value_name = "PORT")]
    quic_standby_port: Option<u16>,
    /// Per-node QUIC standby UDP ports (`host:primary=standby`, comma-separated).
    #[arg(long, value_name = "RULES")]
    quic_standby: Option<String>,
    /// [optional] How node and upstream-proxy hostnames are resolved: auto (the
    /// default: built-in DNS-over-HTTPS, then the system resolver unless forged
    /// answers are seen), system, or a comma-separated list of encrypted,
    /// https:// DoH URLs and udp://IP, which fails closed unless it ends in system
    #[arg(long, value_name = "POLICY", value_parser = endpoint_dns_spec)]
    endpoint_dns: Option<String>,
    /// [optional] Path to TOML config file
    #[arg(short = 'f', long, value_name = "CONFIG_FILE")]
    config: Option<PathBuf>,
    /// [optional] IP or domain name of the proxy server
    #[arg(short, long, value_name = "SERVER_HOST")]
    server_host: Option<String>,
    /// [optional] Port number exposed by the local client agent (uses port 1080 by default)
    #[arg(short, long, value_name = "CLIENT_PORT")]
    client_port: Option<u16>,
    /// [optional] Address bound by the local client listener (defaults to 0.0.0.0)
    #[arg(long, value_name = "LISTEN_HOST")]
    listen_host: Option<String>,
    /// [optional] Upstream SOCKS5/HTTP proxy URL, e.g. socks5://user:pass@127.0.0.1:1080
    #[arg(long, value_name = "PROXY_URL")]
    upstream_proxy: Option<String>,
    /// [optional] Port number exposed by the proxy server (uses port 1081 by default)
    #[arg(short = 'p', long, value_name = "SERVER_PORT")]
    server_port: Option<u16>,
    /// [optional] Keys for symmetric encryption (must be 32 bytes in length)
    #[arg(short = 'k', long = "key", value_name = "SECRET_KEY")]
    secret_key: Option<String>,
    /// [optional] Keywords-set for identify no proxy
    #[arg(long, value_name = "NONPROXY_KEYWORDS")]
    nonproxy_keywords: Option<String>,
    /// [optional] Keywords-set for identify proxy
    #[arg(long, value_name = "PROXY_KEYWORDS")]
    proxy_keywords: Option<String>,
    /// Deprecated compatibility argument; native sessions are always encrypted.
    #[arg(long, hide = true)]
    need_codec_ip: Option<String>,
    /// Deprecated compatibility argument; native sessions are always encrypted.
    #[arg(short, long, hide = true)]
    msg_key: bool,
    /// [optional] Reverse geo-proxy logic: CN sites use proxy, others direct
    #[arg(long, env = "REVERSE_GEO_PROXY")]
    reverse_geo: bool,
    /// [optional] Auto-proxy switch (true/false). false forces all traffic through proxy
    #[arg(long, value_name = "AUTO_PROXY")]
    auto_proxy: Option<bool>,
    /// [optional] Accept SOCKS5 UDP ASSOCIATE on the local proxy port (true/false)
    #[arg(long, value_name = "UDP")]
    udp: Option<bool>,
    /// [optional] Capture all device TCP/UDP traffic through a local TUN interface
    #[arg(long)]
    tun: bool,
    /// Use Fake-IP DNS in TUN mode (default: real DNS through the proxy)
    #[arg(long, action = clap::ArgAction::Set)]
    tun_fake_ip: Option<bool>,
    /// Resolver IP for the TUN DNS portal, reached through the remote proxy.
    #[arg(long)]
    tun_dns_server: Option<std::net::IpAddr>,
    /// [optional] Send TUN UDP directly when SOCKS5 UDP is disabled (default: false)
    #[arg(long, value_name = "DIRECT")]
    tun_udp_direct_fallback: Option<bool>,
    /// [optional] Executable name that should bypass TUN capture (repeatable)
    #[arg(long = "tun-bypass-process", value_name = "PROCESS")]
    tun_bypass_processes: Vec<String>,
    /// List live and registered executable names usable with --tun-bypass-process
    #[arg(long)]
    tun_list_processes: bool,
    /// Internal console owner used while a Windows child is elevating.
    #[cfg(windows)]
    #[arg(long, hide = true, value_name = "PID")]
    elevated_console_pid: Option<u32>,
    /// [optional] Use local GeoIP database instead of ip-api.com API
    #[arg(long, env = "USE_LOCAL_GEOIP")]
    use_local_geoip: bool,
    /// Open only the loopback proxy for this run, using the existing profile read-only.
    #[arg(long, conflicts_with_all = ["tun", "set_system_proxy", "controller_port", "listen_host", "restore_system_settings"])]
    local_only: bool,
    /// Restore a previous run's system proxy settings and exit.
    #[arg(long, exclusive = true)]
    restore_system_settings: bool,
    /// [optional] Set OS system proxy to local client port (Linux/macOS/Windows)
    #[arg(long)]
    set_system_proxy: bool,
}

impl Cli {
    /// Create config from CLI args (only non-default values)
    fn to_config(&self) -> Config {
        Config {
            server_host: self.server_host.clone(),
            transport: self.transport.clone(),
            quic_ca: self.quic_ca.clone(),
            quic_standby_port: self.quic_standby_port,
            quic_standby: self
                .quic_standby
                .as_deref()
                .map(proxy_client::cli_config::quic_standby_table)
                .unwrap_or_default(),
            endpoint_dns: self.endpoint_dns.as_ref().map(|spec| {
                spec.split(',')
                    .map(str::trim)
                    .filter(|entry| !entry.is_empty())
                    .map(String::from)
                    .collect()
            }),
            server_port: self.server_port,
            client_port: self.client_port,
            listen_host: self.listen_host.clone(),
            controller_port: self.controller_port,
            controller_nodes: Default::default(),
            upstream_proxy: self.upstream_proxy.clone(),
            secret_key: self.secret_key.clone(),
            auto_proxy: self.auto_proxy,
            udp: self.udp,
            tun: self.tun.then_some(true),
            tun_fake_ip: self.tun_fake_ip,
            tun_dns_server: self.tun_dns_server,
            tun_udp_direct_fallback: self.tun_udp_direct_fallback,
            tun_bypass_processes: (!self.tun_bypass_processes.is_empty())
                .then(|| self.tun_bypass_processes.clone()),
            nonproxy_keywords: self
                .nonproxy_keywords
                .as_ref()
                .map(|s| s.split(',').map(String::from).collect()),
            proxy_keywords: self
                .proxy_keywords
                .as_ref()
                .map(|s| s.split(',').map(String::from).collect()),
            reverse_geo: if self.reverse_geo { Some(true) } else { None },
            use_local_geoip: if self.use_local_geoip {
                Some(true)
            } else {
                None
            },
            set_system_proxy: if self.set_system_proxy {
                Some(true)
            } else {
                None
            },
        }
    }

    /// Check if CLI has any meaningful args
    fn has_args(&self) -> bool {
        self.controller_port.is_some()
            || self.transport.is_some()
            || self.quic_ca.is_some()
            || self.quic_standby_port.is_some()
            || self.quic_standby.is_some()
            || self.endpoint_dns.is_some()
            || self.server_host.is_some()
            || self.server_port.is_some()
            || self.client_port.is_some()
            || self.listen_host.is_some()
            || self.upstream_proxy.is_some()
            || self.secret_key.is_some()
            || self.msg_key
            || self.reverse_geo
            || self.auto_proxy.is_some()
            || self.udp.is_some()
            || self.tun
            || self.tun_fake_ip.is_some()
            || self.tun_dns_server.is_some()
            || self.tun_udp_direct_fallback.is_some()
            || !self.tun_bypass_processes.is_empty()
            || self.set_system_proxy
    }
}

/// Validates `--endpoint-dns` while arguments are parsed, so an invalid policy
/// is never written to a new config file. The spec itself is kept, because the
/// policy's display form redacts URL paths and queries.
fn endpoint_dns_spec(spec: &str) -> Result<String, ParsePolicyError> {
    spec.parse::<EndpointDnsPolicy>().map(|_| spec.to_owned())
}

/// The endpoint DNS policy from the CLI, the config file or `ENDPOINT_DNS`,
/// in that order, and the default when none names one. An invalid value is an
/// error rather than a silent fallback to another policy.
fn endpoint_dns_policy(cli: &Cli, config: &Config) -> Result<EndpointDnsPolicy> {
    let from_env = std::env::var("ENDPOINT_DNS").ok();
    choose_endpoint_dns(
        cli.endpoint_dns.as_deref(),
        config.endpoint_dns.as_deref(),
        from_env.as_deref(),
    )
}

fn choose_endpoint_dns(
    cli: Option<&str>,
    config: Option<&[String]>,
    env: Option<&str>,
) -> Result<EndpointDnsPolicy> {
    let policy = match (cli, config, env) {
        (Some(spec), ..) => spec.parse(),
        (None, Some(entries), _) => EndpointDnsPolicy::from_entries(entries),
        (None, None, Some(spec)) if !spec.trim().is_empty() => spec.parse(),
        (None, None, Some(_) | None) => Ok(EndpointDnsPolicy::default()),
    };
    // Keep the typed parse error as the source; do not embed it in the message.
    policy.context("invalid endpoint_dns")
}

fn parse_bool_env(value: &str) -> Option<bool> {
    match value.trim().to_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut command = Cli::command();
    // Recovery is independent of startup preferences, including invalid values
    // inherited from the environment. Explicit conflicting flags still error.
    if std::env::args_os()
        .skip(1)
        .any(|arg| arg == "--restore-system-settings")
    {
        command = command.mut_args(|arg| arg.env(None::<&str>));
    }
    let cli =
        Cli::from_arg_matches_mut(&mut command.get_matches()).unwrap_or_else(|error| error.exit());

    #[cfg(windows)]
    if let Some(parent_pid) = cli.elevated_console_pid {
        tun2proxy::windows_elevation::attach_to_parent_console(parent_pid)
            .context("Failed to reconnect the elevated client to its original console")?;
    }

    if cli.restore_system_settings {
        let restored = proxy_client::system_proxy::restore_system_settings().await?;
        println!(
            "{}",
            if restored {
                "Restored previous system network settings."
            } else {
                "No pending system network settings."
            }
        );
        return Ok(());
    }

    if let Some(port) = cli.access_status {
        let reader = proxy_client::controller::AccessReader::new(port)?;
        println!("{}", serde_json::to_string_pretty(&reader.read().await?)?);
        return Ok(());
    }

    if cli.tun_list_processes {
        let processes = running_process_names();
        if processes.is_empty() {
            eprintln!("No process names are available on this platform.");
        } else {
            for process in processes {
                println!("{process}");
            }
        }
        return Ok(());
    }

    // Load config based on scenario:
    // 1. -f specified: use that file
    // 2. Config exists: load it
    // 3. CLI has args: save args to config and run
    // 4. No config, no args: generate template and exit
    let config = if let Some(ref path) = cli.config {
        Config::load(path)?
    } else if let Some(path) = find_config() {
        Config::load(&path)?
    } else if cli.local_only {
        cli.to_config()
    } else if cli.has_args() {
        // Save CLI args to config file
        let config = cli.to_config();
        let config_path = get_default_config_path()?;
        config.save(&config_path)?;
        eprintln!("Config saved to: {}", config_path.display());
        config
    } else {
        // No config, no args: generate template
        let config_path = get_default_config_path()?;
        std::fs::write(&config_path, DEFAULT_CONFIG_TEMPLATE)
            .with_context(|| format!("Failed to create config at '{}'", config_path.display()))?;

        let mut table = Table::new();
        table.load_style(presets::UTF8_BORDERS_ONLY);
        table.set_header(vec![
            Cell::new("Welcome to HTTP Proxy CLI!").fg(Color::Cyan),
        ]);
        table.add_row(vec![format!("Config created: {}", config_path.display())]);
        table.add_row(vec!["Please edit and set server_host, then run again."]);
        eprintln!("\n{table}\n");
        return Ok(());
    };

    let upstream_proxy_url = cli
        .upstream_proxy
        .clone()
        .or_else(|| config.upstream_proxy.clone());
    let upstream_proxy = match upstream_proxy_url.as_deref() {
        Some(url) => Some(
            ExternalProxyTarget::parse(url).map_err(|e| anyhow!("invalid upstream_proxy: {e}"))?,
        ),
        None => None,
    };
    let upstream_mode = upstream_proxy.is_some();
    let endpoint_dns = endpoint_dns_policy(&cli, &config)?;

    // Priority: CLI args > config file > env vars > defaults
    let configured_server_host = cli
        .server_host
        .clone()
        .or_else(|| config.server_host.clone())
        .or_else(|| std::env::var("SERVER_HOST").ok());
    let server_host = if upstream_mode {
        configured_server_host
    } else {
        Some(configured_server_host.context(
            "server_host is required. Use -s/--server-host, config file, or SERVER_HOST env var.",
        )?)
    };

    if let Some(ca) = cli.quic_ca.as_ref().or(config.quic_ca.as_ref()) {
        proxy_core::quic::configure_trust(Some(ca))?;
    }
    let resolved_endpoint = match server_host {
        Some(host) => {
            let mut endpoint = proxy_core::upstream::UpstreamAddress::from_host(
                &host,
                cli.server_port
                    .or(config.server_port)
                    .or_else(|| std::env::var("SERVER_PORT").ok()?.parse().ok())
                    .unwrap_or(1081),
            )?;
            if let Some(carrier) = cli.transport.as_deref().or(config.transport.as_deref()) {
                endpoint.carrier = match carrier {
                    "tcp" => proxy_core::upstream::Carrier::Tcp,
                    "quic" => proxy_core::upstream::Carrier::Quic,
                    _ => return Err(anyhow!("transport must be tcp or quic")),
                };
            }
            Some(endpoint)
        }
        None => None,
    };
    let env_quic_standby = match std::env::var("PROXY_QUIC_STANDBY") {
        Ok(val) => Some(val),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            bail!("PROXY_QUIC_STANDBY must be valid UTF-8");
        }
    };
    let standby_rules = resolve_quic_standby_rules(
        resolved_endpoint.as_ref(),
        cli.quic_standby_port,
        config.quic_standby_port,
        cli.quic_standby.as_deref(),
        &config.quic_standby,
        env_quic_standby.as_deref(),
    )?;
    if !standby_rules.is_empty() || cli.quic_standby.is_some() || env_quic_standby.is_some() {
        proxy_core::quic::configure_standby(standby_rules)?;
    }
    let (server_host, selected_server_port) = match resolved_endpoint {
        Some(endpoint) => (Some(endpoint.qualified_host()), Some(endpoint.port)),
        None => (None, None),
    };

    let reverse_geo = cli.reverse_geo || config.reverse_geo.unwrap_or(false);
    let do_set_system_proxy =
        !cli.local_only && (cli.set_system_proxy || config.set_system_proxy.unwrap_or(false));
    let enable_auto_proxy = cli
        .auto_proxy
        .or(config.auto_proxy)
        .or_else(|| {
            std::env::var("AUTO_PROXY")
                .ok()
                .and_then(|v| parse_bool_env(&v))
        })
        .unwrap_or(true);
    let enable_udp = cli
        .udp
        .or(config.udp)
        .or_else(|| {
            std::env::var("UDP_ENABLED")
                .ok()
                .and_then(|v| parse_bool_env(&v))
        })
        .unwrap_or(false);
    let enable_tun = !cli.local_only && (cli.tun || config.tun.unwrap_or(false));
    let tun_udp_direct_fallback = cli
        .tun_udp_direct_fallback
        .or(config.tun_udp_direct_fallback)
        .or_else(|| {
            std::env::var("TUN_UDP_DIRECT_FALLBACK")
                .ok()
                .and_then(|v| parse_bool_env(&v))
        })
        .unwrap_or(false);
    let tun_bypass_processes = if cli.tun_bypass_processes.is_empty() {
        config.tun_bypass_processes.clone().unwrap_or_default()
    } else {
        cli.tun_bypass_processes.clone()
    };

    #[cfg(windows)]
    if enable_tun
        && let Some(exit_code) = tun2proxy::windows_elevation::relaunch_if_needed()
            .context("Failed to request administrator privileges for TUN mode")?
    {
        std::process::exit(exit_code as i32);
    }

    // Creating a utun device on macOS requires root, and it fails with a bare
    // "Operation not permitted" well before anything explains why. Say so up
    // front instead. The GUI reaches for an authorization prompt here; a
    // terminal tool should not, so this asks the user to re-run under sudo.
    // Linux deliberately has no equivalent check: CAP_NET_ADMIN is enough there,
    // and rejecting a non-root euid would break that setup.
    #[cfg(target_os = "macos")]
    if enable_tun && !proxy_client::client::macos_tun::is_root() {
        return Err(anyhow!(
            "TUN mode needs root on macOS to create the utun device and install routes. Re-run \
             this command with sudo."
        ));
    }

    // SAFETY: Environment variables are set before any async code runs.
    // The tokio runtime hasn't started yet, so there are no other threads
    // that could race with these set_var calls.
    unsafe {
        if let Some(server_host) = &server_host {
            std::env::set_var("SERVER_HOST", server_host);
        }

        if let Some(key) = cli.secret_key.clone().or_else(|| config.secret_key.clone()) {
            std::env::set_var("SECRET_KEY", key);
        }
        if let Some(keywords) = cli
            .nonproxy_keywords
            .clone()
            .or_else(|| config.nonproxy_keywords.clone().map(|v| v.join(",")))
        {
            std::env::set_var("NONPROXY_KEYWORDS", keywords);
        }
        if let Some(keywords) = cli
            .proxy_keywords
            .clone()
            .or_else(|| config.proxy_keywords.clone().map(|v| v.join(",")))
        {
            std::env::set_var("PROXY_KEYWORDS", keywords);
        }
        if let Some(port) = cli.client_port.or(config.client_port) {
            std::env::set_var("CLIENT_PORT", port.to_string());
        }
        if let Some(port) = selected_server_port
            .or(cli.server_port)
            .or(config.server_port)
        {
            std::env::set_var("SERVER_PORT", port.to_string());
        }
        if reverse_geo {
            std::env::set_var("REVERSE_GEO_PROXY", "true");
        }
        if cli.use_local_geoip || config.use_local_geoip.unwrap_or(false) {
            std::env::set_var("USE_LOCAL_GEOIP", "true");
        }
    }

    // Check if secret key is configured (not using default)
    let secret_key_configured = std::env::var("SECRET_KEY").is_ok();

    // Check if config is valid (server_host is not the template default, with or
    // without the template's quic:// example scheme)
    let config_valid = upstream_mode
        || server_host.as_deref().is_some_and(|server_host| {
            proxy_core::upstream::UpstreamAddress::from_host(server_host, 0)
                .is_ok_and(|endpoint| endpoint.host != "your-server.com")
        });

    init_tracing();
    proxy_core::transport::set_endpoint_dns(endpoint_dns.clone());

    // Force lazy statics to initialize (triggers WARN logs before banner)
    let client_port = *CLIENT_PORT;
    let server_port = *SERVER_PORT;

    // Initialize runtime config (used by client code)
    let secret_key = std::env::var("SECRET_KEY").ok();

    if !upstream_mode {
        proxy_core::config::runtime::init_config(
            server_host
                .clone()
                .expect("server_host is validated outside upstream mode"),
            server_port,
            reverse_geo,
            secret_key,
        );
    }

    // Print startup banner
    let title = if config_valid {
        Cell::new("HTTP Proxy CLI Started").fg(Color::Green)
    } else {
        Cell::new("HTTP Proxy CLI Started (Invalid Config)").fg(Color::Red)
    };

    let status_cell = |enabled: bool| -> Cell {
        if enabled {
            Cell::new("enabled").fg(Color::Green)
        } else {
            Cell::new("disabled").fg(Color::DarkGrey)
        }
    };

    let effective_auto_proxy = enable_auto_proxy && !upstream_mode;
    let mut table = Table::new();
    table.load_style(presets::UTF8_FULL);
    table.set_header(vec![title, Cell::new("")]);
    table.add_row(vec![
        Cell::new("Local Proxy"),
        Cell::new(format!("127.0.0.1:{}", client_port)).fg(Color::Cyan),
    ]);
    if let Some(upstream_proxy) = &upstream_proxy {
        table.add_row(vec![
            Cell::new("Upstream Proxy"),
            Cell::new(upstream_proxy.display_url()).fg(Color::Cyan),
        ]);
    } else {
        table.add_row(vec![
            Cell::new("Remote Server"),
            Cell::new(format!(
                "{}:{}",
                server_host
                    .as_deref()
                    .expect("server_host is validated outside upstream mode"),
                server_port
            ))
            .fg(Color::Cyan),
        ]);
        table.add_row(vec![
            Cell::new("Secret Key"),
            if secret_key_configured {
                Cell::new("configured").fg(Color::Green)
            } else {
                Cell::new("default (insecure)").fg(Color::Red)
            },
        ]);
    }
    table.add_row(vec![
        Cell::new("Endpoint DNS"),
        if endpoint_dns.is_system_only() {
            Cell::new("system").fg(Color::DarkGrey)
        } else {
            Cell::new(endpoint_dns.to_string()).fg(Color::Cyan)
        },
    ]);
    table.add_row(vec![Cell::new("Reverse Geo"), status_cell(reverse_geo)]);
    table.add_row(vec![
        Cell::new("Auto Proxy"),
        status_cell(effective_auto_proxy),
    ]);
    table.add_row(vec![Cell::new("SOCKS5 UDP"), status_cell(enable_udp)]);
    table.add_row(vec![Cell::new("TUN Mode"), status_cell(enable_tun)]);
    if enable_tun {
        table.add_row(vec![
            Cell::new("TUN UDP Direct Fallback"),
            status_cell(tun_udp_direct_fallback),
        ]);
        table.add_row(vec![
            Cell::new("TUN Process Bypass"),
            Cell::new(format!(
                "{} user-selected + current executable",
                tun_bypass_processes.len()
            ))
            .fg(Color::Cyan),
        ]);
    }
    table.add_row(vec![
        Cell::new("System Proxy"),
        status_cell(do_set_system_proxy),
    ]);
    eprintln!("\n{table}\n");

    if !config_valid {
        let mut warn_table = Table::new();
        warn_table.load_style(presets::UTF8_HORIZONTAL_ONLY);
        warn_table.set_header(vec![Cell::new("⚠ WARNING").fg(Color::Yellow)]);
        warn_table.add_row(vec!["server_host not configured properly!"]);
        warn_table.add_row(vec![
            "Please edit your config file and set a valid server_host.",
        ]);
        warn_table.add_row(vec!["Config location: ~/http-proxy-cli-config/config.toml"]);
        eprintln!("{warn_table}\n");
        return Ok(());
    }

    let tun_endpoint = upstream_proxy
        .as_ref()
        .map(|proxy| (proxy.host.clone(), proxy.port))
        .or_else(|| server_host.clone().map(|host| (host, server_port)));
    let temporary_cache = cli.local_only.then(tempfile::tempdir).transpose()?;
    let cache_dir = if let Some(directory) = &temporary_cache {
        Some(directory.path().to_owned())
    } else {
        match get_data_dir() {
            Ok(directory) => Some(directory),
            Err(error) => {
                tracing::warn!(%error, "persistent client state is unavailable");
                None
            }
        }
    };
    let tun = if enable_tun {
        let virtual_dns = TunVirtualDnsState::default();
        if let Some(cache_dir) = &cache_dir
            && let Err(error) = virtual_dns.enable_persistence_in(cache_dir).await
        {
            tracing::warn!(%error, cache_dir = %cache_dir.display(), "TUN virtual DNS mappings will not survive a restart");
        }
        let config = TunConfig::new(tun_bypass_processes)
            .context("Failed to prepare mandatory TUN process bypass")?
            .with_udp_enabled(enable_udp)
            .with_udp_direct_fallback(tun_udp_direct_fallback)
            .with_fake_ip(cli.tun_fake_ip.or(config.tun_fake_ip).unwrap_or(false))
            .with_dns_server_override(cli.tun_dns_server.or(config.tun_dns_server))
            .with_virtual_dns_state(virtual_dns);
        Some(match tun_endpoint {
            Some((host, port)) => config.with_remote_endpoint(host, port),
            None => config,
        })
    } else {
        None
    };
    // Website rules live beside the profile. An external upstream carries
    // every connection to a third party, so it has no native route to choose.
    let profile = cli.config.clone().or_else(find_config);
    let controller_port = if cli.local_only {
        None
    } else {
        cli.controller_port.or(config.controller_port)
    };
    let (site_rules, usage) = if upstream_mode || (cli.local_only && profile.is_none()) {
        (None, None)
    } else {
        let profile = match profile {
            Some(profile) => profile,
            None => get_default_config_path()?,
        };
        let usage = controller_port.and_then(|_| {
            proxy_usage::History::open_directory(profile.with_added_extension("usage-v1"))
                .map(Arc::new)
                .inspect_err(|error| tracing::warn!(%error, "traffic history unavailable"))
                .ok()
        });
        let sites = profile.with_added_extension("sites.json");
        let rules = match &temporary_cache {
            Some(cache) => SiteRules::open_snapshot(&sites, &cache.path().join("sites.json"))?,
            None => SiteRules::open(sites)?,
        };
        (Some(Arc::new(rules)), usage)
    };
    if let Some(file) = cli.apply_access {
        use std::io::Read;
        let rules = site_rules
            .as_ref()
            .context("--apply-access needs a native profile")?
            .clone();
        let generation = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut data = Vec::new();
            std::fs::File::open(file)?
                .take(65537)
                .read_to_end(&mut data)?;
            if data.len() > 65536 {
                bail!("Access update exceeds 64 KiB");
            }
            let update = serde_json::from_slice(&data).context("Invalid access policy update")?;
            Ok(rules.apply_access(update)?)
        })
        .await??;
        tracing::info!(generation, "applied local access policy");
    }
    if !cli.local_only
        && std::env::var_os("PROXY_WIRE_PROTOCOL").is_none()
        && let Some(rules) = &site_rules
    {
        rules.set_default_negotiation(true);
    }
    let client_config = ClientRuntimeConfig {
        client: ClientConfig {
            enable_auto_proxy: effective_auto_proxy,
            enable_udp,
            cache_dir,
        },
        upstream_proxy: upstream_proxy.clone(),
        tun,
        force_proxy: None,
        process_bypass: None,
        packet_routing: None,
        site_rules: site_rules.clone(),
        usage,
        drain: None,
    };
    let env_listen_host = std::env::var("LISTEN_HOST").ok();
    let listen_host = if cli.local_only {
        "127.0.0.1"
    } else {
        cli.listen_host
            .as_deref()
            .or(config.listen_host.as_deref())
            .or(env_listen_host.as_deref())
            .unwrap_or(if upstream_mode {
                "127.0.0.1"
            } else {
                "0.0.0.0"
            })
    };
    let controller_rules = match (controller_port, site_rules) {
        (Some(_), None) => bail!("The local controller requires a native proxy upstream"),
        (port, rules) => port.zip(rules),
    };
    let listener = TcpListener::bind((listen_host, client_port))
        .await
        .with_context(|| format!("bind the local proxy to {listen_host}:{client_port}"))?;
    let bound_port = listener.local_addr()?.port();
    let guard = do_set_system_proxy
        .then(|| SystemProxyGuard::try_new(bound_port))
        .transpose()?;
    let result = match controller_rules {
        Some((port, rules)) => {
            controller::run(
                port,
                config.controller_nodes,
                listener,
                client_config,
                rules,
            )
            .await
        }
        None => serve_client_until_shutdown(listener, Some(client_config))
            .await
            .context("local proxy failed"),
    };
    if let Some(mut guard) = guard {
        guard.restore()?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_cli_option_is_written_to_config() {
        let cli = Cli::try_parse_from(["http-proxy-cli", "--udp", "false"]).unwrap();

        assert_eq!(cli.udp, Some(false));
        assert_eq!(cli.to_config().udp, Some(false));
        assert!(cli.has_args());
    }

    #[test]
    fn tun_cli_options_are_written_to_config() {
        let cli = Cli::try_parse_from([
            "http-proxy-cli",
            "--tun",
            "--tun-udp-direct-fallback",
            "false",
            "--tun-bypass-process",
            "browser.exe",
            "--tun-bypass-process",
            "downloader",
        ])
        .unwrap();

        let config = cli.to_config();
        assert_eq!(config.tun, Some(true));
        assert_eq!(config.tun_udp_direct_fallback, Some(false));
        assert_eq!(
            config.tun_bypass_processes,
            Some(vec!["browser.exe".to_string(), "downloader".to_string()])
        );
        assert!(cli.has_args());
    }

    #[test]
    fn endpoint_dns_cli_option_is_written_to_config() {
        let cli = Cli::try_parse_from([
            "http-proxy-cli",
            "--endpoint-dns",
            " encrypted, https://doh.example/dns-query ,system",
        ])
        .unwrap();

        let config = cli.to_config();
        assert_eq!(
            config.endpoint_dns,
            Some(vec![
                "encrypted".to_string(),
                "https://doh.example/dns-query".to_string(),
                "system".to_string(),
            ])
        );
        assert!(cli.has_args());
        let policy = endpoint_dns_policy(&cli, &config).unwrap();
        assert!(policy.has_system_fallback());
        let saved = endpoint_dns_policy(&Cli::try_parse_from(["http-proxy-cli"]).unwrap(), &config)
            .unwrap();
        assert_eq!(saved, policy);
    }

    #[test]
    fn endpoint_dns_follows_cli_then_config_then_environment_then_the_default() {
        let saved = ["encrypted".to_string()];
        let choose = |cli, config, env| choose_endpoint_dns(cli, config, env).unwrap();
        assert_eq!(choose(None, None, None), EndpointDnsPolicy::default());
        assert_eq!(choose(None, None, Some("  ")), EndpointDnsPolicy::default());
        assert_eq!(
            choose(None, None, Some("system")),
            EndpointDnsPolicy::system()
        );
        assert_eq!(
            choose(None, Some(&saved), Some("system")),
            EndpointDnsPolicy::encrypted()
        );
        assert_eq!(
            choose(Some("auto"), Some(&saved), Some("system")),
            EndpointDnsPolicy::auto()
        );
        let error = choose_endpoint_dns(None, None, Some("auto,system")).unwrap_err();
        assert_eq!(error.to_string(), "invalid endpoint_dns");
        assert!(
            error
                .chain()
                .any(|cause| cause.downcast_ref::<ParsePolicyError>().is_some()),
            "{error:#}"
        );
    }

    #[test]
    fn invalid_endpoint_dns_option_is_rejected_before_it_can_be_saved() {
        for spec in ["http://1.1.1.1", "system,encrypted", "auto,system"] {
            let error = Cli::try_parse_from(["http-proxy-cli", "--endpoint-dns", spec])
                .err()
                .unwrap_or_else(|| panic!("{spec} was accepted"));
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{error}"
            );
        }
    }

    #[test]
    fn invalid_endpoint_dns_in_config_is_rejected_instead_of_ignored() {
        let config = Config {
            endpoint_dns: Some(vec!["system".to_string(), "encrypted".to_string()]),
            ..Config::default()
        };
        let cli = Cli::try_parse_from(["http-proxy-cli"]).unwrap();
        let error = endpoint_dns_policy(&cli, &config).unwrap_err();
        assert_eq!(error.to_string(), "invalid endpoint_dns");
        assert!(
            error
                .chain()
                .any(|cause| cause.downcast_ref::<ParsePolicyError>().is_some()),
            "{error:#}"
        );
    }

    #[test]
    fn listen_host_cli_option_is_written_to_config() {
        let cli = Cli::try_parse_from(["http-proxy-cli", "--listen-host", "127.0.0.1"]).unwrap();

        assert_eq!(cli.listen_host.as_deref(), Some("127.0.0.1"));
        assert_eq!(cli.to_config().listen_host.as_deref(), Some("127.0.0.1"));
        assert!(cli.has_args());
    }
}
