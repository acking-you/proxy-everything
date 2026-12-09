//! Privileged TUN helper for macOS.
//!
//! macOS requires root to create a utun device and to install the capture
//! routes, and it offers no way to make an already-running GUI privileged.
//! `osascript` starts this helper with administrator rights instead, and it
//! runs the whole TUN session on behalf of the unprivileged application: it
//! creates the device, installs the routes, and forwards captured traffic into
//! the local SOCKS5 listener that the application keeps serving.
//!
//! Everything travels over the single Unix socket named on the command line.
//! The configuration arrives on it (keeping the proxy endpoint out of the
//! world-readable `ps` output), readiness and teardown are reported back on it,
//! and its EOF is how this helper learns that the application exited: an
//! unprivileged process cannot signal a root one, so shutdown is cooperative
//! and losing the peer has to trigger route restoration by itself. Without that
//! last part a crashed application would leave the machine with a default route
//! pointing at a tunnel that no longer exists.

#[cfg(not(target_os = "macos"))]
fn main() -> std::process::ExitCode {
    eprintln!(
        "http-proxy-tun-helper is only used on macOS, where creating a utun device requires root. \
         On this platform run the client itself with the privileges its TUN mode needs."
    );
    std::process::ExitCode::FAILURE
}

#[cfg(target_os = "macos")]
fn main() -> std::process::ExitCode {
    match macos::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("http-proxy-tun-helper failed: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::io;
    use std::path::PathBuf;

    use proxy_client::client::macos_dns_restore;
    use proxy_client::client::macos_tun::{
        HelperConfig, HelperEvent, HelperLogLevel, HelperRequest,
    };
    use proxy_client::client::tun::{TunConfig, TunVirtualDnsState, run_with_ready};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;
    use tokio::net::unix::OwnedWriteHalf;
    use tokio::sync::Mutex;
    use tokio_util::sync::CancellationToken;

    /// Subdirectory for this helper's fake-IP mappings.
    ///
    /// The application persists its own mappings in the cache directory root.
    /// Two processes appending to one journal would interleave their records, so
    /// the helper keeps a separate file. Only the helper resolves names while
    /// macOS TUN is active, so the application's copy simply stays idle.
    const HELPER_STATE_SUBDIR: &str = "tun-helper";

    struct HelperLogger {
        events: tokio::sync::mpsc::Sender<HelperEvent>,
    }

    impl log::Log for HelperLogger {
        fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
            metadata.level() <= log::Level::Info
        }

        fn log(&self, record: &log::Record<'_>) {
            let level = match record.level() {
                log::Level::Error => HelperLogLevel::Error,
                log::Level::Warn => HelperLogLevel::Warn,
                log::Level::Info => HelperLogLevel::Info,
                _ => return,
            };
            // Logging must never stall forwarding or readiness when the UI is
            // slow. Trace/debug packet data is deliberately excluded.
            let _ = self.events.try_send(HelperEvent::Log {
                level,
                target: record.target().chars().take(256).collect(),
                message: record.args().to_string().chars().take(4096).collect(),
            });
        }

        fn flush(&self) {}
    }

    #[test]
    fn helper_logging_is_bounded_and_excludes_packet_debug_records() {
        use log::Log;
        let (events, mut receiver) = tokio::sync::mpsc::channel(1);
        let logger = HelperLogger { events };
        for _ in 0..1000 {
            logger.log(
                &log::Record::builder()
                    .level(log::Level::Info)
                    .target("tun2proxy")
                    .args(format_args!("route ready"))
                    .build(),
            );
        }
        assert!(matches!(
            receiver.try_recv(),
            Ok(HelperEvent::Log {
                level: HelperLogLevel::Info,
                ..
            })
        ));
        assert!(receiver.try_recv().is_err());
        logger.log(
            &log::Record::builder()
                .level(log::Level::Debug)
                .args(format_args!("packet"))
                .build(),
        );
        assert!(receiver.try_recv().is_err());
    }

    pub fn run() -> io::Result<()> {
        let socket_path = std::env::args_os().nth(1).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "usage: http-proxy-tun-helper <control-socket-path>",
            )
        })?;

        // SAFETY: `geteuid` reads the calling process's effective user ID and
        // cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "http-proxy-tun-helper must run as root; it is started through an administrator \
                 authorization prompt rather than directly",
            ));
        }

        if socket_path == "--restore-dns" {
            let uid = std::env::args()
                .nth(2)
                .and_then(|value| value.parse::<u32>().ok())
                .ok_or_else(|| io::Error::other("missing desktop user id"))?;
            return macos_dns_restore::recover(nix::unistd::Uid::from_raw(uid)).map(|_| ());
        }

        // This process terminates every captured flow on the device, so it is
        // the most descriptor-hungry part of TUN mode. It uses the `log` facade
        // rather than `init_tracing`, so the limit is raised explicitly here.
        if let Some(limit) = proxy_core::rlimit::raise_file_descriptor_limit() {
            log::info!(
                "open file descriptor limit: {} (was {}, hard {})",
                limit.current_soft,
                limit.previous_soft,
                limit.hard
            );
        }

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        runtime.block_on(serve(PathBuf::from(socket_path)))
    }

    async fn serve(socket_path: PathBuf) -> io::Result<()> {
        let stream = UnixStream::connect(&socket_path).await.map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "could not connect to the control socket {}: {error}",
                    socket_path.display()
                ),
            )
        })?;
        let (reader, writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        let writer = std::sync::Arc::new(Mutex::new(writer));

        let (log_tx, mut log_rx) = tokio::sync::mpsc::channel(256);
        log::set_logger(Box::leak(Box::new(HelperLogger { events: log_tx })))
            .map_err(io::Error::other)?;
        log::set_max_level(log::LevelFilter::Info);
        let log_writer = std::sync::Arc::clone(&writer);
        let _logging_task = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            while let Some(event) = log_rx.recv().await {
                send_event(&log_writer, event).await;
            }
        }));

        let mut line = String::new();
        if reader.read_line(&mut line).await? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the control socket closed before the TUN configuration arrived",
            ));
        }
        let config: HelperConfig = serde_json::from_str(line.trim()).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("could not decode the TUN configuration: {error}"),
            )
        })?;

        // Before anything resolves the remote endpoint: this process shares
        // no state with the application, so it would use its own default.
        if let Err(error) = apply_endpoint_dns(&config) {
            let message = error.to_string();
            send_event(&writer, HelperEvent::Failed { message }).await;
            return Err(error);
        }

        let shutdown_token = CancellationToken::new();
        install_signal_handlers(shutdown_token.clone());

        let tun_config = build_tun_config(&config).await?;

        // Share the live policy with the reader task so updates apply to the
        // running session instead of requiring a restart. tun2proxy closes only
        // the established sessions whose decision actually changed.
        let bypass = tun_config.bypass.clone();

        // A stop request and a closed socket mean the same thing here: the peer
        // no longer wants the tunnel, and the routes must be restored.
        let socket_token = shutdown_token.clone();
        tokio::spawn(async move {
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) => {
                        log::info!("the control socket closed; restoring network settings");
                        break;
                    }
                    Ok(_) => match serde_json::from_str::<HelperRequest>(line.trim()) {
                        Ok(HelperRequest::Stop) => {
                            log::info!("received a stop request; restoring network settings");
                            break;
                        }
                        Ok(HelperRequest::SetBypassProcesses { names }) => {
                            // The application already appended its own
                            // executable, and the controller enforces this
                            // process's name on top of whatever arrives.
                            bypass.set_user_processes(names);
                            log::info!(
                                "applied a bypass policy update: {:?}",
                                bypass.effective_processes()
                            );
                        }
                        Ok(HelperRequest::SetTunDns { servers }) => {
                            match bypass.set_proxied_dns_servers(servers) {
                                Ok(()) => {
                                    let _ = std::process::Command::new("/usr/bin/dscacheutil")
                                        .arg("-flushcache")
                                        .status();
                                    let _ = std::process::Command::new("/usr/bin/killall")
                                        .args(["-HUP", "mDNSResponder"])
                                        .status();
                                    log::info!(
                                        "applied a live TUN DNS update: {:?}",
                                        bypass.proxied_dns_resolver().servers()
                                    );
                                }
                                Err(error) => {
                                    log::warn!("rejected invalid TUN DNS update: {error}");
                                }
                            }
                        }
                        Err(error) => {
                            log::warn!(
                                "ignoring an unrecognized control request ({error}): {}",
                                line.trim()
                            );
                        }
                    },
                    Err(error) => {
                        log::warn!("the control socket failed: {error}");
                        break;
                    }
                }
            }
            socket_token.cancel();
        });

        let (ready_sender, ready_receiver) = tokio::sync::oneshot::channel();

        // Forward readiness as soon as it is known so the application can settle
        // its UI without waiting for the whole session to finish.
        let ready_writer = std::sync::Arc::clone(&writer);
        tokio::spawn(async move {
            let event = match ready_receiver.await {
                Ok(Ok(())) => HelperEvent::Ready,
                Ok(Err(message)) => HelperEvent::Failed { message },
                Err(_) => HelperEvent::Failed {
                    message: "the TUN session ended without reporting readiness".to_string(),
                },
            };
            send_event(&ready_writer, event).await;
        });

        let result = run_with_ready(
            config.local_port,
            tun_config,
            shutdown_token.clone(),
            Some(ready_sender),
        )
        .await;

        let event = match &result {
            Ok(sessions) => {
                log::info!("TUN forwarding stopped with {sessions} sessions remaining");
                HelperEvent::Stopped
            }
            Err(error)
                if let Some(pending) = error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<macos_dns_restore::PendingDnsRestore>()) =>
            {
                HelperEvent::DnsRestorePending {
                    message: pending.source.to_string(),
                }
            }
            Err(error)
                if error.get_ref().is_some_and(|e| {
                    e.is::<proxy_client::client::tun::TunNetworkTeardownError>()
                }) =>
            {
                HelperEvent::CleanupFailed {
                    message: error.to_string(),
                }
            }
            Err(error) => HelperEvent::Failed {
                message: error.to_string(),
            },
        };
        send_event(&writer, event).await;
        if let Ok(mut writer) = writer.try_lock() {
            let _ = writer.shutdown().await;
        }
        result.map(|_| ())
    }

    /// Directory this helper keeps its own state in, when the application named
    /// a cache directory for fake-IP mappings.
    fn helper_state_dir(config: &HelperConfig) -> Option<PathBuf> {
        let cache_dir = config.cache_dir.as_ref()?;
        let directory = PathBuf::from(cache_dir).join(HELPER_STATE_SUBDIR);
        match std::fs::create_dir_all(&directory) {
            Ok(()) => Some(directory),
            Err(error) => {
                log::warn!(
                    "could not create the helper state directory {}: {error}",
                    directory.display()
                );
                None
            }
        }
    }

    /// Adopt the application's endpoint DNS policy. One that does not parse
    /// ends the session rather than leaving the default in its place.
    fn apply_endpoint_dns(config: &HelperConfig) -> io::Result<()> {
        proxy_core::transport::apply_endpoint_dns(config.endpoint_dns.as_ref()).map_err(|error| {
            error.into_io(
                io::ErrorKind::InvalidData,
                "the TUN configuration has an invalid endpoint DNS policy",
            )
        })
    }

    async fn build_tun_config(config: &HelperConfig) -> io::Result<TunConfig> {
        let virtual_dns = TunVirtualDnsState::default();
        if let Some(directory) = helper_state_dir(config)
            && let Err(error) = virtual_dns.enable_persistence_in(&directory).await
        {
            log::warn!(
                "fake-IP mappings will not survive a restart ({}): {error}",
                directory.display()
            );
        }

        // The list arrives already normalized and already carrying the
        // application's own executable name. `TunConfig` additionally enforces
        // this helper's name, so neither process can be captured by its own
        // tunnel. The route-level bypass below remains as a second barrier.
        let mut tun_config = TunConfig::new(config.bypass_processes.clone())?
            .with_udp_enabled(config.udp_enabled)
            .with_udp_direct_fallback(config.udp_direct_fallback)
            .with_fake_ip(config.fake_ip)
            .with_dns_server(config.dns_server)
            .with_proxied_dns_servers(config.proxied_dns_servers())
            .with_direct_dns_fallback(config.direct_dns_fallback())
            .with_ipv6_enabled(config.ipv6_enabled)
            .with_mtu(config.mtu)
            .with_virtual_dns_state(virtual_dns);
        if let (Some(host), Some(port)) = (&config.remote_host, config.remote_port) {
            tun_config = tun_config.with_remote_endpoint(host.clone(), port);
        }
        Ok(tun_config)
    }

    async fn send_event(writer: &std::sync::Arc<Mutex<OwnedWriteHalf>>, event: HelperEvent) {
        let mut encoded = match serde_json::to_vec(&event) {
            Ok(encoded) => encoded,
            Err(error) => {
                log::warn!("could not encode a control event: {error}");
                return;
            }
        };
        encoded.push(b'\n');
        let mut writer = writer.lock().await;
        if let Err(error) = writer.write_all(&encoded).await {
            // The application may already be gone; teardown continues anyway.
            log::debug!("could not send a control event: {error}");
            return;
        }
        let _ = writer.flush().await;
    }

    /// Cancel on termination signals so route restoration still runs.
    fn install_signal_handlers(shutdown_token: CancellationToken) {
        use tokio::signal::unix::{SignalKind, signal};

        for kind in [
            SignalKind::terminate(),
            SignalKind::interrupt(),
            SignalKind::hangup(),
        ] {
            let token = shutdown_token.clone();
            match signal(kind) {
                Ok(mut stream) => {
                    tokio::spawn(async move {
                        stream.recv().await;
                        log::info!("received a termination signal; restoring network settings");
                        token.cancel();
                    });
                }
                Err(error) => log::warn!("could not install a signal handler: {error}"),
            }
        }
    }
}
