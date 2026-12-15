//! The native TCP header has no acknowledgement. A cold graph checks the
//! existing, read-only control Ping before committing a user request. No
//! outside echo service, destination request or administrative token is used.
use std::sync::atomic::{AtomicU64, Ordering};

use proxy_core::control::{ControlClient, ControlError, ControlResult};
use proxy_core::upstream::UpstreamIo;
use snafu::{ResultExt, Snafu};

use super::runtime::{Endpoint, Runtime};
use super::{ProbeMode, ProbePolicy};

#[derive(Debug, Snafu)]
pub enum CheckError {
    #[snafu(display("Cannot verify the configured proxy session"))]
    InvalidProfile,
    #[snafu(display("The proxy has not acknowledged its encrypted health check"))]
    NoReply,
    #[snafu(display("The proxy control check failed"))]
    Protocol { source: ControlError },
    #[snafu(display("The proxy carrier is unavailable"))]
    Carrier { source: std::io::Error },
}

impl CheckError {
    pub fn timed_out(&self) -> bool {
        match self {
            Self::Protocol {
                source: ControlError::Timeout,
            } => true,
            Self::Carrier { source }
            | Self::Protocol {
                source:
                    ControlError::Io { source, .. }
                    | ControlError::Transport {
                        source: proxy_core::transport::TransportError::Io { source, .. },
                    },
            } => source.kind() == std::io::ErrorKind::TimedOut,
            _ => false,
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Verification {
    until: AtomicU64,
    checking: tokio::sync::Mutex<()>,
}

impl Verification {
    pub fn invalidate(&self) {
        self.until.store(0, Ordering::Release);
    }
}

impl Endpoint {
    pub async fn verify(
        &self,
        runtime: &Runtime,
        policy: ProbePolicy,
        periodic: bool,
    ) -> Result<(), CheckError> {
        let address = &self.hop.endpoint;
        if policy.mode == ProbeMode::Carrier {
            // The foreground dial itself tests the requested carrier.
            return if periodic {
                address.probe().await.context(CarrierSnafu)
            } else {
                Ok(())
            };
        }
        let cache = &self.verification;
        let previous = cache.until.load(Ordering::Acquire);
        if !periodic && previous > runtime.now() {
            return Ok(());
        }
        let _guard = cache.checking.lock().await;
        let current = cache.until.load(Ordering::Acquire);
        if (!periodic || previous != current) && current > runtime.now() {
            return Ok(());
        }
        if !periodic && self.blocked(runtime.now()) {
            return Err(CheckError::NoReply);
        }

        // Use only the running proxy profile's key. Independent control
        // credentials are never copied into a route or sent to a new node.
        let session = proxy_core::config::runtime::with_secret_key(|key, _| {
            std::str::from_utf8(key).ok().map(str::to_owned)
        })
        .ok_or(CheckError::InvalidProfile)?;
        let mut client =
            ControlClient::connect(&address.qualified_host(), address.port, Some(session))
                .await
                .context(ProtocolSnafu)?;
        let reply = client.ping(None).await.context(ProtocolSnafu)?;
        if !reply.ok || !matches!(reply.result, Some(ControlResult::Pong)) {
            return Err(CheckError::NoReply);
        }
        let ttl = (policy.interval_s * 2 + policy.jitter_s + 3) * 1000;
        cache.until.store(runtime.now() + ttl, Ordering::Release);
        Ok(())
    }
}
