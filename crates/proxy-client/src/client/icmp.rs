//! Bridge the private local Echo extension to the authenticated proxy path.

use std::time::Duration;

use proxy_core::ProxyError;
use proxy_core::codec::{AsyncReader, AsyncWriter};
use proxy_core::config::runtime;
use proxy_core::protocol::{FrameReader, FrameWriter};
use snafu::ResultExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use super::{Forwarder, ProxySnafu, Result, TcpAsyncReader, TcpAsyncWriter, TransportSnafu};

/// One bounded, sequential ICMP Echo flow over the configured native proxy.
pub struct EchoForwarder {
    local: TcpStream,
    observation: Option<proxy_routing::access::ObservationGuard>,
    meter: Option<proxy_usage::Meter>,
    reader: FrameReader<TcpAsyncReader>,
    writer: FrameWriter<TcpAsyncWriter>,
}

impl EchoForwarder {
    pub(super) async fn connect(
        mut local: TcpStream,
        host: &str,
        ipv6: bool,
        usage: super::usage::HistoryRef<'_>,
        rules: Option<&proxy_routing::SiteRules>,
    ) -> Result<Self> {
        let endpoint = runtime::server_endpoint();
        let mut observation = None;
        let mut chosen = None;
        let (remote, key) = if let Some(selected) = super::connection::adaptive(
            rules,
            &endpoint.host,
            endpoint.port,
            host,
            if ipv6 { 6 } else { 4 },
            proxy_routing::access::Class::Icmp,
        )
        .await?
        {
            observation = selected.observation;
            chosen = Some(selected.hop);
            (selected.stream, selected.legacy_key)
        } else {
            proxy_core::session::NativeSession::connect(
                host,
                if ipv6 { 6 } else { 4 },
                &endpoint.host,
                endpoint.port,
                proxy_core::ProxyTransport::IcmpEcho,
            )
            .await
            .with_context(|_| TransportSnafu {
                uri: format!("ICMP Echo ({host})"),
            })?
            .into_parts()
        };
        let (reader, writer) = remote.into_split();
        local
            .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .map_err(io_error)
            .context(ProxySnafu { uri: "ICMP Echo" })?;
        Ok(Self {
            local,
            observation,
            meter: if let Some(hop) = chosen {
                usage.map(|h| h.meter(hop.endpoint, Some(hop.node_id)))
            } else {
                super::usage::meter(usage, &endpoint.host, endpoint.port)
            },
            reader: FrameReader::new(
                AsyncReader::new(reader),
                key.as_deref(),
                u16::MAX as usize + 16,
            )
            .context(ProxySnafu { uri: "ICMP Echo" })?,
            writer: FrameWriter::new(
                AsyncWriter::new(writer),
                key.as_deref(),
                u16::MAX as usize + 16,
            )
            .context(ProxySnafu { uri: "ICMP Echo" })?,
        })
    }
}

impl Forwarder for EchoForwarder {
    async fn forward(mut self) -> Result<()> {
        let mut request = Vec::new();
        let observe_until = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let exchange = async {
                {
                    let incoming = tun2proxy::icmp::read_packet(&mut self.local, &mut request);
                    tokio::pin!(incoming);
                    if self.observation.is_some() {
                        match tokio::time::timeout_at(observe_until, &mut incoming).await {
                            Ok(result) => result.map_err(io_error)?,
                            Err(_) => {
                                self.observation.take();
                                incoming.await.map_err(io_error)?
                            }
                        }
                    } else {
                        incoming.await.map_err(io_error)?
                    }
                };
                self.writer.prepare()?.extend_from_slice(&request);
                self.writer.send().await?;
                let sent = tokio::time::Instant::now();
                if let Some(meter) = &mut self.meter {
                    meter.record(request.len() as u64, 0);
                }
                // Poll the same frame read through the observation deadline.
                // Only the existing 20 s flow timeout can cancel the exchange.
                let read = self.reader.read();
                tokio::pin!(read);
                let reply = if let Some(guard) = self.observation.take() {
                    let deadline = observe_until.min(sent + Duration::from_secs(5));
                    match tokio::time::timeout_at(deadline, &mut read).await {
                        Ok(result) => {
                            let reply = result?;
                            if reply.is_some_and(|packet| packet.len() >= 8) {
                                guard.success(sent.elapsed().as_millis() as u64);
                            }
                            reply
                        }
                        Err(_) => {
                            if (Duration::from_secs(5)..=Duration::from_secs(6))
                                .contains(&sent.elapsed())
                            {
                                guard.timeout(false);
                            }
                            read.await?
                        }
                    }
                } else {
                    read.await?
                };
                let reply =
                    reply
                        .filter(|reply| reply.len() >= 8)
                        .ok_or_else(|| ProxyError::Protocol {
                            detail: "ICMP Echo unavailable: upgrade the final server and check \
                                     its ICMP socket permissions"
                                .into(),
                        })?;
                tun2proxy::icmp::write_packet(&mut self.local, reply)
                    .await
                    .map_err(io_error)?;
                if let Some(meter) = &mut self.meter {
                    meter.record(0, reply.len() as u64);
                }
                Ok::<(), ProxyError>(())
            };
            match tokio::time::timeout(Duration::from_secs(20), exchange).await {
                Ok(Err(error)) if error.is_expected_disconnect() => return Ok(()),
                Ok(result) => result.context(ProxySnafu { uri: "ICMP Echo" })?,
                Err(_) => {
                    return Err(io_error(std::io::ErrorKind::TimedOut.into()))
                        .context(ProxySnafu { uri: "ICMP Echo" });
                }
            }
        }
    }
}

fn io_error(source: std::io::Error) -> ProxyError {
    ProxyError::Io {
        context: "icmp_echo",
        detail: "local Echo transport".into(),
        source,
    }
}
