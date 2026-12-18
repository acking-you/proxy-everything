//! Optional first frame on the authenticated v3 data stream. Neither
//! request contains a destination or can decode as a legacy ProxyHeader.
use std::io::{self, Error, ErrorKind};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout_at};

use super::{NativeSession, ProxyHeader, ProxyTransport, Result};
use crate::protocol::encode_data_size;
use crate::secure_transport::{ProxyStream, connect_v3};
use crate::transport::send_v3_header;
use crate::upstream::CarrierStream;

const OPEN: &[u8; 19] = br#"{"forward_check":1}"#;
const PROBE: &[u8; 19] = br#"{"forward_probe":1}"#;

/// Only the exit on this stream can authenticate this response.
pub const FORWARD_READY_V1: u8 = 0xa1;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ForwardRequest {
    /// Expect exactly one normal header on this stream after the reply.
    Open,
    /// Standalone check, with no application header to follow.
    Probe,
}

impl ForwardRequest {
    /// Recognize only these complete, versioned frames.
    pub fn parse(frame: &[u8]) -> Option<Self> {
        if frame == OPEN {
            Some(Self::Open)
        } else if frame == PROBE {
            Some(Self::Probe)
        } else {
            None
        }
    }
}

/// A checked path belongs to one stream. A separate connection could select
/// another exit even on the same relay, carrier and version.
pub struct CheckedV3 {
    stream: ProxyStream,
    checksum_key: u32,
}

impl CheckedV3 {
    pub async fn probe(carrier: CarrierStream, deadline: Instant) -> io::Result<bool> {
        Ok(Self::exchange(carrier, PROBE, deadline).await?.is_some())
    }

    /// Send no user data, hostname or control credentials. The caller bounds
    /// setup. A peer which closes without a reply may predate the check.
    pub async fn open(carrier: CarrierStream, deadline: Instant) -> io::Result<Option<Self>> {
        Self::exchange(carrier, OPEN, deadline).await
    }

    async fn exchange(
        carrier: CarrierStream,
        body: &[u8; OPEN.len()],
        deadline: Instant,
    ) -> io::Result<Option<Self>> {
        let (stream, checksum_key) = crate::config::runtime::with_secret_key(|key, hash| {
            connect_v3(carrier, key, false).map(|s| (s, hash))
        })?;
        let mut stream = Box::new(stream);
        let mut request = [0; 8 + OPEN.len()];
        request[..8].copy_from_slice(&encode_data_size(body.len() as u32, checksum_key));
        request[8..].copy_from_slice(body);
        let reply = timeout_at(deadline, async {
            stream.write_all(&request).await?;
            stream.flush().await?;
            stream.read_u8().await
        })
        .await;
        let reply = match reply {
            Ok(reply) => reply,
            Err(_) if stream.awaiting_response_start() => return Err(ErrorKind::TimedOut.into()),
            Err(_) => {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "incomplete v3 forwarding reply",
                ));
            }
        };
        match reply {
            Ok(FORWARD_READY_V1) => Ok(Some(Self {
                stream: ProxyStream::Secure(stream),
                checksum_key,
            })),
            Err(e)
                if e.get_ref()
                    .is_some_and(|e| e.is::<proxy_crypto::v3::NoResponse>()) =>
            {
                Ok(None)
            }
            // A partial reply or a failed record authentication must never
            // authorize a weaker session.
            Err(e) if stream.awaiting_response_start() => Err(e),
            Err(e) => Err(Error::new(ErrorKind::InvalidData, e)),
            Ok(_) => Err(Error::new(
                ErrorKind::InvalidData,
                "invalid v3 forwarding reply",
            )),
        }
    }

    pub fn quic_connection(&self) -> Option<crate::quic::ConnectionRef> {
        self.stream.quic_connection()
    }

    /// Commit a destination only after the version floor has been saved.
    pub async fn start(
        mut self,
        host: &str,
        port: u16,
        transport: ProxyTransport,
    ) -> Result<NativeSession> {
        let header = ProxyHeader {
            host: host.into(),
            port,
            key: None,
            transport,
        };
        send_v3_header(&mut self.stream, &header, self.checksum_key).await?;
        Ok(NativeSession {
            stream: self.stream,
            legacy_key: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_a_clean_close_before_any_reply_is_inconclusive() {
        use tokio::net::{TcpListener, TcpStream};
        let (key, hash) = crate::config::runtime::with_secret_key(|key, hash| {
            (<[u8; 32]>::try_from(key).unwrap(), hash)
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for (partial, stall) in [(false, false), (true, false), (true, true)] {
            let client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let respond = async {
                let mut preface = [0; 8];
                peer.read_exact(&mut preface).await.unwrap();
                let (mut stream, control) = crate::secure_transport::accept_v3(peer, &key, preface)
                    .await
                    .unwrap();
                assert!(!control);
                let mut request = [0; 8 + OPEN.len()];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(request[..8], encode_data_size(OPEN.len() as u32, hash));
                assert_eq!(&request[8..], OPEN);
                if partial {
                    // Send only a fragment of the response salt.
                    stream.get_ref().writable().await.unwrap();
                    assert_eq!(stream.get_ref().try_write(&[1]).unwrap(), 1);
                }
                if stall {
                    // Keep this partial response open until the client gives up.
                    assert!(stream.read_u8().await.is_err());
                }
            };
            let deadline = Instant::now() + std::time::Duration::from_secs(1);
            let ((), result) = tokio::join!(respond, CheckedV3::open(client.into(), deadline));
            if partial {
                assert!(result.is_err_and(|err| err.kind() == ErrorKind::InvalidData));
            } else {
                assert!(result.unwrap().is_none());
            }
        }
    }

    #[test]
    fn forwarding_checks_cannot_dial_destinations_on_older_readers() {
        for (bytes, kind) in [(OPEN, ForwardRequest::Open), (PROBE, ForwardRequest::Probe)] {
            assert!(serde_json::from_slice::<ProxyHeader>(bytes).is_err());
            assert!(ForwardRequest::parse(bytes) == Some(kind));
            assert!(ForwardRequest::parse(&bytes[1..]).is_none());
        }
        assert!(ForwardRequest::parse(br#"{"forward_check":2}"#).is_none());
        assert!(
            ForwardRequest::parse(br#"{"host":"example.test","port":443,"key":null}"#).is_none()
        );
    }
}
