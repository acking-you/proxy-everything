//! Optional full-path validation, never configured by a remote Pong.
//! The HTTP client speaks to a single native session, with no DNS fallback,
//! ambient proxy, redirects, cookies, compression or shared connection pool.
use std::io;
use std::sync::Arc;

use hex::FromHex;
use proxy_core::codec::{AsyncReader, AsyncWriter};
use proxy_core::secure_transport::WireProtocol;
use proxy_core::session::NativeSession;
use proxy_core::upstream::UpstreamIo;
use ring::digest;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;

use super::{Candidate, Class, Plan, PolicyError, Store, TestSource};

const HEADER: usize = 8192;
const SIZE: usize = 4096;

pub(super) struct Source {
    host: String,
    port: u16,
    request: Vec<u8>,
    digest: [u8; 32],
    name: ServerName<'static>,
    tls: TlsConnector,
}

impl Source {
    pub fn compile(input: &TestSource) -> Result<Self, PolicyError> {
        let bad = PolicyError::Invalid {
            reason: "expected a credential-free HTTPS test URL and SHA-256 digest",
        };
        if input.url.len() > 2048
            || input
                .url
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(bad);
        }
        let Some(url) = url::Url::parse(&input.url).ok().filter(|url| {
            url.scheme() == "https"
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
                && url.port() != Some(0)
                && url.query().is_none()
        }) else {
            return Err(bad);
        };
        let Some(authority) = url.host_str() else {
            return Err(bad);
        };
        let host = authority.trim_matches(['[', ']']).to_owned();
        let Ok(name) = ServerName::try_from(host.clone()) else {
            return Err(bad);
        };
        let port = url.port().unwrap_or(443);
        let Ok(digest) = <[u8; 32]>::from_hex(&input.sha256) else {
            return Err(bad);
        };
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let Ok(builder) = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions() else {
            return Err(bad);
        };
        let tls = TlsConnector::from(Arc::new(
            builder.with_root_certificates(roots).with_no_client_auth(),
        ));
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {authority}:{port}\r\nAccept-Encoding: \
             identity\r\nConnection: close\r\n\r\n",
            url.path()
        )
        .into_bytes();
        Ok(Self {
            host,
            port,
            request,
            digest,
            name,
            tls,
        })
    }

    pub async fn validate(
        &self,
        path: &Candidate,
        wire: WireProtocol,
        store: &Store,
        plan: &Plan,
    ) -> bool {
        // Only the optional validation path needs TLS and legacy bridge buffers.
        Box::pin(self.validate_inner(path, wire, store, plan)).await
    }

    async fn validate_inner(
        &self,
        path: &Candidate,
        wire: WireProtocol,
        store: &Store,
        plan: &Plan,
    ) -> bool {
        let allowed = || path.authorize_probe(store, plan, Class::Tcp, wire).is_ok();
        if !allowed() {
            return false;
        }
        let Ok(stream) = path.hop.endpoint.connect().await else {
            return false;
        };
        if !allowed() {
            return false;
        }
        let Ok(session) = NativeSession::from_stream_with_protocol(
            &self.host,
            self.port,
            proxy_core::ProxyTransport::Tcp,
            stream,
            wire,
        )
        .await
        else {
            return false;
        };
        let (stream, key) = session.into_parts();
        let Some(key) = key else {
            return self.exchange(stream).await.is_ok();
        };
        // Drive the existing legacy encoder and decoder without detached tasks.
        let (tls, bridge) = tokio::io::duplex(16 * 1024);
        let (plain_in, plain_out) = tokio::io::split(bridge);
        let (encrypted_in, encrypted_out) = stream.into_split();
        let Ok(up) = proxy_core::get_encryptor_codec(&key, AsyncReader::new(plain_in)) else {
            return false;
        };
        let Ok(down) = proxy_core::get_decryptor_codec(&key, AsyncReader::new(encrypted_in)) else {
            return false;
        };
        tokio::select! {
            biased;
            result = self.exchange(tls) => result.is_ok(),
            _ = proxy_core::start_proxy(&self.host, up, down, AsyncWriter::new(plain_out), AsyncWriter::new(encrypted_out)) => false,
        }
    }

    async fn exchange(&self, stream: impl AsyncRead + AsyncWrite + Unpin) -> io::Result<()> {
        let mut tls = self.tls.connect(self.name.clone(), stream).await?;
        tls.write_all(&self.request).await?;
        tls.flush().await?;
        read_sample(&mut tls, &self.digest).await
    }
}

async fn read_sample(stream: &mut (impl AsyncRead + Unpin), expected: &[u8; 32]) -> io::Result<()> {
    let bad = io::ErrorKind::InvalidData;
    let mut buffer = vec![0; HEADER + SIZE];
    let mut n = 0;
    let start = loop {
        let read = stream.read(&mut buffer[n..HEADER]).await?;
        if read == 0 {
            return Err(bad.into());
        }
        let previous = n.saturating_sub(3);
        n += read;
        if let Some(offset) = buffer[previous..n]
            .windows(4)
            .position(|v| v == b"\r\n\r\n")
        {
            break previous + offset + 4;
        }
    };
    let mut headers = std::str::from_utf8(&buffer[..start])
        .map_err(io::Error::other)?
        .lines();
    let ok = headers.next().is_some_and(|s| {
        let mut status = s.split_whitespace();
        matches!(status.next(), Some("HTTP/1.1" | "HTTP/1.0")) && status.next() == Some("200")
    });
    let mut length = None;
    for line in headers.take_while(|s| !s.is_empty()) {
        let (name, value) = line.split_once(':').ok_or(bad)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
        {
            return Err(bad.into());
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() || !value.trim().bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad.into());
            }
            length = Some(value.trim().parse::<usize>().map_err(io::Error::other)?);
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            || (name.eq_ignore_ascii_case("content-encoding")
                && !value.trim().eq_ignore_ascii_case("identity"))
        {
            return Err(bad.into());
        }
    }
    if !ok || length != Some(SIZE) || n > start + SIZE {
        return Err(bad.into());
    }
    stream.read_exact(&mut buffer[n..start + SIZE]).await?;
    if digest::digest(&digest::SHA256, &buffer[start..start + SIZE]).as_ref() != expected {
        return Err(bad.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn validation_requires_a_fixed_https_sample_and_matching_digest() {
        let body = [42_u8; SIZE];
        let hash = hex::encode(digest::digest(&digest::SHA256, &body));
        let compile = |url: &str| {
            Source::compile(&TestSource {
                url: url.into(),
                sha256: hash.clone(),
            })
        };
        for url in [
            "http://example.org/asset",
            "https://user@example.org/asset",
            "https://example.org/path?secret",
            "https://example.org/path#secret",
            "https://example.org/\r\n",
        ] {
            assert!(compile(url).is_err());
        }
        let source = compile("https://example.org:8443/probe").unwrap();
        let sample = |head: &str| [head.as_bytes(), b"\r\n\r\n", &body].concat();
        let ok = sample("HTTP/1.1 200 OK\r\nContent-Length: 4096");
        assert!(
            read_sample(&mut ok.as_slice(), &source.digest)
                .await
                .is_ok()
        );
        assert!(read_sample(&mut ok.as_slice(), &[0; 32]).await.is_err());
        assert!(
            read_sample(&mut &ok[..ok.len() - 1], &source.digest)
                .await
                .is_err()
        );
        for head in [
            "HTTP/1.1 302 Found\r\nContent-Length: 4096",
            "HTTP/1.1 200 OK\r\nContent-Length: 4095",
            "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nContent-Length: 4096",
            "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nTransfer-Encoding: chunked",
            "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nTransfer-Encoding : chunked",
            "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nContent-Encoding: gzip",
            &format!(
                "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nX: {}",
                "a".repeat(HEADER)
            ),
        ] {
            assert!(
                read_sample(&mut sample(head).as_slice(), &source.digest)
                    .await
                    .is_err()
            );
        }
    }
}
