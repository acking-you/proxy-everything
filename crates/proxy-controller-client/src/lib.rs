//! Typed read-only access to a running listener for the CLI and TUI.
//! Never send the loopback credential to the configured remote proxy.
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

pub use proxy_access_model::Status as AccessStatus;
use reqwest::header::HeaderValue;
use snafu::Snafu;
use subtle::ConstantTimeEq;

#[derive(Debug, Snafu)]
#[snafu(display("A controller token is 32 to 256 printable ASCII characters without spaces"))]
pub struct InvalidToken;

/// The bearer secret, separate from every proxy and control-plane credential.
#[derive(Clone)]
pub struct Token(Arc<str>);

impl TryFrom<String> for Token {
    type Error = InvalidToken;

    fn try_from(token: String) -> Result<Self, InvalidToken> {
        if !(32..=256).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(InvalidToken);
        }
        Ok(Self(token.into()))
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(..)")
    }
}

impl Token {
    pub fn authorizes(&self, header: Option<&HeaderValue>) -> bool {
        let supplied = header
            .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
            .unwrap_or_default();
        supplied.ct_eq(self.0.as_bytes()).into()
    }
}

#[derive(Debug, Snafu)]
pub enum ReadError {
    #[snafu(display("Supply a nonzero local controller port."))]
    InvalidPort,
    #[snafu(display("Supply the local controller bearer token."))]
    Unauthorized,
    #[snafu(display("The local controller is unavailable."))]
    Unavailable { source: reqwest::Error },
    #[snafu(display("Local controller returned {status}."))]
    Rejected { status: reqwest::StatusCode },
    #[snafu(display("Local access status exceeds 2 MiB."))]
    TooLarge,
    #[snafu(display("Malformed local access status."))]
    Decode { source: serde_json::Error },
}

const MAX_STATUS_BYTES: usize = 2 * 1024 * 1024;

/// A bounded, read-only client restricted to the authenticated loopback listener.
pub struct AccessReader {
    client: reqwest::Client,
    token: Token,
    address: String,
}

impl AccessReader {
    pub fn new(port: u16) -> Result<Self, ReadError> {
        if port == 0 {
            return Err(ReadError::InvalidPort);
        }
        let token = std::env::var("CIPHERRELAY_CONTROLLER_TOKEN")
            .ok()
            .and_then(|s| Token::try_from(s).ok())
            .ok_or(ReadError::Unauthorized)?;
        Self::with_token(port, token)
    }

    fn with_token(port: u16, token: Token) -> Result<Self, ReadError> {
        let client = proxy_http_client::http_client_builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(3))
            .build()
            .map_err(|source| ReadError::Unavailable { source })?;
        Ok(Self {
            client,
            token,
            address: format!("http://127.0.0.1:{port}/v1/access"),
        })
    }

    pub async fn read(&self) -> Result<AccessStatus, ReadError> {
        let mut response = self
            .client
            .get(&self.address)
            .bearer_auth(self.token.0.as_ref())
            .send()
            .await
            .map_err(|source| ReadError::Unavailable { source })?;
        match response.status() {
            reqwest::StatusCode::OK => {}
            reqwest::StatusCode::UNAUTHORIZED => return Err(ReadError::Unauthorized),
            status => return Err(ReadError::Rejected { status }),
        }
        let length = response.content_length().unwrap_or_default();
        if length > MAX_STATUS_BYTES as u64 {
            return Err(ReadError::TooLarge);
        }
        let mut bytes = Vec::with_capacity(length as usize);
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|source| ReadError::Unavailable { source })?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_STATUS_BYTES {
                return Err(ReadError::TooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|source| ReadError::Decode { source })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn status_reader_rejects_redirects_and_limits_responses_with_or_without_a_length() {
        let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = local.local_addr().unwrap().port();
        let token = Token::try_from("x".repeat(32)).unwrap();
        let reader = AccessReader::with_token(port, token).unwrap();
        let attempt = async |reply: &'static [u8], stream_body| {
            let respond = async {
                let (socket, _) = local.accept().await.unwrap();
                let mut stream = BufReader::new(socket);
                let mut line = String::new();
                loop {
                    line.clear();
                    assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                let socket = stream.get_mut();
                socket.write_all(reply).await.unwrap();
                if stream_body {
                    let chunk = [0; 4096];
                    for _ in 0..=MAX_STATUS_BYTES / chunk.len() {
                        socket.write_all(&chunk).await.unwrap();
                    }
                }
            };
            tokio::join!(reader.read(), respond).0
        };
        assert!(matches!(attempt(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", false).await, Err(ReadError::Rejected { status: reqwest::StatusCode::TEMPORARY_REDIRECT })));
        assert!(matches!(
            attempt(b"HTTP/1.1 200 OK\r\nContent-Length: 2097153\r\n\r\n", false).await,
            Err(ReadError::TooLarge)
        ));
        assert!(matches!(
            attempt(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", true).await,
            Err(ReadError::TooLarge)
        ));
    }
}
