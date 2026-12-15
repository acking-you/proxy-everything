//! Typed read-only access to a running listener for the CLI and TUI.
//! Never send the loopback credential to the configured remote proxy.
use std::time::Duration;

pub use proxy_routing::access::Status as AccessStatus;

use super::{ApiError, Token};

pub struct AccessReader {
    client: reqwest::Client,
    token: Token,
    address: String,
}

impl AccessReader {
    pub fn new(port: u16) -> Result<Self, ApiError> {
        if port == 0 {
            return Err(ApiError::InvalidRequest);
        }
        let token = std::env::var("CIPHERRELAY_CONTROLLER_TOKEN")
            .ok()
            .and_then(|s| Token::try_from(s).ok())
            .ok_or(ApiError::Unauthorized)?;
        let client = proxy_core::util::http_client_builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(3))
            .build()
            .map_err(|_| ApiError::Unavailable)?;
        Ok(Self {
            client,
            token,
            address: format!("http://127.0.0.1:{port}/v1/access"),
        })
    }

    pub async fn read(&self) -> Result<AccessStatus, ApiError> {
        let mut response = self
            .client
            .get(&self.address)
            .bearer_auth(self.token.0.as_ref())
            .send()
            .await
            .map_err(|_| ApiError::Unavailable)?;
        match response.status() {
            reqwest::StatusCode::OK => {}
            reqwest::StatusCode::UNAUTHORIZED => return Err(ApiError::Unauthorized),
            _ => return Err(ApiError::Unavailable),
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| ApiError::Unavailable)? {
            if bytes.len().saturating_add(chunk.len()) > 2 * 1024 * 1024 {
                return Err(ApiError::InvalidAccess);
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| ApiError::InvalidAccess)
    }
}
