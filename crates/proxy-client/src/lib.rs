//! Proxy-Client: Client-side proxy implementation.
//!
//! This crate provides the client-side proxy functionality, supporting both
//! HTTP/HTTPS and SOCKS5 TCP/UDP protocols.

pub mod cli_config;
pub mod client;
pub use proxy_controller as controller;
pub use proxy_routing as site_rules;
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
pub mod system_proxy;

// Re-export main types
pub use client::{
    ClientConfig, ClientError, ClientRuntimeConfig, Forwarder, ForwarderProvider, HeaderContext,
    ProxyContext, Result,
};
