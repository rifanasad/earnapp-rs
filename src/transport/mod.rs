pub mod http;
pub mod pin;
pub mod proxy;
pub mod tcp;
pub mod tls;
pub mod ws;

#[cfg(test)]
mod http_tests;
#[cfg(test)]
mod proxy_tests;

use std::net::Ipv6Addr;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::proxy::ProxyCandidate;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}
pub type BoxStream = Box<dyn AsyncStream>;

#[derive(Clone, Debug)]
pub enum Route {
    Direct,
    Proxy(ProxyCandidate),
}

#[derive(Clone, Debug)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub server_name: String,
}

impl Target {
    pub fn new(host: &str, port: u16, server_name: &str) -> Self {
        Self {
            host: host.to_owned(),
            port,
            server_name: server_name.to_owned(),
        }
    }

    pub fn socket_address(&self) -> String {
        if self.host.parse::<Ipv6Addr>().is_ok() {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn authority(&self) -> String {
        if self.port != 443 {
            return self.socket_address();
        }
        if self.host.parse::<Ipv6Addr>().is_ok() {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    pub fn websocket_url(&self) -> String {
        format!("wss://{}/", self.authority())
    }
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("I/O transport: {0}")]
    Io(#[from] std::io::Error),
    #[error("timeout pada tahap {0}")]
    Timeout(&'static str),
    #[error("handshake proxy gagal: {0}")]
    Proxy(String),
    #[error("TLS gagal: {0}")]
    Tls(String),
    #[error("WebSocket gagal: {0}")]
    WebSocket(#[from] tokio_tungstenite::tungstenite::Error),
    #[error("HTTP gagal: {0}")]
    Http(String),
}
