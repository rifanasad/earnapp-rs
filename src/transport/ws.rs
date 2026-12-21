use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Message, WebSocketConfig};
use tokio_tungstenite::{client_async_with_config, WebSocketStream};

use super::tls::TlsConfig;
use super::{tcp, BoxStream, Route, Target, TransportError};
use crate::proto::control::USER_AGENT;

const MAX_FRAME: usize = 1024 * 1024;
const MAX_MESSAGE: usize = 2 * 1024 * 1024;
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

// Buffer baca dialokasikan langsung per koneksi WS (tungstenite 0.28 `Default`
// 128 KiB). Pesan kontrol IPC JSON berukuran kecil, jadi 16 KiB cukup; pesan
// lebih besar tetap dibaca benar karena `FrameCodec` menyiapkan kapasitas penuh
// panjang pesan sebelum membaca. Plane agent membawa frame biner sampai
// `MAX_FRAME`, sehingga mempertahankan 128 KiB demi throughput baca.
const CONTROL_READ_BUFFER: usize = 16 * 1024;
const AGENT_READ_BUFFER: usize = 128 * 1024;
// Batas buffer tulis: default tungstenite tidak terbatas; dengan batas, kegagalan
// tulis menghasilkan backpressure alih-alih pertumbuhan tanpa batas. Harus lebih
// besar dari `write_buffer_size` (default 128 KiB) dan memuat satu pesan maksimum.
const MAX_WRITE_BUFFER: usize = 4 * 1024 * 1024;

fn ws_config(role: WsRole) -> WebSocketConfig {
    let read_buffer = match role {
        WsRole::Control => CONTROL_READ_BUFFER,
        WsRole::Agent => AGENT_READ_BUFFER,
    };
    WebSocketConfig::default()
        .read_buffer_size(read_buffer)
        .max_write_buffer_size(MAX_WRITE_BUFFER)
        .max_frame_size(Some(MAX_FRAME))
        .max_message_size(Some(MAX_MESSAGE))
}

#[derive(Clone, Copy, Debug)]
pub enum WsRole {
    Control,
    Agent,
}

#[derive(Debug)]
pub enum WsEvent {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<CloseFrame>),
}

pub struct Ws {
    inner: WebSocketStream<BoxStream>,
}

impl Ws {
    pub async fn connect(
        route: &Route,
        target: &Target,
        role: WsRole,
        tls: &TlsConfig,
        limit: Duration,
    ) -> Result<Self, TransportError> {
        let stream = tcp::connect(route, target, limit).await?;
        let stream = tls.connect(stream, target, limit).await?;
        timeout(limit, Self::handshake(stream, target, role))
            .await
            .map_err(|_| TransportError::Timeout("websocket"))?
    }

    pub async fn upgrade(
        stream: BoxStream,
        target: &Target,
        role: WsRole,
    ) -> Result<Self, TransportError> {
        Self::handshake(stream, target, role).await
    }

    async fn handshake(
        stream: BoxStream,
        target: &Target,
        role: WsRole,
    ) -> Result<Self, TransportError> {
        let mut request = target.websocket_url().into_client_request()?;
        let headers = request.headers_mut();
        headers.insert("User-Agent", HeaderValue::from_static(USER_AGENT));
        if matches!(role, WsRole::Control) {
            headers.insert(
                "Origin",
                HeaderValue::from_static("https://client.earnapp.com"),
            );
            headers.insert(
                "Sec-WebSocket-Protocol",
                HeaderValue::from_static("x-token"),
            );
        }
        let config = ws_config(role);
        let (inner, response) = client_async_with_config(request, stream, Some(config)).await?;
        if response.status() != 101 {
            return Err(TransportError::Proxy("WS tidak kembali 101".to_owned()));
        }
        Ok(Self { inner })
    }

    pub async fn send_text(&mut self, text: String) -> Result<(), TransportError> {
        timeout(SEND_TIMEOUT, self.inner.send(Message::Text(text.into())))
            .await
            .map_err(|_| TransportError::Timeout("ws send"))??;
        Ok(())
    }

    pub async fn send_binary(&mut self, bytes: Vec<u8>) -> Result<(), TransportError> {
        timeout(SEND_TIMEOUT, self.inner.send(Message::Binary(bytes.into())))
            .await
            .map_err(|_| TransportError::Timeout("ws send"))??;
        Ok(())
    }

    pub async fn send_pong(&mut self, bytes: Vec<u8>) -> Result<(), TransportError> {
        timeout(SEND_TIMEOUT, self.inner.send(Message::Pong(bytes.into())))
            .await
            .map_err(|_| TransportError::Timeout("ws send"))??;
        Ok(())
    }

    pub async fn send_ping(&mut self, bytes: Vec<u8>) -> Result<(), TransportError> {
        timeout(SEND_TIMEOUT, self.inner.send(Message::Ping(bytes.into())))
            .await
            .map_err(|_| TransportError::Timeout("ws send"))??;
        Ok(())
    }

    pub async fn next(&mut self) -> Result<Option<WsEvent>, TransportError> {
        loop {
            let Some(message) = self.inner.next().await.transpose()? else {
                return Ok(None);
            };
            let event = match message {
                Message::Text(text) => WsEvent::Text(text.to_string()),
                Message::Binary(bytes) => WsEvent::Binary(bytes.to_vec()),
                Message::Ping(bytes) => WsEvent::Ping(bytes.to_vec()),
                Message::Pong(bytes) => WsEvent::Pong(bytes.to_vec()),
                Message::Close(frame) => WsEvent::Close(frame),
                Message::Frame(_) => continue,
            };
            return Ok(Some(event));
        }
    }

    pub async fn close(&mut self) -> Result<(), TransportError> {
        timeout(CLOSE_TIMEOUT, self.inner.close(None))
            .await
            .map_err(|_| TransportError::Timeout("ws close"))??;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ws_config, WsRole, AGENT_READ_BUFFER, CONTROL_READ_BUFFER, MAX_FRAME, MAX_MESSAGE,
        MAX_WRITE_BUFFER,
    };

    #[test]
    fn config_ws_memiliki_batas_eksplisit_per_peran() {
        let control = ws_config(WsRole::Control);
        assert_eq!(control.read_buffer_size, CONTROL_READ_BUFFER);
        assert_eq!(control.max_write_buffer_size, MAX_WRITE_BUFFER);
        assert_eq!(control.max_frame_size, Some(MAX_FRAME));
        assert_eq!(control.max_message_size, Some(MAX_MESSAGE));
        assert!(
            MAX_WRITE_BUFFER > control.write_buffer_size,
            "max_write_buffer_size harus lebih besar dari write_buffer_size"
        );

        let agent = ws_config(WsRole::Agent);
        assert_eq!(agent.read_buffer_size, AGENT_READ_BUFFER);
        assert_eq!(agent.max_write_buffer_size, MAX_WRITE_BUFFER);
        assert_eq!(agent.max_frame_size, Some(MAX_FRAME));
        assert_eq!(agent.max_message_size, Some(MAX_MESSAGE));
    }
}
