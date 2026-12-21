use std::time::Duration;

use crate::error::{AppError, Result};
use crate::runtime::Endpoints;
use crate::transport::tls::TlsConfig;
use crate::transport::ws::{Ws, WsRole};
use crate::transport::{tcp, Route};

pub async fn preflight(endpoints: &Endpoints, tls: &TlsConfig) -> Result<()> {
    let mut resolved =
        tokio::net::lookup_host((endpoints.control.host.as_str(), endpoints.control.port))
            .await
            .map_err(|error| AppError::Preflight {
                stage: "dns",
                message: error.to_string(),
            })?;
    if resolved.next().is_none() {
        return Err(AppError::Preflight {
            stage: "dns",
            message: "tidak ada alamat hasil lookup".to_owned(),
        });
    }
    let stream = tcp::connect(&Route::Direct, &endpoints.control, Duration::from_secs(10))
        .await
        .map_err(|error| AppError::Preflight {
            stage: "tcp",
            message: error.to_string(),
        })?;
    let stream = tls
        .connect(stream, &endpoints.control, Duration::from_secs(10))
        .await
        .map_err(|error| AppError::Preflight {
            stage: "tls",
            message: error.to_string(),
        })?;
    let mut ws = tokio::time::timeout(
        Duration::from_secs(10),
        Ws::upgrade(stream, &endpoints.control, WsRole::Control),
    )
    .await
    .map_err(|_| AppError::Preflight {
        stage: "websocket_timeout",
        message: "handshake melebihi 10s".to_owned(),
    })?
    .map_err(|error| AppError::Preflight {
        stage: "websocket",
        message: error.to_string(),
    })?;
    ws.close().await.map_err(|error| AppError::Preflight {
        stage: "websocket_close",
        message: error.to_string(),
    })?;
    Ok(())
}
