use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, OwnedSemaphorePermit};
use tokio_util::sync::CancellationToken;

use crate::error::{AppError, Result};
use crate::node_state::{RelayStats, WorkerActivity};
use crate::obs::Logger;
use crate::pool_manager::PoolManager;
use crate::proto::mux::MuxFrame;
use crate::proto::status::Thresholds;
use crate::transport::tls::TlsConfig;
use crate::transport::ws::{Ws, WsEvent, WsRole};
use crate::transport::{Route, Target, TransportError};
use crate::tunnel_egress::Egress;
use crate::tunnel_queue::PcqConfig;
use crate::tunnel_session::{Session, SessionEvent};

pub struct TunnelConfig {
    pub route: Route,
    pub allow_loopback_targets: bool,
    pub tls: TlsConfig,
    pub logger: Arc<Logger>,
    pub cancel: CancellationToken,
    pub uuid: String,
    pub cid: String,
    pub target: Target,
    pub thresholds: Option<Thresholds>,
    pub permit: OwnedSemaphorePermit,
    pub pool: Option<Arc<PoolManager>>,
    pub activity: WorkerActivity,
    pub stats: RelayStats,
    pub pcq: PcqConfig,
}

pub async fn run(config: TunnelConfig) {
    if let Err(error) = run_inner(&config).await {
        config.logger.warn(
            "tunnel",
            "tunnel berakhir karena error",
            &[("error", error.to_string())],
        );
    }
}

async fn run_inner(config: &TunnelConfig) -> Result<()> {
    let _permit = &config.permit;
    let mut ws = Ws::connect(
        &config.route,
        &config.target,
        WsRole::Agent,
        &config.tls,
        Duration::from_secs(12),
    )
    .await
    .map_err(runtime)?;
    config
        .logger
        .debug("tunnel", "agent websocket tersambung", &[]);
    let (egress, mut ready) = Egress::new(config.pcq);
    let (events, mut event_rx) = mpsc::channel::<SessionEvent>(16);
    let mut session = Session::new(config, Arc::clone(&egress), events);
    let mut ping = tokio::time::interval(Duration::from_secs(30));
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let lifetime = tokio::time::sleep(Duration::from_secs(1800));
    tokio::pin!(lifetime);
    loop {
        tokio::select! {
            _ = config.cancel.cancelled() => break,
            _ = &mut lifetime => break,
            _ = ping.tick() => ws.send_ping(Vec::new()).await.map_err(runtime)?,
            event = ws.next() => {
                match event.map_err(runtime)? {
                    Some(WsEvent::Text(text)) => {
                        let reply = session.handle_text(&text)?;
                        session.flush_outbox(&mut ws).await?;
                        if let Some(reply) = reply {
                            ws.send_text(reply).await.map_err(runtime)?;
                        }
                    }
                    Some(WsEvent::Binary(bytes)) => {
                        session.handle_binary(&bytes);
                        session.flush_outbox(&mut ws).await?;
                    }
                    Some(WsEvent::Close(_)) | None => break,
                    Some(WsEvent::Ping(_)) | Some(WsEvent::Pong(_)) => {}
                }
            }
            token = ready.recv() => {
                let Some(vfd) = token else { break };
                if let Some(payload) = egress.pop(vfd) {
                    let mut encoded = Vec::with_capacity(payload.len().saturating_add(8));
                    MuxFrame::encode_into(vfd, &payload, &mut encoded);
                    ws.send_binary(encoded).await.map_err(runtime)?;
                }
            }
            event = event_rx.recv() => {
                match event {
                    Some(event) => session.apply_event(&mut ws, event).await?,
                    None => break,
                }
            }
            joined = session.join_next(), if session.has_tasks() => {
                if let Some(vfd) = joined {
                    // Event yang sudah diantrekan task yang selesai harus diproses
                    // sebelum stream dihapus agar akhir timeline ikut `tun_destroy`.
                    while let Ok(event) = event_rx.try_recv() {
                        session.apply_event(&mut ws, event).await?;
                    }
                    session.stream_finished(&mut ws, vfd).await?;
                }
            }
        }
    }
    session.shutdown().await;
    let _ = ws.close().await;
    Ok(())
}

fn runtime(error: TransportError) -> AppError {
    AppError::Runtime(error.to_string())
}
