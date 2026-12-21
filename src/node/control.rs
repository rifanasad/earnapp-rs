use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

use crate::error::{AppError, Result};
use crate::node_state::RelayStats;
use crate::proto::control::control_init;
use crate::proto::envelope::{result_raw, Envelope, MessageType};
use crate::proto::sampler::ProcSampler;
use crate::proto::status::status_get_json;
use crate::transport::ws::{Ws, WsEvent};
use crate::transport::{Target, TransportError};
use crate::tunnel::{run as run_tunnel, TunnelConfig};

use super::{Node, SessionEnd};

/// Konteks sampling status untuk satu sesi control: sampler milik sesi dan
/// counter stream relay yang dibagi ke seluruh tunnel worker (ADR-0032).
pub(super) struct StatusContext<'a> {
    pub(super) sampler: &'a mut ProcSampler,
    pub(super) stats: &'a RelayStats,
}

impl Node {
    pub(super) async fn handle_event(
        &self,
        ws: &mut Ws,
        event: Option<WsEvent>,
        cid: &mut String,
        tunnels: &mut JoinSet<()>,
        semaphore: &Arc<Semaphore>,
        status: &mut StatusContext<'_>,
    ) -> Result<Option<SessionEnd>> {
        let Some(event) = event else {
            return Err(AppError::Runtime("control channel ditutup".to_owned()));
        };
        self.config.activity.touch();
        match event {
            WsEvent::Text(text) => {
                self.handle_text(ws, &text, cid, tunnels, semaphore, status)
                    .await
            }
            WsEvent::Close(_) => Err(AppError::Runtime("control close frame".to_owned())),
            WsEvent::Binary(_) | WsEvent::Ping(_) | WsEvent::Pong(_) => Ok(None),
        }
    }

    async fn handle_text(
        &self,
        ws: &mut Ws,
        text: &str,
        cid: &mut String,
        tunnels: &mut JoinSet<()>,
        semaphore: &Arc<Semaphore>,
        status: &mut StatusContext<'_>,
    ) -> Result<Option<SessionEnd>> {
        let request = Envelope::parse(text.as_bytes())
            .map_err(|error| AppError::Runtime(error.to_string()))?;
        if self.config.logger.debug_enabled() {
            self.config.logger.debug(
                "node",
                "control ipc masuk",
                &[
                    ("kind", format!("{:?}", request.kind)),
                    ("cmd", request.cmd.clone()),
                    ("cookie", request.cookie.to_string()),
                ],
            );
        }
        match (request.kind, request.cmd.as_str()) {
            (MessageType::IpcCall, "tunnel_init") => {
                // ADR-0046: `ext_ip` dari server tidak lagi diverifikasi melalui
                // geo eksternal maupun dibandingkan dengan exit lokal; keputusan
                // kualitas IP tetap berada di gerbang server EarnApp.
                self.reply_value(ws, &request, control_init(&self.config.uuid))
                    .await?;
            }
            (MessageType::IpcCall, "cid_set") => {
                *cid = request
                    .msg
                    .get("cid")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                self.reply_value(ws, &request, Value::Null).await?;
            }
            (MessageType::IpcCall, "status_get") => {
                let sample = status.sampler.sample(status.stats.active_streams());
                let body = status_get_json(&sample, self.config.sdk.thresholds)
                    .map_err(|error| AppError::Runtime(error.to_string()))?;
                ws.send_text(
                    result_raw(&request, &body)
                        .map_err(|error| AppError::Runtime(error.to_string()))?,
                )
                .await
                .map_err(runtime)?;
            }
            (MessageType::IpcCall, "connect") => match self.prepare_tunnel(&request, semaphore) {
                Ok(prepared) => {
                    self.reply_value(ws, &request, Value::Null).await?;
                    self.spawn_tunnel(prepared, cid, tunnels, status.stats);
                }
                Err(error) => {
                    self.reply_value(ws, &request, json!({ "err": error }))
                        .await?;
                }
            },
            (MessageType::IpcPost, "connect") => match self.prepare_tunnel(&request, semaphore) {
                Ok(prepared) => self.spawn_tunnel(prepared, cid, tunnels, status.stats),
                Err(error) => {
                    if self.config.logger.debug_enabled() {
                        self.config.logger.debug(
                            "node",
                            "connect post ditolak",
                            &[
                                ("worker", self.config.id.to_string()),
                                ("error", error.to_owned()),
                            ],
                        );
                    }
                }
            },
            (MessageType::IpcPost, "cid_set") => {
                *cid = request
                    .msg
                    .get("cid")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
            }
            (MessageType::IpcCall, "consent") => {
                self.reply_value(ws, &request, json!({"consent":true}))
                    .await?
            }
            (MessageType::IpcCall, "tunnel_redirect") => {
                self.reply_value(ws, &request, Value::Null).await?;
                let host = request
                    .msg
                    .get("host")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if !host.is_empty() {
                    return Ok(Some(SessionEnd::Redirect(host.to_owned())));
                }
            }
            (MessageType::IpcPost, "tunnel_init_decline") => {
                let (reason, cooldown) = peer_decline(&request.msg);
                return Ok(Some(SessionEnd::PeerDecline { reason, cooldown }));
            }
            (MessageType::IpcCall, _) => self.reply_value(ws, &request, Value::Null).await?,
            _ => {}
        }
        Ok(None)
    }

    async fn reply_value(&self, ws: &mut Ws, request: &Envelope, value: Value) -> Result<()> {
        let reply = Envelope::result(request, value);
        let bytes = reply
            .to_vec()
            .map_err(|error| AppError::Runtime(error.to_string()))?;
        let text =
            String::from_utf8(bytes).map_err(|error| AppError::Runtime(error.to_string()))?;
        ws.send_text(text).await.map_err(runtime)
    }

    fn prepare_tunnel(
        &self,
        request: &Envelope,
        semaphore: &Arc<Semaphore>,
    ) -> std::result::Result<PreparedTunnel, &'static str> {
        let connect = serde_json::from_value::<ConnectRequest>(request.msg.clone())
            .map_err(|_| "bad connect request")?;
        if connect.host.is_empty() || connect.port == 0 {
            return Err("bad connect request");
        }
        let Ok(permit) = Arc::clone(semaphore).try_acquire_owned() else {
            self.config
                .logger
                .debug("node", "batas tunnel tercapai", &[]);
            return Err("too many tunnels");
        };
        Ok(PreparedTunnel { connect, permit })
    }

    fn spawn_tunnel(
        &self,
        prepared: PreparedTunnel,
        cid: &str,
        tunnels: &mut JoinSet<()>,
        stats: &RelayStats,
    ) {
        let PreparedTunnel { connect, permit } = prepared;
        let config = TunnelConfig {
            route: self.config.route.clone(),
            allow_loopback_targets: self.config.allow_loopback_targets,
            tls: self.config.tls.clone(),
            logger: self.config.logger.clone(),
            cancel: self.config.cancel.child_token(),
            uuid: self.config.uuid.clone(),
            cid: cid.to_owned(),
            target: Target::new(
                &connect.host,
                connect.port,
                if connect.servername.is_empty() {
                    &connect.host
                } else {
                    &connect.servername
                },
            ),
            thresholds: self.config.sdk.thresholds,
            permit,
            pool: self.config.pool.clone(),
            activity: self.config.activity.clone(),
            stats: stats.clone(),
            pcq: self.config.pcq,
        };
        let _ = tunnels.spawn(run_tunnel(config));
    }
}

struct PreparedTunnel {
    connect: ConnectRequest,
    permit: OwnedSemaphorePermit,
}

#[derive(Deserialize)]
struct ConnectRequest {
    host: String,
    port: u16,
    #[serde(default)]
    servername: String,
}

fn runtime(error: TransportError) -> AppError {
    AppError::Runtime(error.to_string())
}

const DEFAULT_DECLINE_COOLDOWN: Duration = Duration::from_secs(24 * 60 * 60);

/// Alasan dan durasi cooldown dari `tunnel_init_decline` (paritas klien resmi:
/// `cooldown_ms || 24 jam`, `reason` untuk log). Nilai non-positif atau bukan
/// angka diperlakukan seperti falsy JavaScript → default 24 jam.
fn peer_decline(msg: &Value) -> (String, Duration) {
    let reason = msg
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let cooldown = msg
        .get("cooldown_ms")
        .and_then(Value::as_f64)
        .filter(|ms| ms.is_finite() && *ms > 0.0)
        .map_or(DEFAULT_DECLINE_COOLDOWN, |ms| {
            Duration::from_millis(ms as u64)
        });
    (reason, cooldown)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;

    use super::{peer_decline, DEFAULT_DECLINE_COOLDOWN};

    #[test]
    fn tunnel_init_decline_membaca_reason_dan_cooldown() {
        let msg = json!({"reason": "mock decline", "cooldown_ms": 300});
        let (reason, cooldown) = peer_decline(&msg);
        assert_eq!(reason, "mock decline");
        assert_eq!(cooldown, Duration::from_millis(300));

        let msg = json!({"reason": "dibatasi"});
        let (reason, cooldown) = peer_decline(&msg);
        assert_eq!(reason, "dibatasi");
        assert_eq!(cooldown, DEFAULT_DECLINE_COOLDOWN);

        let msg = json!({"cooldown_ms": 0});
        let (reason, cooldown) = peer_decline(&msg);
        assert_eq!(reason, "");
        assert_eq!(cooldown, DEFAULT_DECLINE_COOLDOWN);

        let msg = json!({"cooldown_ms": "300"});
        let (_, cooldown) = peer_decline(&msg);
        assert_eq!(cooldown, DEFAULT_DECLINE_COOLDOWN);

        let msg = json!({"cooldown_ms": 1500.0});
        let (_, cooldown) = peer_decline(&msg);
        assert_eq!(cooldown, Duration::from_millis(1500));
    }
}
