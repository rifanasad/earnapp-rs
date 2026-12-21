use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::net::{TcpSocket, UdpSocket};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::{AbortHandle, JoinSet};

use crate::error::{AppError, Result};
use crate::node_state::{RelayStats, WorkerActivity};
use crate::obs::Logger;
use crate::pool_manager::PoolManager;
use crate::proto::control::agent_init;
use crate::proto::envelope::{post_raw, result_raw, Envelope, MessageType};
use crate::proto::mux::MuxFrame;
use crate::proto::sampler::ProcSampler;
use crate::proto::status::{status_get_json, Thresholds};
use crate::transport::ws::Ws;
use crate::transport::{tcp, BoxStream, Route, Target, TransportError};
use crate::tunnel::TunnelConfig;
use crate::tunnel_egress::Egress;
use crate::tunnel_flow::{OutboundWindow, StreamOptions, TimelineKind, TimelinePoint};
use crate::tunnel_queue::{Ingress, PcqConfig};
use crate::tunnel_stream::{stream_task, StreamContext};
use crate::tunnel_target;
use crate::tunnel_udp;

const DNS_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_DNS_INFLIGHT: usize = 16;

/// Peristiwa asinkron yang dikirim kembali ke loop tunnel.
pub enum SessionEvent {
    Reply {
        request: Envelope,
        value: Value,
    },
    Opened {
        request: Envelope,
        generation: u64,
        socket: BoxStream,
        timeline: Vec<TimelinePoint>,
        sock_opt: Value,
    },
    OpenedUdp {
        request: Envelope,
        generation: u64,
        socket: UdpSocket,
        timeline: Vec<TimelinePoint>,
        sock_opt: Value,
    },
    OpenFailed {
        request: Envelope,
        generation: u64,
        error: String,
    },
    Timeline {
        vfd: u32,
        point: TimelinePoint,
    },
    Ack {
        vfd: u32,
        ack: u64,
    },
}

struct StreamEntry {
    ingress: Ingress,
    abort: AbortHandle,
    use_ack: bool,
    advertised_win_size: u64,
    win_size_announced: bool,
    timeline: TimelineState,
    window: Option<Arc<OutboundWindow>>,
}

struct OpeningEntry {
    requested_vfd: Option<u32>,
    use_ack: bool,
    advertised_win_size: u64,
    abort: Option<AbortHandle>,
}

struct TimelineState {
    events: Vec<TimelinePoint>,
    reported: usize,
    all_milestones: bool,
}

impl TimelineState {
    fn new(events: Vec<TimelinePoint>) -> Self {
        Self {
            reported: events.len(),
            events,
            all_milestones: false,
        }
    }

    fn push(&mut self, point: TimelinePoint) {
        if point.kind.is_last_milestone() {
            self.all_milestones = true;
        }
        self.events.push(point);
    }

    fn take_unreported(&mut self) -> Option<Vec<Value>> {
        if self.reported >= self.events.len() {
            return None;
        }
        let slice = self.events.get(self.reported..)?;
        let events: Vec<Value> = slice.iter().map(|point| point.to_json()).collect();
        self.reported = self.events.len();
        Some(events)
    }
}

enum TargetSocket {
    Tcp(BoxStream),
    Udp(UdpSocket),
}

struct OpenTarget {
    sock_opt: Value,
    socket: TargetSocket,
}

/// Target `host:port` dari envelope request `tun` (untuk log lifecycle).
fn request_target(request: &Envelope) -> String {
    let host = request.msg.get("host").and_then(Value::as_str);
    let port = request.msg.get("port").and_then(Value::as_u64);
    match (host, port) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        _ => "<tidak diketahui>".to_owned(),
    }
}

fn timeline_json(points: &[TimelinePoint]) -> Vec<Value> {
    points.iter().map(|point| point.to_json()).collect()
}

fn fin_text(vfd: u32) -> String {
    format!("{{\"vfd\":{vfd},\"fin\":1}}")
}

fn destroy_message(vfd: u32, timeline: &mut TimelineState) -> Value {
    match timeline.take_unreported() {
        Some(events) => json!({ "vfd": vfd, "timeline": events }),
        None => json!({ "vfd": vfd }),
    }
}

/// Teks `ipc_post` siap kirim untuk `cmd` dan `msg` yang diberikan.
fn post_text(cmd: &str, msg: &Value) -> Option<String> {
    let body = serde_json::to_string(msg).ok()?;
    post_raw(cmd, &body).ok()
}

pub struct Session {
    logger: Arc<Logger>,
    pool: Option<Arc<PoolManager>>,
    activity: WorkerActivity,
    route: Route,
    allow_loopback_targets: bool,
    uuid: String,
    cid: String,
    thresholds: Option<Thresholds>,
    pcq: PcqConfig,
    stats: RelayStats,
    streams: HashMap<u32, StreamEntry>,
    opening: HashMap<u64, OpeningEntry>,
    next_generation: u64,
    last_vfd: u32,
    tasks: JoinSet<u32>,
    control_tasks: JoinSet<()>,
    dns_permits: Arc<Semaphore>,
    egress: Arc<Egress>,
    events: mpsc::Sender<SessionEvent>,
    sampler: ProcSampler,
    outbox: VecDeque<String>,
}

impl Session {
    pub fn new(
        config: &TunnelConfig,
        egress: Arc<Egress>,
        events: mpsc::Sender<SessionEvent>,
    ) -> Self {
        Self {
            logger: Arc::clone(&config.logger),
            pool: config.pool.clone(),
            activity: config.activity.clone(),
            route: config.route.clone(),
            allow_loopback_targets: config.allow_loopback_targets,
            uuid: config.uuid.clone(),
            cid: config.cid.clone(),
            thresholds: config.thresholds,
            pcq: config.pcq,
            stats: config.stats.clone(),
            streams: HashMap::new(),
            opening: HashMap::new(),
            next_generation: 1,
            last_vfd: 1,
            tasks: JoinSet::new(),
            control_tasks: JoinSet::new(),
            dns_permits: Arc::new(Semaphore::new(MAX_DNS_INFLIGHT)),
            egress,
            events,
            sampler: ProcSampler::default(),
            outbox: VecDeque::new(),
        }
    }

    /// Memproses pesan teks. `Some(text)` berarti balasan siap dikirim segera;
    /// `None` berarti pekerjaan asinkron akan mengirim peristiwa nanti. Pesan
    /// kontrol mux dan penutupan stream dimasukkan ke `outbox` untuk dikirim
    /// oleh [`Session::flush_outbox`].
    pub fn handle_text(&mut self, text: &str) -> Result<Option<String>> {
        self.activity.touch();
        let value: Value = match serde_json::from_str(text) {
            Ok(value) => value,
            Err(error) => {
                if self.logger.debug_enabled() {
                    self.logger.debug(
                        "tunnel",
                        "agent ipc mentah tidak valid",
                        &[("raw", text.to_owned()), ("error", error.to_string())],
                    );
                }
                return Err(AppError::Runtime(error.to_string()));
            }
        };
        let has_envelope = value
            .as_object()
            .is_some_and(|object| object.contains_key("cmd") || object.contains_key("type"));
        let parsed = if has_envelope {
            Envelope::from_value(value)
        } else if let Some(control) = parse_mux_control_value(&value) {
            // Frame kontrol mux `{vfd,ack|win_size|fin}` bukan Envelope IPC; jangan
            // matikan tunnel karena frame sah dari peer (parity resmi ws.js).
            self.handle_mux_control(control);
            return Ok(None);
        } else {
            Envelope::from_value(value)
        };
        let request = match parsed {
            Ok(request) => request,
            Err(error) => {
                if self.logger.debug_enabled() {
                    self.logger.debug(
                        "tunnel",
                        "agent ipc mentah tidak valid",
                        &[("raw", text.to_owned()), ("error", error.to_string())],
                    );
                }
                return Err(AppError::Runtime(error.to_string()));
            }
        };
        if self.logger.debug_enabled() {
            self.logger.debug(
                "tunnel",
                "agent ipc masuk",
                &[
                    ("kind", format!("{:?}", request.kind)),
                    ("cmd", request.cmd.clone()),
                    ("cookie", request.cookie.to_string()),
                ],
            );
            if request.cmd == "tun" || request.cmd == "tun_close" {
                self.logger.debug(
                    "tunnel",
                    "agent ipc detail",
                    &[
                        ("cmd", request.cmd.clone()),
                        ("msg", request.msg.to_string()),
                    ],
                );
            }
        }
        if request.cmd == "tun" {
            return self.open_stream(request);
        }
        if request.cmd == "dns" {
            return self.spawn_dns(request);
        }
        match request.cmd.as_str() {
            "tunnel_init" => {
                let body = agent_init(&self.uuid, &self.cid).to_string();
                self.result(&request, &body)
            }
            "status_get" => {
                let sample = self.sampler.sample(self.stats.active_streams());
                let body = status_get_json(&sample, self.thresholds)
                    .map_err(|error| AppError::Runtime(error.to_string()))?;
                self.result(&request, &body)
            }
            "tun_close" => {
                self.close_stream(&request);
                self.result(&request, "{}")
            }
            _ => self.result(&request, "null"),
        }
    }

    pub async fn flush_outbox(&mut self, ws: &mut Ws) -> Result<()> {
        while let Some(text) = self.outbox.pop_front() {
            ws.send_text(text).await.map_err(runtime)?;
        }
        Ok(())
    }

    fn result(&self, request: &Envelope, body: &str) -> Result<Option<String>> {
        if request.kind != MessageType::IpcCall {
            return Ok(None);
        }
        result_raw(request, body)
            .map(Some)
            .map_err(|error| AppError::Runtime(error.to_string()))
    }

    fn spawn_dns(&mut self, request: Envelope) -> Result<Option<String>> {
        let permit = match Arc::clone(&self.dns_permits).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => return self.result(&request, "{\"err\":\"DNS failed\"}"),
        };
        let domain = request
            .msg
            .get("domain")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let resolve_type = request
            .msg
            .get("resolve_type")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let get_servers = request
            .msg
            .get("get_servers")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let events = self.events.clone();
        let _ = self.control_tasks.spawn(async move {
            let _permit = permit;
            let value = dns_value(domain.as_deref(), resolve_type.as_deref(), get_servers).await;
            let _ = events.send(SessionEvent::Reply { request, value }).await;
        });
        Ok(None)
    }

    fn open_stream(&mut self, request: Envelope) -> Result<Option<String>> {
        let Ok(tun) = TunRequest::deserialize(&request.msg) else {
            return self.result(&request, "{\"err\":\"bad tun request\"}");
        };
        if tun.host.is_empty() || tun.port == 0 {
            return self.result(&request, "{\"err\":\"bad tun request\"}");
        }
        if tun.port == 25 {
            return self.result(&request, "{\"err\":\"Blocked port 25\"}");
        }
        let requested_vfd = tun.vfd.filter(|vfd| *vfd != 0);
        if let Some(vfd) = requested_vfd {
            self.last_vfd = self.last_vfd.max(vfd);
        }
        let duplicate = requested_vfd.is_some_and(|vfd| {
            self.streams.contains_key(&vfd)
                || self
                    .opening
                    .values()
                    .any(|entry| entry.requested_vfd == Some(vfd))
        });
        if self.streams.len().saturating_add(self.opening.len()) >= self.pcq.max_streams
            || duplicate
        {
            return self.result(&request, "{\"err\":\"too many streams\"}");
        }
        let udp = tun.is_udp();
        let local_addr = tun.requested_local_addr().map(str::to_owned);
        let stream_opt = tun.stream_opt.unwrap_or_default();
        let generation = self.register_opening(requested_vfd, stream_opt);
        let events = self.events.clone();
        let route = self.route.clone();
        let timeout = self.pcq.connect_timeout;
        let host = tun.host;
        let port = tun.port;
        let resolve_type = tun.resolve_type;
        let allow_loopback = self.allow_loopback_targets;
        let abort = self.control_tasks.spawn(async move {
            let mut timeline = vec![TimelinePoint::new(TimelineKind::Init)];
            let outcome = open_target(
                OpenTargetParams {
                    host: &host,
                    port,
                    resolve_type: resolve_type.as_deref(),
                    allow_loopback,
                    udp,
                    route: &route,
                    timeout,
                    local_addr: local_addr.as_deref(),
                },
                &mut timeline,
            )
            .await;
            let event = match outcome {
                Ok(OpenTarget {
                    sock_opt,
                    socket: TargetSocket::Tcp(socket),
                }) => SessionEvent::Opened {
                    request,
                    generation,
                    socket,
                    timeline,
                    sock_opt,
                },
                Ok(OpenTarget {
                    sock_opt,
                    socket: TargetSocket::Udp(socket),
                }) => SessionEvent::OpenedUdp {
                    request,
                    generation,
                    socket,
                    timeline,
                    sock_opt,
                },
                Err(error) => SessionEvent::OpenFailed {
                    request,
                    generation,
                    error,
                },
            };
            let _ = events.send(event).await;
        });
        if let Some(entry) = self.opening.get_mut(&generation) {
            entry.abort = Some(abort);
        }
        Ok(None)
    }

    /// Mendaftarkan permintaan `tun` yang sedang membuka koneksi dengan token
    /// generasi unik, sehingga event `Opened`/`OpenFailed` milik permintaan lama
    /// tidak pernah menempel ke `vfd` yang sudah ditutup lalu dipakai ulang.
    fn register_opening(&mut self, requested_vfd: Option<u32>, stream_opt: StreamOptions) -> u64 {
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1);
        let entry = OpeningEntry {
            requested_vfd,
            use_ack: stream_opt.use_ack,
            advertised_win_size: stream_opt.advertised_win_size(),
            abort: None,
        };
        let _ = self.opening.insert(generation, entry);
        generation
    }

    /// Mengklaim event pembukaan hanya bila generasinya masih milik permintaan
    /// aktif untuk `vfd` tersebut.
    fn claim_opening(&mut self, generation: u64) -> Option<OpeningEntry> {
        self.opening.remove(&generation)
    }

    /// Menentukan `vfd` final untuk stream yang siap: `vfd` eksplisit dipakai
    /// apa adanya, atau alokasi `++last_vfd` (mulai 2) seperti `cmd_tun` resmi.
    fn resolve_vfd(&mut self, requested: Option<u32>) -> Option<u32> {
        if self.streams.len() >= self.pcq.max_streams {
            return None;
        }
        if let Some(vfd) = requested {
            if self.streams.contains_key(&vfd) {
                return None;
            }
            return Some(vfd);
        }
        let mut candidate = self.last_vfd.checked_add(1)?;
        let mut attempts = 0_usize;
        while candidate == 0
            || self.streams.contains_key(&candidate)
            || self
                .opening
                .values()
                .any(|entry| entry.requested_vfd == Some(candidate))
        {
            candidate = candidate.checked_add(1)?;
            attempts += 1;
            if attempts > self.pcq.max_streams {
                return None;
            }
        }
        self.last_vfd = candidate;
        Some(candidate)
    }

    /// Memproses frame biner tanpa menunggu. Bila antrean stream penuh, stream
    /// tersebut ditutup agar tunnel tetap melayani koneksi lain; frame `fin` dan
    /// `tun_destroy` masuk `outbox` untuk di-flush oleh loop tunnel.
    #[cfg(test)]
    pub fn handle_binary(&mut self, bytes: &[u8]) {
        self.activity.touch();
        let Some(frame) = MuxFrame::decode(bytes) else {
            return;
        };
        self.dispatch_binary(frame);
    }

    /// Varian pemilik buffer untuk jalur WS: payload memakai ulang alokasi
    /// frame sehingga tidak ada salinan payload kedua.
    pub fn handle_binary_owned(&mut self, bytes: Vec<u8>) {
        self.activity.touch();
        let Some(frame) = MuxFrame::decode_owned(bytes) else {
            return;
        };
        self.dispatch_binary(frame);
    }

    fn dispatch_binary(&mut self, frame: MuxFrame) {
        let vfd = frame.vfd;
        let announce = match self.streams.get_mut(&vfd) {
            Some(stream) => {
                if stream.use_ack && !stream.win_size_announced {
                    stream.win_size_announced = true;
                    Some(format!(
                        "{{\"vfd\":{vfd},\"win_size\":{}}}",
                        stream.advertised_win_size
                    ))
                } else {
                    None
                }
            }
            None => return,
        };
        if let Some(text) = announce {
            self.outbox.push_back(text);
        }
        let pushed = match self.streams.get(&vfd) {
            Some(stream) => stream.ingress.try_push(frame.payload),
            None => return,
        };
        if !pushed {
            self.close_vfd(vfd);
        }
    }

    pub async fn apply_event(&mut self, ws: &mut Ws, event: SessionEvent) -> Result<()> {
        self.activity.touch();
        self.reap_control_tasks();
        match event {
            SessionEvent::Reply { request, value } => {
                let body = serde_json::to_string(&value)
                    .map_err(|error| AppError::Runtime(error.to_string()))?;
                self.send_result(ws, &request, &body).await
            }
            SessionEvent::Opened {
                request,
                generation,
                socket,
                timeline,
                sock_opt,
            } => {
                let Some(opening) = self.claim_opening(generation) else {
                    return Ok(());
                };
                let Some(vfd) = self.resolve_vfd(opening.requested_vfd) else {
                    return self
                        .send_result(ws, &request, "{\"err\":\"too many streams\"}")
                        .await;
                };
                self.logger.info(
                    "tunnel",
                    "stream tunnel terbuka",
                    &[
                        ("vfd", vfd.to_string()),
                        ("target", request_target(&request)),
                        ("uuid", crate::obs::redact(&self.uuid)),
                    ],
                );
                if let Some(pool) = &self.pool {
                    pool.mark_data_ok(&self.route).await;
                }
                let body = json!({
                    "vfd": vfd,
                    "timeline": timeline_json(&timeline),
                    "sock_opt": sock_opt,
                })
                .to_string();
                self.attach_tcp(
                    vfd,
                    socket,
                    opening.use_ack,
                    opening.advertised_win_size,
                    TimelineState::new(timeline),
                );
                self.send_result(ws, &request, &body).await
            }
            SessionEvent::OpenedUdp {
                request,
                generation,
                socket,
                timeline,
                sock_opt,
            } => {
                let Some(opening) = self.claim_opening(generation) else {
                    return Ok(());
                };
                let Some(vfd) = self.resolve_vfd(opening.requested_vfd) else {
                    return self
                        .send_result(ws, &request, "{\"err\":\"too many streams\"}")
                        .await;
                };
                self.logger.info(
                    "tunnel",
                    "stream tunnel terbuka",
                    &[
                        ("vfd", vfd.to_string()),
                        ("target", request_target(&request)),
                        ("uuid", crate::obs::redact(&self.uuid)),
                    ],
                );
                if let Some(pool) = &self.pool {
                    pool.mark_data_ok(&self.route).await;
                }
                let body = json!({
                    "vfd": vfd,
                    "timeline": timeline_json(&timeline),
                    "sock_opt": sock_opt,
                })
                .to_string();
                self.attach_udp(
                    vfd,
                    socket,
                    opening.use_ack,
                    opening.advertised_win_size,
                    TimelineState::new(timeline),
                );
                self.send_result(ws, &request, &body).await
            }
            SessionEvent::OpenFailed {
                request,
                generation,
                error,
            } => {
                let Some(opening) = self.claim_opening(generation) else {
                    return Ok(());
                };
                let failed_vfd = if opening.use_ack {
                    opening.requested_vfd
                } else {
                    None
                };
                if let Some(vfd) = failed_vfd {
                    self.outbox.push_back(fin_text(vfd));
                    self.flush_outbox(ws).await?;
                }
                self.logger.warn(
                    "tunnel",
                    "stream gagal dibuka",
                    &[
                        ("vfd", format!("{:?}", opening.requested_vfd)),
                        ("target", request_target(&request)),
                        ("uuid", crate::obs::redact(&self.uuid)),
                        ("error", error.clone()),
                    ],
                );
                let body = json!({ "err": error }).to_string();
                self.send_result(ws, &request, &body).await
            }
            SessionEvent::Timeline { vfd, point } => {
                let mut reported = None;
                if let Some(stream) = self.streams.get_mut(&vfd) {
                    stream.timeline.push(point);
                    if stream.timeline.all_milestones {
                        reported = stream.timeline.take_unreported();
                    }
                }
                if let Some(events) = reported {
                    self.send_post(ws, "tun_report", json!({ "vfd": vfd, "timeline": events }))
                        .await?;
                }
                Ok(())
            }
            SessionEvent::Ack { vfd, ack } => {
                if self.streams.contains_key(&vfd) {
                    ws.send_text(format!("{{\"vfd\":{vfd},\"ack\":{ack}}}"))
                        .await
                        .map_err(runtime)?;
                }
                Ok(())
            }
        }
    }

    async fn send_result(&self, ws: &mut Ws, request: &Envelope, body: &str) -> Result<()> {
        if let Some(text) = self.result(request, body)? {
            ws.send_text(text).await.map_err(runtime)?;
        }
        Ok(())
    }

    async fn send_post(&self, ws: &mut Ws, cmd: &str, msg: Value) -> Result<()> {
        let text = post_text(cmd, &msg)
            .ok_or_else(|| AppError::Runtime("serialize ipc_post gagal".to_owned()))?;
        ws.send_text(text).await.map_err(runtime)
    }

    fn attach_tcp(
        &mut self,
        vfd: u32,
        socket: BoxStream,
        use_ack: bool,
        advertised_win_size: u64,
        timeline: TimelineState,
    ) {
        let (ingress, receiver) = Ingress::new(&self.pcq);
        let read_buffer = self.pcq.read_buffer.min(self.pcq.bytes);
        let window = if use_ack {
            Some(OutboundWindow::new())
        } else {
            None
        };
        let context = StreamContext {
            vfd,
            egress: Arc::clone(&self.egress),
            logger: Arc::clone(&self.logger),
            activity: self.activity.clone(),
            events: self.events.clone(),
            window: window.clone(),
            send_ack: use_ack,
        };
        let abort = self
            .tasks
            .spawn(stream_task(socket, receiver, read_buffer, context));
        let _ = self.streams.insert(
            vfd,
            StreamEntry {
                ingress,
                abort,
                use_ack,
                advertised_win_size,
                win_size_announced: false,
                timeline,
                window,
            },
        );
        self.stats.stream_opened();
    }

    fn attach_udp(
        &mut self,
        vfd: u32,
        socket: UdpSocket,
        use_ack: bool,
        advertised_win_size: u64,
        timeline: TimelineState,
    ) {
        let (ingress, receiver) = Ingress::new(&self.pcq);
        let window = if use_ack {
            Some(OutboundWindow::new())
        } else {
            None
        };
        let context = StreamContext {
            vfd,
            egress: Arc::clone(&self.egress),
            logger: Arc::clone(&self.logger),
            activity: self.activity.clone(),
            events: self.events.clone(),
            window: window.clone(),
            send_ack: use_ack,
        };
        let abort = self
            .tasks
            .spawn(tunnel_udp::udp_task(socket, receiver, context));
        let _ = self.streams.insert(
            vfd,
            StreamEntry {
                ingress,
                abort,
                use_ack,
                advertised_win_size,
                win_size_announced: false,
                timeline,
                window,
            },
        );
        self.stats.stream_opened();
    }

    fn remove_stream(&mut self, vfd: u32) -> Option<StreamEntry> {
        let stream = self.streams.remove(&vfd)?;
        self.stats.streams_closed(1);
        self.egress.remove(vfd);
        if let Some(window) = &stream.window {
            window.close();
        }
        Some(stream)
    }

    fn close_stream(&mut self, request: &Envelope) {
        let Some(vfd) = request
            .msg
            .get("vfd")
            .and_then(Value::as_u64)
            .and_then(|vfd| u32::try_from(vfd).ok())
        else {
            return;
        };
        self.close_vfd(vfd);
    }

    /// Tutup stream mux lokal dan beri tahu peer (`fin` untuk stream `use_ack`
    /// serta `tun_destroy` dengan sisa timeline yang belum dilaporkan).
    fn close_vfd(&mut self, vfd: u32) {
        let mut cancelled_ack = false;
        self.opening.retain(|_, entry| {
            let matched = entry.requested_vfd == Some(vfd);
            if matched {
                if entry.use_ack {
                    cancelled_ack = true;
                }
                if let Some(abort) = entry.abort.take() {
                    abort.abort();
                }
            }
            !matched
        });
        if let Some(stream) = self.remove_stream(vfd) {
            stream.abort.abort();
            if stream.use_ack {
                self.outbox.push_back(fin_text(vfd));
            }
            let mut timeline = stream.timeline;
            let msg = destroy_message(vfd, &mut timeline);
            if let Some(text) = post_text("tun_destroy", &msg) {
                self.outbox.push_back(text);
            }
        } else if cancelled_ack {
            self.outbox.push_back(fin_text(vfd));
        }
    }

    /// Dipanggil setelah task stream selesai (socket tertutup, idle, atau
    /// error); memberi tahu peer lewat `fin` dan `tun_destroy`.
    pub async fn stream_finished(&mut self, ws: &mut Ws, vfd: u32) -> Result<()> {
        let Some(stream) = self.remove_stream(vfd) else {
            return Ok(());
        };
        if stream.use_ack {
            ws.send_text(fin_text(vfd)).await.map_err(runtime)?;
        }
        let mut timeline = stream.timeline;
        let msg = destroy_message(vfd, &mut timeline);
        self.send_post(ws, "tun_destroy", msg).await
    }

    /// Jendela kirim milik stream `vfd`, bila stream memakai `use_ack`.
    fn window_for(&self, vfd: u32) -> Option<&Arc<OutboundWindow>> {
        self.streams
            .get(&vfd)
            .and_then(|stream| stream.window.as_ref())
    }

    fn handle_mux_control(&mut self, control: MuxControl) {
        match control {
            MuxControl::Window { vfd, win_size } => {
                if let Some(window) = self.window_for(vfd).filter(|_| win_size > 0) {
                    window.on_win_size(win_size);
                }
                if self.logger.debug_enabled() {
                    self.logger.debug(
                        "tunnel",
                        "mux window stream diterima",
                        &[("vfd", vfd.to_string()), ("win_size", win_size.to_string())],
                    );
                }
            }
            MuxControl::Ack { vfd, ack } => {
                // Paritas `_on_json` resmi: `msg.ack` bernilai 0 diabaikan.
                if let Some(window) = self.window_for(vfd).filter(|_| ack > 0) {
                    window.on_ack(ack);
                }
                if self.logger.debug_enabled() {
                    self.logger.debug(
                        "tunnel",
                        "mux ack stream diterima",
                        &[("vfd", vfd.to_string()), ("ack", ack.to_string())],
                    );
                }
            }
            MuxControl::Fin { vfd, error } => {
                if let Some(error) = error {
                    self.logger.warn(
                        "tunnel",
                        "mux fin stream dengan error",
                        &[("vfd", vfd.to_string()), ("error", error)],
                    );
                } else if self.logger.debug_enabled() {
                    self.logger.debug(
                        "tunnel",
                        "mux fin stream diterima",
                        &[("vfd", vfd.to_string())],
                    );
                }
                self.close_vfd(vfd);
            }
            MuxControl::Unknown { vfd } => {
                if self.logger.debug_enabled() {
                    self.logger.debug(
                        "tunnel",
                        "mux kontrol tidak dikenal diabaikan",
                        &[("vfd", vfd.to_string())],
                    );
                }
            }
        }
    }

    pub async fn join_next(&mut self) -> Option<u32> {
        loop {
            match self.tasks.join_next().await {
                Some(Ok(vfd)) => return Some(vfd),
                Some(Err(error)) => {
                    if !error.is_cancelled() {
                        self.logger.warn(
                            "tunnel",
                            "stream task join error",
                            &[("error", error.to_string())],
                        );
                    }
                }
                None => return None,
            }
        }
    }

    pub fn has_tasks(&self) -> bool {
        !self.tasks.is_empty()
    }

    fn reap_control_tasks(&mut self) {
        while let Some(result) = self.control_tasks.try_join_next() {
            if let Err(error) = result {
                if !error.is_cancelled() {
                    self.logger.warn(
                        "tunnel",
                        "control task join error",
                        &[("error", error.to_string())],
                    );
                }
            }
        }
    }

    pub async fn shutdown(&mut self) {
        self.egress.close();
        self.tasks.abort_all();
        self.control_tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
        while self.control_tasks.join_next().await.is_some() {}
        for (_, entry) in self.opening.drain() {
            if let Some(abort) = entry.abort {
                abort.abort();
            }
        }
        let entries: Vec<(u32, StreamEntry)> = self.streams.drain().collect();
        self.stats
            .streams_closed(u32::try_from(entries.len()).unwrap_or(u32::MAX));
        for (vfd, stream) in entries {
            stream.abort.abort();
            if let Some(window) = &stream.window {
                window.close();
            }
            self.egress.remove(vfd);
        }
        self.outbox.clear();
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let remaining = u32::try_from(self.streams.len()).unwrap_or(u32::MAX);
        self.stats.streams_closed(remaining);
    }
}

struct OpenTargetParams<'a> {
    host: &'a str,
    port: u16,
    resolve_type: Option<&'a str>,
    allow_loopback: bool,
    udp: bool,
    route: &'a Route,
    timeout: Duration,
    local_addr: Option<&'a str>,
}

async fn open_target(
    params: OpenTargetParams<'_>,
    timeline: &mut Vec<TimelinePoint>,
) -> std::result::Result<OpenTarget, String> {
    let OpenTargetParams {
        host,
        port,
        resolve_type,
        allow_loopback,
        udp,
        route,
        timeout,
        local_addr,
    } = params;
    tunnel_target::validate_port(port).map_err(str::to_owned)?;
    let ip = match host.parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => {
            let addresses = tunnel_target::resolve_host(host, port, resolve_type).await?;
            timeline.push(TimelinePoint::new(TimelineKind::Dns));
            tunnel_target::shuffle_pick(addresses)
                .ok_or_else(|| "DNS failed: no results".to_owned())?
        }
    };
    if tunnel_target::address_blocked_with(ip, allow_loopback) {
        return Err(format!("Blocked IP {ip}"));
    }
    let local_ip = local_addr.and_then(|value| value.parse::<IpAddr>().ok());
    let mut sock_opt = json!({ "port": port, "host": ip.to_string() });
    if let Some(raw) = local_addr.filter(|value| !value.is_empty()) {
        if let Some(object) = sock_opt.as_object_mut() {
            object.insert("localAddress".to_owned(), json!(raw));
        }
    }
    if udp {
        let socket = match local_ip {
            Some(local) => tunnel_udp::connect_from(local, ip, port).await,
            None => tunnel_udp::connect(ip, port).await,
        }
        .map_err(|error| format!("Connection failed: {error}"))?;
        timeline.push(TimelinePoint::new(TimelineKind::Connect));
        return Ok(OpenTarget {
            sock_opt,
            socket: TargetSocket::Udp(socket),
        });
    }
    let target = Target::new(&ip.to_string(), port, host);
    let connected = match local_ip {
        Some(local) if matches!(route, Route::Direct) => {
            connect_local(ip, port, local, timeout).await
        }
        _ => tcp::connect(route, &target, timeout)
            .await
            .map_err(|error| error.to_string()),
    };
    let socket = connected.map_err(|error| format!("Connection failed: {error}"))?;
    timeline.push(TimelinePoint::new(TimelineKind::Connect));
    Ok(OpenTarget {
        sock_opt,
        socket: TargetSocket::Tcp(socket),
    })
}

async fn connect_local(
    ip: IpAddr,
    port: u16,
    local: IpAddr,
    limit: Duration,
) -> std::result::Result<BoxStream, String> {
    let connect = async {
        let socket = match ip {
            IpAddr::V4(_) => TcpSocket::new_v4()?,
            IpAddr::V6(_) => TcpSocket::new_v6()?,
        };
        if local.is_ipv4() == ip.is_ipv4() {
            socket.bind(SocketAddr::new(local, 0))?;
        }
        let stream = socket.connect(SocketAddr::new(ip, port)).await?;
        stream.set_nodelay(true)?;
        Ok::<BoxStream, std::io::Error>(Box::new(stream))
    };
    match tokio::time::timeout(limit, connect).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(error)) => Err(error.to_string()),
        Err(_) => Err("tcp timeout".to_owned()),
    }
}

#[derive(Deserialize)]
struct TunRequest {
    host: String,
    port: u16,
    #[serde(default)]
    vfd: Option<u32>,
    transport: Option<String>,
    #[serde(default)]
    resolve_type: Option<String>,
    #[serde(default)]
    local_addr: Option<String>,
    #[serde(default)]
    skip_local_addr: Option<Value>,
    #[serde(default)]
    stream_opt: Option<StreamOptions>,
}

impl TunRequest {
    /// Paritas resmi (`msg.transport=='udp'`): hanya string persis `"udp"` yang
    /// diperlakukan UDP; nilai lain (termasuk `null`/`tcp`/`UDP`) jatuh ke TCP.
    fn is_udp(&self) -> bool {
        self.transport.as_deref() == Some("udp")
    }

    /// `skip_local_addr` resmi mengalahkan `local_addr` (`choose_local_addr`).
    fn requested_local_addr(&self) -> Option<&str> {
        if self.skip_local_addr.as_ref().is_some_and(mux_flag_truthy) {
            return None;
        }
        self.local_addr.as_deref()
    }
}

/// Frame kontrol mux teks di luar Envelope IPC: `{vfd,win_size}`, `{vfd,ack}`,
/// `{vfd,fin[,error]}`, atau varian lain dengan `vfd` numerik tanpa `type`/`cmd`.
enum MuxControl {
    Window { vfd: u32, win_size: u64 },
    Ack { vfd: u32, ack: u64 },
    Fin { vfd: u32, error: Option<String> },
    Unknown { vfd: u32 },
}

/// Truthiness nilai flag mux ala JavaScript (`if (msg.ack && ...)` resmi):
/// `0`, string kosong, `null`, dan `false` dianggap tidak aktif.
fn mux_flag_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|value| value != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

#[cfg(test)]
fn parse_mux_control(text: &str) -> Option<MuxControl> {
    let value = serde_json::from_str::<Value>(text).ok()?;
    parse_mux_control_value(&value)
}

fn parse_mux_control_value(value: &Value) -> Option<MuxControl> {
    let object = value.as_object()?;
    if object.contains_key("type") || object.contains_key("cmd") {
        return None;
    }
    let vfd = u32::try_from(value.get("vfd")?.as_u64()?).ok()?;
    if value.get("ack").is_some_and(mux_flag_truthy) {
        let ack = value.get("ack").and_then(Value::as_u64).unwrap_or(0);
        return Some(MuxControl::Ack { vfd, ack });
    }
    if value.get("win_size").is_some_and(mux_flag_truthy) {
        let win_size = value.get("win_size").and_then(Value::as_u64).unwrap_or(0);
        return Some(MuxControl::Window { vfd, win_size });
    }
    if value.get("fin").is_some_and(mux_flag_truthy) {
        let error = value
            .get("error")
            .and_then(Value::as_str)
            .map(str::to_owned);
        return Some(MuxControl::Fin { vfd, error });
    }
    Some(MuxControl::Unknown { vfd })
}

async fn dns_value(domain: Option<&str>, resolve_type: Option<&str>, get_servers: bool) -> Value {
    let records = match domain {
        Some(domain) => query_dns(domain, resolve_type).await,
        None => None,
    };
    let mut value = match records {
        Some(records) => json!({ "res": records }),
        None => json!({ "err": "DNS failed" }),
    };
    if get_servers {
        if let Some(object) = value.as_object_mut() {
            object.insert("servers".to_owned(), json!(dns_servers()));
        }
    }
    value
}

async fn query_dns(domain: &str, resolve_type: Option<&str>) -> Option<Vec<Value>> {
    let lookup = tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((domain, 0))).await;
    let Ok(Ok(addresses)) = lookup else {
        return None;
    };
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for address in addresses {
        match address.ip() {
            std::net::IpAddr::V4(ip) => v4.push(ip.to_string()),
            std::net::IpAddr::V6(ip) => v6.push(ip.to_string()),
        }
    }
    format_dns(v4, v6, resolve_type)
}

/// Bentuk hasil mengikuti `cmd_dns` resmi: `resolve4`/`resolve6` mengembalikan
/// array string alamat; tanpa `resolve_type` (default resolve4) mengembalikan
/// array `{address, family:4}`; `resolve` mengembalikan v4 (`family:4`) lalu v6
/// (`family:6`). `resolve_type` tak dikenal ditolak.
fn format_dns(v4: Vec<String>, v6: Vec<String>, resolve_type: Option<&str>) -> Option<Vec<Value>> {
    let records: Vec<Value> = match resolve_type {
        Some("resolve4") => v4.into_iter().map(Value::String).collect(),
        Some("resolve6") => v6.into_iter().map(Value::String).collect(),
        None => v4
            .into_iter()
            .map(|address| json!({ "address": address, "family": 4 }))
            .collect(),
        Some("resolve") => {
            let mut records = Vec::with_capacity(v4.len() + v6.len());
            for address in v4 {
                records.push(json!({ "address": address, "family": 4 }));
            }
            for address in v6 {
                records.push(json!({ "address": address, "family": 6 }));
            }
            records
        }
        Some(_) => return None,
    };
    if records.is_empty() {
        return None;
    }
    Some(records)
}

fn dns_servers() -> Vec<String> {
    let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    content
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            match (parts.next(), parts.next()) {
                (Some("nameserver"), Some(server)) => Some(server.to_owned()),
                _ => None,
            }
        })
        .collect()
}

fn runtime(error: TransportError) -> AppError {
    AppError::Runtime(error.to_string())
}

#[cfg(test)]
mod tests;
