mod control;
mod failover;

use std::sync::Arc;
use std::time::Duration;

use self::failover::{FailoverDecision, TransportFailover};

use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::client::{register_one, RegError, SdkConfig};
use crate::country::CountryPolicy;
use crate::data::{DataDir, RegBook};
use crate::error::{AppError, Result};
use crate::node_state::{RelayStats, WorkerActivity};
use crate::obs::Logger;
use crate::pool::{ban, select_exit, VerifiedExit};
use crate::pool_manager::{PoolManager, ReconnectSlot};
use crate::proto::envelope::post_raw;
use crate::proto::sampler::ProcSampler;
use crate::proto::status::heartbeat_json;
use crate::reggate::RegGate;
use crate::runtime::Endpoints;
use crate::transport::tls::TlsConfig;
use crate::transport::ws::{Ws, WsRole};
use crate::transport::{Route, Target, TransportError};
use crate::tunnel_queue::PcqConfig;

#[derive(Clone)]
pub struct NodeConfig {
    pub id: usize,
    pub uuid: String,
    pub route: Route,
    pub allow_loopback_targets: bool,
    pub endpoints: Endpoints,
    pub tls: TlsConfig,
    pub sdk: SdkConfig,
    pub logger: Arc<Logger>,
    pub cancel: CancellationToken,
    pub data_dir: DataDir,
    pub pool: Option<Arc<PoolManager>>,
    pub activity: WorkerActivity,
    pub reconnect: ReconnectSlot,
    pub policy: CountryPolicy,
    pub pcq: PcqConfig,
    pub reg_gate: Arc<RegGate>,
    pub reg_book: RegBook,
    pub control_recv_timeout: Duration,
    pub max_tunnels: usize,
}

enum SessionEnd {
    Shutdown,
    Redirect(String),
    PeerDecline { reason: String, cooldown: Duration },
    Reconnect,
    RegistrationRejected(String),
}

/// Jumlah kegagalan transport beruntun pada exit yang sama yang memicu
/// failover per worker (ADR-0036).
const TRANSPORT_FAIL_THRESHOLD: u32 = 3;

/// Hasil registrasi best-effort dari perspektif sesi (ADR-0038).
#[derive(Debug)]
enum RegOutcome {
    /// Registrasi sukses atau ditunda (transient); sesi berjalan terus.
    Continue,
    /// Registrasi permanen ditolak server (4xx lain); sesi diakhiri.
    Rejected(String),
    /// Dibatalkan (shutdown/akhir sesi); tanpa efek samping.
    Cancelled,
}

/// Membatalkan task registrasi saat sesi berakhir pada jalur keluar mana pun.
struct SessionRegGuard(CancellationToken);

impl Drop for SessionRegGuard {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Registrasi best-effort worker (ADR-0022/ADR-0038): berjalan di task
/// background, di luar jalur kritis sesi kontrol. Kegagalan transient
/// (429/5xx/timeout/breaker) tidak memblokir sesi — node umumnya sudah
/// terdaftar di sisi server; hanya kegagalan permanen (4xx lain) yang
/// mengakhiri sesi. Seluruh future registrasi dibungkus select CancellationToken
/// (cancel proses + guard akhir sesi) sehingga sleep pacing/retry aman terhadap
/// shutdown dan reconnect.
async fn register_worker(
    config: NodeConfig,
    route: Route,
    session_cancel: CancellationToken,
) -> RegOutcome {
    let register = register_one(
        &route,
        &config.tls,
        &config.endpoints,
        &config.uuid,
        3,
        &config.reg_gate,
    );
    tokio::pin!(register);
    let mut keepalive = tokio::time::interval(Duration::from_secs(1));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let outcome = loop {
        tokio::select! {
            result = &mut register => break result,
            _ = config.cancel.cancelled() => {
                config.reg_gate.report_abandoned().await;
                return RegOutcome::Cancelled;
            }
            _ = session_cancel.cancelled() => {
                config.reg_gate.report_abandoned().await;
                return RegOutcome::Cancelled;
            }
            _ = keepalive.tick() => {
                // Backoff retry registrasi (3+7 dtk berjitter) bukan worker macet:
                // sentuh activity agar supervisor tidak memaksa reconnect.
                config.activity.touch();
            }
        }
    };
    match outcome {
        Ok(()) => {
            if let Err(error) = config.reg_book.mark(&config.uuid).await {
                config.logger.warn(
                    "node",
                    "meta registrasi gagal ditulis",
                    &[
                        ("worker", config.id.to_string()),
                        ("error", error.to_string()),
                    ],
                );
            }
            // Paritas C `--new`: catat URL instalasi — tautan yang dibuka operator
            // saat login untuk mengasosiasikan node ke akun.
            if let Err(error) = config.data_dir.append_install_url(&config.uuid) {
                config.logger.warn(
                    "node",
                    "URL instalasi gagal dicatat",
                    &[
                        ("worker", config.id.to_string()),
                        ("error", error.to_string()),
                    ],
                );
            }
            config.logger.info(
                "node",
                "registrasi OK",
                &[
                    ("worker", config.id.to_string()),
                    ("uuid", crate::obs::redact(&config.uuid)),
                ],
            );
            RegOutcome::Continue
        }
        Err(RegError::Transient { message, .. }) => {
            config.activity.touch();
            config.logger.warn(
                "node",
                "registrasi ditunda; sesi kontrol dilanjutkan",
                &[
                    ("worker", config.id.to_string()),
                    ("uuid", crate::obs::redact(&config.uuid)),
                    ("error", message),
                ],
            );
            RegOutcome::Continue
        }
        Err(RegError::Permanent { message }) => RegOutcome::Rejected(message),
    }
}

pub async fn run(config: NodeConfig) {
    let mut node = Node {
        config,
        control: None,
        failover: TransportFailover::default(),
        pending_reg: None,
    };
    let mut backoff = 1_u64;
    let mut started = false;
    loop {
        if node.config.cancel.is_cancelled() {
            return;
        }
        if !started {
            // Stagger startup (ADR-0035): worker ke-`id` menunda handshake pertama
            // agar N worker tidak menyerang endpoint kontrol secara serentak.
            started = true;
            let stagger = startup_stagger(node.config.id);
            if tokio::time::timeout(stagger, node.config.cancel.cancelled())
                .await
                .is_ok()
            {
                return;
            }
        }
        match node.session().await {
            Ok(SessionEnd::Shutdown) => {
                node.config.logger.info(
                    "node",
                    "sesi berhenti (shutdown)",
                    &[("worker", node.config.id.to_string())],
                );
                return;
            }
            Ok(SessionEnd::Redirect(host)) => {
                if let Some(target) = parse_redirect_target(&host) {
                    node.config.logger.info(
                        "node",
                        "redirect control channel",
                        &[("worker", node.config.id.to_string()), ("host", host)],
                    );
                    node.control = Some(target);
                    backoff = 1;
                } else {
                    node.config.logger.warn(
                        "node",
                        "redirect control channel tidak valid; diabaikan",
                        &[
                            ("worker", node.config.id.to_string()),
                            ("host", summarize_reason(&host)),
                        ],
                    );
                    node.config.activity.touch();
                }
            }
            Ok(SessionEnd::PeerDecline { reason, cooldown }) => {
                // Paritas klien resmi: `tunnel_init_decline` membawa `reason` dan
                // `cooldown_ms` (default 24 jam); klien menunggu cooldown sebelum
                // membuka sesi baru. ADR-0022: invalidasi kesegaran registrasi agar
                // sesi berikutnya verifikasi ulang. Activity tetap disentuh selama
                // menunggu supaya supervisor tidak mengira worker macet.
                node.config.logger.warn(
                    "node",
                    "tunnel_init_decline; exit dirotasi",
                    &[
                        ("worker", node.config.id.to_string()),
                        ("reason", summarize_reason(&reason)),
                        ("cooldown_ms", cooldown.as_millis().to_string()),
                    ],
                );
                node.settle_registration().await;
                if let Err(error) = node.config.reg_book.invalidate(&node.config.uuid).await {
                    node.config.logger.warn(
                        "node",
                        "invalidasi meta registrasi gagal",
                        &[("error", error.to_string())],
                    );
                }
                if !node.rotate_exit().await {
                    return;
                }
                if wait_cooldown(cooldown, &node.config.cancel, &node.config.activity).await {
                    return;
                }
                backoff = 1;
            }
            Ok(SessionEnd::RegistrationRejected(message)) => {
                // Fail-closed asinkron (ADR-0038): registrasi permanen ditolak
                // server. Worker mengulang registrasi pada sesi berikutnya dengan
                // backoff; tanpa rotasi exit dan tanpa `report_failure` (masalah
                // registrasi bukan masalah exit — memperbaiki coupling lama).
                node.config.logger.warn(
                    "node",
                    "registrasi permanen ditolak; sesi diulang dengan backoff",
                    &[
                        ("worker", node.config.id.to_string()),
                        ("error", summarize_reason(&message)),
                    ],
                );
                node.config.activity.touch();
                let delay = crate::backoff::capped_jitter(backoff, 60);
                if tokio::time::timeout(delay, node.config.cancel.cancelled())
                    .await
                    .is_ok()
                {
                    return;
                }
                backoff = (backoff * 2).min(60);
            }
            Ok(SessionEnd::Reconnect) => {
                node.config.logger.info(
                    "node",
                    "sesi reconnect",
                    &[("worker", node.config.id.to_string())],
                );
                node.config.activity.touch();
                *node.config.reconnect.lock().await = CancellationToken::new();
                // Jitter kecil (ADR-0035) agar reconnect massal — misalnya broadcast
                // perubahan route shared — tidak mengenai endpoint kontrol serentak.
                let delay = crate::backoff::jitter(2);
                if tokio::time::timeout(delay, node.config.cancel.cancelled())
                    .await
                    .is_ok()
                {
                    return;
                }
                backoff = 1;
            }
            Err(error) => {
                if let Some(pool) = &node.config.pool {
                    let _ = pool.report_failure(&node.config.route).await;
                }
                node.failover_transport().await;
                let delay = crate::backoff::capped_jitter(backoff, 60);
                node.config.logger.warn(
                    "node",
                    "sesi worker gagal",
                    &[
                        ("error", error.to_string()),
                        ("backoff_s", delay.as_secs().to_string()),
                    ],
                );
                if tokio::time::timeout(delay, node.config.cancel.cancelled())
                    .await
                    .is_ok()
                {
                    return;
                }
                backoff = (backoff * 2).min(60);
            }
        }
    }
}

type RouteWatch = Option<watch::Receiver<VerifiedExit>>;

struct Node {
    config: NodeConfig,
    control: Option<Target>,
    failover: TransportFailover,
    pending_reg: Option<tokio::task::JoinHandle<()>>,
}

impl Node {
    async fn session(&mut self) -> Result<SessionEnd> {
        let (route, mut route_watch) = self.current_route().await;
        self.config.route = route.clone();
        self.config.activity.touch();
        if let Some(pool) = &self.config.pool {
            pool.before_connect().await;
        }
        // Registrasi tidak lagi mem-gates koneksi kontrol (ADR-0038): task
        // background dengan guard pembatalan saat sesi berakhir; hasilnya
        // dikonsumsi loop select. Handle disimpan agar cabang decline menunggu
        // penyelesaiannya sebelum invalidate (urutan mark/invalidate
        // deterministik).
        let session_cancel = CancellationToken::new();
        let _reg_guard = SessionRegGuard(session_cancel.clone());
        let (reg_tx, reg_rx) = tokio::sync::oneshot::channel();
        if self.config.reg_book.is_fresh(&self.config.uuid).await {
            self.config.logger.debug(
                "node",
                "registrasi dilewati (masih baru)",
                &[("worker", self.config.id.to_string())],
            );
            drop(reg_tx);
        } else {
            let config = self.config.clone();
            let route_for_reg = route.clone();
            let cancel_for_reg = session_cancel.clone();
            self.pending_reg = Some(tokio::spawn(async move {
                let outcome = register_worker(config, route_for_reg, cancel_for_reg).await;
                let _ = reg_tx.send(outcome);
            }));
        }
        let reg_future = async move { reg_rx.await.ok() };
        tokio::pin!(reg_future);
        let mut reg_handled = false;
        let target = self
            .control
            .clone()
            .unwrap_or_else(|| self.config.endpoints.control.clone());
        let mut ws = Ws::connect(
            &self.config.route,
            &target,
            WsRole::Control,
            &self.config.tls,
            Duration::from_secs(12),
        )
        .await
        .map_err(runtime)?;
        self.config.activity.touch();
        self.failover.succeeded();
        self.config.logger.info(
            "node",
            "sesi kontrol terhubung",
            &[
                ("worker", self.config.id.to_string()),
                ("uuid", crate::obs::redact(&self.config.uuid)),
                (
                    "route",
                    match &route {
                        Route::Direct => "direct".to_owned(),
                        Route::Proxy(candidate) => candidate.display_safe(),
                    },
                ),
            ],
        );
        let mut cid = String::new();
        let mut tunnels = JoinSet::new();
        let stats = RelayStats::new();
        let semaphore = Arc::new(Semaphore::new(self.config.max_tunnels.max(1)));
        let period = self.config.sdk.activity_interval;
        let phase = heartbeat_phase(period);
        let mut next_beat = tokio::time::Instant::now();
        let beat = tokio::time::sleep_until(next_beat);
        tokio::pin!(beat);
        let mut beat_index = 0_u64;
        let mut sampler = ProcSampler::default();
        let reconnect = self.config.reconnect.lock().await.clone();
        loop {
            tokio::select! {
                _ = self.config.cancel.cancelled() => {
                    let _ = ws.close().await;
                    tunnels.abort_all();
                    return Ok(SessionEnd::Shutdown);
                }
                _ = reconnect.cancelled() => {
                    let _ = ws.close().await;
                    tunnels.abort_all();
                    return Ok(SessionEnd::Reconnect);
                }
                _ = wait_shared_change(&mut route_watch) => {
                    let _ = ws.close().await;
                    tunnels.abort_all();
                    return Ok(SessionEnd::Reconnect);
                }
                () = &mut beat => {
                    let sample = sampler.sample(stats.active_streams());
                    let idle = sample.idle(self.config.sdk.thresholds);
                    let cid_ref = (!cid.is_empty()).then_some(cid.as_str());
                    let body = heartbeat_json(&sample, self.config.sdk.thresholds, cid_ref)
                        .map_err(|error| AppError::Runtime(error.to_string()))?;
                    let raw = post_raw("status_send", &body)
                        .map_err(|error| AppError::Runtime(error.to_string()))?;
                    ws.send_text(raw).await.map_err(runtime)?;
                    self.config.activity.touch();
                    self.config.logger.info(
                        "node",
                        "heartbeat dikirim",
                        &[
                            ("worker", self.config.id.to_string()),
                            ("idle", idle.to_string()),
                            ("cpu", format!("{:.1}", sample.cpu_usage)),
                            ("mem", format!("{:.1}", sample.mem_usage)),
                            ("bw", format!("{:.0}", sample.raw_bw)),
                            ("streams", sample.num_streams.to_string()),
                        ],
                    );
                    // Jadwal berikutnya (ADR-0035): beat kedua membawa fase acak,
                    // sisanya berjarak `period` eksak; jadwal yang tertinggal
                    // di-anchor ulang ke `now + period` agar tidak ada burst susulan.
                    beat_index += 1;
                    let now = tokio::time::Instant::now();
                    next_beat = if beat_index == 1 {
                        now + period + phase
                    } else {
                        (next_beat + period).max(now + period)
                    };
                    beat.as_mut().reset(next_beat);
                }
                outcome = &mut reg_future, if !reg_handled => {
                    reg_handled = true;
                    if let Some(RegOutcome::Rejected(message)) = outcome {
                        tunnels.abort_all();
                        let _ = ws.close().await;
                        return Ok(SessionEnd::RegistrationRejected(message));
                    }
                }
                event = tokio::time::timeout(self.config.control_recv_timeout, ws.next()) => {
                    match event {
                        // Paritas dengan C (worker.c: `ret == -2 -> continue`): keheningan
                        // server adalah interval polling, BUKAN disconnect. Sesi hanya
                        // berakhir karena error stream nyata (cabang Ok di bawah) atau
                        // supervisor stall. Mengagejar timeout sebagai Err pernah
                        // memutus sesi produksi tiap kali server diam >30 s (node
                        // bolak-balik offline); lihat ADR-0020.
                        Err(_) => continue,
                        Ok(event) => {
                            let mut status = control::StatusContext {
                                sampler: &mut sampler,
                                stats: &stats,
                            };
                            if let Some(end) = self.handle_event(&mut ws, event.map_err(runtime)?, &mut cid, &mut tunnels, &semaphore, &mut status).await? {
                                tunnels.abort_all();
                                return Ok(end);
                            }
                        }
                    }
                }
                joined = tunnels.join_next(), if !tunnels.is_empty() => {
                    if let Some(Err(error)) = joined {
                        self.config.logger.warn(
                            "node",
                            "tunnel task join error",
                            &[
                                ("worker", self.config.id.to_string()),
                                ("error", error.to_string()),
                            ],
                        );
                    }
                }
            }
        }
    }

    /// Menyelesaikan task registrasi yang masih berjalan sebelum `invalidate`
    /// agar urutan mark/invalidate deterministik (ADR-0038). Guard akhir sesi
    /// sudah membatalkan task sehingga penyelesaiannya cepat.
    async fn settle_registration(&mut self) {
        if let Some(handle) = self.pending_reg.take() {
            let _ = handle.await;
        }
    }

    async fn current_route(&self) -> (Route, RouteWatch) {
        if let Some(pool) = &self.config.pool {
            if pool.is_shared() {
                let (exit, watch) = pool.watch_current().await;
                return (Route::Proxy(exit.candidate.clone()), watch);
            }
        }
        (self.config.route.clone(), None)
    }

    /// Failover transport per worker (ADR-0036): `TRANSPORT_FAIL_THRESHOLD`
    /// kegagalan beruntun pada exit yang sama menghapus exit dari pool dan
    /// memilih alternatif sesuai kebijakan. Tanpa ban: sinyal transport ambigu
    /// (exit bisa mati, jaringan lokal bisa turun); ban hanya untuk penolakan
    /// eksplisit server. Rotasi dibatasi sebesar ukuran pool sejak sukses
    /// terakhir agar pemadaman lokal tidak menguras pool.
    async fn failover_transport(&mut self) {
        let Some(pool) = self.config.pool.clone() else {
            return;
        };
        if pool.is_shared() {
            return;
        }
        let endpoint = match &self.config.route {
            Route::Proxy(candidate) => candidate.endpoint(),
            Route::Direct => return,
        };
        let max_rotations = u32::try_from(pool.exits().await.len()).unwrap_or(u32::MAX);
        let decision = self
            .failover
            .record(&endpoint, TRANSPORT_FAIL_THRESHOLD, max_rotations);
        if decision != FailoverDecision::Rotate {
            return;
        }
        self.config.logger.warn(
            "node",
            "failover transport; exit dirotasi",
            &[("worker", self.config.id.to_string())],
        );
        let _ = self.decline_and_rotate().await;
    }

    /// Hapus exit saat ini dari pool dan pilih alternatif sesuai kebijakan
    /// (per worker). Mengembalikan `false` bila tidak ada kandidat tersisa.
    async fn decline_and_rotate(&mut self) -> bool {
        let current = match &self.config.route {
            Route::Direct => return true,
            Route::Proxy(candidate) => candidate.endpoint(),
        };
        let Some(pool) = &self.config.pool else {
            return true;
        };
        let remaining = pool.report_decline(&self.config.route).await;
        if pool.is_shared() {
            return remaining;
        }
        let alternatives = pool
            .exits()
            .await
            .into_iter()
            .filter(|exit| exit.candidate.endpoint() != current)
            .collect::<Vec<_>>();
        let Some(next) = select_exit(&alternatives, &self.config.policy) else {
            return false;
        };
        self.config.route = Route::Proxy(next.candidate);
        true
    }

    /// Ban exit saat ini (penolakan eksplisit server) lalu hapus dari pool dan
    /// rotasi ke alternatif.
    async fn rotate_exit(&mut self) -> bool {
        let current = match &self.config.route {
            Route::Direct => return true,
            Route::Proxy(candidate) => candidate.endpoint(),
        };
        if let Some(pool) = &self.config.pool {
            if let Some(exit) = pool
                .exits()
                .await
                .iter()
                .find(|exit| exit.candidate.endpoint() == current)
            {
                let _ = ban(&self.config.data_dir, exit);
            }
        }
        self.decline_and_rotate().await
    }
}

async fn wait_shared_change(watch: &mut Option<tokio::sync::watch::Receiver<VerifiedExit>>) {
    if let Some(receiver) = watch {
        let _ = receiver.changed().await;
    } else {
        std::future::pending::<()>().await;
    }
}

fn parse_redirect_target(host: &str) -> Option<Target> {
    let host = host.trim();
    if host.is_empty()
        || host.len() > 255
        || host
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '/' || ch == '@')
    {
        return None;
    }
    if let Some(rest) = host.strip_prefix('[') {
        let (name, tail) = rest.split_once(']')?;
        if name.is_empty() || name.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let port = if tail.is_empty() {
            443
        } else {
            tail.strip_prefix(':')?
                .parse::<u16>()
                .ok()
                .filter(|value| *value > 0)?
        };
        return Some(Target::new(name, port, name));
    }
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) => {
            if name.contains(':') {
                if host.parse::<std::net::Ipv6Addr>().is_err() {
                    return None;
                }
                (host, 443)
            } else {
                let port = port.parse::<u16>().ok().filter(|value| *value > 0)?;
                (name, port)
            }
        }
        None => (host, 443),
    };
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    Some(Target::new(name, port, name))
}

fn runtime(error: TransportError) -> AppError {
    AppError::Runtime(error.to_string())
}

const COOLDOWN_STEP: Duration = Duration::from_secs(1);

/// Menunggu cooldown decline sambil menjaga activity worker tetap segar.
/// Mengembalikan `true` bila dibatalkan oleh shutdown.
async fn wait_cooldown(
    cooldown: Duration,
    cancel: &CancellationToken,
    activity: &WorkerActivity,
) -> bool {
    let deadline = tokio::time::Instant::now() + cooldown;
    loop {
        activity.touch();
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return false;
        }
        let step = (deadline - now).min(COOLDOWN_STEP);
        if tokio::time::timeout(step, cancel.cancelled()).await.is_ok() {
            return true;
        }
    }
}

fn summarize_reason(reason: &str) -> String {
    let cleaned: String = reason
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .take(200)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "(kosong)".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Fase acak beat kedua dan seterusnya (ADR-0035): 0..min(period/4, 30 dtk).
/// Beat pertama tetap langsung sehingga paritas perilaku saat ini terjaga dan
/// tidak ada tes/bench yang menunggu beat pertama lebih lama.
fn heartbeat_phase(period: Duration) -> Duration {
    let quarter = (period / 4).min(Duration::from_secs(30));
    let span_ms = u64::try_from(quarter.as_millis()).unwrap_or(0);
    if span_ms == 0 {
        return Duration::ZERO;
    }
    Duration::from_millis(fastrand::u64(0..=span_ms))
}

/// Stagger startup (ADR-0035): worker `id` menunggu `id`×100 ms + jitter 0..100 ms
/// sebelum sesi pertama sehingga N handshake TLS/WS tidak serentak.
fn startup_stagger(id: usize) -> Duration {
    let base_ms = 100_u64.saturating_mul(u64::try_from(id).unwrap_or(u64::MAX));
    Duration::from_millis(base_ms.saturating_add(fastrand::u64(0..100)))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio_util::sync::CancellationToken;

    use super::{
        heartbeat_phase, parse_redirect_target, startup_stagger, summarize_reason, wait_cooldown,
    };
    use crate::node_state::WorkerActivity;

    #[test]
    fn fase_dan_stagger_startup_dalam_rentang() {
        assert_eq!(heartbeat_phase(Duration::ZERO), Duration::ZERO);
        for _ in 0..16 {
            let small = heartbeat_phase(Duration::from_secs(5));
            assert!(small <= Duration::from_millis(1_250));
            let large = heartbeat_phase(Duration::from_secs(600));
            assert!(large <= Duration::from_secs(30));
        }
        for id in [0_usize, 7, 29] {
            let base = Duration::from_millis(100 * id as u64);
            let stagger = startup_stagger(id);
            assert!(stagger >= base);
            assert!(stagger < base + Duration::from_millis(100));
        }
    }

    #[test]
    fn redirect_target_divalidasi() {
        let target = parse_redirect_target("edge.example.com:8443").expect("host:port");
        assert_eq!(target.host, "edge.example.com");
        assert_eq!(target.port, 8443);
        let target = parse_redirect_target("edge.example.com").expect("host");
        assert_eq!(target.port, 443);
        let target = parse_redirect_target("[2001:4860:4860::8888]:443").expect("v6");
        assert_eq!(target.host, "2001:4860:4860::8888");
        assert!(parse_redirect_target("").is_none());
        assert!(parse_redirect_target("host:0").is_none());
        assert!(parse_redirect_target("host:abc").is_none());
        assert!(parse_redirect_target("host:99999").is_none());
        assert!(parse_redirect_target("https://host").is_none());
        assert!(parse_redirect_target("a b").is_none());
    }

    #[tokio::test]
    async fn wait_cooldown_menunggu_durasi_dan_menghormati_pembatalan() {
        let cancel = CancellationToken::new();
        let activity = WorkerActivity::new();
        let started = tokio::time::Instant::now();
        let cancelled = wait_cooldown(Duration::from_millis(120), &cancel, &activity).await;
        assert!(!cancelled);
        assert!(started.elapsed() >= Duration::from_millis(100));

        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let task_activity = activity.clone();
        let handle = tokio::spawn(async move {
            wait_cooldown(Duration::from_secs(30), &task_cancel, &task_activity).await
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        cancel.cancel();
        let cancelled = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("join cooldown")
            .expect("task cooldown");
        assert!(cancelled);
    }

    #[test]
    fn reason_dibersihkan_dan_dipotong() {
        assert_eq!(summarize_reason(""), "(kosong)");
        assert_eq!(summarize_reason("  \n\t"), "(kosong)");
        assert_eq!(summarize_reason("baris1\nbaris2"), "baris1 baris2");
        let long = "a".repeat(300);
        assert_eq!(summarize_reason(&long).chars().count(), 200);
    }
}
