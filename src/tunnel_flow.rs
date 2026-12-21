//! Kendali aliran stream mux (`stream_opt.use_ack`) dan tracker milestone timeline.
//!
//! Semantik mengikuti `open_ack`/`check_milestones` resmi: pengirim dibatasi
//! jendela `limit - (sent - ack)` (default 1 MiB) sampai peer mengirim `ack` atau
//! `win_size`; penerima mengumumkan `win_size` sekali pada frame biner pertama
//! dan mengirim `ack` kumulatif saat data diserahkan ke socket target.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Notify;

/// Jendela awal pengirim dan nilai `win_size` default (`DEFAULT_WIN_SIZE` resmi).
pub const DEFAULT_WIN_SIZE: u64 = 1_048_576;

/// Ambang milestone data socket -> peer (`dn_*`), urut naik.
pub const MILESTONES: [u64; 4] = [1, 1_000, 10_000, 100_000];

/// Jenis event timeline `cmd_tun` resmi.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimelineKind {
    Init,
    Dns,
    Connect,
    Up1b,
    Dn1b,
    Dn1kb,
    Dn10kb,
    Dn100kb,
}

impl TimelineKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Init => "init",
            Self::Dns => "dns",
            Self::Connect => "connect",
            Self::Up1b => "up_1b",
            Self::Dn1b => "dn_1b",
            Self::Dn1kb => "dn_1kb",
            Self::Dn10kb => "dn_10kb",
            Self::Dn100kb => "dn_100kb",
        }
    }

    /// true untuk milestone terakhir; setelah event ini semua milestone tercapai.
    pub fn is_last_milestone(self) -> bool {
        matches!(self, Self::Dn100kb)
    }
}

/// Event timeline bertimestamp epoch milidetik (`date.monotonic = Date.now`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimelinePoint {
    pub kind: TimelineKind,
    pub ts: u64,
}

impl TimelinePoint {
    pub fn new(kind: TimelineKind) -> Self {
        Self { kind, ts: now_ms() }
    }

    pub fn to_json(self) -> Value {
        json!({ "ev": self.kind.name(), "ts": self.ts })
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Penghitung data stream untuk event timeline. Dipakai satu task stream saja.
pub struct TrafficTracker {
    dn_bytes: u64,
    up_bytes: u64,
    milestones_reached: usize,
}

impl Default for TrafficTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficTracker {
    pub fn new() -> Self {
        Self {
            dn_bytes: 0,
            up_bytes: 0,
            milestones_reached: 0,
        }
    }

    /// Data socket target -> peer (`sock.on('data')` resmi): catat milestone
    /// `dn_1b`..`dn_100kb` yang terlewati pada chunk ini.
    pub fn on_socket_data(&mut self, bytes: u64, ts: u64) -> Vec<TimelinePoint> {
        self.dn_bytes = self.dn_bytes.saturating_add(bytes);
        let mut points = Vec::new();
        while let Some(milestone) = MILESTONES.get(self.milestones_reached).copied() {
            if self.dn_bytes < milestone {
                break;
            }
            let kind = match self.milestones_reached {
                0 => TimelineKind::Dn1b,
                1 => TimelineKind::Dn1kb,
                2 => TimelineKind::Dn10kb,
                _ => TimelineKind::Dn100kb,
            };
            points.push(TimelinePoint { kind, ts });
            self.milestones_reached = self.milestones_reached.saturating_add(1);
        }
        points
    }

    /// Data peer -> socket target (`stream.on('data')` resmi): catat `up_1b`
    /// hanya bila ini data peer pertama sebelum ada data socket -> peer.
    pub fn on_peer_data(&mut self, bytes: u64, ts: u64) -> Option<TimelinePoint> {
        self.up_bytes = self.up_bytes.saturating_add(bytes);
        if self.dn_bytes == 0 && self.up_bytes > 0 && self.up_bytes == bytes {
            return Some(TimelinePoint {
                kind: TimelineKind::Up1b,
                ts,
            });
        }
        None
    }
}

/// Field `stream_opt` pada request `tun`.
#[derive(Clone, Copy, Debug, Default, Deserialize)]
pub struct StreamOptions {
    #[serde(default)]
    pub use_ack: bool,
    #[serde(default)]
    pub win_size: Option<u64>,
}

impl StreamOptions {
    /// Jendela terima yang diumumkan ke peer (`opt.win_size || DEFAULT_WIN_SIZE`).
    pub fn advertised_win_size(&self) -> u64 {
        match self.win_size {
            Some(size) if size > 0 => size,
            _ => DEFAULT_WIN_SIZE,
        }
    }
}

struct WindowState {
    limit: u64,
    acked: u64,
    sent: u64,
    closed: bool,
    /// Penegakan jendela baru aktif setelah peer mengirim `ack` pertama.
    enforce: bool,
}

impl WindowState {
    fn available(&self) -> u64 {
        if !self.enforce {
            return u64::MAX;
        }
        self.limit
            .saturating_sub(self.sent.saturating_sub(self.acked))
    }
}

/// Jendela kirim per stream untuk mode `use_ack`. Satu penulis (task stream),
/// pembaruan `ack`/`win_size` dari loop sesi.
pub struct OutboundWindow {
    state: Mutex<WindowState>,
    wake: Notify,
}

impl OutboundWindow {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(WindowState {
                limit: DEFAULT_WIN_SIZE,
                acked: 0,
                sent: 0,
                closed: false,
                enforce: false,
            }),
            wake: Notify::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, WindowState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    #[cfg(test)]
    pub fn available(&self) -> u64 {
        self.lock().available()
    }

    /// `ack` kumulatif dari peer; nilai mundur diabaikan agar jendela tidak menyusut.
    /// Pengiriman `ack` pertama mengaktifkan penegakan jendela.
    pub fn on_ack(&self, ack: u64) {
        {
            let mut state = self.lock();
            if ack > state.acked {
                state.acked = ack;
            }
            state.enforce = true;
        }
        self.wake.notify_one();
    }

    /// `win_size` dari peer menggantikan batas jendela tanpa mereset sent/ack.
    pub fn on_win_size(&self, win_size: u64) {
        {
            let mut state = self.lock();
            if win_size > 0 {
                state.limit = win_size;
            }
        }
        self.wake.notify_one();
    }

    pub fn close(&self) {
        {
            let mut state = self.lock();
            state.closed = true;
        }
        self.wake.notify_one();
    }

    /// Mencadangkan sebagian ruang jendela untuk satu chunk keluar.
    ///
    /// `None` bila jendela ditutup, `Some(0)` bila belum ada ruang (tunggu
    /// `wait_room`), `Some(n)` bila `n` byte sudah dicatat sebagai terkirim.
    pub fn reserve(&self, want: usize) -> Option<usize> {
        let mut state = self.lock();
        if state.closed {
            return None;
        }
        let available = state.available();
        if available == 0 {
            return Some(0);
        }
        let want = u64::try_from(want).unwrap_or(u64::MAX);
        let take = want.min(available);
        let taken = usize::try_from(take).unwrap_or(usize::MAX);
        state.sent = state.sent.saturating_add(take);
        Some(taken)
    }

    /// Menunggu sampai ada ruang jendela atau jendela ditutup.
    pub async fn wait_room(&self) -> bool {
        loop {
            {
                let state = self.lock();
                if state.closed {
                    return false;
                }
                if state.available() > 0 {
                    return true;
                }
            }
            self.wake.notified().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::{
        OutboundWindow, StreamOptions, TimelineKind, TrafficTracker, DEFAULT_WIN_SIZE, MILESTONES,
    };

    #[test]
    fn tracker_mengikuti_urutan_milestone_resmi() {
        let mut tracker = TrafficTracker::new();
        assert_eq!(
            tracker.on_peer_data(10, 1).map(|point| point.kind),
            Some(TimelineKind::Up1b)
        );
        assert_eq!(tracker.on_peer_data(10, 2), None);
        let first = tracker.on_socket_data(500, 3);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].kind, TimelineKind::Dn1b);
        let rest = tracker.on_socket_data(200_000, 4);
        let kinds: Vec<TimelineKind> = rest.iter().map(|point| point.kind).collect();
        assert_eq!(
            kinds,
            vec![
                TimelineKind::Dn1kb,
                TimelineKind::Dn10kb,
                TimelineKind::Dn100kb
            ]
        );
        assert!(rest.iter().all(|point| point.ts == 4));
        assert!(tracker.on_socket_data(u64::MAX, 5).is_empty());
        assert_eq!(MILESTONES.len(), 4);
    }

    #[test]
    fn stream_options_win_size_nol_jadi_default() {
        let default = StreamOptions::default();
        assert!(!default.use_ack);
        assert_eq!(default.advertised_win_size(), DEFAULT_WIN_SIZE);
        let zero = StreamOptions {
            use_ack: true,
            win_size: Some(0),
        };
        assert_eq!(zero.advertised_win_size(), DEFAULT_WIN_SIZE);
        let custom = StreamOptions {
            use_ack: true,
            win_size: Some(1_572_864),
        };
        assert_eq!(custom.advertised_win_size(), 1_572_864);
    }

    #[tokio::test]
    async fn window_menghormati_ack_dan_win_size() {
        let window = OutboundWindow::new();
        // Tanpa `ack`/`win_size` dari peer, pengiriman tidak dibatasi agar tidak deadlock
        // dengan peer yang tidak pernah mengirim ack.
        assert_eq!(window.available(), u64::MAX);
        assert_eq!(window.reserve(10), Some(10));
        window.on_ack(4);
        assert_eq!(window.available(), DEFAULT_WIN_SIZE - 6);
        window.on_win_size(100);
        assert_eq!(window.available(), 94);
        window.on_ack(10);
        assert_eq!(window.available(), 100);
        assert_eq!(window.reserve(250), Some(100));
        assert_eq!(window.available(), 0);
        assert_eq!(window.reserve(1), Some(0));
        window.close();
        assert_eq!(window.reserve(1), None);
        assert!(!window.wait_room().await);
    }

    #[tokio::test]
    async fn wait_room_bangun_setelah_ack() {
        let window = OutboundWindow::new();
        window.on_ack(0);
        let first = usize::try_from(DEFAULT_WIN_SIZE).unwrap_or(0);
        assert_eq!(window.reserve(first), Some(first));
        assert_eq!(window.reserve(1), Some(0));
        let waiting = {
            let window = Arc::clone(&window);
            tokio::spawn(async move { window.wait_room().await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiting.is_finished());
        window.on_ack(1);
        let done = tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .expect("wait_room selesai")
            .expect("join");
        assert!(done);
    }
}
