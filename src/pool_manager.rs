use std::collections::VecDeque;
use std::time::{Duration, Instant};

use tokio::sync::{watch, Mutex};
use tokio_util::sync::CancellationToken;

use crate::country::CountryPolicy;
use crate::error::{AppError, Result};
use crate::pool::{select_exit, VerifiedExit};
use crate::transport::Route;

const FAILURE_HISTORY: usize = 4;

#[derive(Debug)]
struct PoolState {
    exits: Vec<VerifiedExit>,
    current: VerifiedExit,
    sticky_until: Option<Instant>,
    cooldown_until: Option<Instant>,
    failures: VecDeque<Instant>,
    last_connect: Option<Instant>,
}

/// Koordinator route proxy. Mode per-worker hanya memakai daftar exit dan penghapusan
/// saat decline; mode shared juga mendapat sticky, failover, dan serialisasi connect.
pub struct PoolManager {
    shared: bool,
    policy: CountryPolicy,
    sticky_for: Duration,
    cooldown_for: Duration,
    connect_gap: Duration,
    failure_window: Duration,
    state: Mutex<PoolState>,
    connect_gate: Mutex<()>,
    shared_watch: watch::Sender<VerifiedExit>,
}

impl PoolManager {
    pub fn new(
        exits: Vec<VerifiedExit>,
        selected: VerifiedExit,
        shared: bool,
        test_mode: bool,
        policy: CountryPolicy,
    ) -> Result<Self> {
        if exits.is_empty() {
            return Err(AppError::Runtime(
                "pool manager tidak dapat dibuat tanpa exit".to_owned(),
            ));
        }
        let (shared_watch, _) = watch::channel(selected.clone());
        Ok(Self {
            shared,
            policy,
            sticky_for: duration(test_mode, 300, 2),
            cooldown_for: duration(test_mode, 30, 1),
            connect_gap: if test_mode {
                Duration::from_millis(20)
            } else {
                Duration::from_millis(200)
            },
            // Jendela hitung "beruntun" (ADR-0037): kegagalan yang lebih tua dari
            // jendela dibuang sebelum ambang dinilai, sehingga kegagalan basi tidak
            // memicu failover seketika. Kegagalan selama cooldown tetap dihitung
            // selama masih di dalam jendela.
            failure_window: duration(test_mode, 120, 10),
            state: Mutex::new(PoolState {
                exits,
                current: selected,
                sticky_until: None,
                cooldown_until: None,
                failures: VecDeque::new(),
                last_connect: None,
            }),
            connect_gate: Mutex::new(()),
            shared_watch,
        })
    }

    pub const fn is_shared(&self) -> bool {
        self.shared
    }

    pub fn subscribe(&self) -> watch::Receiver<VerifiedExit> {
        self.shared_watch.subscribe()
    }

    pub async fn current_exit(&self) -> VerifiedExit {
        self.state.lock().await.current.clone()
    }

    /// Ambil exit aktif beserta receiver watch secara atomik di bawah lock state.
    /// Sesi baru tidak dapat melewatkan perubahan route yang terjadi setelah pembacaan.
    pub async fn watch_current(&self) -> (VerifiedExit, Option<watch::Receiver<VerifiedExit>>) {
        let state = self.state.lock().await;
        let current = state.current.clone();
        let receiver = self.shared.then(|| self.shared_watch.subscribe());
        (current, receiver)
    }

    pub async fn exits(&self) -> Vec<VerifiedExit> {
        self.state.lock().await.exits.clone()
    }

    /// Batasi satu connect bersama setiap 200 ms (20 ms pada test-mode).
    pub async fn before_connect(&self) {
        if !self.shared {
            return;
        }
        // Gate khusus serialisasi connect; lock state dilepas sebelum sleep agar
        // operasi state lain (decline/failover/current_exit) tidak ikut tertahan.
        let _gate = self.connect_gate.lock().await;
        let last = self.state.lock().await.last_connect;
        if let Some(last) = last {
            let wait = self.connect_gap.saturating_sub(last.elapsed());
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
        }
        self.state.lock().await.last_connect = Some(Instant::now());
    }

    /// Bukti data-plane mempertahankan exit selama 300 s dan membersihkan riwayat gagal.
    pub async fn mark_data_ok(&self, route: &Route) {
        if !self.shared {
            return;
        }
        let Some(endpoint) = route_endpoint(route) else {
            return;
        };
        let mut state = self.state.lock().await;
        if state.current.candidate.endpoint() == endpoint {
            state.sticky_until = Some(Instant::now() + self.sticky_for);
            state.failures.clear();
        }
    }

    /// Empat kegagalan beruntun (dalam [`Self::failure_window`]) memicu failover
    /// setelah sticky dan cooldown berakhir. Mengembalikan true hanya bila route
    /// shared benar-benar berubah.
    pub async fn report_failure(&self, route: &Route) -> bool {
        if !self.shared {
            return false;
        }
        let Some(endpoint) = route_endpoint(route) else {
            return false;
        };
        let mut state = self.state.lock().await;
        if state.current.candidate.endpoint() != endpoint {
            return false;
        }
        let now = Instant::now();
        while let Some(front) = state.failures.front() {
            if now.saturating_duration_since(*front) > self.failure_window {
                let _ = state.failures.pop_front();
            } else {
                break;
            }
        }
        state.failures.push_back(now);
        while state.failures.len() > FAILURE_HISTORY {
            let _ = state.failures.pop_front();
        }
        if state.failures.len() < FAILURE_HISTORY
            || state.sticky_until.is_some_and(|until| now < until)
            || state.cooldown_until.is_some_and(|until| now < until)
        {
            return false;
        }
        let Some(next) = self.pick_alternative(&state.exits, &endpoint) else {
            return false;
        };
        state.current = next.clone();
        state.sticky_until = None;
        state.cooldown_until = Some(now + self.cooldown_for);
        state.failures.clear();
        let _ = self.shared_watch.send(next);
        true
    }

    /// Tujuan failover berbeda dari `exclude` (ADR-0037, ADR-0043): negara random
    /// memakai [`select_exit`] ber-seed; negara eksplisit merotasi berurutan ke exit
    /// berikutnya agar tidak ping-pong di antara dua exit buruk.
    /// `None` bila tidak ada kandidat lain.
    fn pick_alternative(&self, exits: &[VerifiedExit], exclude: &str) -> Option<VerifiedExit> {
        if !self.policy.is_random() {
            let start = exits
                .iter()
                .position(|exit| exit.candidate.endpoint() == exclude)
                .map_or(0, |index| index + 1);
            for step in 0..exits.len() {
                let exit = &exits[(start + step) % exits.len()];
                if exit.candidate.endpoint() != exclude {
                    return Some(exit.clone());
                }
            }
            return None;
        }
        let alternatives = exits
            .iter()
            .filter(|exit| exit.candidate.endpoint() != exclude)
            .cloned()
            .collect::<Vec<_>>();
        select_exit(&alternatives, &self.policy)
    }

    /// Hapus exit yang ditolak server. Shared segera pindah ke alternatif; semua mode
    /// melaporkan apakah masih ada kandidat tersisa.
    pub async fn report_decline(&self, route: &Route) -> bool {
        let Some(endpoint) = route_endpoint(route) else {
            return true;
        };
        let mut state = self.state.lock().await;
        state
            .exits
            .retain(|exit| exit.candidate.endpoint() != endpoint);
        if self.shared && state.current.candidate.endpoint() == endpoint {
            if let Some(next) = self.pick_alternative(&state.exits, &endpoint) {
                state.current = next.clone();
                state.sticky_until = None;
                state.cooldown_until = Some(Instant::now() + self.cooldown_for);
                state.failures.clear();
                let _ = self.shared_watch.send(next);
            }
        }
        !state.exits.is_empty()
    }

    /// Ganti kandidat hasil probe maintainer. Exit shared yang sedang aktif tidak
    /// dirotasi oleh hasil probe periodik yang fluktuatif; rotasi hanya terjadi lewat
    /// kegagalan data-plane (`report_failure`) atau decline server (`report_decline`)
    /// (ADR-0045). Pool lama dipertahankan oleh pemanggil bila hasil kosong.
    pub async fn replace_exits(&self, exits: Vec<VerifiedExit>) {
        if exits.is_empty() {
            return;
        }
        self.state.lock().await.exits = exits;
    }
}

fn route_endpoint(route: &Route) -> Option<String> {
    match route {
        Route::Direct => None,
        Route::Proxy(candidate) => Some(candidate.endpoint()),
    }
}

fn duration(test_mode: bool, production_secs: u64, test_secs: u64) -> Duration {
    Duration::from_secs(if test_mode {
        test_secs
    } else {
        production_secs
    })
}

/// Token reconnect per worker dibuat ulang setelah setiap reconnect; supervisor memegang
/// slot yang sama sehingga pembatalan berikutnya tetap dapat dilakukan.
pub type ReconnectSlot = std::sync::Arc<Mutex<CancellationToken>>;

#[cfg(test)]
mod tests;
