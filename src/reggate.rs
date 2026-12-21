//! Pacing global dan circuit breaker untuk registrasi node (ADR-0022).
//!
//! Endpoint `install_device` dibatasi per-IP di sisi server. Burst registrasi
//! saat startup (satu per worker) plus retry per-worker terbukti mempertahankan
//! throttle terbuka selama menit (bukti live 2026-12-19: HTTP 429/502 persisten,
//! 27 dari 30 worker gagal connect). `RegGate` menegakkan jarak minimum antar
//! percobaan dan membuka breaker setelah kegagalan transient berturut-turut,
//! sehingga worker dapat melanjutkan sesi kontrol alih-alih membanjiri endpoint.
//!
//! Semua sleep di modul ini aman terhadap pembatalan: ia berada di dalam future
//! milik pemanggil dan dibuang saat `CancellationToken` pemanggil menyala
//! (pola `tokio::select!` di sisi node/CLI), sehingga shutdown tidak pernah
//! tertahan pacing maupun cooldown breaker.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

#[derive(Clone, Debug)]
pub struct RegGateConfig {
    /// Jarak minimum antar dua percobaan registrasi (pacing global).
    pub min_interval: Duration,
    /// Jumlah kegagalan transient berturut-turut sebelum breaker terbuka.
    pub breaker_threshold: u32,
    /// Lamanya breaker terbuka; setelahnya satu percobaan probe diizinkan.
    pub breaker_cooldown: Duration,
}

impl Default for RegGateConfig {
    fn default() -> Self {
        Self {
            min_interval: Duration::from_secs(2),
            breaker_threshold: 5,
            breaker_cooldown: Duration::from_secs(300),
        }
    }
}

impl RegGateConfig {
    /// Konfigurasi lebih cepat untuk `--test-mode` (mock/e2e): pacing dan
    /// breaker tidak perlu nilai proteksi produksi di dalam tes.
    pub const fn for_test() -> Self {
        Self {
            min_interval: Duration::from_millis(50),
            breaker_threshold: 100,
            breaker_cooldown: Duration::from_secs(1),
        }
    }
}

/// Hasil [`RegGate::acquire`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateDecision {
    /// Percobaan diizinkan (slot normal, atau probe half-open).
    Allow,
    /// Breaker terbuka: jangan attempt. `retry_in` adalah sisa cooldown.
    BreakerOpen { retry_in: Duration },
}

#[derive(Debug)]
struct GateState {
    /// Waktu paling cepat bagi attempt normal berikutnya (slot reservasi).
    next_slot: Instant,
    transient_streak: u32,
    opened_at: Option<Instant>,
    /// Probe half-open sedang berjalan: hanya satu probe pada satu waktu.
    probe_in_flight: bool,
}

/// Gate registrasi bersama: pacing slot + circuit breaker kegagalan transient.
///
/// Slot direservasi di bawah mutex (`next_slot` ditulis sebelum sleep), lalu
/// sleep dilakukan di luar mutex — banyak worker tidak pernah terserialisasi
/// pada lock, dan race reservasi tidak ada.
#[derive(Clone)]
pub struct RegGate {
    config: Arc<RegGateConfig>,
    state: Arc<Mutex<GateState>>,
}

impl RegGate {
    pub fn new(config: RegGateConfig) -> Self {
        Self {
            config: Arc::new(config),
            state: Arc::new(Mutex::new(GateState {
                next_slot: Instant::now(),
                transient_streak: 0,
                opened_at: None,
                probe_in_flight: false,
            })),
        }
    }

    /// Tunggu slot pacing, lalu periksa breaker. Sleep dilakukan di luar mutex.
    pub async fn acquire(&self) -> GateDecision {
        loop {
            let wait = {
                let mut state = self.state.lock().await;
                if let Some(opened_at) = state.opened_at {
                    let elapsed = opened_at.elapsed();
                    if elapsed < self.config.breaker_cooldown {
                        return GateDecision::BreakerOpen {
                            retry_in: self.config.breaker_cooldown - elapsed,
                        };
                    }
                    // Cooldown habis: half-open. Hanya satu probe pada satu waktu;
                    // hasil probe (sukses/transient) menutup atau membuka kembali.
                    if state.probe_in_flight {
                        return GateDecision::BreakerOpen {
                            retry_in: Duration::ZERO,
                        };
                    }
                    state.probe_in_flight = true;
                    state.next_slot = Instant::now()
                        .checked_add(self.config.min_interval)
                        .unwrap_or_else(Instant::now);
                    return GateDecision::Allow;
                }
                let now = Instant::now();
                let earliest = state.next_slot.max(now);
                let wait = earliest.saturating_duration_since(now);
                state.next_slot = earliest
                    .checked_add(self.config.min_interval)
                    .unwrap_or(earliest);
                wait
            };
            if wait.is_zero() {
                return GateDecision::Allow;
            }
            tokio::time::sleep(wait).await;
            // Breaker bisa terbuka selama sleep; jangan lolos hanya karena slot
            // sudah direservasi sebelum breaker terbuka.
            if self.state.lock().await.opened_at.is_none() {
                return GateDecision::Allow;
            }
        }
    }

    /// Registrasi sukses: breaker tertutup dan streak direset.
    pub async fn report_success(&self) {
        let mut state = self.state.lock().await;
        state.transient_streak = 0;
        state.opened_at = None;
        state.probe_in_flight = false;
    }

    /// Kegagalan transient (429/5xx/timeout/transport): streak bertambah;
    /// pada ambang, breaker terbuka.
    pub async fn report_transient(&self) {
        let mut state = self.state.lock().await;
        state.probe_in_flight = false;
        state.transient_streak = state.transient_streak.saturating_add(1);
        if state.transient_streak >= self.config.breaker_threshold {
            state.opened_at = Some(Instant::now());
        }
    }

    /// Kegagalan permanen (4xx lain): masalah konfigurasi dan pemanggil
    /// fail-closed; kesehatan endpoint (streak transient) tidak terpengaruh,
    /// tetapi klaim probe half-open tetap dilepas agar gate tidak macet.
    pub async fn report_permanent(&self) {
        let mut state = self.state.lock().await;
        state.probe_in_flight = false;
    }

    /// Attempt dibuang sebelum selesai (mis. sesi dibatalkan): lepaskan klaim
    /// probe half-open tanpa mengubah streak maupun status breaker.
    pub async fn report_abandoned(&self) {
        let mut state = self.state.lock().await;
        state.probe_in_flight = false;
    }
}

#[cfg(test)]
mod tests {
    use super::{GateDecision, RegGate, RegGateConfig};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn fast_config() -> RegGateConfig {
        RegGateConfig {
            min_interval: Duration::from_millis(40),
            breaker_threshold: 3,
            breaker_cooldown: Duration::from_millis(120),
        }
    }

    #[tokio::test]
    async fn pacing_menegakkan_jarak_minimum() {
        let gate = RegGate::new(fast_config());
        let start = Instant::now();
        for _ in 0..3 {
            assert_eq!(gate.acquire().await, GateDecision::Allow);
        }
        assert!(start.elapsed() >= Duration::from_millis(80));
    }

    #[tokio::test]
    async fn breaker_terbuka_setelah_threshold_transient() {
        let gate = RegGate::new(fast_config());
        for _ in 0..3 {
            assert_eq!(gate.acquire().await, GateDecision::Allow);
            gate.report_transient().await;
        }
        match gate.acquire().await {
            GateDecision::BreakerOpen { retry_in } => {
                assert!(retry_in > Duration::ZERO);
            }
            GateDecision::Allow => panic!("breaker seharusnya terbuka"),
        }
    }

    #[tokio::test]
    async fn half_open_hanya_satu_probe_lalu_sukses_menutup_breaker() {
        let gate = RegGate::new(fast_config());
        for _ in 0..3 {
            let _ = gate.acquire().await;
            gate.report_transient().await;
        }
        tokio::time::sleep(Duration::from_millis(140)).await;
        assert_eq!(gate.acquire().await, GateDecision::Allow);
        match gate.acquire().await {
            GateDecision::BreakerOpen { .. } => {}
            GateDecision::Allow => panic!("probe seharusnya tunggal"),
        }
        gate.report_success().await;
        assert_eq!(gate.acquire().await, GateDecision::Allow);
    }

    #[tokio::test]
    async fn probe_gagal_membuka_breaker_lagi() {
        let gate = RegGate::new(fast_config());
        for _ in 0..3 {
            let _ = gate.acquire().await;
            gate.report_transient().await;
        }
        tokio::time::sleep(Duration::from_millis(140)).await;
        assert_eq!(gate.acquire().await, GateDecision::Allow);
        gate.report_transient().await;
        assert!(matches!(
            gate.acquire().await,
            GateDecision::BreakerOpen { .. }
        ));
    }

    #[tokio::test]
    async fn permanent_tidak_membuka_breaker() {
        let gate = RegGate::new(fast_config());
        for _ in 0..10 {
            gate.report_permanent().await;
        }
        assert_eq!(gate.acquire().await, GateDecision::Allow);
    }

    #[tokio::test]
    async fn abandoned_melepas_klaim_probe() {
        let gate = RegGate::new(fast_config());
        for _ in 0..3 {
            let _ = gate.acquire().await;
            gate.report_transient().await;
        }
        tokio::time::sleep(Duration::from_millis(140)).await;
        assert_eq!(gate.acquire().await, GateDecision::Allow);
        gate.report_abandoned().await;
        assert_eq!(gate.acquire().await, GateDecision::Allow);
    }

    #[tokio::test]
    async fn permanent_setelah_probe_melepas_klaim() {
        let gate = RegGate::new(fast_config());
        for _ in 0..3 {
            let _ = gate.acquire().await;
            gate.report_transient().await;
        }
        tokio::time::sleep(Duration::from_millis(140)).await;
        assert_eq!(gate.acquire().await, GateDecision::Allow);
        gate.report_permanent().await;
        assert_eq!(gate.acquire().await, GateDecision::Allow);
        assert!(matches!(
            gate.acquire().await,
            GateDecision::BreakerOpen { .. }
        ));
    }

    #[tokio::test]
    async fn sleeper_tidak_lolos_setelah_breaker_terbuka() {
        let gate = Arc::new(RegGate::new(RegGateConfig {
            min_interval: Duration::from_millis(200),
            breaker_threshold: 1,
            breaker_cooldown: Duration::from_secs(5),
        }));
        assert_eq!(gate.acquire().await, GateDecision::Allow);
        let sleeping = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { gate.acquire().await })
        };
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!sleeping.is_finished(), "worker kedua harus menunggu slot");
        gate.report_transient().await;
        match sleeping.await.expect("task") {
            GateDecision::BreakerOpen { retry_in } => assert!(retry_in > Duration::ZERO),
            GateDecision::Allow => panic!("sleeper tidak boleh lolos setelah breaker terbuka"),
        }
    }

    #[tokio::test]
    async fn slot_terpesiasi_di_bawah_konkurensi() {
        let gate = Arc::new(RegGate::new(RegGateConfig {
            min_interval: Duration::from_millis(30),
            ..fast_config()
        }));
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let gate = Arc::clone(&gate);
            tasks.push(tokio::spawn(async move {
                gate.acquire().await;
                Instant::now()
            }));
        }
        let mut starts = Vec::new();
        for task in tasks {
            starts.push(task.await.expect("task"));
        }
        starts.sort();
        for pair in starts.windows(2) {
            assert!(pair[1].duration_since(pair[0]) >= Duration::from_millis(20));
        }
    }
}
