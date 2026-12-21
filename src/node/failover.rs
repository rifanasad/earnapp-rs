/// State machine failover transport per worker (ADR-0036).
///
/// Kegagalan transport (connect ditolak/timeout/reset) adalah sinyal ambigu:
/// exit bisa saja mati, tetapi jaringan lokal juga bisa sedang turun. Karena
/// itu state machine ini hanya mengeluarkan [`FailoverDecision::Rotate`]
/// setelah `threshold` kegagalan beruntun pada exit yang sama, dan membatasi
/// jumlah rotasi sejak sukses terakhir sebesar `max_rotations` (ukuran pool)
/// agar pemadaman jaringan lokal tidak menguras seluruh pool.
///
/// Ban exit bukan bagian dari failover: ban (TTL 7 hari, ADR-0027) hanya untuk
/// penolakan eksplisit server (`tunnel_init_decline`/kebijakan ext_ip).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TransportFailover {
    endpoint: Option<String>,
    count: u32,
    rotations: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FailoverDecision {
    /// Pertahankan route saat ini; kegagalan dicatat.
    Hold,
    /// Hapus exit saat ini dari pool dan pilih alternatif sesuai kebijakan.
    Rotate,
}

impl TransportFailover {
    /// Catat satu kegagalan pada `endpoint`. Hitungan direset ketika endpoint
    /// berbeda (exit baru memperoleh ambang penuh). Rotasi diberikan bila
    /// `count >= threshold` dan anggaran rotasi sejak sukses terakhir
    /// (`max_rotations`) belum habis.
    pub fn record(
        &mut self,
        endpoint: &str,
        threshold: u32,
        max_rotations: u32,
    ) -> FailoverDecision {
        if self.endpoint.as_deref() == Some(endpoint) {
            self.count = self.count.saturating_add(1);
        } else {
            self.endpoint = Some(endpoint.to_owned());
            self.count = 1;
        }
        if self.count < threshold || self.rotations >= max_rotations {
            return FailoverDecision::Hold;
        }
        self.endpoint = None;
        self.count = 0;
        self.rotations = self.rotations.saturating_add(1);
        FailoverDecision::Rotate
    }

    /// Sesi sukses: reset seluruh state (hitungan dan anggaran rotasi).
    pub fn succeeded(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::{FailoverDecision, TransportFailover};

    #[test]
    fn rotasi_hanya_setelah_ambang_di_exit_sama() {
        let mut failover = TransportFailover::default();
        assert_eq!(failover.record("a", 3, 5), FailoverDecision::Hold);
        assert_eq!(failover.record("a", 3, 5), FailoverDecision::Hold);
        assert_eq!(failover.record("a", 3, 5), FailoverDecision::Rotate);
        // Setelah rotasi hitungan reset; exit baru memperoleh ambang penuh.
        assert_eq!(failover.record("b", 3, 5), FailoverDecision::Hold);
        assert_eq!(failover.record("b", 3, 5), FailoverDecision::Hold);
        assert_eq!(failover.record("b", 3, 5), FailoverDecision::Rotate);
    }

    #[test]
    fn endpoint_berbeda_mereset_hitungan() {
        let mut failover = TransportFailover::default();
        failover.record("a", 3, 5);
        failover.record("a", 3, 5);
        assert_eq!(failover.record("b", 3, 5), FailoverDecision::Hold);
        failover.record("b", 3, 5);
        assert_eq!(failover.record("b", 3, 5), FailoverDecision::Rotate);
    }

    #[test]
    fn anggaran_rotasi_dibatasi_sampai_sukses() {
        let mut failover = TransportFailover::default();
        assert_eq!(failover.record("a", 1, 2), FailoverDecision::Rotate);
        assert_eq!(failover.record("b", 1, 2), FailoverDecision::Rotate);
        // Anggaran habis (max_rotations=2): kegagalan berikutnya Hold.
        assert_eq!(failover.record("c", 1, 2), FailoverDecision::Hold);
        assert_eq!(failover.record("c", 1, 2), FailoverDecision::Hold);
        // Sesi sukses memulihkan anggaran.
        failover.succeeded();
        assert_eq!(failover.record("d", 1, 2), FailoverDecision::Rotate);
        assert_eq!(failover.record("e", 1, 2), FailoverDecision::Rotate);
        assert_eq!(failover.record("f", 1, 2), FailoverDecision::Hold);
    }

    #[test]
    fn anggaran_rotasi_membesar_bersama_pool() {
        let mut failover = TransportFailover::default();
        assert_eq!(failover.record("a", 1, 1), FailoverDecision::Rotate);
        // Pool bertambah (maintainer): anggaran lebih besar mengizinkan rotasi lagi.
        assert_eq!(failover.record("b", 1, 2), FailoverDecision::Rotate);
        assert_eq!(failover.record("c", 1, 2), FailoverDecision::Hold);
    }
}
