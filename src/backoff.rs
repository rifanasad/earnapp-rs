use std::time::Duration;

/// Terapkan jitter 0,5–1,5× agar banyak worker tidak reconnect serentak.
pub fn jitter(seconds: u64) -> Duration {
    let base_ms = seconds.saturating_mul(1_000);
    let factor_milli = fastrand::u64(500..=1_500);
    Duration::from_millis(base_ms.saturating_mul(factor_milli) / 1_000)
}

/// Jitter tetap dibatasi oleh cap absolut; nilai di atas cap dipangkas lebih dulu.
pub fn capped_jitter(seconds: u64, cap_seconds: u64) -> Duration {
    jitter(seconds.min(cap_seconds)).min(Duration::from_secs(cap_seconds))
}

#[cfg(test)]
mod tests {
    use super::{capped_jitter, jitter};

    #[test]
    fn jitter_berada_dalam_rentang_dan_bervariasi() {
        let samples = (0..32).map(|_| jitter(4).as_millis()).collect::<Vec<_>>();
        assert!(samples
            .iter()
            .all(|sample| (2_000..=6_000).contains(sample)));
        let first = samples.first().copied().unwrap_or_default();
        assert!(samples.iter().any(|sample| *sample != first));
    }

    #[test]
    fn cap_absolut_tidak_dilampaui() {
        for _ in 0..32 {
            let value = capped_jitter(120, 60);
            assert!(value.as_secs() <= 60);
            assert!(value.as_millis() >= 30_000);
        }
    }
}
