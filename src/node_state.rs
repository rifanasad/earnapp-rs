use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

/// Penanda aktivitas terakhir worker (epoch ms) untuk supervisor foreground:
/// tunnel, heartbeat, dan event kontrol menyentuh activity; supervisor memaksa
/// reconnect bila idle melewati ambang stall.
#[derive(Clone, Debug)]
pub struct WorkerActivity {
    last: Arc<AtomicU64>,
}

impl Default for WorkerActivity {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkerActivity {
    pub fn new() -> Self {
        Self {
            last: Arc::new(AtomicU64::new(epoch_ms())),
        }
    }

    pub fn touch(&self) {
        self.last.store(epoch_ms(), Ordering::Relaxed);
    }

    pub fn last(&self) -> u64 {
        self.last.load(Ordering::Relaxed)
    }

    pub fn idle_ms(&self) -> u64 {
        epoch_ms().saturating_sub(self.last())
    }
}

/// Statistik relay per worker: jumlah stream data-plane aktif lintas seluruh
/// tunnel task. Dipakai `num_streams` pada `status_get`/heartbeat agar sama
/// dengan `sockets.length` klien resmi (ADR-0032).
#[derive(Clone, Debug, Default)]
pub struct RelayStats {
    active_streams: Arc<AtomicU32>,
}

impl RelayStats {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn stream_opened(&self) {
        self.active_streams.fetch_add(1, Ordering::Relaxed);
    }

    pub fn streams_closed(&self, count: u32) {
        if count == 0 {
            return;
        }
        let _ = self
            .active_streams
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_sub(count))
            });
    }

    pub fn active_streams(&self) -> u32 {
        self.active_streams.load(Ordering::Relaxed)
    }
}

fn epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use super::RelayStats;

    #[test]
    fn statistik_relay_menghitung_stream_aktif_lintas_clone() {
        let stats = RelayStats::new();
        let clone = stats.clone();
        stats.stream_opened();
        clone.stream_opened();
        assert_eq!(stats.active_streams(), 2);
        stats.streams_closed(1);
        assert_eq!(stats.active_streams(), 1);
        stats.streams_closed(99);
        assert_eq!(stats.active_streams(), 0);
    }
}
