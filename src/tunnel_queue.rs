use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;

/// Batas antrean per koneksi (Per Connection Queue) untuk data plane tunnel.
///
/// Setiap stream memiliki antrean masuk (WS -> TCP) dan antrean keluar (TCP -> WS).
/// Keduanya dibatasi frame dan byte; antrean keluar dijadwalkan round-robin agar
/// satu koneksi lambat tidak memblokir koneksi lain dalam tunnel yang sama.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PcqConfig {
    pub frames: usize,
    pub bytes: usize,
    pub tunnel_bytes: usize,
    pub max_streams: usize,
    pub connect_timeout: Duration,
    pub read_buffer: usize,
}

impl Default for PcqConfig {
    fn default() -> Self {
        Self {
            frames: 16,
            bytes: 256 * 1024,
            tunnel_bytes: 1024 * 1024,
            max_streams: 64,
            connect_timeout: Duration::from_secs(12),
            read_buffer: 16 * 1024,
        }
    }
}

impl PcqConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=1024).contains(&self.frames) {
            return Err("pcq-frames harus 1..1024".to_owned());
        }
        if !(4096..=16 * 1024 * 1024).contains(&self.bytes) {
            return Err("pcq-bytes harus 4096..16777216".to_owned());
        }
        if !(16 * 1024..=64 * 1024 * 1024).contains(&self.tunnel_bytes) {
            return Err("pcq-tunnel-bytes harus 16384..67108864".to_owned());
        }
        if self.tunnel_bytes < self.bytes {
            return Err("pcq-tunnel-bytes harus >= pcq-bytes".to_owned());
        }
        if !(1..=1024).contains(&self.max_streams) {
            return Err("pcq-max-streams harus 1..1024".to_owned());
        }
        if !(1..=120).contains(&self.connect_timeout.as_secs()) {
            return Err("pcq-connect-timeout harus 1..120 detik".to_owned());
        }
        if !(4096..=64 * 1024).contains(&self.read_buffer) {
            return Err("pcq-read-buffer harus 4096..65536".to_owned());
        }
        Ok(())
    }
}

struct Budget {
    used: AtomicUsize,
    limit: usize,
}

impl Budget {
    fn new(limit: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            limit,
        }
    }

    fn reserve(&self, bytes: usize) -> bool {
        let mut current = self.used.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(bytes) else {
                return false;
            };
            if next > self.limit {
                return false;
            }
            match self.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    fn release(&self, bytes: usize) {
        let _ = self
            .used
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |current| {
                Some(current.saturating_sub(bytes))
            });
    }
}

/// Sisi pengirim antrean masuk per stream. `try_push` tidak pernah menunggu.
pub struct Ingress {
    sender: mpsc::Sender<Vec<u8>>,
    budget: Arc<Budget>,
}

pub struct IngressReceiver {
    receiver: mpsc::Receiver<Vec<u8>>,
    budget: Arc<Budget>,
}

impl Ingress {
    pub fn new(config: &PcqConfig) -> (Self, IngressReceiver) {
        let (sender, receiver) = mpsc::channel(config.frames.max(1));
        let budget = Arc::new(Budget::new(config.bytes));
        (
            Self {
                sender,
                budget: Arc::clone(&budget),
            },
            IngressReceiver { receiver, budget },
        )
    }

    /// Mengembalikan `false` bila antrean penuh, byte habis, atau stream sudah ditutup.
    pub fn try_push(&self, payload: Vec<u8>) -> bool {
        let len = payload.len();
        if len > self.budget.limit || !self.budget.reserve(len) {
            return false;
        }
        if self.sender.try_send(payload).is_ok() {
            return true;
        }
        self.budget.release(len);
        false
    }
}

impl IngressReceiver {
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        let payload = self.receiver.recv().await?;
        self.budget.release(payload.len());
        Some(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::{Ingress, PcqConfig};

    fn config() -> PcqConfig {
        PcqConfig {
            frames: 2,
            bytes: 8,
            tunnel_bytes: 16,
            max_streams: 4,
            connect_timeout: std::time::Duration::from_secs(1),
            read_buffer: 4096,
        }
    }

    #[test]
    fn konfigurasi_default_valid_dan_batas_ditolak() {
        assert!(PcqConfig::default().validate().is_ok());
        let invalid = PcqConfig {
            frames: 0,
            ..PcqConfig::default()
        };
        assert!(invalid.validate().is_err());
        let invalid = PcqConfig {
            tunnel_bytes: 4096,
            ..PcqConfig::default()
        };
        assert!(invalid.validate().is_err());
        let invalid = PcqConfig {
            max_streams: 0,
            ..PcqConfig::default()
        };
        assert!(invalid.validate().is_err());
    }

    #[tokio::test]
    async fn ingress_dibatasi_frame_dan_byte_lalu_pulih() {
        let (ingress, mut receiver) = Ingress::new(&config());
        assert!(ingress.try_push(vec![1; 4]));
        assert!(ingress.try_push(vec![2; 4]));
        assert!(!ingress.try_push(vec![3; 1]));
        let first = receiver.recv().await.expect("frame pertama");
        assert_eq!(first.len(), 4);
        assert!(ingress.try_push(vec![3; 4]));
        assert!(!ingress.try_push(vec![4; 1]));
        drop(receiver);
        assert!(!ingress.try_push(vec![5; 1]));
    }
}
