use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::{mpsc, Notify};

use crate::proto::mux::MuxFrame;
use crate::tunnel_queue::PcqConfig;

struct EgressQueue {
    frames: VecDeque<Vec<u8>>,
    bytes: usize,
    scheduled: bool,
}

struct EgressState {
    queues: HashMap<u32, EgressQueue>,
    bytes: usize,
    closed: bool,
    ready: Option<mpsc::UnboundedSender<u32>>,
}

enum PushResult {
    Ok,
    Full(Vec<u8>),
    Closed,
    TooLarge,
}

/// Penjadwal keluar (TCP -> WS) round-robin dengan batas frame/byte per stream
/// dan batas byte total per tunnel.
pub struct Egress {
    config: PcqConfig,
    state: Mutex<EgressState>,
    space: Notify,
}

impl Egress {
    pub fn new(config: PcqConfig) -> (Arc<Self>, mpsc::UnboundedReceiver<u32>) {
        let (ready, receiver) = mpsc::unbounded_channel();
        let egress = Arc::new(Self {
            config,
            state: Mutex::new(EgressState {
                queues: HashMap::new(),
                bytes: 0,
                closed: false,
                ready: Some(ready),
            }),
            space: Notify::new(),
        });
        (egress, receiver)
    }

    fn lock(&self) -> MutexGuard<'_, EgressState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn payload_len(frame: &[u8]) -> Option<usize> {
        frame.len().checked_sub(MuxFrame::HEADER_LEN)
    }

    fn try_push(&self, vfd: u32, frame: Vec<u8>) -> PushResult {
        let Some(len) = Self::payload_len(&frame) else {
            return PushResult::TooLarge;
        };
        if len > self.config.bytes {
            return PushResult::TooLarge;
        }
        let mut state = self.lock();
        if state.closed {
            return PushResult::Closed;
        }
        let over_stream = state.queues.get(&vfd).is_some_and(|queue| {
            queue.frames.len() >= self.config.frames
                || queue.bytes.saturating_add(len) > self.config.bytes
        });
        if over_stream || state.bytes.saturating_add(len) > self.config.tunnel_bytes {
            return PushResult::Full(frame);
        }
        let was_scheduled = state.queues.get(&vfd).is_some_and(|queue| queue.scheduled);
        let queue = state.queues.entry(vfd).or_insert_with(|| EgressQueue {
            frames: VecDeque::new(),
            bytes: 0,
            scheduled: false,
        });
        queue.bytes = queue.bytes.saturating_add(len);
        queue.frames.push_back(frame);
        queue.scheduled = true;
        state.bytes = state.bytes.saturating_add(len);
        if let (Some(ready), false) = (&state.ready, was_scheduled) {
            let _ = ready.send(vfd);
        }
        PushResult::Ok
    }

    /// Dipanggil oleh penulis WS setelah menerima token kesiapan; hasilnya
    /// berupa frame mux utuh siap dikirim tanpa penyandian ulang.
    pub fn pop(&self, vfd: u32) -> Option<Vec<u8>> {
        let mut state = self.lock();
        let (frame, len) = {
            let queue = state.queues.get_mut(&vfd)?;
            let frame = queue.frames.pop_front()?;
            let len = Self::payload_len(&frame).unwrap_or(0);
            queue.bytes = queue.bytes.saturating_sub(len);
            queue.scheduled = !queue.frames.is_empty();
            (frame, len)
        };
        state.bytes = state.bytes.saturating_sub(len);
        let more = state.queues.get(&vfd).is_some_and(|queue| queue.scheduled);
        if more {
            if let Some(ready) = &state.ready {
                let _ = ready.send(vfd);
            }
        } else {
            state.queues.remove(&vfd);
        }
        drop(state);
        self.space.notify_waiters();
        Some(frame)
    }

    /// Menunggu ruang bila antrean penuh (backpressure per stream, bukan per tunnel).
    pub async fn push(&self, vfd: u32, mut frame: Vec<u8>) -> bool {
        loop {
            let notified = self.space.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            match self.try_push(vfd, frame) {
                PushResult::Ok => return true,
                PushResult::Closed | PushResult::TooLarge => return false,
                PushResult::Full(returned) => {
                    frame = returned;
                    notified.await;
                }
            }
        }
    }

    /// Membuang sisa antrean satu stream (stream ditutup atau selesai).
    pub fn remove(&self, vfd: u32) {
        let mut state = self.lock();
        let freed = match state.queues.remove(&vfd) {
            Some(queue) => {
                state.bytes = state.bytes.saturating_sub(queue.bytes);
                queue.frames.len()
            }
            None => 0,
        };
        drop(state);
        if freed > 0 {
            self.space.notify_waiters();
        }
    }

    pub fn close(&self) {
        let mut state = self.lock();
        state.closed = true;
        state.queues.clear();
        state.bytes = 0;
        state.ready = None;
        drop(state);
        self.space.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::{Egress, PushResult};
    use crate::proto::mux::MuxFrame;
    use crate::tunnel_queue::PcqConfig;

    fn frame(vfd: u32, payload: &[u8]) -> Vec<u8> {
        MuxFrame::encode(vfd, payload)
    }

    fn pop_payload(egress: &Egress, vfd: u32) -> Option<Vec<u8>> {
        let encoded = egress.pop(vfd)?;
        MuxFrame::decode(&encoded).map(|frame| frame.payload)
    }

    fn config() -> PcqConfig {
        PcqConfig {
            frames: 2,
            bytes: 8,
            tunnel_bytes: 16,
            max_streams: 4,
            connect_timeout: Duration::from_secs(1),
            read_buffer: 4096,
        }
    }

    fn small() -> PcqConfig {
        PcqConfig {
            frames: 1,
            bytes: 4,
            tunnel_bytes: 8,
            ..config()
        }
    }

    fn tight() -> PcqConfig {
        PcqConfig {
            frames: 2,
            bytes: 8,
            tunnel_bytes: 8,
            ..config()
        }
    }

    #[tokio::test]
    async fn egress_round_robin_antar_stream() {
        let (egress, mut ready) = Egress::new(config());
        assert!(egress.push(1, frame(1, &[1; 4])).await);
        assert!(egress.push(2, frame(2, &[2; 4])).await);
        assert!(egress.push(1, frame(1, &[3; 4])).await);
        assert!(egress.push(2, frame(2, &[4; 4])).await);
        let mut order = Vec::new();
        while let Ok(Some(vfd)) =
            tokio::time::timeout(Duration::from_millis(100), ready.recv()).await
        {
            let payload = pop_payload(&egress, vfd).expect("frame");
            order.push((vfd, payload[0]));
        }
        assert_eq!(order, vec![(1, 1), (2, 2), (1, 3), (2, 4)]);
    }

    #[test]
    fn egress_menolak_frame_terlalu_besar_dan_tunnel_penuh() {
        let (egress, _ready) = Egress::new(tight());
        assert!(matches!(
            egress.try_push(1, frame(1, &[1; 9])),
            PushResult::TooLarge
        ));
        assert!(matches!(
            egress.try_push(1, vec![0; 7]),
            PushResult::TooLarge
        ));
        assert!(matches!(
            egress.try_push(1, frame(1, &[1; 4])),
            PushResult::Ok
        ));
        assert!(matches!(
            egress.try_push(2, frame(2, &[2; 4])),
            PushResult::Ok
        ));
        assert!(matches!(
            egress.try_push(3, frame(3, &[3; 4])),
            PushResult::Full(_)
        ));
        assert!(egress.pop(1).is_some());
        assert!(matches!(
            egress.try_push(3, frame(3, &[3; 4])),
            PushResult::Ok
        ));
    }

    #[tokio::test]
    async fn push_menunggu_ruang_lalu_selesai() {
        let (egress, mut ready) = Egress::new(small());
        assert!(egress.push(7, frame(7, &[1; 4])).await);
        let waiting = tokio::spawn({
            let egress = Arc::clone(&egress);
            async move { egress.push(7, frame(7, &[2; 4])).await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiting.is_finished());
        assert_eq!(ready.recv().await, Some(7));
        assert!(egress.pop(7).is_some());
        let done = tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .expect("push selesai");
        assert!(done.expect("join"));
    }

    #[tokio::test]
    async fn remove_membangunkan_penunggu_ruang() {
        let (egress, _ready) = Egress::new(tight());
        assert!(egress.push(1, frame(1, &[1; 4])).await);
        assert!(egress.push(2, frame(2, &[2; 4])).await);
        let waiting = tokio::spawn({
            let egress = Arc::clone(&egress);
            async move { egress.push(3, frame(3, &[3; 4])).await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiting.is_finished());
        egress.remove(2);
        let done = tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .expect("push selesai setelah remove");
        assert!(done.expect("join"));
    }

    #[tokio::test]
    async fn close_membangunkan_pemakai_dan_menolak_push() {
        let (egress, _ready) = Egress::new(small());
        assert!(egress.push(1, frame(1, &[1; 4])).await);
        let waiting = tokio::spawn({
            let egress = Arc::clone(&egress);
            async move { egress.push(1, frame(1, &[2; 4])).await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        egress.close();
        let done = tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .expect("push selesai");
        assert!(!done.expect("join"));
        assert!(!egress.push(2, frame(2, &[3; 4])).await);
    }

    #[tokio::test]
    async fn dua_penunggu_ruang_terlayani_setelah_pop_beruntun() {
        let (egress, mut ready) = Egress::new(small());
        assert!(egress.push(1, frame(1, &[1; 4])).await);
        assert!(egress.push(2, frame(2, &[2; 4])).await);
        assert_eq!(ready.recv().await, Some(1));
        assert_eq!(ready.recv().await, Some(2));
        let first = tokio::spawn({
            let egress = Arc::clone(&egress);
            async move { egress.push(1, frame(1, &[3; 4])).await }
        });
        let second = tokio::spawn({
            let egress = Arc::clone(&egress);
            async move { egress.push(2, frame(2, &[4; 4])).await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!first.is_finished());
        assert!(!second.is_finished());
        assert!(egress.pop(1).is_some());
        let done = tokio::time::timeout(Duration::from_secs(1), first)
            .await
            .expect("penunggu stream 1 selesai");
        assert!(done.expect("join"));
        assert_eq!(ready.recv().await, Some(1));
        assert!(egress.pop(1).is_some());
        assert!(egress.pop(2).is_some());
        let done = tokio::time::timeout(Duration::from_secs(1), second)
            .await
            .expect("penunggu stream 2 selesai");
        assert!(done.expect("join"));
        assert_eq!(ready.recv().await, Some(2));
        assert!(egress.pop(2).is_some());
    }
}
