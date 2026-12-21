use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::node_state::WorkerActivity;
use crate::obs::Logger;
use crate::proto::mux::MuxFrame;
use crate::transport::BoxStream;
use crate::tunnel_egress::Egress;
use crate::tunnel_flow::{now_ms, OutboundWindow, TimelinePoint, TrafficTracker};
use crate::tunnel_queue::IngressReceiver;
use crate::tunnel_session::SessionEvent;

/// Batas idle socket stream TCP (paritas `sock.setTimeout(60s)` resmi):
/// socket tanpa aktivitas baca/tulis selama 60 dtk ditutup agar slot stream
/// dibebaskan untuk koneksi lain.
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Konteks relay satu stream TCP: antrean keluar bersama, event sesi, dan
/// kendali aliran opsional untuk stream `use_ack`.
pub struct StreamContext {
    pub vfd: u32,
    pub egress: Arc<Egress>,
    pub logger: Arc<Logger>,
    pub activity: WorkerActivity,
    pub events: mpsc::Sender<SessionEvent>,
    pub window: Option<Arc<OutboundWindow>>,
    pub send_ack: bool,
}

/// Relay satu koneksi TCP: baca socket -> antrean egress (berbatas, adil),
/// dan antrean ingress -> tulis socket. Backpressure hanya menahan stream ini.
pub async fn stream_task(
    socket: BoxStream,
    inbound: IngressReceiver,
    read_buffer: usize,
    context: StreamContext,
) -> u32 {
    stream_task_with_idle(socket, inbound, read_buffer, STREAM_IDLE_TIMEOUT, context).await
}

pub(crate) async fn emit_timeline(context: &StreamContext, points: Vec<TimelinePoint>) {
    for point in points {
        let event = SessionEvent::Timeline {
            vfd: context.vfd,
            point,
        };
        let _ = context.events.send(event).await;
    }
}

pub(crate) async fn push_outbound(
    bytes: &[u8],
    window: Option<&Arc<OutboundWindow>>,
    egress: &Egress,
    vfd: u32,
) -> bool {
    let Some(window) = window else {
        return egress.push(vfd, MuxFrame::encode(vfd, bytes)).await;
    };
    let mut offset = 0_usize;
    while offset < bytes.len() {
        match window.reserve(bytes.len().saturating_sub(offset)) {
            None => return false,
            Some(0) => {
                if !window.wait_room().await {
                    return false;
                }
            }
            Some(taken) => {
                let end = offset.saturating_add(taken);
                let frame = MuxFrame::encode(vfd, &bytes[offset..end]);
                if !egress.push(vfd, frame).await {
                    return false;
                }
                offset = end;
            }
        }
    }
    true
}

async fn stream_task_with_idle(
    socket: BoxStream,
    mut inbound: IngressReceiver,
    read_buffer: usize,
    idle_timeout: Duration,
    context: StreamContext,
) -> u32 {
    let vfd = context.vfd;
    let (mut reader, mut writer) = tokio::io::split(socket);
    let mut buffer = vec![0_u8; read_buffer];
    let mut read_tracker = TrafficTracker::new();
    let mut write_tracker = TrafficTracker::new();
    let mut uploaded = 0_u64;
    let mut downloaded = 0_u64;
    let mut posted_ack = 0_u64;
    let last_activity = Arc::new(AtomicU64::new(now_ms()));
    let idle_ms = u64::try_from(idle_timeout.as_millis()).unwrap_or(u64::MAX);
    {
        let read_activity = Arc::clone(&last_activity);
        let read_fut = async {
            loop {
                match reader.read(&mut buffer).await {
                    Ok(0) | Err(_) => return,
                    Ok(count) => {
                        let count_u64 = u64::try_from(count).unwrap_or(u64::MAX);
                        let points = read_tracker.on_socket_data(count_u64, now_ms());
                        emit_timeline(&context, points).await;
                        let sent = push_outbound(
                            &buffer[..count],
                            context.window.as_ref(),
                            &context.egress,
                            vfd,
                        )
                        .await;
                        if !sent {
                            return;
                        }
                        uploaded = uploaded.saturating_add(count_u64);
                        read_activity.store(now_ms(), Ordering::Relaxed);
                        context.activity.touch();
                    }
                }
            }
        };
        let write_activity = Arc::clone(&last_activity);
        let write_fut = async {
            loop {
                let Some(bytes) = inbound.recv().await else {
                    return;
                };
                match tokio::time::timeout(idle_timeout, writer.write_all(&bytes)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => return,
                    Err(_) => {
                        if context.logger.debug_enabled() {
                            context.logger.debug(
                                "tunnel",
                                "stream ditutup karena write timeout",
                                &[("vfd", vfd.to_string())],
                            );
                        }
                        return;
                    }
                }
                let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                downloaded = downloaded.saturating_add(len);
                if let Some(point) = write_tracker.on_peer_data(len, now_ms()) {
                    emit_timeline(&context, vec![point]).await;
                }
                if context.send_ack && downloaded > posted_ack {
                    let event = SessionEvent::Ack {
                        vfd,
                        ack: downloaded,
                    };
                    let _ = context.events.send(event).await;
                    posted_ack = downloaded;
                }
                write_activity.store(now_ms(), Ordering::Relaxed);
                context.activity.touch();
            }
        };
        let idle = tokio::time::sleep(idle_timeout);
        tokio::pin!(read_fut);
        tokio::pin!(write_fut);
        tokio::pin!(idle);
        loop {
            tokio::select! {
                () = &mut read_fut => break,
                () = &mut write_fut => break,
                () = &mut idle => {
                    let idle_for = now_ms().saturating_sub(last_activity.load(Ordering::Relaxed));
                    if idle_for < idle_ms {
                        let remaining = Duration::from_millis(idle_ms.saturating_sub(idle_for));
                        idle.as_mut().reset(tokio::time::Instant::now() + remaining);
                    } else {
                        if context.logger.debug_enabled() {
                            context.logger.debug(
                                "tunnel",
                                "stream ditutup karena idle",
                                &[
                                    ("vfd", vfd.to_string()),
                                    ("idle_s", idle_timeout.as_secs().to_string()),
                                ],
                            );
                        }
                        break;
                    }
                }
            }
        }
    }
    if context.logger.debug_enabled() {
        context.logger.debug(
            "tunnel",
            "stream selesai",
            &[
                ("vfd", vfd.to_string()),
                ("socket_ke_peer", uploaded.to_string()),
                ("peer_ke_socket", downloaded.to_string()),
            ],
        );
    }
    vfd
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::AsyncWriteExt;
    use tokio::sync::mpsc;

    use super::{stream_task_with_idle, StreamContext};
    use crate::node_state::WorkerActivity;
    use crate::obs::{LogFormat, LogLevel, Logger};
    use crate::proto::mux::MuxFrame;
    use crate::tunnel_egress::Egress;
    use crate::tunnel_flow::{OutboundWindow, TimelineKind};
    use crate::tunnel_queue::{Ingress, PcqConfig};
    use crate::tunnel_session::SessionEvent;

    fn pop_payload(egress: &Egress, vfd: u32) -> Vec<u8> {
        let encoded = egress.pop(vfd).expect("frame");
        MuxFrame::decode(&encoded).expect("mux frame").payload
    }

    fn context(
        vfd: u32,
        egress: Arc<Egress>,
        events: mpsc::Sender<SessionEvent>,
        window: Option<Arc<OutboundWindow>>,
        send_ack: bool,
    ) -> StreamContext {
        StreamContext {
            vfd,
            egress,
            logger: Arc::new(Logger::new(LogLevel::Error, LogFormat::Text)),
            activity: WorkerActivity::new(),
            events,
            window,
            send_ack,
        }
    }

    #[tokio::test]
    async fn stream_ditutup_setelah_idle_timeout() {
        let (socket, _peer) = tokio::io::duplex(1024);
        let pcq = PcqConfig::default();
        let (_ingress, receiver) = Ingress::new(&pcq);
        let (egress, _ready) = Egress::new(pcq);
        let (events, _rx) = mpsc::channel(8);
        let handle = tokio::spawn(stream_task_with_idle(
            Box::new(socket),
            receiver,
            1024,
            Duration::from_millis(80),
            context(7, egress, events, None, false),
        ));
        let vfd = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("stream harus selesai setelah idle")
            .expect("join task");
        assert_eq!(vfd, 7);
    }

    #[tokio::test]
    async fn write_terblokir_menutup_stream_setelah_timeout() {
        let (socket, _peer) = tokio::io::duplex(16);
        let pcq = PcqConfig::default();
        let (ingress, receiver) = Ingress::new(&pcq);
        let (egress, _ready) = Egress::new(pcq);
        let (events, _rx) = mpsc::channel(8);
        let handle = tokio::spawn(stream_task_with_idle(
            Box::new(socket),
            receiver,
            1024,
            Duration::from_millis(80),
            context(11, egress, events, None, false),
        ));
        assert!(ingress.try_push(vec![0xaa_u8; 1024]));
        let vfd = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("stream harus selesai setelah write timeout")
            .expect("join task");
        assert_eq!(vfd, 11);
    }

    #[tokio::test]
    async fn aktivitas_socket_menunda_idle_timeout() {
        let (socket, mut peer) = tokio::io::duplex(1024);
        let pcq = PcqConfig::default();
        let (_ingress, receiver) = Ingress::new(&pcq);
        let (egress, _ready) = Egress::new(pcq);
        let (events, _rx) = mpsc::channel(8);
        let mut handle = tokio::spawn(stream_task_with_idle(
            Box::new(socket),
            receiver,
            1024,
            Duration::from_secs(1),
            context(3, egress, events, None, false),
        ));
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            peer.write_all(b"x").await.expect("tulis data ke stream");
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(150), &mut handle)
                .await
                .is_err(),
            "stream tidak boleh ditutup selama masih ada aktivitas"
        );
        let vfd = tokio::time::timeout(Duration::from_secs(3), handle)
            .await
            .expect("stream harus ditutup setelah aktivitas berhenti")
            .expect("join task");
        assert_eq!(vfd, 3);
    }

    #[tokio::test]
    async fn jendela_keluar_menahan_data_sampai_ack() {
        let (socket, mut peer) = tokio::io::duplex(1024);
        let pcq = PcqConfig::default();
        let (_ingress, receiver) = Ingress::new(&pcq);
        let (egress, mut ready) = Egress::new(pcq);
        let (events, _rx) = mpsc::channel(8);
        let window = OutboundWindow::new();
        window.on_ack(0);
        window.on_win_size(4);
        peer.write_all(b"abcdef")
            .await
            .expect("tulis data uji ke socket");
        let handle = tokio::spawn(stream_task_with_idle(
            Box::new(socket),
            receiver,
            64,
            Duration::from_secs(5),
            context(
                5,
                Arc::clone(&egress),
                events,
                Some(Arc::clone(&window)),
                true,
            ),
        ));
        let token = tokio::time::timeout(Duration::from_secs(2), ready.recv())
            .await
            .expect("ready pertama")
            .expect("vfd");
        assert_eq!(token, 5);
        assert_eq!(pop_payload(&egress, 5), b"abcd");
        assert!(
            tokio::time::timeout(Duration::from_millis(80), ready.recv())
                .await
                .is_err(),
            "sisa byte harus menunggu ack"
        );
        window.on_ack(4);
        let token = tokio::time::timeout(Duration::from_secs(2), ready.recv())
            .await
            .expect("ready kedua")
            .expect("vfd");
        assert_eq!(token, 5);
        assert_eq!(pop_payload(&egress, 5), b"ef");
        handle.abort();
    }

    #[tokio::test]
    async fn stream_use_ack_mengirim_ack_setelah_tulis_socket() {
        let (socket, mut peer) = tokio::io::duplex(1024);
        let pcq = PcqConfig::default();
        let (ingress, receiver) = Ingress::new(&pcq);
        let (egress, _ready) = Egress::new(pcq);
        let (events, mut rx) = mpsc::channel(8);
        let handle = tokio::spawn(stream_task_with_idle(
            Box::new(socket),
            receiver,
            1024,
            Duration::from_secs(5),
            context(21, egress, events, None, true),
        ));
        assert!(ingress.try_push(b"halo".to_vec()));
        let mut read = [0_u8; 4];
        tokio::io::AsyncReadExt::read_exact(&mut peer, &mut read)
            .await
            .expect("baca data");
        assert_eq!(&read, b"halo");
        let mut saw_up_1b = false;
        let mut saw_ack = false;
        for _ in 0..4 {
            let event = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("event ack")
                .expect("kanal hidup");
            match event {
                SessionEvent::Timeline { vfd, point }
                    if vfd == 21 && point.kind == TimelineKind::Up1b =>
                {
                    saw_up_1b = true;
                }
                SessionEvent::Ack { vfd, ack } => {
                    assert_eq!(vfd, 21);
                    assert_eq!(ack, 4);
                    saw_ack = true;
                    break;
                }
                _ => panic!("event tidak terduga"),
            }
        }
        assert!(saw_up_1b, "event up_1b harus tercatat");
        assert!(saw_ack, "event ack harus terkirim");
        handle.abort();
    }
    #[tokio::test]
    async fn aliran_dua_arah_tetap_maju_saat_jendela_penuh() {
        let (socket, mut peer) = tokio::io::duplex(1024);
        let pcq = PcqConfig::default();
        let (ingress, receiver) = Ingress::new(&pcq);
        let (egress, mut ready) = Egress::new(pcq);
        let (events, mut rx) = mpsc::channel(16);
        let window = OutboundWindow::new();
        window.on_ack(0);
        window.on_win_size(4);
        peer.write_all(b"abcdef")
            .await
            .expect("tulis data uji ke socket");
        let handle = tokio::spawn(stream_task_with_idle(
            Box::new(socket),
            receiver,
            64,
            Duration::from_secs(5),
            context(
                5,
                Arc::clone(&egress),
                events,
                Some(Arc::clone(&window)),
                true,
            ),
        ));
        let token = tokio::time::timeout(Duration::from_secs(2), ready.recv())
            .await
            .expect("ready pertama")
            .expect("vfd");
        assert_eq!(token, 5);
        assert_eq!(pop_payload(&egress, 5), b"abcd");
        assert!(ingress.try_push(b"halo".to_vec()));
        let mut read = [0_u8; 4];
        tokio::time::timeout(
            Duration::from_secs(2),
            tokio::io::AsyncReadExt::read_exact(&mut peer, &mut read),
        )
        .await
        .expect("peer harus menerima data walau jendela keluar penuh")
        .expect("baca data");
        assert_eq!(&read, b"halo");
        loop {
            let event = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("event ack")
                .expect("kanal hidup");
            if let SessionEvent::Ack { vfd, ack } = event {
                assert_eq!(vfd, 5);
                assert_eq!(ack, 4);
                break;
            }
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(80), ready.recv())
                .await
                .is_err(),
            "sisa byte harus menunggu ack"
        );
        window.on_ack(4);
        let token = tokio::time::timeout(Duration::from_secs(2), ready.recv())
            .await
            .expect("ready kedua")
            .expect("vfd");
        assert_eq!(token, 5);
        assert_eq!(pop_payload(&egress, 5), b"ef");
        handle.abort();
    }

    #[tokio::test]
    async fn baca_socket_tetap_maju_saat_tulis_target_terblokir() {
        let (socket, mut peer) = tokio::io::duplex(16);
        let pcq = PcqConfig::default();
        let (ingress, receiver) = Ingress::new(&pcq);
        let (egress, mut ready) = Egress::new(pcq);
        let (events, _rx) = mpsc::channel(16);
        let handle = tokio::spawn(stream_task_with_idle(
            Box::new(socket),
            receiver,
            64,
            Duration::from_secs(5),
            context(31, Arc::clone(&egress), events, None, false),
        ));
        assert!(ingress.try_push(vec![0xaa_u8; 1024]));
        tokio::time::sleep(Duration::from_millis(30)).await;
        peer.write_all(b"hai")
            .await
            .expect("tulis data uji ke socket");
        let token = tokio::time::timeout(Duration::from_secs(2), ready.recv())
            .await
            .expect("arah baca tidak boleh terblokir oleh tulis target")
            .expect("vfd");
        assert_eq!(token, 31);
        assert_eq!(pop_payload(&egress, 31), b"hai");
        handle.abort();
    }
}
