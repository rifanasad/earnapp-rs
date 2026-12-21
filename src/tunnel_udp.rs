use std::net::{IpAddr, SocketAddr};

use tokio::net::UdpSocket;

use crate::tunnel_flow::{now_ms, TrafficTracker};
use crate::tunnel_queue::IngressReceiver;
use crate::tunnel_session::SessionEvent;
use crate::tunnel_stream::{emit_timeline, push_outbound, StreamContext};

const MAX_DATAGRAM: usize = 65_535;

/// Membuat socket UDP terhubung ke target (`connect` membatasi balasan hanya
/// dari alamat target dan memudahkan deteksi error ICMP).
pub async fn connect(ip: IpAddr, port: u16) -> std::io::Result<UdpSocket> {
    let bind = match ip {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(SocketAddr::new(ip, port)).await?;
    Ok(socket)
}

/// Seperti [`connect`] tetapi mengikat alamat lokal sumber (`localAddress`
/// pada `sock_opt`) sebelum connect.
pub async fn connect_from(local: IpAddr, ip: IpAddr, port: u16) -> std::io::Result<UdpSocket> {
    let socket = UdpSocket::bind(SocketAddr::new(local, 0)).await?;
    socket.connect(SocketAddr::new(ip, port)).await?;
    Ok(socket)
}

/// Membungkus payload datagram dengan panjang 2 byte big-endian, sesuai
/// `Udp_encapsulate` resmi (`util/http_capsule.js`).
pub fn encode_datagram(payload: &[u8]) -> Option<Vec<u8>> {
    let length = u16::try_from(payload.len()).ok()?;
    let mut framed = Vec::with_capacity(payload.len() + 2);
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(payload);
    Some(framed)
}

/// Mengurai satu datagram utuh dari aliran `Udp_unwrap`; `None` berarti data
/// belum lengkap dan harus menunggu chunk berikutnya.
fn take_datagram(pending: &mut Vec<u8>) -> Option<Vec<u8>> {
    if pending.len() < 2 {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([pending[0], pending[1]]));
    if pending.len() < 2 + length {
        return None;
    }
    let payload = pending[2..2 + length].to_vec();
    pending.drain(..2 + length);
    Some(payload)
}

/// Relay satu stream UDP: data peer (panjang 2 byte + datagram, bisa terpecah
/// lintas frame) dikirim ke socket target; datagram balasan dari target
/// dibungkus ulang dengan panjang 2 byte lalu masuk antrean egress.
///
/// Paritas resmi: socket UDP tidak dipasangi timeout idle (hanya socket TCP);
/// stream berhenti saat `tun_close`/fin atau tunnel selesai.
pub async fn udp_task(
    socket: UdpSocket,
    mut inbound: IngressReceiver,
    context: StreamContext,
) -> u32 {
    let vfd = context.vfd;
    let mut pending: Vec<u8> = Vec::new();
    let mut recv_buffer = vec![0_u8; MAX_DATAGRAM];
    let mut tracker = TrafficTracker::new();
    let mut uploaded = 0_u64;
    let mut downloaded = 0_u64;
    // Ack kumulatif mengikuti `zread` resmi: seluruh byte aliran yang diterima,
    // termasuk panjang 2 byte bingkai dan sisa datagram yang belum lengkap.
    let mut stream_bytes = 0_u64;
    let mut posted_ack = 0_u64;
    loop {
        tokio::select! {
            incoming = inbound.recv() => {
                let Some(chunk) = incoming else { break };
                let chunk_u64 = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
                pending.extend_from_slice(&chunk);
                stream_bytes = stream_bytes.saturating_add(chunk_u64);
                if let Some(point) = tracker.on_peer_data(chunk_u64, now_ms()) {
                    emit_timeline(&context, vec![point]).await;
                }
                let mut failed = false;
                while let Some(datagram) = take_datagram(&mut pending) {
                    if socket.send(&datagram).await.is_err() {
                        failed = true;
                        break;
                    }
                    let len = u64::try_from(datagram.len()).unwrap_or(u64::MAX);
                    downloaded = downloaded.saturating_add(len);
                }
                if failed {
                    break;
                }
                if context.send_ack && stream_bytes > posted_ack {
                    let _ = context
                        .events
                        .send(SessionEvent::Ack {
                            vfd,
                            ack: stream_bytes,
                        })
                        .await;
                    posted_ack = stream_bytes;
                }
                context.activity.touch();
            }
            result = socket.recv(&mut recv_buffer) => {
                let count = match result {
                    Ok(count) => count,
                    Err(_) => break,
                };
                let count_u64 = u64::try_from(count).unwrap_or(u64::MAX);
                let Some(frame) = encode_datagram(&recv_buffer[..count]) else {
                    break;
                };
                let points = tracker.on_socket_data(count_u64, now_ms());
                emit_timeline(&context, points).await;
                if !push_outbound(&frame, context.window.as_ref(), &context.egress, vfd).await {
                    break;
                }
                uploaded = uploaded.saturating_add(count_u64);
                context.activity.touch();
            }
        }
    }
    if context.logger.debug_enabled() {
        context.logger.debug(
            "tunnel",
            "stream udp selesai",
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

    use tokio::sync::mpsc;

    use super::{connect, encode_datagram, take_datagram, udp_task};
    use crate::node_state::WorkerActivity;
    use crate::obs::{LogFormat, LogLevel, Logger};
    use crate::tunnel_egress::Egress;
    use crate::tunnel_queue::{Ingress, PcqConfig};
    use crate::tunnel_session::SessionEvent;
    use crate::tunnel_stream::StreamContext;

    fn context(
        vfd: u32,
        egress: Arc<Egress>,
        events: mpsc::Sender<crate::tunnel_session::SessionEvent>,
        send_ack: bool,
    ) -> StreamContext {
        StreamContext {
            vfd,
            egress,
            logger: Arc::new(Logger::new(LogLevel::Error, LogFormat::Text)),
            activity: WorkerActivity::new(),
            events,
            window: None,
            send_ack,
        }
    }

    #[test]
    fn datagram_dibungkus_dan_diurai_lintas_chunk() {
        let framed = encode_datagram(b"ping").expect("encode");
        assert_eq!(framed, b"\x00\x04ping");
        let oversize = [0_u8; 65_536];
        assert!(encode_datagram(&oversize).is_none());

        let mut pending = Vec::new();
        pending.push(framed[0]);
        assert!(take_datagram(&mut pending).is_none());
        pending.extend_from_slice(&framed[1..3]);
        assert!(take_datagram(&mut pending).is_none());
        pending.extend_from_slice(&framed[3..]);
        assert_eq!(take_datagram(&mut pending), Some(b"ping".to_vec()));
        assert!(take_datagram(&mut pending).is_none());

        let mut both = framed.clone();
        both.extend_from_slice(b"\x00\x00");
        let mut pending = both;
        assert_eq!(take_datagram(&mut pending), Some(b"ping".to_vec()));
        assert_eq!(take_datagram(&mut pending), Some(Vec::new()));
        assert!(pending.is_empty());
        assert!(take_datagram(&mut pending).is_none());
    }

    #[tokio::test]
    async fn udp_task_meneruskan_dua_arah_dengan_bingkai() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind echo");
        let echo_addr = echo.local_addr().expect("addr echo");
        let echo_task = tokio::spawn(async move {
            let mut buffer = [0_u8; 2048];
            for _ in 0..2 {
                let Ok((count, peer)) = echo.recv_from(&mut buffer).await else {
                    break;
                };
                let _ = echo.send_to(&buffer[..count], peer).await;
            }
        });

        let socket = connect(echo_addr.ip(), echo_addr.port())
            .await
            .expect("socket udp");
        let pcq = PcqConfig::default();
        let (ingress, receiver) = Ingress::new(&pcq);
        let (egress, mut ready) = Egress::new(pcq);
        let (events, _rx) = mpsc::channel(8);
        let mut handle = tokio::spawn(udp_task(
            socket,
            receiver,
            context(5, Arc::clone(&egress), events, false),
        ));

        let ping = encode_datagram(b"ping-udp").expect("encode");
        assert!(ingress.try_push(ping[..1].to_vec()));
        assert!(ingress.try_push(ping[1..].to_vec()));
        let token = tokio::time::timeout(Duration::from_secs(2), ready.recv())
            .await
            .expect("ready")
            .expect("vfd");
        assert_eq!(token, 5);
        let echoed = egress.pop(5).expect("frame");
        assert_eq!(echoed, ping);

        let pong = encode_datagram(b"pong-udp").expect("encode");
        assert!(ingress.try_push(pong.clone()));
        let token = tokio::time::timeout(Duration::from_secs(2), ready.recv())
            .await
            .expect("ready")
            .expect("vfd");
        assert_eq!(token, 5);
        assert_eq!(egress.pop(5).expect("frame"), pong);

        drop(ingress);
        let vfd = tokio::time::timeout(Duration::from_secs(2), &mut handle)
            .await
            .expect("udp task selesai")
            .expect("join");
        assert_eq!(vfd, 5);
        echo_task.abort();
    }

    #[tokio::test]
    async fn udp_task_tidak_menutup_stream_saat_idle() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let pcq = PcqConfig::default();
        let (ingress, receiver) = Ingress::new(&pcq);
        let (egress, _ready) = Egress::new(pcq);
        let (events, _rx) = mpsc::channel(8);
        let mut handle = tokio::spawn(udp_task(
            socket,
            receiver,
            context(9, egress, events, false),
        ));
        let masih_hidup = tokio::time::timeout(Duration::from_millis(120), &mut handle)
            .await
            .is_err();
        assert!(masih_hidup, "stream udp tidak boleh ditutup karena idle");
        drop(ingress);
        let vfd = tokio::time::timeout(Duration::from_secs(2), &mut handle)
            .await
            .expect("udp task selesai saat ingress ditutup")
            .expect("join");
        assert_eq!(vfd, 9);
    }

    #[tokio::test]
    async fn udp_ack_menghitung_seluruh_byte_aliran_termasuk_bingkai() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind echo");
        let echo_addr = echo.local_addr().expect("addr echo");
        let echo_task = tokio::spawn(async move {
            let mut buffer = [0_u8; 2048];
            if let Ok(count) = echo.recv(&mut buffer).await {
                let _ = echo.send(&buffer[..count]).await;
            }
        });
        let socket = connect(echo_addr.ip(), echo_addr.port())
            .await
            .expect("socket udp");
        let pcq = PcqConfig::default();
        let (ingress, receiver) = Ingress::new(&pcq);
        let (egress, _ready) = Egress::new(pcq);
        let (events, mut rx) = mpsc::channel(8);
        let handle = tokio::spawn(udp_task(
            socket,
            receiver,
            context(11, Arc::clone(&egress), events, true),
        ));

        let mut framed = encode_datagram(b"ping-udp").expect("encode");
        let total = framed.len() + 1;
        // Satu byte header tambahan belum menjadi datagram utuh, tetapi ack
        // kumulatif tetap menghitung seluruh byte aliran yang diterima.
        framed.push(0);
        assert!(ingress.try_push(framed));
        let mut saw_ack = false;
        for _ in 0..4 {
            let event = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("event ack")
                .expect("kanal hidup");
            match event {
                SessionEvent::Timeline { vfd: 11, .. } => {}
                SessionEvent::Ack { vfd: 11, ack } => {
                    assert_eq!(ack, u64::try_from(total).expect("total"));
                    saw_ack = true;
                    break;
                }
                // `SessionEvent` tidak memiliki implementasi `Debug` (memuat
                // `BoxStream`), jadi pesan panik memakai teks statis.
                other => match other {
                    SessionEvent::Reply { .. } => panic!("event Reply tidak terduga"),
                    SessionEvent::Opened { .. } => panic!("event Opened tidak terduga"),
                    SessionEvent::OpenedUdp { .. } => panic!("event OpenedUdp tidak terduga"),
                    SessionEvent::OpenFailed { .. } => panic!("event OpenFailed tidak terduga"),
                    SessionEvent::Timeline { .. } => panic!("event Timeline tak terduga"),
                    SessionEvent::Ack { .. } => panic!("Ack vfd lain tidak terduga"),
                },
            }
        }
        assert!(saw_ack, "event ack harus terkirim");
        handle.abort();
        echo_task.abort();
    }
}
