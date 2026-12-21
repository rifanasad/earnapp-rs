use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::sync::{mpsc, Semaphore};
use tokio_util::sync::CancellationToken;

use super::{
    destroy_message, fin_text, format_dns, parse_mux_control, MuxControl, Session, TimelineState,
    TunRequest,
};
use crate::node_state::{RelayStats, WorkerActivity};
use crate::obs::{LogFormat, LogLevel, Logger};
use crate::proto::mux::MuxFrame;
use crate::transport::tls::TlsConfig;
use crate::transport::{Route, Target};
use crate::tunnel::TunnelConfig;
use crate::tunnel_egress::Egress;
use crate::tunnel_flow::{StreamOptions, TimelineKind, TimelinePoint, DEFAULT_WIN_SIZE};
use crate::tunnel_queue::PcqConfig;

#[test]
fn format_dns_mengikuti_bentuk_resmi() {
    let v4 = vec!["203.0.113.1".to_owned()];
    let v6 = vec!["2001:db8::1".to_owned()];
    let default = format_dns(v4.clone(), v6.clone(), None).expect("default resolve4");
    assert_eq!(
        default,
        vec![json!({"address": "203.0.113.1", "family": 4})]
    );
    let a = format_dns(v4.clone(), v6.clone(), Some("resolve4")).expect("resolve4");
    assert_eq!(a, vec![json!("203.0.113.1")]);
    let aaaa = format_dns(v4.clone(), v6.clone(), Some("resolve6")).expect("resolve6");
    assert_eq!(aaaa, vec![json!("2001:db8::1")]);
    let both = format_dns(v4.clone(), v6.clone(), Some("resolve")).expect("resolve");
    assert_eq!(
        both,
        vec![
            json!({"address": "203.0.113.1", "family": 4}),
            json!({"address": "2001:db8::1", "family": 6}),
        ]
    );
    let only_v6 = format_dns(Vec::new(), v6, Some("resolve")).expect("resolve v6");
    assert_eq!(
        only_v6,
        vec![json!({"address": "2001:db8::1", "family": 6})]
    );
    assert!(format_dns(v4, vec!["2001:db8::1".to_owned()], Some("resolve9")).is_none());
    assert!(format_dns(Vec::new(), Vec::new(), Some("resolve4")).is_none());
}

#[test]
fn tun_live_tanpa_transport_diakui_tcp() {
    let tun: TunRequest = serde_json::from_value(json!({
        "cid": "ls5c8p443_203.0.113.1_1",
        "dns_opt": {"hostname": "example.com"},
        "host": "192.0.2.10",
        "port": 443,
        "stream_opt": {"use_ack": true, "win_size": 1572864},
        "vfd": 7
    }))
    .expect("payload tun live");
    assert!(!tun.is_udp());
    assert_eq!(tun.vfd, Some(7));
    assert_eq!(tun.host, "192.0.2.10");
    assert_eq!(tun.resolve_type, None);
    assert_eq!(tun.requested_local_addr(), None);
}

#[test]
fn transport_udp_tepat_dikenali_nilai_lain_tetap_tcp() {
    let udp: TunRequest = serde_json::from_value(json!({
        "host": "192.0.2.10",
        "port": 443,
        "vfd": 1,
        "transport": "udp"
    }))
    .expect("payload udp");
    assert!(udp.is_udp());
    // Paritas resmi `msg.transport=='udp'`: huruf besar bukan UDP.
    let upper: TunRequest = serde_json::from_value(json!({
        "host": "192.0.2.10",
        "port": 443,
        "vfd": 2,
        "transport": "UDP"
    }))
    .expect("payload udp huruf besar");
    assert!(!upper.is_udp());
    let unknown: TunRequest = serde_json::from_value(json!({
        "host": "192.0.2.10",
        "port": 443,
        "vfd": 3,
        "transport": "tcp"
    }))
    .expect("payload tcp");
    assert!(!unknown.is_udp());
    let other: TunRequest = serde_json::from_value(json!({
        "host": "192.0.2.10",
        "port": 443,
        "vfd": 4,
        "transport": "quic"
    }))
    .expect("payload transport lain");
    assert!(!other.is_udp());
}

#[test]
fn skip_local_addr_mengalahkan_local_addr() {
    let skip: TunRequest = serde_json::from_value(json!({
        "host": "192.0.2.10",
        "port": 443,
        "local_addr": "192.0.2.20",
        "skip_local_addr": true
    }))
    .expect("payload skip_local_addr");
    assert_eq!(skip.requested_local_addr(), None);
    let used: TunRequest = serde_json::from_value(json!({
        "host": "192.0.2.10",
        "port": 443,
        "local_addr": "192.0.2.20"
    }))
    .expect("payload local_addr");
    assert_eq!(used.requested_local_addr(), Some("192.0.2.20"));
    let null_flag: TunRequest = serde_json::from_value(json!({
        "host": "192.0.2.10",
        "port": 443,
        "local_addr": "192.0.2.20",
        "skip_local_addr": null
    }))
    .expect("payload skip null");
    assert_eq!(null_flag.requested_local_addr(), Some("192.0.2.20"));
}

#[test]
fn mux_control_frame_dikenali_tanpa_mematikan_tunnel() {
    assert!(matches!(
        parse_mux_control(r#"{"vfd":7,"win_size":1048576}"#),
        Some(MuxControl::Window {
            vfd: 7,
            win_size: 1048576
        })
    ));
    assert!(matches!(
        parse_mux_control(r#"{"vfd":7,"ack":12}"#),
        Some(MuxControl::Ack { vfd: 7, ack: 12 })
    ));
    assert!(matches!(
        parse_mux_control(r#"{"vfd":7,"fin":1}"#),
        Some(MuxControl::Fin {
            vfd: 7,
            error: None
        })
    ));
    assert!(matches!(
        parse_mux_control(r#"{"vfd":7,"fin":1,"error":"selesai"}"#),
        Some(MuxControl::Fin {
            vfd: 7,
            error: Some(_)
        })
    ));
    assert!(matches!(
        parse_mux_control(r#"{"vfd":7,"lain":1}"#),
        Some(MuxControl::Unknown { vfd: 7 })
    ));
}

#[test]
fn mux_control_truthiness_seperti_resmi() {
    assert!(matches!(
        parse_mux_control(r#"{"vfd":7,"ack":0}"#),
        Some(MuxControl::Unknown { vfd: 7 })
    ));
    assert!(matches!(
        parse_mux_control(r#"{"vfd":7,"win_size":0,"fin":0}"#),
        Some(MuxControl::Unknown { vfd: 7 })
    ));
    assert!(matches!(
        parse_mux_control(r#"{"vfd":7,"ack":12,"win_size":99}"#),
        Some(MuxControl::Ack { vfd: 7, ack: 12 })
    ));
}

#[test]
fn mux_control_tidak_menelan_envelope_ipc() {
    assert!(parse_mux_control(
        r#"{"type":"ipc_call","cmd":"tun_close","cookie":1,"msg":{"vfd":7}}"#
    )
    .is_none());
    assert!(parse_mux_control(r#"[{"vfd":7}]"#).is_none());
    assert!(parse_mux_control(r#"{"vfd":"tujuh"}"#).is_none());
    assert!(parse_mux_control("bukan json").is_none());
}

#[test]
fn timeline_state_hanya_mengambil_event_baru() {
    let mut state = TimelineState::new(vec![
        TimelinePoint {
            kind: TimelineKind::Init,
            ts: 1,
        },
        TimelinePoint {
            kind: TimelineKind::Dns,
            ts: 2,
        },
    ]);
    assert!(state.take_unreported().is_none());
    state.push(TimelinePoint {
        kind: TimelineKind::Connect,
        ts: 3,
    });
    let events = state.take_unreported().expect("event baru");
    assert_eq!(events, vec![json!({"ev": "connect", "ts": 3})]);
    assert!(state.take_unreported().is_none());
    assert!(!state.all_milestones);
    state.push(TimelinePoint {
        kind: TimelineKind::Dn100kb,
        ts: 10,
    });
    assert!(state.all_milestones);
    let events = state.take_unreported().expect("milestone");
    assert_eq!(events, vec![json!({"ev": "dn_100kb", "ts": 10})]);
}

#[test]
fn destroy_message_menghilangkan_timeline_kosong() {
    let mut clean = TimelineState::new(vec![TimelinePoint {
        kind: TimelineKind::Init,
        ts: 1,
    }]);
    assert_eq!(destroy_message(4, &mut clean), json!({"vfd": 4}));
    clean.push(TimelinePoint {
        kind: TimelineKind::Dn1b,
        ts: 5,
    });
    assert_eq!(
        destroy_message(4, &mut clean),
        json!({"vfd": 4, "timeline": [{"ev": "dn_1b", "ts": 5}]})
    );
    assert_eq!(fin_text(9), r#"{"vfd":9,"fin":1}"#);
}

fn session_uji() -> Session {
    let config = TunnelConfig {
        route: Route::Direct,
        allow_loopback_targets: false,
        tls: TlsConfig::new(None).expect("tls"),
        logger: Arc::new(Logger::new(LogLevel::Error, LogFormat::Text)),
        cancel: CancellationToken::new(),
        uuid: "uji-uuid".to_owned(),
        cid: "uji-cid".to_owned(),
        target: Target::new("127.0.0.1", 443, "localhost"),
        thresholds: None,
        stats: RelayStats::new(),
        permit: Arc::new(Semaphore::new(1))
            .try_acquire_owned()
            .expect("permit"),
        pool: None,
        activity: WorkerActivity::new(),
        pcq: PcqConfig::default(),
    };
    let (egress, _ready) = Egress::new(config.pcq);
    let (events, _rx) = mpsc::channel(4);
    Session::new(&config, egress, events)
}

fn opening(use_ack: bool) -> StreamOptions {
    StreamOptions {
        use_ack,
        win_size: if use_ack { Some(1_572_864) } else { None },
    }
}

#[test]
fn event_buka_lama_diabaikan_setelah_vfd_dipakai_ulang() {
    let mut session = session_uji();
    let lama = session.register_opening(Some(7), opening(true));
    session.close_vfd(7);
    let baru = session.register_opening(Some(7), opening(true));
    assert_ne!(lama, baru);
    assert!(session.claim_opening(lama).is_none());
    let claimed = session.claim_opening(baru).expect("klaim generasi baru");
    assert_eq!(claimed.requested_vfd, Some(7));
    assert!(claimed.use_ack);
    assert_eq!(claimed.advertised_win_size, 1_572_864);
    assert!(session.claim_opening(baru).is_none());
    assert!(session.opening.is_empty());
}

#[test]
fn tutup_saat_membuka_membatalkan_klaim_generasi() {
    let mut session = session_uji();
    let generation = session.register_opening(Some(9), opening(false));
    session.close_vfd(9);
    assert!(session.claim_opening(generation).is_none());
    let ulang = session.register_opening(Some(9), opening(false));
    assert_ne!(generation, ulang);
    assert!(session.claim_opening(ulang).is_some());
}

#[test]
fn vfd_auto_mulai_dua_dan_melewati_vfd_eksplisit() {
    let mut session = session_uji();
    assert_eq!(session.resolve_vfd(None), Some(2));
    assert_eq!(session.resolve_vfd(None), Some(3));
    session.last_vfd = 1;
    let _ = session.register_opening(Some(2), opening(false));
    assert_eq!(session.resolve_vfd(None), Some(3));
    assert_eq!(session.resolve_vfd(Some(9)), Some(9));
}

#[tokio::test]
async fn jumlah_stream_aktif_naik_dan_turun_dengan_siklus_hidup() {
    let mut session = session_uji();
    let stats = session.stats.clone();
    let (socket, _peer) = tokio::io::duplex(1024);
    session.attach_tcp(
        7,
        Box::new(socket),
        false,
        DEFAULT_WIN_SIZE,
        TimelineState::new(Vec::new()),
    );
    tokio::task::yield_now().await;
    assert_eq!(stats.active_streams(), 1);
    session.close_vfd(7);
    assert_eq!(stats.active_streams(), 0);
    let (socket, _peer) = tokio::io::duplex(1024);
    session.attach_tcp(
        8,
        Box::new(socket),
        false,
        DEFAULT_WIN_SIZE,
        TimelineState::new(Vec::new()),
    );
    assert_eq!(stats.active_streams(), 1);
    drop(session);
    assert_eq!(stats.active_streams(), 0);
}

#[tokio::test]
async fn frame_pertama_use_ack_mengumumkan_win_size_sekali() {
    let mut session = session_uji();
    let (socket, _peer) = tokio::io::duplex(1024);
    session.attach_tcp(
        3,
        Box::new(socket),
        true,
        1_572_864,
        TimelineState::new(Vec::new()),
    );
    let mut frame = Vec::new();
    MuxFrame::encode_into(3, b"halo", &mut frame);
    session.handle_binary(&frame);
    assert_eq!(
        session.outbox.pop_front().as_deref(),
        Some(r#"{"vfd":3,"win_size":1572864}"#)
    );
    session.handle_binary(&frame);
    assert!(session.outbox.is_empty());
    session.handle_binary(b"\0\0\0\x01");
    assert!(session.outbox.is_empty());
}

#[tokio::test]
async fn frame_owned_dipakai_ulang_dan_mengumumkan_win_size() {
    let mut session = session_uji();
    let (socket, mut peer) = tokio::io::duplex(1024);
    session.attach_tcp(
        4,
        Box::new(socket),
        true,
        1_572_864,
        TimelineState::new(Vec::new()),
    );
    session.handle_binary_owned(MuxFrame::encode(4, b"halo"));
    assert_eq!(
        session.outbox.pop_front().as_deref(),
        Some(r#"{"vfd":4,"win_size":1572864}"#)
    );
    let mut read = [0_u8; 4];
    tokio::time::timeout(
        Duration::from_secs(1),
        tokio::io::AsyncReadExt::read_exact(&mut peer, &mut read),
    )
    .await
    .expect("baca payload owned")
    .expect("data");
    assert_eq!(&read, b"halo");
    session.handle_binary_owned(MuxFrame::encode(4, b"hai"));
    assert!(session.outbox.is_empty());
    session.handle_binary_owned(vec![0; 7]);
    assert!(session.outbox.is_empty());
}

#[tokio::test]
async fn fin_peer_menutup_stream_dan_mengirim_destroy() {
    let mut session = session_uji();
    let (socket, _peer) = tokio::io::duplex(1024);
    session.attach_tcp(
        5,
        Box::new(socket),
        true,
        DEFAULT_WIN_SIZE,
        TimelineState::new(vec![TimelinePoint {
            kind: TimelineKind::Connect,
            ts: 7,
        }]),
    );
    assert!(session.handle_text(r#"{"vfd":5,"fin":1}"#).is_ok());
    assert!(!session.streams.contains_key(&5));
    assert_eq!(
        session.outbox.pop_front().as_deref(),
        Some(r#"{"vfd":5,"fin":1}"#)
    );
    let destroy = session.outbox.pop_front().expect("tun_destroy");
    assert!(destroy.contains("\"cmd\":\"tun_destroy\""));
    assert!(destroy.contains("\"msg\":{\"vfd\":5}"));
    assert!(session.handle_text(r#"{"vfd":5,"fin":1}"#).is_ok());
    assert!(session.outbox.is_empty());
}

#[test]
fn teks_bukan_envelope_maupun_mux_control_ditolak() {
    let mut session = session_uji();
    assert!(session.handle_text("bukan json").is_err());
    assert!(session.handle_text(r#"{"vfd":"x"}"#).is_err());
    assert!(session.handle_text(r#"{"vfd":1,"ack":1}"#).is_ok());
    assert!(session.outbox.is_empty());
}

#[tokio::test]
async fn tutup_vfd_membatalkan_task_buka_terlacak() {
    let mut session = session_uji();
    let generation = session.register_opening(Some(13), opening(false));
    let abort = session.control_tasks.spawn(std::future::pending::<()>());
    if let Some(entry) = session.opening.get_mut(&generation) {
        entry.abort = Some(abort);
    }
    session.close_vfd(13);
    let joined = tokio::time::timeout(Duration::from_secs(1), session.control_tasks.join_next())
        .await
        .expect("task kontrol harus segera dibatalkan")
        .expect("join handle");
    let error = joined.expect_err("task dibatalkan");
    assert!(error.is_cancelled());
    assert!(session.opening.is_empty());
}

#[tokio::test]
async fn shutdown_membatalkan_dan_membersihkan_task_kontrol() {
    let mut session = session_uji();
    let generation = session.register_opening(Some(15), opening(false));
    let abort = session.control_tasks.spawn(std::future::pending::<()>());
    if let Some(entry) = session.opening.get_mut(&generation) {
        entry.abort = Some(abort);
    }
    let _ = session.control_tasks.spawn(std::future::pending::<()>());
    session.shutdown().await;
    assert!(session.control_tasks.is_empty());
    assert!(session.opening.is_empty());
}

#[tokio::test]
async fn dns_dilacak_dalam_task_kontrol_dan_dibatasi() {
    let mut session = session_uji();
    assert_eq!(session.control_tasks.len(), 0);
    let reply = session
        .handle_text(r#"{"type":"ipc_call","cmd":"dns","cookie":1,"msg":{}}"#)
        .expect("handle dns");
    assert!(reply.is_none());
    assert_eq!(session.control_tasks.len(), 1);
    session.dns_permits = Arc::new(Semaphore::new(0));
    let reply = session
        .handle_text(r#"{"type":"ipc_call","cmd":"dns","cookie":9,"msg":{"domain":"example.com"}}"#)
        .expect("balasan dns")
        .expect("reply langsung");
    assert!(reply.contains(r#""err":"DNS failed""#));
    assert_eq!(session.control_tasks.len(), 1);
    session.shutdown().await;
    assert!(session.control_tasks.is_empty());
}
