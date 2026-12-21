use std::sync::Arc;
use std::time::Duration;

use earnappd::proto::envelope::{Envelope, MessageType};
use earnappd::proto::mux::MuxFrame;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::{timeout, Instant};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_tungstenite::WebSocketStream;

use crate::state::{AgentMode, Context};

type ServerWs = WebSocketStream<TlsStream<TcpStream>>;
type ServerSink = SplitSink<ServerWs, Message>;
type ServerStream = SplitStream<ServerWs>;
type WsResult<T> = std::result::Result<T, ()>;

pub async fn serve(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    ctx: Arc<Context>,
) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        ctx.events
            .emit("accept_service", json!({"service": "agent"}));
        let acceptor = acceptor.clone();
        let ctx = Arc::clone(&ctx);
        tokio::spawn(async move {
            if let Err(error) = handle_connection(stream, acceptor, ctx).await {
                eprintln!("mock agent error: {error}");
            }
        });
    }
}

async fn handle_connection(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    ctx: Arc<Context>,
) -> std::io::Result<()> {
    let tls = match timeout(Duration::from_secs(5), acceptor.accept(stream)).await {
        Ok(Ok(tls)) => tls,
        _ => return Ok(()),
    };
    let ws = match timeout(Duration::from_secs(5), tokio_tungstenite::accept_async(tls)).await {
        Ok(Ok(ws)) => ws,
        _ => {
            ctx.events.emit("agent_handshake_failed", json!({}));
            return Ok(());
        }
    };
    let (sink, stream) = ws.split();
    if run_session(sink, stream, Arc::clone(&ctx)).await.is_err() {
        ctx.events.emit("agent_session_error", json!({}));
    }
    Ok(())
}

async fn run_session(
    mut sink: ServerSink,
    mut stream: ServerStream,
    ctx: Arc<Context>,
) -> WsResult<()> {
    ctx.events.emit("agent_session", json!({}));
    send_call(&mut sink, 101, "tunnel_init", json!({})).await?;
    let reply = wait_result(&mut stream, 101, Duration::from_secs(5)).await?;
    ctx.events.emit(
        "agent_init_result",
        json!({
            "has_cid": reply
                .msg
                .get("cid")
                .and_then(Value::as_str)
                .is_some_and(|cid| !cid.is_empty())
        }),
    );
    send_call(&mut sink, 102, "status_get", Value::Null).await?;
    let status = wait_result(&mut stream, 102, Duration::from_secs(5)).await?;
    ctx.events.emit(
        "agent_status_result",
        json!({"idle": status.msg.get("idle").cloned().unwrap_or(Value::Null)}),
    );
    send_call(&mut sink, 103, "dns", json!({"domain": "localhost"})).await?;
    let dns = wait_result(&mut stream, 103, Duration::from_secs(5)).await?;
    let dns_ok = dns
        .msg
        .get("res")
        .and_then(Value::as_array)
        .is_some_and(|items| !items.is_empty());
    ctx.events.emit("agent_dns", json!({"ok": dns_ok}));
    send_call(
        &mut sink,
        104,
        "tun",
        json!({
            "cid": "cid-mock",
            "dns_opt": {"hostname": "localhost"},
            "host": "localhost",
            "port": ctx.ports.echo,
            "stream_opt": {"use_ack": true, "win_size": 1572864},
            "vfd": 1
        }),
    )
    .await?;
    let tun = wait_result(&mut stream, 104, Duration::from_secs(5)).await?;
    let timeline_ok = timeline_names_ok(&tun.msg, &["init", "dns", "connect"]);
    let sock_opt = tun.msg.get("sock_opt");
    let sock_opt_ok = sock_opt
        .and_then(|value| value.get("port"))
        .and_then(Value::as_u64)
        == Some(u64::from(ctx.ports.echo))
        && sock_opt
            .and_then(|value| value.get("host"))
            .and_then(Value::as_str)
            .is_some_and(|host| host.parse::<std::net::IpAddr>().is_ok());
    let open_ok =
        tun.msg.get("vfd").and_then(Value::as_u64) == Some(1) && timeline_ok && sock_opt_ok;
    ctx.events.emit(
        "agent_tun_open",
        json!({
            "ok": open_ok,
            "timeline_ok": timeline_ok,
            "sock_opt_ok": sock_opt_ok
        }),
    );
    if !open_ok {
        let _ = sink.close().await;
        return Ok(());
    }
    match ctx.scenario.agent_mode() {
        AgentMode::Normal => normal(sink, stream, &ctx).await,
        AgentMode::Oversize => oversize(sink, stream, &ctx).await,
        AgentMode::Slow => slow(sink, stream, &ctx).await,
        AgentMode::Streams => streams(sink, stream, &ctx).await,
    }
}

async fn normal(mut sink: ServerSink, mut stream: ServerStream, ctx: &Context) -> WsResult<()> {
    let payload = b"hello-earnapp-mock\x00\x01\xff".to_vec();
    send_frame(&mut sink, 1, &payload).await?;
    let mut seen = ControlSeen::default();
    let echoed = wait_frame_seen(&mut stream, 1, Duration::from_secs(5), &mut seen).await?;
    let echo_ok = echoed == payload;
    let win_size_ok = seen
        .win_size
        .iter()
        .any(|(vfd, size)| *vfd == 1 && *size == 1_572_864);
    let ack_ok = seen.has_ack(1, payload.len() as u64)
        || wait_for_ack(&mut stream, 1, payload.len() as u64, Duration::from_secs(3)).await;
    let echo_ok = echo_ok && win_size_ok && ack_ok;
    ctx.events.emit(
        "agent_echo",
        json!({
            "ok": echo_ok,
            "len": echoed.len(),
            "win_size_ok": win_size_ok,
            "ack_ok": ack_ok
        }),
    );
    if !echo_ok {
        let _ = sink.close().await;
        return Ok(());
    }
    let mut negative = true;
    // UDP didukung: bingkai 2-byte big-endian + payload harus dipantulkan echo UDP.
    send_call(
        &mut sink,
        105,
        "tun",
        json!({"host": "localhost", "port": ctx.ports.udp_echo, "vfd": 2, "transport": "udp"}),
    )
    .await?;
    let reply = wait_result(&mut stream, 105, Duration::from_secs(5)).await?;
    let mut udp_ok = reply.msg.get("vfd").and_then(Value::as_u64) == Some(2);
    if udp_ok {
        let payload = b"udp-mock-ping";
        let mut framed = Vec::with_capacity(payload.len() + 2);
        framed.extend_from_slice(&u16::try_from(payload.len()).unwrap_or(0).to_be_bytes());
        framed.extend_from_slice(payload);
        send_frame(&mut sink, 2, &framed).await?;
        let echoed = wait_frame(&mut stream, 2, Duration::from_secs(5))
            .await
            .unwrap_or_default();
        udp_ok = echoed == framed;
    }
    ctx.events.emit("agent_udp", json!({"ok": udp_ok}));
    negative &= udp_ok;
    send_call(&mut sink, 130, "tun_close", json!({"vfd": 2})).await?;
    let _ = wait_result(&mut stream, 130, Duration::from_secs(5)).await;
    send_call(
        &mut sink,
        106,
        "tun",
        json!({"host": "", "port": 0, "vfd": 2, "transport": "tcp"}),
    )
    .await?;
    let reply = wait_result(&mut stream, 106, Duration::from_secs(5)).await?;
    negative &= reply.msg.get("err").and_then(Value::as_str) == Some("bad tun request");
    send_call(
        &mut sink,
        107,
        "tun",
        json!({"host": "127.0.0.1", "port": 1, "vfd": 2, "transport": "tcp"}),
    )
    .await?;
    let reply = wait_result(&mut stream, 107, Duration::from_secs(8)).await?;
    negative &= reply
        .msg
        .get("err")
        .and_then(Value::as_str)
        .is_some_and(|err| err.starts_with("Connection failed:"));
    send_call(
        &mut sink,
        108,
        "tun",
        json!({"host": "localhost", "port": ctx.ports.echo, "vfd": 1, "transport": "tcp"}),
    )
    .await?;
    let reply = wait_result(&mut stream, 108, Duration::from_secs(5)).await?;
    negative &= reply.msg.get("err").and_then(Value::as_str) == Some("too many streams");
    for (cookie, body, expected) in [
        (
            120_i64,
            json!({"host": "localhost", "port": 25, "vfd": 3, "transport": "tcp"}),
            "Blocked port 25",
        ),
        (
            121,
            json!({"host": "10.0.0.1", "port": 443, "vfd": 3, "transport": "tcp"}),
            "Blocked IP 10.0.0.1",
        ),
        (
            122,
            json!({"host": "54.1.2.3", "port": 25, "vfd": 3, "transport": "tcp"}),
            "Blocked port 25",
        ),
    ] {
        send_call(&mut sink, cookie, "tun", body).await?;
        let reply = wait_result(&mut stream, cookie, Duration::from_secs(8)).await?;
        negative &= reply.msg.get("err").and_then(Value::as_str) == Some(expected);
    }
    // Frame kontrol mux (ack/win_size) tidak boleh mematikan tunnel atau stream.
    send_text_raw(&mut sink, r#"{"vfd":1,"ack":4096}"#).await?;
    send_text_raw(&mut sink, r#"{"vfd":1,"win_size":1048576}"#).await?;
    let alive_payload = b"mux-control-alive".to_vec();
    send_frame(&mut sink, 1, &alive_payload).await?;
    let mut alive_seen = ControlSeen::default();
    let echoed = wait_frame_seen(&mut stream, 1, Duration::from_secs(5), &mut alive_seen).await?;
    negative &= echoed == alive_payload;
    // `fin` hanya menutup stream vfd itu secara lokal; klien membalas fin dan
    // mengirim ipc_post `tun_destroy`; tunnel tetap hidup.
    send_text_raw(&mut sink, r#"{"vfd":1,"fin":1}"#).await?;
    let mut fin_seen = ControlSeen::default();
    let closed = wait_destroy(&mut stream, 1, Duration::from_secs(5), &mut fin_seen).await;
    negative &= closed && fin_seen.fin.contains(&1);
    send_text_raw(
        &mut sink,
        r#"{"type":"ipc_call","cmd":"status_get","cookie":123,"arg":[null]}"#,
    )
    .await?;
    negative &= wait_result(&mut stream, 123, Duration::from_secs(5))
        .await
        .is_ok();
    send_text_raw(&mut sink, r#"{"cmd":"status_get","cookie":124}"#).await?;
    negative &= wait_result(&mut stream, 124, Duration::from_secs(5))
        .await
        .is_ok();
    send_call(
        &mut sink,
        125,
        "tun",
        json!({"host": "localhost", "port": ctx.ports.echo, "vfd": 1, "transport": "tcp"}),
    )
    .await?;
    let reopened = wait_result(&mut stream, 125, Duration::from_secs(5)).await?;
    negative &= reopened.msg.get("vfd").and_then(Value::as_u64) == Some(1)
        && timeline_names_ok(&reopened.msg, &["init", "dns", "connect"]);
    send_call(&mut sink, 109, "tun_close", json!({"vfd": 1})).await?;
    let mut close_seen = ControlSeen::default();
    let close_reply = wait_result_seen(&mut stream, 109, Duration::from_secs(5), &mut close_seen)
        .await
        .is_ok();
    let destroyed = close_seen.destroys.contains(&1)
        || wait_destroy(&mut stream, 1, Duration::from_secs(3), &mut close_seen).await;
    negative &= close_reply && destroyed;
    ctx.events.emit("agent_negative", json!({"ok": negative}));
    ctx.events.emit("tun_close_sent", json!({}));
    let _ = sink.close().await;
    ctx.events
        .emit("agent_done", json!({"ok": echo_ok && negative}));
    Ok(())
}

async fn oversize(mut sink: ServerSink, mut stream: ServerStream, ctx: &Context) -> WsResult<()> {
    let stream_payload = vec![0x5a_u8; 300 * 1024];
    send_frame(&mut sink, 1, &stream_payload).await?;
    ctx.events
        .emit("oversize_stream_sent", json!({"len": stream_payload.len()}));
    let mut closed_seen = ControlSeen::default();
    let tuned = wait_destroy(&mut stream, 1, Duration::from_secs(5), &mut closed_seen).await;
    let fin_sent = closed_seen.fin.contains(&1);
    ctx.events.emit(
        "oversize_stream",
        json!({"tun_destroy": tuned, "fin": fin_sent}),
    );
    send_call(&mut sink, 110, "status_get", Value::Null).await?;
    let alive = wait_result(&mut stream, 110, Duration::from_secs(5))
        .await
        .is_ok();
    ctx.events.emit("oversize_alive", json!({"ok": alive}));
    let payload = vec![0x5a_u8; 1024 * 1024 + 64];
    let sent = send_frame(&mut sink, 1, &payload).await.is_ok();
    ctx.events
        .emit("oversize_sent", json!({"len": payload.len(), "sent": sent}));
    let closed = matches!(
        timeout(Duration::from_secs(5), stream.next()).await,
        Ok(None) | Ok(Some(Err(_))) | Ok(Some(Ok(Message::Close(_))))
    );
    ctx.events.emit("oversize_after", json!({"closed": closed}));
    let _ = sink.close().await;
    Ok(())
}

async fn slow(mut sink: ServerSink, mut stream: ServerStream, ctx: &Context) -> WsResult<()> {
    let chunk = 16 * 1024;
    let batch = 4_usize;
    let batches = 32_usize;
    let total = chunk * batch * batches;
    let mut sent = Vec::with_capacity(total);
    let mut received = Vec::with_capacity(total);
    let mut seen = ControlSeen::default();
    let mut good = true;
    'outer: for batch_index in 0..batches {
        for offset in 0..batch {
            let index = batch_index * batch + offset;
            let byte = u8::try_from(index % 251).unwrap_or(0);
            let payload = vec![byte; chunk];
            sent.extend_from_slice(&payload);
            if send_frame(&mut sink, 1, &payload).await.is_err() {
                good = false;
                break 'outer;
            }
        }
        let target = sent.len();
        let deadline = Instant::now() + Duration::from_secs(10);
        while received.len() < target && Instant::now() < deadline {
            match wait_frame_seen(&mut stream, 1, Duration::from_secs(5), &mut seen).await {
                Ok(payload) => {
                    received.extend_from_slice(&payload);
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Err(_) => {
                    good = false;
                    break 'outer;
                }
            }
        }
        if received.len() < target {
            good = false;
            break;
        }
    }
    let equal = received == sent;
    let timeline_ok = seen.reports.iter().any(|(vfd, events)| {
        *vfd == 1
            && names_of(events).as_slice() == ["up_1b", "dn_1b", "dn_1kb", "dn_10kb", "dn_100kb"]
    });
    send_text_raw(&mut sink, r#"{"vfd":1,"fin":1}"#).await?;
    let destroyed = wait_destroy(&mut stream, 1, Duration::from_secs(5), &mut seen).await;
    let ok = good && equal && timeline_ok && destroyed;
    ctx.events.emit(
        "slow_result",
        json!({
            "ok": ok,
            "sent": sent.len(),
            "received": received.len(),
            "timeline_ok": timeline_ok,
            "destroyed": destroyed
        }),
    );
    let _ = sink.close().await;
    Ok(())
}

async fn streams(mut sink: ServerSink, mut stream: ServerStream, ctx: &Context) -> WsResult<()> {
    const CHANNELS: u32 = 64;
    const ROUNDS: usize = 8;
    const CHUNK: usize = 16 * 1024;
    let mut opened = 1_u32;
    let mut cookie = 200_i64;
    for vfd in 2..=CHANNELS {
        cookie = cookie.saturating_add(1);
        send_call(
            &mut sink,
            cookie,
            "tun",
            json!({
                "host": "localhost",
                "port": ctx.ports.echo,
                "vfd": vfd,
                "stream_opt": {"use_ack": true, "win_size": 1572864}
            }),
        )
        .await?;
        let Ok(reply) = wait_result(&mut stream, cookie, Duration::from_secs(5)).await else {
            break;
        };
        if reply.msg.get("vfd").and_then(Value::as_u64) != Some(u64::from(vfd)) {
            break;
        }
        opened = vfd;
    }
    if opened != CHANNELS {
        ctx.events.emit(
            "stream_bench_result",
            json!({
                "ok": false,
                "opened": opened,
                "streams": CHANNELS,
                "sent_bytes": 0,
                "received_bytes": 0,
                "mismatches": 0
            }),
        );
        let _ = sink.close().await;
        return Ok(());
    }
    let (sender, mut receiver) = mpsc::unbounded_channel::<(u32, Vec<u8>, Instant)>();
    let reader = tokio::spawn(async move {
        loop {
            match stream.next().await {
                Some(Ok(Message::Binary(bytes))) => {
                    let arrived = Instant::now();
                    if let Some(frame) = MuxFrame::decode(&bytes) {
                        if sender.send((frame.vfd, frame.payload, arrived)).is_err() {
                            break;
                        }
                    }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(_)) => {}
            }
        }
    });
    let channels = usize::try_from(CHANNELS).unwrap_or(0);
    let round_bytes = CHUNK.saturating_mul(channels);
    let mut sent_bytes = 0_usize;
    let mut received_bytes = 0_usize;
    let mut mismatches = 0_usize;
    let mut latencies = Vec::with_capacity(channels.saturating_mul(ROUNDS));
    let started = Instant::now();
    let mut good = true;
    'rounds: for round in 0..ROUNDS {
        let mut pending: Vec<Option<Instant>> = vec![None; channels];
        let mut per_stream = vec![0_usize; channels];
        for vfd in 1..=CHANNELS {
            let Ok(index) = usize::try_from(vfd.saturating_sub(1)) else {
                good = false;
                break 'rounds;
            };
            let payload = vec![bench_byte(round, vfd); CHUNK];
            let sent_at = Instant::now();
            if send_frame(&mut sink, vfd, &payload).await.is_err() {
                good = false;
                break 'rounds;
            }
            if let Some(slot) = pending.get_mut(index) {
                *slot = Some(sent_at);
            }
            sent_bytes = sent_bytes.saturating_add(CHUNK);
        }
        let mut received_round = 0_usize;
        let deadline = Instant::now() + Duration::from_secs(20);
        while received_round < round_bytes {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                good = false;
                break 'rounds;
            }
            match timeout(left, receiver.recv()).await {
                Ok(Some((vfd, payload, arrived))) => {
                    if !(1..=CHANNELS).contains(&vfd) {
                        continue;
                    }
                    let Ok(index) = usize::try_from(vfd.saturating_sub(1)) else {
                        continue;
                    };
                    let Some(done) = per_stream.get_mut(index) else {
                        continue;
                    };
                    let remaining = CHUNK.saturating_sub(*done);
                    if payload.is_empty() || payload.len() > remaining {
                        mismatches = mismatches.saturating_add(1);
                        good = false;
                        break 'rounds;
                    }
                    let expected = bench_byte(round, vfd);
                    if payload.iter().any(|byte| *byte != expected) {
                        mismatches = mismatches.saturating_add(1);
                    }
                    *done = (*done).saturating_add(payload.len());
                    received_round = received_round.saturating_add(payload.len());
                    received_bytes = received_bytes.saturating_add(payload.len());
                    if *done == CHUNK {
                        if let Some(slot) = pending.get_mut(index) {
                            if let Some(sent_at) = slot.take() {
                                let elapsed = arrived.saturating_duration_since(sent_at);
                                let micros = elapsed.as_micros();
                                latencies.push(u64::try_from(micros).unwrap_or(u64::MAX));
                            }
                        }
                    }
                }
                Ok(None) | Err(_) => {
                    good = false;
                    break 'rounds;
                }
            }
        }
    }
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    latencies.sort_unstable();
    let p50_us = percentile(&latencies, 50);
    let p95_us = percentile(&latencies, 95);
    let expected = round_bytes.saturating_mul(ROUNDS);
    let ok = good && mismatches == 0 && sent_bytes == expected && received_bytes == expected;
    ctx.events.emit(
        "stream_bench_result",
        json!({
            "ok": ok,
            "streams": CHANNELS,
            "rounds": ROUNDS,
            "chunk_bytes": CHUNK,
            "sent_bytes": sent_bytes,
            "received_bytes": received_bytes,
            "mismatches": mismatches,
            "elapsed_ms": elapsed_ms,
            "p50_us": p50_us,
            "p95_us": p95_us,
            "samples": latencies.len()
        }),
    );
    let _ = sink.close().await;
    reader.abort();
    let _ = reader.await;
    Ok(())
}

fn bench_byte(round: usize, vfd: u32) -> u8 {
    let round = u32::try_from(round).unwrap_or(0);
    let value = round.wrapping_add(vfd) % 251;
    u8::try_from(value).unwrap_or(0)
}

fn percentile(sorted: &[u64], percent: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let last = sorted.len().saturating_sub(1);
    let index = last.saturating_mul(percent) / 100;
    sorted.get(index).copied().unwrap_or(0)
}

/// Catatan frame kontrol mux dan `ipc_post` yang dikirim klien selama skenario.
#[derive(Default)]
struct ControlSeen {
    win_size: Vec<(u32, u64)>,
    ack: Vec<(u32, u64)>,
    fin: Vec<u32>,
    reports: Vec<(u32, Vec<Value>)>,
    destroys: Vec<u32>,
}

impl ControlSeen {
    fn observe(&mut self, text: &str) {
        let Ok(value) = serde_json::from_str::<Value>(text) else {
            return;
        };
        if value.get("type").and_then(Value::as_str) == Some("ipc_post") {
            let cmd = value.get("cmd").and_then(Value::as_str);
            let msg = value.get("msg").unwrap_or(&Value::Null);
            let vfd = msg
                .get("vfd")
                .and_then(Value::as_u64)
                .and_then(|vfd| u32::try_from(vfd).ok());
            match (cmd, vfd) {
                (Some("tun_destroy"), Some(vfd)) => self.destroys.push(vfd),
                (Some("tun_report"), Some(vfd)) => {
                    let events = msg
                        .get("timeline")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    self.reports.push((vfd, events));
                }
                _ => {}
            }
            return;
        }
        if value.get("cmd").is_some() || value.get("type").is_some() {
            return;
        }
        let Some(vfd) = value
            .get("vfd")
            .and_then(Value::as_u64)
            .and_then(|vfd| u32::try_from(vfd).ok())
        else {
            return;
        };
        if let Some(win_size) = value
            .get("win_size")
            .and_then(Value::as_u64)
            .filter(|size| *size > 0)
        {
            self.win_size.push((vfd, win_size));
        }
        if let Some(ack) = value
            .get("ack")
            .and_then(Value::as_u64)
            .filter(|ack| *ack > 0)
        {
            self.ack.push((vfd, ack));
        }
        if value.get("fin").is_some_and(|fin| !fin.is_null()) {
            self.fin.push(vfd);
        }
    }

    fn has_ack(&self, vfd: u32, min_ack: u64) -> bool {
        self.ack
            .iter()
            .any(|(seen_vfd, ack)| *seen_vfd == vfd && *ack >= min_ack)
    }
}

fn names_of(events: &[Value]) -> Vec<&str> {
    events
        .iter()
        .filter_map(|event| event.get("ev").and_then(Value::as_str))
        .collect()
}

fn timeline_names_ok(msg: &Value, expected: &[&str]) -> bool {
    let Some(events) = msg.get("timeline").and_then(Value::as_array) else {
        return false;
    };
    names_of(events).as_slice() == expected
        && events
            .iter()
            .all(|event| event.get("ts").and_then(Value::as_u64).is_some())
}

async fn send_frame(sink: &mut ServerSink, vfd: u32, payload: &[u8]) -> WsResult<()> {
    let mut frame = Vec::with_capacity(payload.len() + 8);
    MuxFrame::encode_into(vfd, payload, &mut frame);
    sink.send(Message::Binary(frame.into()))
        .await
        .map_err(|_| ())
}

async fn wait_frame_seen(
    stream: &mut ServerStream,
    vfd: u32,
    wait: Duration,
    seen: &mut ControlSeen,
) -> WsResult<Vec<u8>> {
    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(());
        }
        match timeout(left, stream.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => seen.observe(&text),
            Ok(Some(Ok(Message::Binary(bytes)))) => {
                if let Some(decoded) = MuxFrame::decode(&bytes) {
                    if decoded.vfd == vfd {
                        return Ok(decoded.payload);
                    }
                }
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) | Err(_) => {
                return Err(())
            }
            Ok(Some(Ok(_))) => {}
        }
    }
}

async fn wait_frame(stream: &mut ServerStream, vfd: u32, wait: Duration) -> WsResult<Vec<u8>> {
    let mut seen = ControlSeen::default();
    wait_frame_seen(stream, vfd, wait, &mut seen).await
}

async fn wait_for_ack(stream: &mut ServerStream, vfd: u32, min_ack: u64, wait: Duration) -> bool {
    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        match timeout(left, stream.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => {
                let mut seen = ControlSeen::default();
                seen.observe(&text);
                if seen.has_ack(vfd, min_ack) {
                    return true;
                }
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) | Err(_) => {
                return false;
            }
            Ok(Some(Ok(_))) => {}
        }
    }
}

async fn wait_destroy(
    stream: &mut ServerStream,
    vfd: u32,
    wait: Duration,
    seen: &mut ControlSeen,
) -> bool {
    let deadline = Instant::now() + wait;
    loop {
        if seen.destroys.contains(&vfd) {
            return true;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        match timeout(left, stream.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => seen.observe(&text),
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) | Err(_) => {
                return false;
            }
            Ok(Some(Ok(_))) => {}
        }
    }
}

async fn wait_result_seen(
    stream: &mut ServerStream,
    cookie: i64,
    wait: Duration,
    seen: &mut ControlSeen,
) -> WsResult<Envelope> {
    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(());
        }
        match timeout(left, stream.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => {
                seen.observe(&text);
                let Ok(envelope) = Envelope::parse(text.as_bytes()) else {
                    continue;
                };
                if envelope.kind == MessageType::IpcResult && envelope.cookie == cookie {
                    return Ok(envelope);
                }
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) | Err(_) => {
                return Err(())
            }
            Ok(Some(Ok(_))) => {}
        }
    }
}

async fn wait_result(stream: &mut ServerStream, cookie: i64, wait: Duration) -> WsResult<Envelope> {
    let mut seen = ControlSeen::default();
    wait_result_seen(stream, cookie, wait, &mut seen).await
}

async fn send_text_raw(sink: &mut ServerSink, text: &str) -> WsResult<()> {
    sink.send(Message::Text(text.into())).await.map_err(|_| ())
}

async fn send_call(sink: &mut ServerSink, cookie: i64, cmd: &str, msg: Value) -> WsResult<()> {
    let envelope = Envelope {
        kind: MessageType::IpcCall,
        cmd: cmd.to_owned(),
        cookie,
        msg,
    };
    let bytes = envelope.to_vec().map_err(|_| ())?;
    let text = String::from_utf8(bytes).map_err(|_| ())?;
    sink.send(Message::Text(text.into())).await.map_err(|_| ())
}
