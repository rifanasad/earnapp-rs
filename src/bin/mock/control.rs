use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use earnappd::proto::envelope::{Envelope, MessageType};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Instant};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::{HeaderValue, Response as HttpResponse, StatusCode};
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_tungstenite::{accept_hdr_async_with_config, WebSocketStream};

use crate::state::{Context, ControlMode};

type ServerWs = WebSocketStream<TlsStream<TcpStream>>;
type ServerSink = SplitSink<ServerWs, Message>;
type ServerStream = SplitStream<ServerWs>;
type WsResult<T> = std::result::Result<T, ()>;

enum Wait {
    Closed,
    Timeout,
    Error,
}

pub async fn serve(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    ctx: Arc<Context>,
    service: &'static str,
) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        ctx.events
            .emit("accept_service", json!({"service": service}));
        let acceptor = acceptor.clone();
        let ctx = Arc::clone(&ctx);
        tokio::spawn(async move {
            if let Err(error) = handle_connection(stream, acceptor, ctx).await {
                eprintln!("mock control error: {error}");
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
    let callback = |request: &Request,
                    mut response: Response|
     -> std::result::Result<Response, ErrorResponse> {
        let origin_ok = request
            .headers()
            .get("origin")
            .and_then(|value| value.to_str().ok())
            == Some("https://client.earnapp.com");
        let token_ok = request
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.split(',').any(|part| part.trim() == "x-token"));
        if !origin_ok || !token_ok {
            let mut rejected = HttpResponse::<Option<String>>::new(None);
            *rejected.status_mut() = StatusCode::FORBIDDEN;
            return Err(rejected);
        }
        response.headers_mut().insert(
            "Sec-WebSocket-Protocol",
            HeaderValue::from_static("x-token"),
        );
        Ok(response)
    };
    let ws = match timeout(
        Duration::from_secs(5),
        accept_hdr_async_with_config(tls, callback, None),
    )
    .await
    {
        Ok(Ok(ws)) => ws,
        _ => {
            ctx.events.emit("control_handshake_rejected", json!({}));
            return Ok(());
        }
    };
    if run_session(ws, Arc::clone(&ctx)).await.is_err() {
        ctx.events.emit("control_session_error", json!({}));
    }
    Ok(())
}

async fn run_session(ws: ServerWs, ctx: Arc<Context>) -> WsResult<()> {
    let (mut sink, mut stream) = ws.split();
    let init_msg = if ctx.scenario == crate::state::Scenario::NoExtIp {
        json!({})
    } else {
        let special_ext_ip = matches!(
            ctx.scenario,
            crate::state::Scenario::ExtIpReject
                | crate::state::Scenario::ExtIpGeoFail
                | crate::state::Scenario::ExtIpMismatch
                | crate::state::Scenario::ExtIpRotated
        );
        let ext_ip = if special_ext_ip && ctx.ext_ip_seen.load(Ordering::SeqCst) == 0 {
            "203.0.113.7"
        } else {
            "127.0.0.1"
        };
        json!({"ext_ip": ext_ip})
    };
    ctx.events.emit("tunnel_init_sent", init_msg.clone());
    send_call(&mut sink, 1, "tunnel_init", init_msg).await?;
    match wait_result(&mut stream, &ctx, 1, Duration::from_secs(10)).await {
        Ok(_) => {}
        Err(Wait::Closed) => {
            ctx.events.emit("control_non_worker", json!({}));
            return Ok(());
        }
        Err(_) => return Ok(()),
    }
    let index = ctx.real_control_sessions.fetch_add(1, Ordering::SeqCst);
    ctx.events
        .emit("control_worker_session", json!({"session": index}));
    let mode = match ctx.scenario {
        crate::state::Scenario::IdleWorker => ControlMode::Idle,
        _ if index == 0 => ctx.scenario.control_mode(),
        _ => ControlMode::Normal,
    };
    match mode {
        ControlMode::DeclineFirst => return decline(sink, stream, &ctx).await,
        ControlMode::RedirectFirst => return redirect(&mut sink, &mut stream, &ctx).await,
        ControlMode::AbruptFirst => {
            ctx.events.emit("abrupt_drop", json!({}));
            drop(sink);
            drop(stream);
            return Ok(());
        }
        ControlMode::Idle | ControlMode::Normal => {}
    }
    send_call(
        &mut sink,
        2,
        "cid_set",
        json!({"cid": format!("cid-mock-{}", ctx.ports.agent)}),
    )
    .await?;
    let _ = wait_result(&mut stream, &ctx, 2, Duration::from_secs(10)).await;
    send_call(&mut sink, 3, "status_get", Value::Null).await?;
    let _ = wait_result(&mut stream, &ctx, 3, Duration::from_secs(10)).await;
    if mode != ControlMode::Idle {
        send_call(
            &mut sink,
            4,
            "connect",
            json!({"host": "localhost", "port": ctx.ports.agent, "servername": "localhost"}),
        )
        .await?;
        let _ = wait_result(&mut stream, &ctx, 4, Duration::from_secs(10)).await;
        ctx.events
            .emit("connect_requested", json!({"port": ctx.ports.agent}));
    }
    keepalive(sink, stream, &ctx).await
}

async fn redirect(sink: &mut ServerSink, stream: &mut ServerStream, ctx: &Context) -> WsResult<()> {
    send_call(sink, 2, "cid_set", json!({"cid": "cid-redirect"})).await?;
    let _ = wait_result(stream, ctx, 2, Duration::from_secs(10)).await;
    send_call(sink, 3, "status_get", Value::Null).await?;
    let _ = wait_result(stream, ctx, 3, Duration::from_secs(10)).await;
    let host = format!("localhost:{}", ctx.ports.redirect);
    send_call(sink, 4, "tunnel_redirect", json!({"host": host})).await?;
    let _ = wait_result(stream, ctx, 4, Duration::from_secs(10)).await;
    ctx.events.emit("redirect_sent", json!({"host": host}));
    Ok(())
}

const DECLINE_COOLDOWN_MS: u64 = 500;

async fn decline(mut sink: ServerSink, mut stream: ServerStream, ctx: &Context) -> WsResult<()> {
    let post = Envelope::post(
        "tunnel_init_decline",
        json!({
            "ip": "127.0.0.1",
            "reason": "mock decline",
            "cooldown_ms": DECLINE_COOLDOWN_MS
        }),
    );
    send_envelope(&mut sink, &post).await?;
    ctx.events
        .emit("decline_sent", json!({"cooldown_ms": DECLINE_COOLDOWN_MS}));
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(());
        }
        match timeout(left, stream.next()).await {
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => {
                ctx.events.emit("decline_closed", json!({}));
                return Ok(());
            }
            Ok(Some(Ok(_))) => {}
            Err(_) => return Ok(()),
        }
    }
}

async fn keepalive(mut sink: ServerSink, mut stream: ServerStream, ctx: &Context) -> WsResult<()> {
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    ticker.tick().await;
    let silent = ctx.scenario == crate::state::Scenario::SupervisorStall;
    let mut cookie = 5_i64;
    loop {
        tokio::select! {
            _ = ticker.tick(), if !silent => {
                send_call(&mut sink, cookie, "status_get", Value::Null).await?;
                cookie = cookie.saturating_add(1);
            }
            message = stream.next() => {
                match message {
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(envelope) = Envelope::parse(text.as_bytes()) {
                            let _ = handle_incoming(&envelope, ctx, None);
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return Ok(()),
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}

fn handle_incoming(envelope: &Envelope, ctx: &Context, expected: Option<i64>) -> bool {
    match (envelope.kind, envelope.cmd.as_str()) {
        (MessageType::IpcPost, "status_send") => {
            let cid = envelope.msg.get("cid").cloned().unwrap_or(Value::Null);
            ctx.events.emit("heartbeat_received", json!({"cid": cid}));
        }
        (MessageType::IpcResult, "status_get") => {
            ctx.events.emit(
                "status_result",
                json!({
                    "idle": envelope.msg.get("idle").cloned().unwrap_or(Value::Null),
                    "battery_level": envelope.msg.get("battery_level").cloned().unwrap_or(Value::Null),
                }),
            );
        }
        _ => {}
    }
    expected
        .is_some_and(|cookie| envelope.kind == MessageType::IpcResult && envelope.cookie == cookie)
}

async fn wait_result(
    stream: &mut ServerStream,
    ctx: &Context,
    cookie: i64,
    wait: Duration,
) -> std::result::Result<Envelope, Wait> {
    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Wait::Timeout);
        }
        match timeout(left, stream.next()).await {
            Err(_) => return Err(Wait::Timeout),
            Ok(None) => return Err(Wait::Closed),
            Ok(Some(Err(_))) => return Err(Wait::Error),
            Ok(Some(Ok(Message::Close(_)))) => return Err(Wait::Closed),
            Ok(Some(Ok(Message::Text(text)))) => {
                let Ok(envelope) = Envelope::parse(text.as_bytes()) else {
                    continue;
                };
                if handle_incoming(&envelope, ctx, Some(cookie)) {
                    return Ok(envelope);
                }
            }
            Ok(Some(Ok(_))) => {}
        }
    }
}

async fn send_call(sink: &mut ServerSink, cookie: i64, cmd: &str, msg: Value) -> WsResult<()> {
    let envelope = Envelope {
        kind: MessageType::IpcCall,
        cmd: cmd.to_owned(),
        cookie,
        msg,
    };
    send_envelope(sink, &envelope).await
}

async fn send_envelope(sink: &mut ServerSink, envelope: &Envelope) -> WsResult<()> {
    let bytes = envelope.to_vec().map_err(|_| ())?;
    let text = String::from_utf8(bytes).map_err(|_| ())?;
    sink.send(Message::Text(text.into())).await.map_err(|_| ())
}
