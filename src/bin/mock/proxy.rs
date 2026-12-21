use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use crate::net::{read_request, write_response};
use crate::state::Context;

const USER: &str = "user";
const PASS: &str = "pass";

pub async fn serve_http(
    listener: TcpListener,
    ctx: Arc<Context>,
    require_auth: bool,
    restrict_control: bool,
) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let service = if restrict_control {
            "proxy_bad"
        } else if require_auth {
            "proxy_http_auth"
        } else {
            "proxy_http"
        };
        ctx.events
            .emit("accept_service", json!({"service": service}));
        let ctx = Arc::clone(&ctx);
        tokio::spawn(async move {
            if let Err(error) = handle_http(stream, ctx, require_auth, restrict_control).await {
                eprintln!("mock proxy http error: {error}");
            }
        });
    }
}

async fn handle_http(
    mut stream: TcpStream,
    ctx: Arc<Context>,
    require_auth: bool,
    restrict_control: bool,
) -> std::io::Result<()> {
    let request = match timeout(Duration::from_secs(5), read_request(&mut stream)).await {
        Ok(Ok(Some(request))) => request,
        _ => return Ok(()),
    };
    if request.method != "CONNECT" {
        write_response(
            &mut stream,
            405,
            "Method Not Allowed",
            "text/plain",
            b"CONNECT only",
        )
        .await?;
        return Ok(());
    }
    let target = request.path.clone();
    if require_auth {
        let expected = format!("Basic {}", STANDARD.encode(format!("{USER}:{PASS}")));
        let valid = request
            .headers
            .get("proxy-authorization")
            .is_some_and(|value| value == &expected);
        if !valid {
            ctx.events.emit(
                "proxy_auth_required",
                json!({"service": "http", "target": target.as_str()}),
            );
            let head = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"earnappd-mock\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(head.as_bytes()).await?;
            stream.flush().await?;
            return Ok(());
        }
        ctx.events.emit(
            "proxy_auth_ok",
            json!({"service": "http", "target": target.as_str()}),
        );
    }
    if restrict_control && target != format!("127.0.0.1:{}", ctx.ports.control) {
        ctx.events.emit(
            "proxy_forbidden",
            json!({"service": "http", "target": target.as_str()}),
        );
        write_response(
            &mut stream,
            403,
            "Forbidden",
            "text/plain",
            b"target not allowed",
        )
        .await?;
        return Ok(());
    }
    let mut upstream = match timeout(Duration::from_secs(5), TcpStream::connect(&target)).await {
        Ok(Ok(upstream)) => upstream,
        _ => {
            ctx.events.emit(
                "proxy_connect_failed",
                json!({"service": "http", "target": target.as_str()}),
            );
            write_response(
                &mut stream,
                502,
                "Bad Gateway",
                "text/plain",
                b"connect failed",
            )
            .await?;
            return Ok(());
        }
    };
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    stream.flush().await?;
    ctx.events.emit(
        "proxy_tunnel",
        json!({"service": "http", "target": target.as_str()}),
    );
    let (to_upstream, from_upstream) =
        tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
    ctx.events.emit(
        "proxy_done",
        json!({
            "service": "http",
            "target": target.as_str(),
            "to_upstream": to_upstream,
            "from_upstream": from_upstream
        }),
    );
    Ok(())
}

pub async fn serve_socks(
    listener: TcpListener,
    ctx: Arc<Context>,
    require_auth: bool,
) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        ctx.events
            .emit("accept_service", json!({"service": "proxy_socks"}));
        let ctx = Arc::clone(&ctx);
        tokio::spawn(async move {
            if let Err(error) = handle_socks(stream, ctx, require_auth).await {
                eprintln!("mock proxy socks error: {error}");
            }
        });
    }
}

async fn handle_socks(
    mut stream: TcpStream,
    ctx: Arc<Context>,
    require_auth: bool,
) -> std::io::Result<()> {
    let mut greeting = [0_u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0_u8; usize::from(greeting[1])];
    stream.read_exact(&mut methods).await?;
    if require_auth {
        if !methods.contains(&2) {
            stream.write_all(&[5, 0xff]).await?;
            ctx.events
                .emit("proxy_auth_required", json!({"service": "socks"}));
            return Ok(());
        }
        stream.write_all(&[5, 2]).await?;
        let mut version = [0_u8; 1];
        stream.read_exact(&mut version).await?;
        if version[0] != 1 {
            return Ok(());
        }
        let mut ulen = [0_u8; 1];
        stream.read_exact(&mut ulen).await?;
        let mut username = vec![0_u8; usize::from(ulen[0])];
        stream.read_exact(&mut username).await?;
        let mut plen = [0_u8; 1];
        stream.read_exact(&mut plen).await?;
        let mut password = vec![0_u8; usize::from(plen[0])];
        stream.read_exact(&mut password).await?;
        if username == USER.as_bytes() && password == PASS.as_bytes() {
            stream.write_all(&[1, 0]).await?;
            ctx.events
                .emit("proxy_auth_ok", json!({"service": "socks"}));
        } else {
            stream.write_all(&[1, 1]).await?;
            ctx.events
                .emit("proxy_auth_failed", json!({"service": "socks"}));
            return Ok(());
        }
    } else if methods.contains(&0) {
        stream.write_all(&[5, 0]).await?;
    } else {
        stream.write_all(&[5, 0xff]).await?;
        return Ok(());
    }
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != 5 || header[1] != 1 {
        stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }
    let host = match header[3] {
        1 => {
            let mut address = [0_u8; 4];
            stream.read_exact(&mut address).await?;
            std::net::Ipv4Addr::from(address).to_string()
        }
        3 => {
            let mut length = [0_u8; 1];
            stream.read_exact(&mut length).await?;
            let mut bytes = vec![0_u8; usize::from(length[0])];
            stream.read_exact(&mut bytes).await?;
            String::from_utf8_lossy(&bytes).into_owned()
        }
        _ => {
            stream.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(());
        }
    };
    let mut port_bytes = [0_u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);
    let target = format!("{host}:{port}");
    let mut upstream = match TcpStream::connect(&target).await {
        Ok(upstream) => upstream,
        Err(_) => {
            ctx.events.emit(
                "proxy_connect_failed",
                json!({"service": "socks", "target": target.as_str()}),
            );
            stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(());
        }
    };
    stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
    ctx.events.emit(
        "proxy_tunnel",
        json!({"service": "socks", "target": target.as_str()}),
    );
    let (to_upstream, from_upstream) =
        tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
    ctx.events.emit(
        "proxy_done",
        json!({
            "service": "socks",
            "target": target.as_str(),
            "to_upstream": to_upstream,
            "from_upstream": from_upstream
        }),
    );
    Ok(())
}
