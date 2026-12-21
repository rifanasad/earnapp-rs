use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::net::{read_request, write_response, HttpRequest};
use crate::state::{Context, GeoMode, Scenario};

pub async fn serve(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    ctx: Arc<Context>,
) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        ctx.events.emit("accept_service", json!({"service": "api"}));
        let acceptor = acceptor.clone();
        let ctx = Arc::clone(&ctx);
        tokio::spawn(async move {
            if let Err(error) = handle(stream, acceptor, ctx).await {
                eprintln!("mock api error: {error}");
            }
        });
    }
}

async fn handle(
    stream: tokio::net::TcpStream,
    acceptor: TlsAcceptor,
    ctx: Arc<Context>,
) -> std::io::Result<()> {
    let mut tls = match timeout(Duration::from_secs(5), acceptor.accept(stream)).await {
        Ok(Ok(tls)) => tls,
        _ => return Ok(()),
    };
    let request = match timeout(Duration::from_secs(5), read_request(&mut tls)).await {
        Ok(Ok(Some(request))) => request,
        _ => return Ok(()),
    };
    ctx.events.emit(
        "api_request",
        json!({
            "method": request.method,
            "path": request.path,
            "host": request.headers.get("host"),
            "content_type": request.headers.get("content-type")
        }),
    );
    let (status, reason, content_type, body) = route(&request, &ctx);
    write_response(&mut tls, status, reason, content_type, body.as_bytes()).await
}

fn route(request: &HttpRequest, ctx: &Context) -> (u16, &'static str, &'static str, String) {
    let path = request
        .path
        .split_once('?')
        .map_or(request.path.as_str(), |(base, _)| base);
    let get = request.method == "GET";
    if path == "/install_device" {
        if request.method != "POST" {
            return (
                405,
                "Method Not Allowed",
                "application/json",
                "{}".to_owned(),
            );
        }
        // Semua percobaan registrasi dicatat (untuk menghitung panggilan pada
        // tes skip-if-fresh dan throttling); skenario reg_throttle selalu 429
        // (ADR-0022).
        ctx.events.emit("register_attempt", json!({}));
        if ctx.scenario == Scenario::RegThrottle {
            return (
                429,
                "Too Many Requests",
                "application/json",
                "{\"error\":\"rate limited\"}".to_owned(),
            );
        }
        if valid_registration(&request.body) {
            ctx.events.emit("register_ok", json!({}));
            return (200, "OK", "application/json", "{\"ok\":1}".to_owned());
        }
        return (
            400,
            "Bad Request",
            "application/json",
            "{\"error\":\"invalid registration\"}".to_owned(),
        );
    }
    if path == "/sdk_config_webos.json" && get {
        let body = json!({
            "sharing": {"activity_intervals": {"master": ctx.heartbeat}},
            "idle_metrics": {
                "max_cpu_usage": 90.0,
                "max_mem_usage": 90.0,
                "min_battery": 5.0
            }
        })
        .to_string();
        ctx.events
            .emit("sdk_config_served", json!({"heartbeat": ctx.heartbeat}));
        return (200, "OK", "application/json", body);
    }
    if path == "/geo" || path.starts_with("/geo/") {
        if !get {
            return (
                405,
                "Method Not Allowed",
                "application/json",
                "{}".to_owned(),
            );
        }
        ctx.events.emit(
            "geo_request",
            json!({"path": path, "mode": ctx.geo_mode.as_str()}),
        );
        let ext_ip_khusus = matches!(
            ctx.scenario,
            Scenario::ExtIpReject
                | Scenario::ExtIpGeoFail
                | Scenario::ExtIpMismatch
                | Scenario::ExtIpRotated
        ) && path.ends_with("/203.0.113.7");
        if ext_ip_khusus {
            ctx.ext_ip_seen.fetch_add(1, Ordering::SeqCst);
            if ctx.scenario == Scenario::ExtIpGeoFail {
                return (
                    503,
                    "Service Unavailable",
                    "application/json",
                    "{\"error\":\"geo ext_ip tidak tersedia\"}".to_owned(),
                );
            }
            // ExtIpRotated: negara ext_ip sama dengan negara exit, yang berbeda
            // adalah IP-nya (egress proxy berputar), sehingga yang menolak adalah
            // perbandingan IP eksak, bukan kebijakan negara.
            let country = match ctx.scenario {
                Scenario::ExtIpMismatch => "US".to_string(),
                Scenario::ExtIpRotated => ctx.geo_country.clone(),
                _ => "ID".to_string(),
            };
            let body = json!({
                "success": true,
                "country_code": country,
                "hosting": false,
                "proxy": false
            })
            .to_string();
            return (200, "OK", "application/json", body);
        }
        let body = geo_body(ctx);
        return (200, "OK", "application/json", body);
    }
    if path == "/proxies.txt" && get {
        ctx.events.emit("proxy_source_served", json!({}));
        return (200, "OK", "text/plain", ctx.proxy_source_lines());
    }
    if path == "/is_blocked" && get {
        return (
            200,
            "OK",
            "application/json",
            "{\"ip_blocked\":false}".to_owned(),
        );
    }
    if path == "/get_bw_stats" && get {
        return (
            200,
            "OK",
            "application/json",
            "{\"bw\":0,\"raw_bw\":0}".to_owned(),
        );
    }
    (
        404,
        "Not Found",
        "application/json",
        "{\"error\":\"not found\"}".to_owned(),
    )
}

fn valid_registration(body: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    let Some(uuid) = value.get("uuid").and_then(Value::as_str) else {
        return false;
    };
    let valid_uuid = uuid.len() == 41
        && uuid.starts_with("sdk-node-")
        && uuid
            .as_bytes()
            .get(9..)
            .is_some_and(|suffix| suffix.len() == 32 && suffix.iter().all(u8::is_ascii_hexdigit));
    valid_uuid
        && value.get("appid").and_then(Value::as_str) == Some("node_earnapp.com")
        && value.get("version").and_then(Value::as_str) == Some("1.665.73")
}

fn geo_body(ctx: &Context) -> String {
    let country = &ctx.geo_country;
    match ctx.geo_mode {
        GeoMode::Ok => json!({
            "success": true,
            "country_code": country,
            "hosting": false,
            "proxy": false
        })
        .to_string(),
        GeoMode::Hosting => json!({
            "success": true,
            "country_code": country,
            "hosting": true,
            "proxy": false
        })
        .to_string(),
        GeoMode::Proxy => json!({
            "success": true,
            "country_code": country,
            "hosting": false,
            "proxy": true
        })
        .to_string(),
        GeoMode::Partial => json!({
            "success": true,
            "country_code": country,
            "hosting": false
        })
        .to_string(),
        GeoMode::Missing => json!({
            "success": true,
            "hosting": false,
            "proxy": false
        })
        .to_string(),
        GeoMode::Fail => json!({
            "success": false,
            "country_code": country,
            "hosting": false,
            "proxy": false
        })
        .to_string(),
        GeoMode::Malformed => "{\"country_code\":".to_owned(),
    }
}
