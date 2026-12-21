mod agent;
mod cert;
mod control;
mod echo;
mod http_api;
mod net;
mod proxy;
mod state;

use earnappd::config::DurationValue;
use earnappd::country::CountryCode;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinSet;

use crate::state::{Context, EventLog, GeoMode, Ports, Scenario};

const USAGE: &str = "earnappd-mock [--scenario NAMA] [--geo-mode ok|hosting|proxy|partial|missing|fail|malformed] [--geo-country CC] [--heartbeat DURASI] --ca-out PATH [--ready-out PATH] [--events PATH]";

struct Args {
    scenario: Scenario,
    geo_mode: GeoMode,
    geo_country: String,
    heartbeat: String,
    ca_out: PathBuf,
    ready_out: Option<PathBuf>,
    events: Option<PathBuf>,
}

fn take(
    raw: &[String],
    index: &mut usize,
    inline: Option<&str>,
    name: &str,
) -> Result<String, String> {
    if let Some(value) = inline {
        return Ok(value.to_owned());
    }
    *index += 1;
    raw.get(*index)
        .cloned()
        .ok_or_else(|| format!("{name} membutuhkan nilai"))
}

fn parse_args(raw: &[String]) -> Result<Args, String> {
    let mut scenario = Scenario::HappyPath;
    let mut geo_mode = GeoMode::Ok;
    let mut geo_country = "DE".to_owned();
    let mut heartbeat = "600s".to_owned();
    let mut ca_out: Option<PathBuf> = None;
    let mut ready_out: Option<PathBuf> = None;
    let mut events: Option<PathBuf> = None;
    let mut index = 0_usize;
    while index < raw.len() {
        let arg = &raw[index];
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (arg.as_str(), None),
        };
        match name {
            "--scenario" => scenario = Scenario::parse(&take(raw, &mut index, inline, name)?)?,
            "--geo-mode" => geo_mode = GeoMode::parse(&take(raw, &mut index, inline, name)?)?,
            "--geo-country" => geo_country = take(raw, &mut index, inline, name)?,
            "--heartbeat" => heartbeat = take(raw, &mut index, inline, name)?,
            "--ca-out" => ca_out = Some(PathBuf::from(take(raw, &mut index, inline, name)?)),
            "--ready-out" => ready_out = Some(PathBuf::from(take(raw, &mut index, inline, name)?)),
            "--events" => events = Some(PathBuf::from(take(raw, &mut index, inline, name)?)),
            other => return Err(format!("argumen tidak dikenal: {other}")),
        }
        index += 1;
    }
    heartbeat
        .parse::<DurationValue>()
        .map_err(|error| format!("--heartbeat tidak valid: {error}"))?;
    let country = geo_country
        .parse::<CountryCode>()
        .map_err(|error| format!("--geo-country tidak valid: {error}"))?;
    let ca_out = ca_out.ok_or_else(|| "--ca-out wajib diberikan".to_owned())?;
    Ok(Args {
        scenario,
        geo_mode,
        geo_country: country.to_string(),
        heartbeat,
        ca_out,
        ready_out,
        events,
    })
}

async fn bind() -> Result<(TcpListener, u16), String> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|error| error.to_string())?;
    let port = listener
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    Ok((listener, port))
}

fn write_ready(path: &Path, ready: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let temp = path.with_extension(format!("tmp-{}", std::process::id()));
    let body = serde_json::to_vec(ready).map_err(|error| error.to_string())?;
    std::fs::write(&temp, body).map_err(|error| error.to_string())?;
    std::fs::rename(&temp, path).map_err(|error| error.to_string())?;
    Ok(())
}

async fn run(args: Args) -> Result<(), String> {
    let (api_listener, api) = bind().await?;
    let (control_listener, control) = bind().await?;
    let (redirect_listener, redirect) = bind().await?;
    let (agent_listener, agent) = bind().await?;
    let (echo_listener, echo) = bind().await?;
    let udp_echo_socket = UdpSocket::bind(("127.0.0.1", 0))
        .await
        .map_err(|error| error.to_string())?;
    let udp_echo = udp_echo_socket
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    let (proxy_http_listener, proxy_http) = bind().await?;
    let (proxy_socks_listener, proxy_socks) = bind().await?;
    let (proxy_bad_listener, proxy_bad) = bind().await?;
    let acceptor = cert::make_acceptor(&args.ca_out).map_err(|error| error.to_string())?;
    let ports = Ports {
        control,
        redirect,
        agent,
        echo,
        udp_echo,
        proxy_http,
        proxy_socks,
        proxy_bad,
    };
    let events = EventLog::open(args.events.as_deref()).map_err(|error| error.to_string())?;
    let ctx = Arc::new(Context {
        scenario: args.scenario,
        geo_mode: args.geo_mode,
        geo_country: args.geo_country.clone(),
        heartbeat: args.heartbeat.clone(),
        events,
        ports,
        real_control_sessions: Arc::new(AtomicUsize::new(0)),
        ext_ip_seen: Arc::new(AtomicUsize::new(0)),
    });
    ctx.events.emit(
        "mock_start",
        json!({
            "scenario": args.scenario.as_str(),
            "geo_mode": args.geo_mode.as_str(),
            "heartbeat": args.heartbeat,
            "ports": {
                "api": api,
                "control": control,
                "redirect": redirect,
                "agent": agent,
                "echo": echo,
                "udp_echo": udp_echo,
                "proxy_http": proxy_http,
                "proxy_socks": proxy_socks,
                "proxy_bad": proxy_bad
            }
        }),
    );
    let mut tasks = JoinSet::new();
    let _ = tasks.spawn(http_api::serve(
        api_listener,
        acceptor.clone(),
        Arc::clone(&ctx),
    ));
    let _ = tasks.spawn(echo::serve(echo_listener, Arc::clone(&ctx)));
    let _ = tasks.spawn(echo::serve_udp(udp_echo_socket, Arc::clone(&ctx)));
    let _ = tasks.spawn(control::serve(
        control_listener,
        acceptor.clone(),
        Arc::clone(&ctx),
        "control",
    ));
    let _ = tasks.spawn(control::serve(
        redirect_listener,
        acceptor.clone(),
        Arc::clone(&ctx),
        "control_redirect",
    ));
    let _ = tasks.spawn(agent::serve(
        agent_listener,
        acceptor.clone(),
        Arc::clone(&ctx),
    ));
    let auth = ctx.scenario.auth_required();
    let _ = tasks.spawn(proxy::serve_http(
        proxy_http_listener,
        Arc::clone(&ctx),
        auth,
        false,
    ));
    let _ = tasks.spawn(proxy::serve_socks(
        proxy_socks_listener,
        Arc::clone(&ctx),
        auth,
    ));
    let _ = tasks.spawn(proxy::serve_http(
        proxy_bad_listener,
        Arc::clone(&ctx),
        false,
        true,
    ));
    let ready = json!({
        "api": api,
        "control": control,
        "redirect": redirect,
        "agent": agent,
        "echo": echo,
        "proxy_http": proxy_http,
        "proxy_socks": proxy_socks,
        "proxy_bad": proxy_bad,
        "ca": args.ca_out.display().to_string(),
        "scenario": args.scenario.as_str()
    });
    if let Some(path) = &args.ready_out {
        write_ready(path, &ready)?;
    }
    println!("mock siap: {ready}");
    wait_shutdown().await;
    tasks.abort_all();
    Ok(())
}

async fn wait_shutdown() {
    let Ok(mut terminate) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    else {
        let _ = tokio::signal::ctrl_c().await;
        return;
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> ExitCode {
    let raw = std::env::args().skip(1).collect::<Vec<_>>();
    if raw.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let args = match parse_args(&raw) {
        Ok(args) => args,
        Err(error) => {
            eprintln!("mock: {error}");
            return ExitCode::from(2);
        }
    };
    match run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("mock: {error}");
            ExitCode::from(1)
        }
    }
}
