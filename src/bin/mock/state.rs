use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scenario {
    HappyPath,
    DeclineAndRotate,
    GeoReject,
    DirectOnly,
    DirectFailTls,
    ProxyAuthRequired,
    ControlOnlyProxy,
    HeartbeatCadence,
    Redirect,
    AbruptClose,
    OversizeFrame,
    SlowStream,
    Sigterm,
    SupervisorStall,
    ExtIpReject,
    ExtIpGeoFail,
    ExtIpMismatch,
    ExtIpRotated,
    NoExtIp,
    IdleWorker,
    StreamBench,
    RegThrottle,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GeoMode {
    Ok,
    Hosting,
    Proxy,
    Partial,
    Missing,
    Fail,
    Malformed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlMode {
    Normal,
    DeclineFirst,
    RedirectFirst,
    AbruptFirst,
    Idle,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgentMode {
    Normal,
    Oversize,
    Slow,
    Streams,
}

impl Scenario {
    pub fn parse(input: &str) -> Result<Self, String> {
        match input {
            "happy_path" => Ok(Self::HappyPath),
            "decline_and_rotate" => Ok(Self::DeclineAndRotate),
            "geo_reject" => Ok(Self::GeoReject),
            "direct_only" => Ok(Self::DirectOnly),
            "direct_fail_tls" => Ok(Self::DirectFailTls),
            "proxy_auth_required" => Ok(Self::ProxyAuthRequired),
            "control_only_proxy" => Ok(Self::ControlOnlyProxy),
            "heartbeat_cadence" => Ok(Self::HeartbeatCadence),
            "redirect" => Ok(Self::Redirect),
            "abrupt_close" => Ok(Self::AbruptClose),
            "oversize_frame" => Ok(Self::OversizeFrame),
            "slow_stream" => Ok(Self::SlowStream),
            "sigterm" => Ok(Self::Sigterm),
            "supervisor_stall" => Ok(Self::SupervisorStall),
            "ext_ip_reject" => Ok(Self::ExtIpReject),
            "ext_ip_geo_fail" => Ok(Self::ExtIpGeoFail),
            "ext_ip_mismatch" => Ok(Self::ExtIpMismatch),
            "ext_ip_rotated" => Ok(Self::ExtIpRotated),
            "no_ext_ip" => Ok(Self::NoExtIp),
            "idle_worker" => Ok(Self::IdleWorker),
            "stream_bench" => Ok(Self::StreamBench),
            "reg_throttle" => Ok(Self::RegThrottle),
            other => Err(format!("skenario tidak dikenal: {other}")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::HappyPath => "happy_path",
            Self::DeclineAndRotate => "decline_and_rotate",
            Self::GeoReject => "geo_reject",
            Self::DirectOnly => "direct_only",
            Self::DirectFailTls => "direct_fail_tls",
            Self::ProxyAuthRequired => "proxy_auth_required",
            Self::ControlOnlyProxy => "control_only_proxy",
            Self::HeartbeatCadence => "heartbeat_cadence",
            Self::Redirect => "redirect",
            Self::AbruptClose => "abrupt_close",
            Self::OversizeFrame => "oversize_frame",
            Self::SlowStream => "slow_stream",
            Self::Sigterm => "sigterm",
            Self::SupervisorStall => "supervisor_stall",
            Self::ExtIpReject => "ext_ip_reject",
            Self::ExtIpGeoFail => "ext_ip_geo_fail",
            Self::ExtIpMismatch => "ext_ip_mismatch",
            Self::ExtIpRotated => "ext_ip_rotated",
            Self::NoExtIp => "no_ext_ip",
            Self::IdleWorker => "idle_worker",
            Self::StreamBench => "stream_bench",
            Self::RegThrottle => "reg_throttle",
        }
    }

    pub fn control_mode(self) -> ControlMode {
        match self {
            Self::DeclineAndRotate => ControlMode::DeclineFirst,
            Self::Redirect => ControlMode::RedirectFirst,
            Self::AbruptClose => ControlMode::AbruptFirst,
            Self::IdleWorker => ControlMode::Idle,
            _ => ControlMode::Normal,
        }
    }

    pub fn agent_mode(self) -> AgentMode {
        match self {
            Self::OversizeFrame => AgentMode::Oversize,
            Self::SlowStream => AgentMode::Slow,
            Self::StreamBench => AgentMode::Streams,
            _ => AgentMode::Normal,
        }
    }

    pub fn auth_required(self) -> bool {
        matches!(self, Self::ProxyAuthRequired)
    }
}

impl GeoMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Hosting => "hosting",
            Self::Proxy => "proxy",
            Self::Partial => "partial",
            Self::Missing => "missing",
            Self::Fail => "fail",
            Self::Malformed => "malformed",
        }
    }

    pub fn parse(input: &str) -> Result<Self, String> {
        match input {
            "ok" => Ok(Self::Ok),
            "hosting" => Ok(Self::Hosting),
            "proxy" => Ok(Self::Proxy),
            "partial" => Ok(Self::Partial),
            "missing" => Ok(Self::Missing),
            "fail" => Ok(Self::Fail),
            "malformed" => Ok(Self::Malformed),
            other => Err(format!("geo-mode tidak dikenal: {other}")),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Ports {
    pub control: u16,
    pub redirect: u16,
    pub agent: u16,
    pub echo: u16,
    pub udp_echo: u16,
    pub proxy_http: u16,
    pub proxy_socks: u16,
    pub proxy_bad: u16,
}

#[derive(Clone)]
pub struct EventLog {
    file: Option<Arc<Mutex<File>>>,
}

impl EventLog {
    pub fn open(path: Option<&Path>) -> std::io::Result<Self> {
        let Some(path) = path else {
            return Ok(Self { file: None });
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            file: Some(Arc::new(Mutex::new(file))),
        })
    }

    pub fn emit(&self, event: &str, details: Value) {
        let Some(file) = &self.file else {
            return;
        };
        let record = json!({
            "ts_ms": epoch_ms(),
            "event": event,
            "details": details
        });
        let Ok(line) = serde_json::to_string(&record) else {
            return;
        };
        if let Ok(mut file) = file.lock() {
            let _ = writeln!(file, "{line}");
            let _ = file.flush();
        }
    }
}

#[derive(Clone)]
pub struct Context {
    pub scenario: Scenario,
    pub geo_mode: GeoMode,
    pub geo_country: String,
    pub heartbeat: String,
    pub events: EventLog,
    pub ports: Ports,
    pub real_control_sessions: Arc<AtomicUsize>,
    pub ext_ip_seen: Arc<AtomicUsize>,
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

impl Context {
    pub fn proxy_source_lines(&self) -> String {
        let p = self.ports;
        let lines = match self.scenario {
            Scenario::ProxyAuthRequired => vec![
                format!("http://user:pass@127.0.0.1:{}", p.proxy_http),
                format!("socks5://user:pass@127.0.0.1:{}", p.proxy_socks),
            ],
            Scenario::ControlOnlyProxy => vec![
                format!("http://127.0.0.1:{}", p.proxy_bad),
                format!("http://127.0.0.1:{}", p.proxy_http),
            ],
            _ => vec![
                format!("http://127.0.0.1:{}", p.proxy_http),
                format!("socks5://127.0.0.1:{}", p.proxy_socks),
            ],
        };
        let mut text = lines.join("\n");
        text.push('\n');
        text
    }
}
