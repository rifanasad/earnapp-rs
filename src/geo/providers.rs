use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::Value;

use super::GeoInfo;
use crate::country::CountryCode;
use crate::error::AppError;
use crate::transport::http::{send, Method, Request};
use crate::transport::tls::TlsConfig;
use crate::transport::{Route, Target};

#[derive(Debug)]
pub(super) enum GeoFailure {
    Retry(String),
}

#[derive(Clone, Copy)]
pub(super) enum Provider {
    IpLogs,
    WhatsMyIp,
    CheckIp,
    IpInfo,
    ProxyCheck,
}

#[derive(Clone, Copy)]
pub(super) struct GateSpec {
    pub(super) name: &'static str,
    pub(super) capacity: f64,
    pub(super) rate_per_sec: f64,
    pub(super) blocking: bool,
}

impl Provider {
    pub(super) const ALL: [Self; 5] = [
        Self::IpLogs,
        Self::WhatsMyIp,
        Self::CheckIp,
        Self::IpInfo,
        Self::ProxyCheck,
    ];

    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::IpLogs => "iplogs",
            Self::WhatsMyIp => "whatsmyip",
            Self::CheckIp => "checkip",
            Self::IpInfo => "ipinfo",
            Self::ProxyCheck => "proxycheck",
        }
    }

    fn gate(self) -> GateSpec {
        match self {
            Self::IpLogs => GateSpec {
                name: "iplogs",
                capacity: 20.0,
                rate_per_sec: 1.0,
                blocking: true,
            },
            Self::WhatsMyIp => GateSpec {
                name: "whatsmyip",
                capacity: 5.0,
                rate_per_sec: 0.5,
                blocking: true,
            },
            Self::CheckIp => GateSpec {
                name: "checkip",
                capacity: 6.0,
                rate_per_sec: 120.0 / 3600.0,
                blocking: false,
            },
            Self::IpInfo => GateSpec {
                name: "ipinfo",
                capacity: 1.0,
                rate_per_sec: 1.0 / 120.0,
                blocking: false,
            },
            Self::ProxyCheck => GateSpec {
                name: "proxycheck",
                capacity: 1.0,
                rate_per_sec: 100.0 / 86400.0,
                blocking: false,
            },
        }
    }

    /// Ambil negara exit dari provider geo. Flag kualitas IP (`hosting`/`proxy`/`vpn`/
    /// `tor`/`relay`) tidak lagi menolak eligibility; keputusan kualitas IP tetap di
    /// gerbang server EarnApp (ADR-0052).
    pub(super) async fn country(
        self,
        tls: &TlsConfig,
        ip: &str,
        deadline: Instant,
    ) -> Result<GeoInfo, GeoFailure> {
        match self {
            Self::IpLogs => {
                let body = self
                    .get(tls, "iplogs.com", format!("/v1/check/{ip}"), deadline)
                    .await?;
                parse_iplogs(&body, ip)
            }
            Self::WhatsMyIp => {
                let path = format!("/api/v1/lookup/{ip}");
                let body = self.get(tls, "whatsmyip.now", path, deadline).await?;
                parse_whatsmyip(&body, ip)
            }
            Self::CheckIp => {
                let body = self
                    .get(tls, "checkip.me", format!("/{ip}"), deadline)
                    .await?;
                parse_checkip(&body, ip)
            }
            Self::IpInfo => {
                let body = self
                    .get(tls, "ipinfo.io", format!("/widget/demo/{ip}"), deadline)
                    .await?;
                parse_ipinfo(&body, ip)
            }
            Self::ProxyCheck => {
                let path = format!("/v2/{ip}?vpn=1&asn=1&risk=1");
                let body = self.get(tls, "proxycheck.io", path, deadline).await?;
                parse_proxycheck(&body, ip)
            }
        }
    }

    async fn get(
        self,
        tls: &TlsConfig,
        host: &str,
        path: String,
        deadline: Instant,
    ) -> Result<Vec<u8>, GeoFailure> {
        let spec = self.gate();
        if !acquire(spec, deadline).await {
            return Err(GeoFailure::Retry(
                "pacing lokal: kuota/waktu provider tidak tersedia".to_owned(),
            ));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(GeoFailure::Retry("tenggat rantai geo habis".to_owned()));
        }
        let request = Request {
            method: Method::Get,
            target: Target::new(host, 443, host),
            path,
            host_header: None,
            headers: Vec::new(),
            body: Vec::new(),
        };
        let limit = remaining.min(Duration::from_secs(10));
        let response = send(&Route::Direct, tls, &request, limit)
            .await
            .map_err(|error| GeoFailure::Retry(error.to_string()))?;
        if response.status == 429 {
            cooldown(spec, Duration::from_secs(30));
            return Err(GeoFailure::Retry("HTTP 429".to_owned()));
        }
        if response.status != 200 {
            return Err(GeoFailure::Retry(format!("HTTP {}", response.status)));
        }
        Ok(response.body)
    }
}

pub(super) struct Gate {
    tokens: f64,
    last: Instant,
    blocked_until: Instant,
    capacity: f64,
    rate_per_sec: f64,
}

impl Gate {
    pub(super) fn new(spec: GateSpec, now: Instant) -> Self {
        Self {
            tokens: spec.capacity,
            last: now,
            blocked_until: now,
            capacity: spec.capacity,
            rate_per_sec: spec.rate_per_sec,
        }
    }

    /// `None` berarti token tersedia dan langsung dikonsumsi; `Some(durasi)` berarti
    /// token belum tersedia (provider non-blocking dilewati saat itu juga).
    pub(super) fn take(&mut self, now: Instant) -> Option<Duration> {
        if now < self.blocked_until {
            return Some(self.blocked_until.saturating_duration_since(now));
        }
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            None
        } else {
            let needed = (1.0 - self.tokens) / self.rate_per_sec;
            Some(Duration::from_secs_f64(needed.max(0.001)))
        }
    }

    pub(super) fn is_blocked(&self, now: Instant) -> bool {
        now < self.blocked_until
    }

    pub(super) fn cooldown(&mut self, now: Instant, duration: Duration) {
        let until = now + duration;
        if until > self.blocked_until {
            self.blocked_until = until;
        }
    }
}

fn gates() -> &'static Mutex<HashMap<&'static str, Gate>> {
    static GATES: OnceLock<Mutex<HashMap<&'static str, Gate>>> = OnceLock::new();
    GATES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Tunggu token bila masih dalam anggaran waktu; provider yang sedang cooldown
/// (mis. 429) langsung dilewati agar rantai dapat memakai provider lain.
pub(super) async fn acquire(spec: GateSpec, deadline: Instant) -> bool {
    loop {
        if Instant::now() >= deadline {
            return false;
        }
        let wait = {
            let mut map = match gates().lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            let now = Instant::now();
            let gate = map.entry(spec.name).or_insert_with(|| Gate::new(spec, now));
            if gate.is_blocked(now) {
                return false;
            }
            match gate.take(now) {
                None => return true,
                Some(_) if !spec.blocking => return false,
                Some(wait) => wait,
            }
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if wait >= remaining {
            return false;
        }
        tokio::time::sleep(wait).await;
    }
}

pub(super) fn cooldown(spec: GateSpec, duration: Duration) {
    let mut map = match gates().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let now = Instant::now();
    let gate = map.entry(spec.name).or_insert_with(|| Gate::new(spec, now));
    gate.cooldown(now, duration);
}

pub(super) fn parse_iplogs(bytes: &[u8], ip: &str) -> Result<GeoInfo, GeoFailure> {
    let wire: IpLogsWire = serde_json::from_slice(bytes)
        .map_err(|error| GeoFailure::Retry(format!("iplogs: respons tidak valid: {error}")))?;
    let info = wire
        .ip_info
        .ok_or_else(|| GeoFailure::Retry("iplogs: ip_info tidak tersedia".to_owned()))?;
    verify_echo(info.ip.as_deref(), ip, "iplogs")?;
    geo_from_country(info.country_code.as_deref(), "iplogs")
}

pub(super) fn parse_whatsmyip(bytes: &[u8], ip: &str) -> Result<GeoInfo, GeoFailure> {
    let wire: WhatsMyIpWire = serde_json::from_slice(bytes)
        .map_err(|error| GeoFailure::Retry(format!("whatsmyip: respons tidak valid: {error}")))?;
    if let Some(error) = wire.error.as_ref().filter(|value| !value.is_null()) {
        return Err(GeoFailure::Retry(format!("whatsmyip: {error}")));
    }
    verify_echo(wire.ip.as_deref(), ip, "whatsmyip")?;
    geo_from_country(wire.country_code.as_deref(), "whatsmyip")
}

pub(super) fn parse_checkip(bytes: &[u8], ip: &str) -> Result<GeoInfo, GeoFailure> {
    let wire: CheckIpWire = serde_json::from_slice(bytes)
        .map_err(|error| GeoFailure::Retry(format!("checkip: respons tidak valid: {error}")))?;
    verify_echo(wire.ip.as_deref(), ip, "checkip")?;
    geo_from_country(wire.country_code.as_deref(), "checkip")
}

pub(super) fn parse_ipinfo(bytes: &[u8], ip: &str) -> Result<GeoInfo, GeoFailure> {
    let wire: IpInfoWire = serde_json::from_slice(bytes)
        .map_err(|error| GeoFailure::Retry(format!("respons tidak valid: {error}")))?;
    let data = wire
        .data
        .ok_or_else(|| GeoFailure::Retry("data tidak tersedia".to_owned()))?;
    let echoed = data.ip.as_deref().or(wire.input.as_deref());
    verify_echo(echoed, ip, "ipinfo")?;
    let country = data
        .country
        .ok_or_else(|| GeoFailure::Retry("country tidak tersedia".to_owned()))?;
    Ok(GeoInfo {
        country: parse_country(&country)?,
    })
}

pub(super) fn parse_proxycheck(bytes: &[u8], ip: &str) -> Result<GeoInfo, GeoFailure> {
    let wire: Value = serde_json::from_slice(bytes)
        .map_err(|error| GeoFailure::Retry(format!("respons tidak valid: {error}")))?;
    if wire.get("status").and_then(Value::as_str) != Some("ok") {
        return Err(GeoFailure::Retry("status bukan ok".to_owned()));
    }
    let entry = wire
        .get(ip)
        .ok_or_else(|| GeoFailure::Retry("entri IP tidak tersedia".to_owned()))?;
    let country = entry
        .get("isocode")
        .and_then(Value::as_str)
        .ok_or_else(|| GeoFailure::Retry("isocode tidak tersedia".to_owned()))?;
    Ok(GeoInfo {
        country: parse_country(country)?,
    })
}

fn verify_echo(echoed: Option<&str>, ip: &str, provider: &str) -> Result<(), GeoFailure> {
    match echoed {
        Some(value) if value.eq_ignore_ascii_case(ip) => Ok(()),
        Some(value) => Err(GeoFailure::Retry(format!(
            "{provider}: IP respons tidak cocok: {value}"
        ))),
        None => Err(GeoFailure::Retry(format!(
            "{provider}: IP respons tidak tersedia"
        ))),
    }
}

fn geo_from_country(country: Option<&str>, provider: &str) -> Result<GeoInfo, GeoFailure> {
    let country =
        country.ok_or_else(|| GeoFailure::Retry(format!("{provider}: country tidak tersedia")))?;
    Ok(GeoInfo {
        country: parse_country(country)?,
    })
}

fn parse_country(input: &str) -> Result<CountryCode, GeoFailure> {
    input
        .parse()
        .map_err(|error: AppError| GeoFailure::Retry(error.to_string()))
}

#[derive(Deserialize)]
struct IpLogsWire {
    ip_info: Option<IpLogsInfo>,
}

#[derive(Deserialize)]
struct IpLogsInfo {
    ip: Option<String>,
    country_code: Option<String>,
}

#[derive(Deserialize)]
struct WhatsMyIpWire {
    ip: Option<String>,
    country_code: Option<String>,
    error: Option<Value>,
}

#[derive(Deserialize)]
struct CheckIpWire {
    ip: Option<String>,
    country_code: Option<String>,
}

#[derive(Deserialize)]
struct IpInfoWire {
    input: Option<String>,
    data: Option<IpInfoData>,
}

#[derive(Deserialize)]
struct IpInfoData {
    ip: Option<String>,
    country: Option<String>,
}
