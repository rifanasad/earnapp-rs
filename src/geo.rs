use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::country::CountryCode;
use crate::runtime::Endpoints;
use crate::transport::http::{send, Method, Request};
use crate::transport::tls::TlsConfig;
use crate::transport::{Route, Target, TransportError};

mod legacy;
mod providers;
#[cfg(test)]
mod tests;

use providers::{GeoFailure, Provider};

#[derive(Clone, Debug)]
pub struct GeoInfo {
    pub country: CountryCode,
}

struct CacheEntry {
    at: Instant,
    info: GeoInfo,
}

const GEO_CACHE_TTL: Duration = Duration::from_secs(600);
const GEO_CACHE_MAX: usize = 2048;
/// Batas waktu total satu rantai provider agar lookup tidak menggantung melewati
/// beberapa provider berurutan (HTTP 10 dtk per provider + pacing lokal).
const GEO_CHAIN_TIMEOUT: Duration = Duration::from_secs(15);

fn cache() -> &'static Mutex<HashMap<String, CacheEntry>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Cache khusus `geo_country` (negara ext_ip) agar hasil diagnostik doctor tidak
/// bercampur dengan cache eligibility `geo_lookup`.
fn country_cache() -> &'static Mutex<HashMap<String, CacheEntry>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_get(ip: &str) -> Option<GeoInfo> {
    cache_get_at(ip, Instant::now())
}

fn cache_get_at(ip: &str, now: Instant) -> Option<GeoInfo> {
    let map = match cache().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let entry = map.get(ip)?;
    if now.saturating_duration_since(entry.at) >= GEO_CACHE_TTL {
        return None;
    }
    Some(entry.info.clone())
}

fn cache_insert(ip: String, info: GeoInfo, at: Instant) {
    let mut map = match cache().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if map.len() >= GEO_CACHE_MAX {
        let now = Instant::now();
        map.retain(|_, entry| now.saturating_duration_since(entry.at) < GEO_CACHE_TTL);
        if map.len() >= GEO_CACHE_MAX {
            map.clear();
        }
    }
    map.insert(ip, CacheEntry { at, info });
}

fn country_cache_get(ip: &str) -> Option<GeoInfo> {
    country_cache_get_at(ip, Instant::now())
}

fn country_cache_get_at(ip: &str, now: Instant) -> Option<GeoInfo> {
    let map = match country_cache().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let entry = map.get(ip)?;
    if now.saturating_duration_since(entry.at) >= GEO_CACHE_TTL {
        return None;
    }
    Some(entry.info.clone())
}

fn country_cache_insert(ip: String, info: GeoInfo, at: Instant) {
    let mut map = match country_cache().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if map.len() >= GEO_CACHE_MAX {
        let now = Instant::now();
        map.retain(|_, entry| now.saturating_duration_since(entry.at) < GEO_CACHE_TTL);
        if map.len() >= GEO_CACHE_MAX {
            map.clear();
        }
    }
    map.insert(ip, CacheEntry { at, info });
}

pub async fn geo_lookup(
    tls: &TlsConfig,
    endpoints: &Endpoints,
    ip: &str,
) -> std::result::Result<GeoInfo, TransportError> {
    if endpoints.test_mode {
        return lookup_test(tls, endpoints, ip).await;
    }
    let address = if ip.is_empty() {
        fetch_egress_ip(tls).await?
    } else {
        ip.parse::<IpAddr>()
            .map_err(|_| TransportError::Http(format!("IP geo tidak valid: {ip}")))?
    };
    let ip_text = address.to_string();
    if let Some(info) = cache_get(&ip_text) {
        return Ok(info);
    }
    let deadline = Instant::now() + GEO_CHAIN_TIMEOUT;
    let lookup = tokio::time::timeout_at(
        tokio::time::Instant::from_std(deadline),
        lookup_country_chain(tls, &ip_text, deadline),
    );
    let outcome = match lookup.await {
        Ok(outcome) => outcome,
        Err(_) => LookupOutcome::Failed(TransportError::Timeout("geo_lookup").to_string()),
    };
    match outcome {
        LookupOutcome::Ok(info) => {
            cache_insert(ip_text, info.clone(), Instant::now());
            Ok(info)
        }
        LookupOutcome::Failed(message) => Err(TransportError::Http(message)),
    }
}

enum LookupOutcome {
    Ok(GeoInfo),
    Failed(String),
}

async fn lookup_country_chain(tls: &TlsConfig, ip: &str, deadline: Instant) -> LookupOutcome {
    let mut failures = Vec::new();
    for provider in Provider::ALL {
        match provider.country(tls, ip, deadline).await {
            Ok(info) => return LookupOutcome::Ok(info),
            Err(GeoFailure::Retry(reason)) => {
                failures.push(format!("{}: {reason}", provider.name()));
            }
        }
    }
    LookupOutcome::Failed(format!("semua provider geo gagal: {}", failures.join("; ")))
}

/// Mengambil negara sebuah IP dengan cache terpisah. Dipakai oleh
/// `doctor --egress-ip --mode proxy` untuk melaporkan negara exit nyata.
pub async fn geo_country(
    tls: &TlsConfig,
    endpoints: &Endpoints,
    ip: &str,
) -> std::result::Result<GeoInfo, TransportError> {
    if endpoints.test_mode {
        return lookup_test(tls, endpoints, ip).await;
    }
    let address = ip
        .parse::<IpAddr>()
        .map_err(|_| TransportError::Http(format!("IP geo tidak valid: {ip}")))?;
    let ip_text = address.to_string();
    if let Some(hit) = country_cache_get(&ip_text) {
        return Ok(hit);
    }
    let deadline = Instant::now() + GEO_CHAIN_TIMEOUT;
    let lookup = tokio::time::timeout_at(
        tokio::time::Instant::from_std(deadline),
        lookup_country(tls, &ip_text, deadline),
    );
    let result = match lookup.await {
        Ok(result) => result,
        Err(_) => Err(TransportError::Timeout("geo_country")),
    };
    if let Ok(info) = &result {
        country_cache_insert(ip_text, info.clone(), Instant::now());
    }
    result
}

async fn lookup_country(
    tls: &TlsConfig,
    ip: &str,
    deadline: Instant,
) -> std::result::Result<GeoInfo, TransportError> {
    let mut failures = Vec::new();
    for provider in Provider::ALL {
        match provider.country(tls, ip, deadline).await {
            Ok(info) => return Ok(info),
            Err(GeoFailure::Retry(reason)) => {
                failures.push(format!("{}: {reason}", provider.name()));
            }
        }
    }
    Err(TransportError::Http(format!(
        "semua provider negara gagal: {}",
        failures.join("; ")
    )))
}

async fn lookup_test(
    tls: &TlsConfig,
    endpoints: &Endpoints,
    ip: &str,
) -> std::result::Result<GeoInfo, TransportError> {
    let request = Request {
        method: Method::Get,
        target: endpoints.geo.clone(),
        path: endpoints.test_geo_path(ip),
        host_header: None,
        headers: Vec::new(),
        body: Vec::new(),
    };
    let response = send(&Route::Direct, tls, &request, Duration::from_secs(8)).await?;
    if response.status != 200 {
        return Err(TransportError::Http(format!(
            "geo HTTP {}",
            response.status
        )));
    }
    legacy::parse_legacy(&response.body).map_err(TransportError::Http)
}

async fn fetch_egress_ip(tls: &TlsConfig) -> std::result::Result<IpAddr, TransportError> {
    let host = "api.ipify.org";
    let request = Request {
        method: Method::Get,
        target: Target::new(host, 443, host),
        path: "/".to_owned(),
        host_header: None,
        headers: Vec::new(),
        body: Vec::new(),
    };
    let response = send(&Route::Direct, tls, &request, Duration::from_secs(8)).await?;
    if response.status != 200 {
        return Err(TransportError::Http(format!(
            "egress IP HTTP {}",
            response.status
        )));
    }
    let text = std::str::from_utf8(&response.body)
        .map_err(|error| TransportError::Http(error.to_string()))?
        .trim();
    text.parse::<IpAddr>()
        .map_err(|_| TransportError::Http(format!("egress IP tidak valid: {text}")))
}
