//! Kanal kandidat proxy ber-metadata dari API JSON.
//!
//! `https://tiprouter.my.id/api/proxies?page=1&limit=10000` dan penyedia JSON
//! sejenis dipakai sebagai sumber proxy publik bawaan. Metadata negara di sini
//! **hanya** mempersempit suplai sebelum probe; keputusan eligibility tetap di
//! rantai verifikasi exit teramati dan geo provider nyata (ADR-0047). Kandidat
//! yang negaranya tidak tercantum di metadata tetap diteruskan, lalu negaranya
//! ditentukan dari IP exit teramati saat probe. Pada test-mode
//! (`EARNAPPD_TEST_MODE=1`) sumber eksternal ini dilewati.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::country::{CountryCode, CountryPolicy};
use crate::obs::Logger;
use crate::proxy::{ProxyCandidate, ProxyScheme};
use crate::runtime::parse_https_url;
use crate::transport::http::{send_bounded, Method, Request};
use crate::transport::tls::TlsConfig;
use crate::transport::Route;

/// Sumber JSON publik yang membawa IP + negara/protokol. Tiprouter diutamakan
/// karena satu permintaan `limit=10000` memuat seluruh daftarnya.
pub const METADATA_SOURCES: &[&str] = &[
    "https://tiprouter.my.id/api/proxies?page=1&limit=10000",
    "https://hproxy.com/api/proxy-list?format=json",
    "https://imtaqin.id/api/proxies",
];

/// Batas body per sumber. Daftar terbesar saat ini ~2,5 MB; beri ruang agar
/// daftar penuh tetap terbaca tanpa menolak sumber yang sah.
const MAX_METADATA_BODY: usize = 8 * 1024 * 1024;

/// Batas total kandidat metadata per siklus discovery. Cukup untuk menampung
/// gabungan seluruh sumber publik (termasuk daftar penuh tiprouter), tetapi
/// tetap terbatas agar pipeline tidak dibanjiri kandidat tak terhingga.
const MAX_CANDIDATES: usize = 4096;

const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// TTL cache hasil metadata saat ada sumber sukses, meredam unduhan/parse
/// berulang saat discovery dipanggil tiap siklus maintainer.
const METADATA_CACHE_TTL: Duration = Duration::from_secs(600);
/// TTL negatif singkat bila seluruh sumber gagal agar pemulihan tetap cepat.
const METADATA_FAIL_TTL: Duration = Duration::from_secs(120);

struct MetadataCache {
    at: Instant,
    key: String,
    ok_sources: usize,
    candidates: Vec<ProxyCandidate>,
}

fn cache() -> &'static Mutex<Option<MetadataCache>> {
    static CACHE: OnceLock<Mutex<Option<MetadataCache>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

fn cache_fresh(at: Instant, now: Instant, ok_sources: usize) -> bool {
    let ttl = if ok_sources > 0 {
        METADATA_CACHE_TTL
    } else {
        METADATA_FAIL_TTL
    };
    now.saturating_duration_since(at) < ttl
}

fn cache_get(key: &str, now: Instant) -> Option<Vec<ProxyCandidate>> {
    let guard = match cache().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let entry = guard.as_ref()?;
    if entry.key != key || !cache_fresh(entry.at, now, entry.ok_sources) {
        return None;
    }
    Some(entry.candidates.clone())
}

fn cache_store(key: &str, ok_sources: usize, candidates: &[ProxyCandidate], now: Instant) {
    let mut guard = match cache().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    *guard = Some(MetadataCache {
        at: now,
        key: key.to_owned(),
        ok_sources,
        candidates: candidates.to_vec(),
    });
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SourceKind {
    Tiprouter,
    Hproxy,
    Imtaqin,
}

impl SourceKind {
    fn of(url: &str) -> Self {
        if url.contains("hproxy") {
            Self::Hproxy
        } else if url.contains("imtaqin") {
            Self::Imtaqin
        } else {
            Self::Tiprouter
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Tiprouter => "tiprouter",
            Self::Hproxy => "hproxy",
            Self::Imtaqin => "imtaqin",
        }
    }
}

/// Ambil kandidat dari seluruh sumber metadata. Kegagalan satu sumber hanya
/// dicatat sebagai debug dan tidak menggagalkan discovery.
pub async fn fetch_metadata_candidates(
    tls: &TlsConfig,
    policy: &CountryPolicy,
    logger: &Logger,
) -> Vec<ProxyCandidate> {
    let key = policy.explicit_countries().map_or_else(
        || "*".to_owned(),
        |allowed| {
            allowed
                .iter()
                .map(CountryCode::as_str)
                .collect::<Vec<_>>()
                .join(",")
        },
    );
    let now = Instant::now();
    if let Some(cached) = cache_get(&key, now) {
        return cached;
    }
    let mut sources: Vec<Vec<ProxyCandidate>> = Vec::new();
    let mut ok_sources = 0_usize;
    for url in METADATA_SOURCES {
        let kind = SourceKind::of(url);
        let body = match fetch_body(tls, url).await {
            Ok(body) => body,
            Err(error) => {
                logger.debug(
                    "proxy-api",
                    "sumber metadata gagal",
                    &[("sumber", kind.label().to_owned()), ("error", error)],
                );
                continue;
            }
        };
        let parsed = match parse_source(kind, &body, policy) {
            Ok(parsed) => {
                ok_sources = ok_sources.saturating_add(1);
                parsed
            }
            Err(error) => {
                logger.debug(
                    "proxy-api",
                    "sumber metadata tidak valid",
                    &[
                        ("sumber", kind.label().to_owned()),
                        ("error", error.to_owned()),
                    ],
                );
                continue;
            }
        };
        logger.debug(
            "proxy-api",
            "sumber metadata diproses",
            &[
                ("sumber", kind.label().to_owned()),
                ("kandidat", parsed.len().to_string()),
            ],
        );
        sources.push(parsed);
    }
    let candidates = interleave_sources(sources);
    cache_store(&key, ok_sources, &candidates, Instant::now());
    candidates
}

async fn fetch_body(tls: &TlsConfig, url: &str) -> Result<String, String> {
    let (target, path) = parse_https_url(url).map_err(|error| error.to_string())?;
    let request = Request {
        method: Method::Get,
        target,
        path,
        host_header: None,
        headers: vec![("accept".to_owned(), "application/json".to_owned())],
        body: Vec::new(),
    };
    let limit = FETCH_TIMEOUT;
    let response = tokio::time::timeout(
        limit,
        send_bounded(&Route::Direct, tls, &request, limit, MAX_METADATA_BODY),
    )
    .await
    .map_err(|_| "timeout total".to_owned())?
    .map_err(|error| error.to_string())?;
    if response.status != 200 {
        return Err(format!("HTTP {}", response.status));
    }
    String::from_utf8(response.body).map_err(|error| error.to_string())
}

fn parse_source(
    kind: SourceKind,
    body: &str,
    policy: &CountryPolicy,
) -> Result<Vec<ProxyCandidate>, &'static str> {
    let document = serde_json::from_str::<Value>(body).map_err(|_| "json tidak valid")?;
    let items = match kind {
        SourceKind::Hproxy => document
            .as_array()
            .map(Vec::as_slice)
            .ok_or("array tidak tersedia")?,
        SourceKind::Tiprouter => array_field(&document, "items").ok_or("items tidak tersedia")?,
        SourceKind::Imtaqin => array_field(&document, "proxies").ok_or("proxies tidak tersedia")?,
    };
    let mut candidates = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        if let Some(candidate) = candidate_of(kind, item, policy) {
            push_unique(&mut candidates, &mut seen, candidate);
        }
    }
    Ok(candidates)
}

/// Gabungkan kandidat dari semua sumber secara bergiliran sampai batas total,
/// sehingga satu sumber besar tidak menghabiskan kuota sumber lain.
fn interleave_sources(sources: Vec<Vec<ProxyCandidate>>) -> Vec<ProxyCandidate> {
    let total: usize = sources.iter().map(Vec::len).sum();
    if total == 0 {
        return Vec::new();
    }
    let mut cursors = vec![0_usize; sources.len()];
    let mut seen = HashSet::new();
    let mut candidates = Vec::with_capacity(total.min(MAX_CANDIDATES));
    while candidates.len() < MAX_CANDIDATES {
        let mut progressed = false;
        for (index, source) in sources.iter().enumerate() {
            if candidates.len() >= MAX_CANDIDATES {
                break;
            }
            while let Some(candidate) = source.get(cursors[index]) {
                cursors[index] += 1;
                progressed = true;
                if candidates.len() >= MAX_CANDIDATES {
                    break;
                }
                if push_unique(&mut candidates, &mut seen, candidate.clone()) {
                    break;
                }
            }
        }
        if !progressed {
            break;
        }
    }
    candidates
}

fn candidate_of(kind: SourceKind, item: &Value, policy: &CountryPolicy) -> Option<ProxyCandidate> {
    let host = string_field(item, &["ip"])?;
    let host = host.trim().parse::<Ipv4Addr>().ok()?.to_string();
    let port = port_field(item)?;
    // Negara dari metadata hanya penyaring awal. Bila tidak ada/tidak terbaca,
    // kandidat tetap diteruskan; probe geo atas exit teramati yang menentukannya.
    if country_of(item).is_some_and(|country| !policy.allows(&country)) {
        return None;
    }
    if is_transparent(item) {
        return None;
    }
    let scheme = match kind {
        SourceKind::Hproxy => {
            if !is_alive(item) || is_datacenter(item) {
                return None;
            }
            scheme_from(
                item.get("protocols")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice),
            )
        }
        SourceKind::Tiprouter => {
            let protocol = string_field(item, &["protocol"])?;
            scheme_from_str(&protocol)
        }
        SourceKind::Imtaqin => {
            let protocol = string_field(item, &["protocol"])?;
            let https = item.get("https").and_then(Value::as_bool).unwrap_or(false);
            let scheme = scheme_from_str(&protocol)?;
            if scheme == ProxyScheme::Http && !https {
                return None;
            }
            Some(scheme)
        }
    }?;
    Some(ProxyCandidate {
        scheme,
        host,
        port,
        credentials: None,
    })
}

fn push_unique(
    candidates: &mut Vec<ProxyCandidate>,
    seen: &mut HashSet<String>,
    candidate: ProxyCandidate,
) -> bool {
    if seen.insert(candidate.endpoint()) {
        candidates.push(candidate);
        true
    } else {
        false
    }
}

fn array_field<'a>(document: &'a Value, name: &str) -> Option<&'a [Value]> {
    document
        .get(name)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
}

fn string_field(item: &Value, names: &[&str]) -> Option<String> {
    for name in names {
        if let Some(value) = item.get(*name).and_then(Value::as_str) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn port_field(item: &Value) -> Option<u16> {
    let raw = item.get("port")?;
    let port = match raw {
        Value::Number(number) => u16::try_from(number.as_u64()?).ok()?,
        Value::String(text) => text.trim().parse::<u16>().ok()?,
        _ => return None,
    };
    (port > 0).then_some(port)
}

fn country_of(item: &Value) -> Option<CountryCode> {
    for name in ["country_code", "countryCode", "country"] {
        let Some(value) = item.get(name).and_then(Value::as_str) else {
            continue;
        };
        let code = value.trim().to_ascii_uppercase();
        if code.len() != 2 {
            continue;
        }
        if let Ok(country) = code.parse::<CountryCode>() {
            return Some(country);
        }
    }
    None
}

fn is_transparent(item: &Value) -> bool {
    string_field(item, &["anonymity"])
        .is_some_and(|value| value.eq_ignore_ascii_case("transparent"))
}

fn is_alive(item: &Value) -> bool {
    string_field(item, &["status"]).is_none_or(|value| value.eq_ignore_ascii_case("alive"))
}

fn is_datacenter(item: &Value) -> bool {
    item.get("is_datacenter")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn scheme_from(protocols: Option<&[Value]>) -> Option<ProxyScheme> {
    let protocols = protocols?;
    let mut socks4 = false;
    let mut socks5 = false;
    let mut http = false;
    for protocol in protocols {
        let Some(text) = protocol.as_str() else {
            continue;
        };
        match scheme_from_str(text) {
            Some(ProxyScheme::Socks4) => socks4 = true,
            Some(ProxyScheme::Socks5) => socks5 = true,
            Some(ProxyScheme::Http) => http = true,
            _ => {}
        }
    }
    if socks5 {
        Some(ProxyScheme::Socks5)
    } else if socks4 {
        Some(ProxyScheme::Socks4)
    } else if http {
        Some(ProxyScheme::Http)
    } else {
        None
    }
}

fn scheme_from_str(protocol: &str) -> Option<ProxyScheme> {
    let value = protocol.trim().to_ascii_lowercase();
    if value.contains("socks4") {
        Some(ProxyScheme::Socks4)
    } else if value.contains("socks5") || value == "socks" {
        Some(ProxyScheme::Socks5)
    } else if value == "http" || value == "https" {
        Some(ProxyScheme::Http)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::time::{Duration, Instant};

    use super::{
        cache_fresh, interleave_sources, parse_source, push_unique, SourceKind, MAX_CANDIDATES,
    };
    use crate::country::CountryPolicy;
    use crate::proxy::{ProxyCandidate, ProxyScheme};

    fn us_policy() -> CountryPolicy {
        CountryPolicy::new(Some("US")).expect("policy US")
    }

    #[test]
    fn hproxy_menyaring_datacenter_mati_dan_negara_lain() {
        let body = r#"[
            {"ip":"198.51.100.10","port":8080,"country_code":"US","status":"alive",
             "is_datacenter":false,"protocols":["http","socks5"]},
            {"ip":"198.51.100.11","port":8081,"country_code":"US","status":"alive",
             "is_datacenter":true,"protocols":["http"]},
            {"ip":"198.51.100.12","port":8082,"country_code":"US","status":"dead",
             "is_datacenter":false,"protocols":["http"]},
            {"ip":"198.51.100.13","port":8083,"country_code":"DE","status":"alive",
             "is_datacenter":false,"protocols":["http"]},
            {"ip":"198.51.100.14","port":8084,"country_code":"US","status":"alive",
             "is_datacenter":false,"protocols":["socks4"]}
        ]"#;
        let parsed = parse_source(SourceKind::Hproxy, body, &us_policy()).expect("hproxy");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].host, "198.51.100.10");
        assert_eq!(parsed[0].scheme, ProxyScheme::Socks5);
        assert_eq!(parsed[1].scheme, ProxyScheme::Socks4);
    }

    #[test]
    fn tiprouter_memakai_protokol_dan_negara_hilang_diteruskan() {
        let body = r#"{"items":[
            {"ip":"203.0.113.7","port":"3128","country_code":"US","protocol":"http"},
            {"ip":"203.0.113.8","port":1080,"country_code":"US","protocol":"socks5"},
            {"ip":"203.0.113.9","port":1081,"country_code":"US","protocol":"ftp"},
            {"ip":"203.0.113.10","port":1082,"country_code":"US","protocol":"http",
             "anonymity":"transparent"},
            {"ip":"203.0.113.11","port":3129,"protocol":"socks4"},
            {"ip":"203.0.113.12","port":3130,"country_code":"UNKNOWN","protocol":"http"},
            {"ip":"203.0.113.13","port":3131,"country_code":"DE","protocol":"http"}
        ]}"#;
        let parsed = parse_source(SourceKind::Tiprouter, body, &us_policy()).expect("tiprouter");
        assert_eq!(parsed.len(), 4);
        assert_eq!(parsed[0].port, 3128);
        assert_eq!(parsed[0].scheme, ProxyScheme::Http);
        assert_eq!(parsed[1].scheme, ProxyScheme::Socks5);
        assert_eq!(parsed[2].host, "203.0.113.11");
        assert_eq!(parsed[2].scheme, ProxyScheme::Socks4);
        assert_eq!(parsed[3].host, "203.0.113.12");
        assert_eq!(parsed[3].scheme, ProxyScheme::Http);
    }

    #[test]
    fn policy_bebas_menolak_negara_deny_dan_menerima_tanpa_negara() {
        let policy = CountryPolicy::new(None).expect("policy");
        let body = r#"{"items":[
            {"ip":"203.0.113.20","port":8080,"country_code":"US","protocol":"http"},
            {"ip":"203.0.113.21","port":8081,"country_code":"ID","protocol":"http"},
            {"ip":"203.0.113.22","port":8082,"protocol":"socks5"}
        ]}"#;
        let parsed = parse_source(SourceKind::Tiprouter, body, &policy).expect("tiprouter");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].host, "203.0.113.20");
        assert_eq!(parsed[1].host, "203.0.113.22");
    }

    #[test]
    fn imtaqin_menolak_http_tanpa_https_dan_meneruskan_negara_kosong() {
        let body = r#"{"proxies":[
            {"ip":"192.0.2.20","port":8080,"countryCode":"US","protocol":"http","https":true},
            {"ip":"192.0.2.21","port":8081,"countryCode":"US","protocol":"http","https":false},
            {"ip":"192.0.2.22","port":1080,"countryCode":"US","protocol":"socks5"},
            {"ip":"192.0.2.23","port":8082,"country":"UNKNOWN","protocol":"http","https":true},
            {"ip":"192.0.2.24","port":1083,"country":"United States","protocol":"socks5"}
        ]}"#;
        let parsed = parse_source(SourceKind::Imtaqin, body, &us_policy()).expect("imtaqin");
        assert_eq!(parsed.len(), 4);
        assert_eq!(parsed[0].scheme, ProxyScheme::Http);
        assert_eq!(parsed[1].scheme, ProxyScheme::Socks5);
        assert_eq!(parsed[2].host, "192.0.2.23");
        assert_eq!(parsed[2].scheme, ProxyScheme::Http);
        assert_eq!(parsed[3].host, "192.0.2.24");
        assert_eq!(parsed[3].scheme, ProxyScheme::Socks5);
    }

    fn contoh_kandidat() -> ProxyCandidate {
        ProxyCandidate {
            scheme: ProxyScheme::Http,
            host: "192.0.2.30".to_owned(),
            port: 8000,
            credentials: None,
        }
    }

    #[test]
    fn kandidat_duplikat_endpoint_hanya_sekali() {
        let mut seen = HashSet::new();
        let mut candidates: Vec<ProxyCandidate> = Vec::new();
        for _ in 0..2 {
            push_unique(&mut candidates, &mut seen, contoh_kandidat());
        }
        assert_eq!(candidates.len(), 1);
    }

    #[test]
    fn cache_fresh_mengikuti_ttl_sukses_dan_gagal() {
        let base = Instant::now();
        assert!(cache_fresh(base, base + Duration::from_secs(599), 1));
        assert!(!cache_fresh(base, base + Duration::from_secs(600), 1));
        assert!(cache_fresh(base, base + Duration::from_secs(119), 0));
        assert!(!cache_fresh(base, base + Duration::from_secs(120), 0));
    }

    #[test]
    fn country_mencoba_field_berikutnya_bila_field_awal_tidak_valid() {
        let body = r#"{"items":[
            {"ip":"203.0.113.30","port":8080,"country_code":"UNKNOWN","countryCode":"US",
             "protocol":"http"},
            {"ip":"203.0.113.31","port":8081,"country_code":"UNKNOWN","country":"DE",
             "protocol":"http"},
            {"ip":"203.0.113.32","port":8082,"country_code":"","country":"US",
             "protocol":"http"}
        ]}"#;
        let parsed = parse_source(SourceKind::Tiprouter, body, &us_policy()).expect("tiprouter");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].host, "203.0.113.30");
        assert_eq!(parsed[1].host, "203.0.113.32");
    }

    #[test]
    fn respons_200_rusak_tidak_dihitung_sumber_sukses() {
        let policy = us_policy();
        assert!(parse_source(SourceKind::Tiprouter, "bukan json", &policy).is_err());
        assert!(parse_source(SourceKind::Tiprouter, r#"{"data":[]}"#, &policy).is_err());
        assert!(parse_source(SourceKind::Hproxy, r#"{"items":[]}"#, &policy).is_err());
        let empty =
            parse_source(SourceKind::Imtaqin, r#"{"proxies":[]}"#, &policy).expect("skema valid");
        assert!(empty.is_empty());
        let base = Instant::now();
        assert!(cache_fresh(base, base + Duration::from_secs(119), 0));
        assert!(!cache_fresh(base, base + Duration::from_secs(121), 0));
    }

    fn kandidat_seri(prefix: &str, jumlah: usize) -> Vec<ProxyCandidate> {
        (0..jumlah)
            .map(|index| ProxyCandidate {
                scheme: ProxyScheme::Http,
                host: format!("{prefix}{index}.example"),
                port: 8000,
                credentials: None,
            })
            .collect()
    }

    #[test]
    fn sumber_besar_tidak_menghabiskan_kuota_sumber_lain() {
        let sources = vec![
            kandidat_seri("a", MAX_CANDIDATES + 100),
            kandidat_seri("b", 5),
            kandidat_seri("c", 5),
        ];
        let merged = interleave_sources(sources);
        assert_eq!(merged.len(), MAX_CANDIDATES);
        let mut from_b = 0_usize;
        let mut from_c = 0_usize;
        for candidate in &merged {
            if candidate.host.starts_with('b') {
                from_b += 1;
            }
            if candidate.host.starts_with('c') {
                from_c += 1;
            }
        }
        assert_eq!(from_b, 5);
        assert_eq!(from_c, 5);
        assert!(merged[0].host.starts_with('a'));
        assert!(merged[1].host.starts_with('b'));
        assert!(merged[2].host.starts_with('c'));
    }
}
