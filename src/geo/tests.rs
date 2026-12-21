use super::legacy::parse_legacy;
use std::time::{Duration, Instant};

use super::providers::{
    acquire, cooldown, parse_checkip, parse_ipinfo, parse_iplogs, parse_proxycheck,
    parse_whatsmyip, Gate, GateSpec, GeoFailure,
};

#[test]
fn legacy_mengabaikan_flag_kualitas_dan_wajib_negara() {
    let valid =
        parse_legacy(br#"{"countryCode":"DE","hosting":true,"proxy":true}"#).expect("geo legacy");
    assert_eq!(valid.country.to_string(), "DE");
    assert!(parse_legacy(br#"{"countryCode":"DE","hosting":false}"#).is_ok());
    assert!(parse_legacy(br#"{"hosting":false,"proxy":false}"#).is_err());
    assert!(parse_legacy(br#"{"success":false,"countryCode":"DE"}"#).is_err());
    assert!(parse_legacy(b"{").is_err());
}

#[test]
fn legacy_skema_nested_tetap_membaca_negara() {
    let valid = parse_legacy(
        br#"{"success":true,"country_code":"US","security":{"hosting":true,"proxy":true}}"#,
    )
    .expect("geo legacy nested");
    assert_eq!(valid.country.to_string(), "US");
    assert!(parse_legacy(br#"{"success":true,"security":{}}"#).is_err());
}

#[test]
fn ipinfo_membaca_negara_dan_mengabaikan_flag_kualitas() {
    let body = br#"{
        "input":"203.0.113.10",
        "data":{
            "ip":"203.0.113.10",
            "country":"DE",
            "privacy":{"vpn":true,"proxy":true,"tor":true,"relay":true,"hosting":true}
        }
    }"#;
    let info = parse_ipinfo(body, "203.0.113.10").expect("ipinfo");
    assert_eq!(info.country.to_string(), "DE");
    assert!(matches!(
        parse_ipinfo(body, "203.0.113.11"),
        Err(GeoFailure::Retry(_))
    ));
    let missing = br#"{"input":"203.0.113.10","data":{"ip":"203.0.113.10"}}"#;
    assert!(matches!(
        parse_ipinfo(missing, "203.0.113.10"),
        Err(GeoFailure::Retry(_))
    ));
    let input_echo = br#"{"input":"203.0.113.10","data":{"country":"DE"}}"#;
    assert_eq!(
        parse_ipinfo(input_echo, "203.0.113.10")
            .expect("echo input")
            .country
            .to_string(),
        "DE"
    );
    let no_echo = br#"{"data":{"country":"DE"}}"#;
    assert!(matches!(
        parse_ipinfo(no_echo, "203.0.113.10"),
        Err(GeoFailure::Retry(_))
    ));
}

#[test]
fn proxycheck_membaca_negara_dan_mengabaikan_flag_kualitas() {
    let valid = br#"{
        "status":"ok",
        "203.0.113.10":{"proxy":"yes","type":"Hosting","isocode":"ID"}
    }"#;
    let info = parse_proxycheck(valid, "203.0.113.10").expect("proxycheck");
    assert_eq!(info.country.to_string(), "ID");
    assert!(matches!(
        parse_proxycheck(br#"{"status":"error","message":"rate limit"}"#, "8.8.8.8"),
        Err(GeoFailure::Retry(_))
    ));
    assert!(matches!(
        parse_proxycheck(br#"{"status":"ok"}"#, "8.8.8.8"),
        Err(GeoFailure::Retry(_))
    ));
    assert!(matches!(
        parse_proxycheck(br#"{"status":"ok","8.8.8.8":{}}"#, "8.8.8.8"),
        Err(GeoFailure::Retry(_))
    ));
}

#[test]
fn iplogs_membaca_negara_dan_mengabaikan_flag_kualitas() {
    let body = br#"{
        "is_vpn":true,"is_proxy":true,"is_tor":true,"is_relay":true,
        "is_hosting":true,
        "ip_info":{"ip":"203.0.113.10","country_code":"ID"}
    }"#;
    let info = parse_iplogs(body, "203.0.113.10").expect("iplogs");
    assert_eq!(info.country.to_string(), "ID");
    let mismatch = br#"{"ip_info":{"ip":"203.0.113.99","country_code":"DE"}}"#;
    assert!(matches!(
        parse_iplogs(mismatch, "203.0.113.10"),
        Err(GeoFailure::Retry(_))
    ));
    let no_country = br#"{"ip_info":{"ip":"203.0.113.10"}}"#;
    assert!(matches!(
        parse_iplogs(no_country, "203.0.113.10"),
        Err(GeoFailure::Retry(_))
    ));
    assert!(matches!(
        parse_iplogs(br#"{"ip_info":{}}"#, "203.0.113.10"),
        Err(GeoFailure::Retry(_))
    ));
}

#[test]
fn whatsmyip_membaca_negara_dan_mengabaikan_flag_kualitas() {
    let body = br#"{
        "ip":"204.51.48.224",
        "country_code":"ID",
        "is_vpn":true,
        "is_proxy":true,
        "is_tor":true,
        "is_hosting":true,
        "is_privacy_relay":true,
        "error":null
    }"#;
    let info = parse_whatsmyip(body, "204.51.48.224").expect("whatsmyip");
    assert_eq!(info.country.to_string(), "ID");
    let error = br#"{"ip":"204.51.48.224","error":"invalid ip"}"#;
    assert!(matches!(
        parse_whatsmyip(error, "204.51.48.224"),
        Err(GeoFailure::Retry(_))
    ));
    let mismatch = br#"{"ip":"204.51.48.225","country_code":"ID","error":null}"#;
    assert!(matches!(
        parse_whatsmyip(mismatch, "204.51.48.224"),
        Err(GeoFailure::Retry(_))
    ));
    let no_country = br#"{"ip":"204.51.48.224","error":null}"#;
    assert!(matches!(
        parse_whatsmyip(no_country, "204.51.48.224"),
        Err(GeoFailure::Retry(_))
    ));
}

#[test]
fn checkip_membaca_negara_dan_mengabaikan_flag_kualitas() {
    let body = br#"{
        "ip":"204.51.48.224",
        "country_code":"ID",
        "proxy":true,
        "vpn":true,
        "tor":true,
        "hosting":true
    }"#;
    let info = parse_checkip(body, "204.51.48.224").expect("checkip");
    assert_eq!(info.country.to_string(), "ID");
    let mismatch = br#"{"ip":"204.51.48.225","country_code":"ID"}"#;
    assert!(matches!(
        parse_checkip(mismatch, "204.51.48.224"),
        Err(GeoFailure::Retry(_))
    ));
    let no_country = br#"{"ip":"204.51.48.224"}"#;
    assert!(matches!(
        parse_checkip(no_country, "204.51.48.224"),
        Err(GeoFailure::Retry(_))
    ));
}

#[test]
fn cache_geo_menyimpan_hasil_dan_kedaluwarsa() {
    use super::{cache_get_at, cache_insert, GeoInfo, GEO_CACHE_TTL};
    let key = "203.0.113.250";
    let now = Instant::now();
    let info = GeoInfo {
        country: "DE".parse().expect("negara"),
    };
    cache_insert(key.to_owned(), info, now);
    let hit = cache_get_at(key, now).expect("cache hit");
    assert_eq!(hit.country.to_string(), "DE");
    let later = now + GEO_CACHE_TTL + Duration::from_secs(1);
    assert!(cache_get_at(key, later).is_none());
}

#[test]
fn cache_negara_terpisah_dari_cache_eligibility() {
    use super::{cache_get_at, country_cache_get_at, country_cache_insert, GeoInfo, GEO_CACHE_TTL};
    let key = "203.0.113.251";
    let now = Instant::now();
    let info = GeoInfo {
        country: "DE".parse().expect("negara"),
    };
    country_cache_insert(key.to_owned(), info, now);
    let hit = country_cache_get_at(key, now).expect("cache negara hit");
    assert_eq!(hit.country.to_string(), "DE");
    // Cache negara tidak mengisi cache eligibility probe.
    assert!(cache_get_at(key, now).is_none());
    let later = now + GEO_CACHE_TTL + Duration::from_secs(1);
    assert!(country_cache_get_at(key, later).is_none());
}

#[test]
fn gate_provider_membatasi_burst_dan_cooldown() {
    let spec = GateSpec {
        name: "uji",
        capacity: 2.0,
        rate_per_sec: 1.0,
        blocking: true,
    };
    let start = Instant::now();
    let mut gate = Gate::new(spec, start);
    assert!(gate.take(start).is_none());
    assert!(gate.take(start).is_none());
    let wait = gate.take(start).expect("token habis");
    assert!(wait >= Duration::from_secs(1), "wait={wait:?}");
    let after = start + Duration::from_secs(1);
    assert!(gate.take(after).is_none());
    let after2 = after + Duration::from_secs(1);
    gate.cooldown(after2, Duration::from_secs(30));
    let blocked = gate.take(after2).expect("cooldown aktif");
    assert!(blocked >= Duration::from_secs(29), "blocked={blocked:?}");
    let lifted = after2 + Duration::from_secs(30);
    assert!(gate.take(lifted).is_none());
}

#[tokio::test]
async fn acquire_menghormati_deadline_dan_melewati_cooldown() {
    let spec = GateSpec {
        name: "uji-deadline",
        capacity: 1.0,
        rate_per_sec: 0.1,
        blocking: true,
    };
    assert!(acquire(spec, Instant::now() + Duration::from_secs(5)).await);
    let started = Instant::now();
    assert!(!acquire(spec, Instant::now() + Duration::from_millis(20)).await);
    assert!(started.elapsed() < Duration::from_secs(1));

    let blocked = GateSpec {
        name: "uji-cooldown-deadline",
        capacity: 5.0,
        rate_per_sec: 1.0,
        blocking: true,
    };
    cooldown(blocked, Duration::from_secs(30));
    let started = Instant::now();
    assert!(!acquire(blocked, Instant::now() + Duration::from_secs(15)).await);
    assert!(started.elapsed() < Duration::from_millis(500));
    assert!(matches!(
        Gate::new(blocked, Instant::now()).take(Instant::now()),
        None
    ));
}
