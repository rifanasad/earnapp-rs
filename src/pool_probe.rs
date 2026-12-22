use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use futures_util::{stream, StreamExt};
use serde::Serialize;

use crate::country::CountryPolicy;
use crate::geo::geo_lookup;
use crate::obs::Logger;
use crate::pool::{Discovery, VerifiedExit};
use crate::proxy::ProxyCandidate;
use crate::runtime::Endpoints;
use crate::transport::http::{send, Method, Request};
use crate::transport::tls::TlsConfig;
use crate::transport::ws::{Ws, WsRole};
use crate::transport::{tcp, Route, Target};

#[derive(Debug, Default, Serialize)]
pub struct ProbeReport {
    pub candidates: usize,
    pub parse_errors: usize,
    pub control_ok: usize,
    pub data_plane_ok: usize,
    pub geo_ok: usize,
    pub eligible: usize,
    pub by_country: BTreeMap<String, usize>,
    pub rejected: BTreeMap<String, usize>,
}

#[derive(Clone, Copy, Debug)]
pub struct ProbeOptions {
    pub concurrency: usize,
    pub timeout: Duration,
    /// Izinkan endpoint kandidat berupa alamat lokal/privat (mis. proxy di
    /// loopback/LAN). Exit yang teramati melalui proxy tetap wajib IP publik;
    /// tanpa flag ini kandidat alamat khusus tetap ditolak.
    pub allow_local_proxy: bool,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            concurrency: 32,
            timeout: Duration::from_secs(8),
            allow_local_proxy: false,
        }
    }
}

#[derive(Debug)]
struct ProbeOutcome {
    verified: Option<VerifiedExit>,
    control_ok: bool,
    data_plane_ok: bool,
    geo_ok: bool,
    reason: Option<&'static str>,
}

pub async fn probe_all(
    discovery: Discovery,
    options: ProbeOptions,
    tls: &TlsConfig,
    endpoints: &Endpoints,
    policy: &CountryPolicy,
    logger: &Logger,
) -> (ProbeReport, Vec<VerifiedExit>) {
    let mut report = ProbeReport {
        candidates: discovery.batch.candidates.len(),
        parse_errors: discovery.batch.parse_errors,
        ..ProbeReport::default()
    };
    let banned = discovery.banned;
    let outcomes = stream::iter(discovery.batch.candidates.into_iter().map(|candidate| {
        let tls = tls.clone();
        let endpoints = endpoints.clone();
        let policy = policy.clone();
        let banned = banned.clone();
        let logger = logger.clone();
        async move {
            probe_one(
                candidate, &banned, &tls, &endpoints, &policy, options, &logger,
            )
            .await
        }
    }))
    .buffer_unordered(options.concurrency.max(1));
    let mut outcomes = outcomes;
    let mut verified = Vec::new();
    while let Some(outcome) = outcomes.next().await {
        report.control_ok += usize::from(outcome.control_ok);
        report.data_plane_ok += usize::from(outcome.data_plane_ok);
        report.geo_ok += usize::from(outcome.geo_ok);
        if let Some(exit) = outcome.verified {
            *report
                .by_country
                .entry(exit.country.to_string())
                .or_default() += 1;
            report.eligible += 1;
            verified.push(exit);
        }
        if let Some(reason) = outcome.reason {
            *report.rejected.entry(reason.to_owned()).or_default() += 1;
        }
    }
    (report, verified)
}

async fn probe_one(
    candidate: ProxyCandidate,
    banned: &BTreeSet<String>,
    tls: &TlsConfig,
    endpoints: &Endpoints,
    policy: &CountryPolicy,
    options: ProbeOptions,
    logger: &Logger,
) -> ProbeOutcome {
    let mut outcome = ProbeOutcome {
        verified: None,
        control_ok: false,
        data_plane_ok: false,
        geo_ok: false,
        reason: None,
    };
    if banned.contains(&candidate.endpoint()) {
        outcome.reason = Some("banned");
        return outcome;
    }
    let deadline = Instant::now() + options.timeout;
    let route = Route::Proxy(candidate.clone());
    let Some(budget) = remaining(deadline) else {
        outcome.reason = Some("timeout");
        return outcome;
    };
    match Ws::connect(&route, &endpoints.control, WsRole::Control, tls, budget).await {
        Ok(mut ws) => {
            outcome.control_ok = true;
            let _ = ws.close().await;
        }
        Err(error) => {
            if logger.debug_enabled() {
                logger.debug(
                    "probe",
                    "control proxy gagal",
                    &[
                        ("proxy", candidate.display_safe()),
                        ("error", error.to_string()),
                    ],
                );
            }
            outcome.reason = Some("control");
            return outcome;
        }
    }
    let Some(budget) = remaining(deadline) else {
        outcome.reason = Some("timeout");
        return outcome;
    };
    match tcp::connect(&route, &endpoints.echo, budget).await {
        Ok(stream) => {
            outcome.data_plane_ok = true;
            drop(stream);
        }
        Err(error) => {
            if logger.debug_enabled() {
                logger.debug(
                    "probe",
                    "data plane proxy gagal",
                    &[
                        ("proxy", candidate.display_safe()),
                        ("error", error.to_string()),
                    ],
                );
            }
            outcome.reason = Some("data_plane");
            return outcome;
        }
    }
    let resolved = resolve_host(&candidate, deadline).await;
    let test_mode = endpoints.test_mode;
    // IP exit yang benar-benar dipakai saat menuju target (bukan sekadar host
    // proxy): penting untuk proxy gateway/lokal yang egress-nya berbeda.
    let observed = if test_mode {
        None
    } else {
        match observed_exit_ip(&candidate, tls, deadline, logger).await {
            Ok(observed) => observed,
            Err(reason) => {
                outcome.reason = Some(reason);
                return outcome;
            }
        }
    };
    let ip = match select_exit_ip(resolved, observed, options.allow_local_proxy, test_mode) {
        Ok(ip) => ip,
        Err(reason) => {
            outcome.reason = Some(reason);
            return outcome;
        }
    };
    // ADR-0047/0052: negara exit wajib diverifikasi lewat provider geo nyata dan
    // harus lolos kebijakan negara (`--single-country`). Flag kualitas IP (`hosting`/
    // `proxy`/`vpn`/`tor`/`relay`) tidak menolak di klien; keputusan akhir tetap
    // di gerbang server EarnApp.
    let Some(budget) = remaining(deadline) else {
        outcome.reason = Some("timeout");
        return outcome;
    };
    let ip_text = ip.to_string();
    let lookup = tokio::time::timeout(budget, geo_lookup(tls, endpoints, &ip_text));
    let country = match lookup.await {
        Ok(Ok(info)) => {
            outcome.geo_ok = true;
            info.country
        }
        Ok(Err(error)) => {
            if logger.debug_enabled() {
                logger.debug(
                    "probe",
                    "geo proxy gagal",
                    &[
                        ("proxy", candidate.display_safe()),
                        ("error", error.to_string()),
                    ],
                );
            }
            outcome.reason = Some("geo");
            return outcome;
        }
        Err(_) => {
            outcome.reason = Some("timeout");
            return outcome;
        }
    };
    if !policy.allows(&country) {
        outcome.reason = Some("country");
        return outcome;
    }
    if logger.debug_enabled() {
        logger.debug(
            "probe",
            "proxy eligible",
            &[
                ("proxy", candidate.display_safe()),
                ("country", country.to_string()),
                ("ip", ip.to_string()),
            ],
        );
    }
    outcome.verified = Some(VerifiedExit {
        candidate,
        country,
        ip,
    });
    outcome
}

fn remaining(deadline: Instant) -> Option<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        None
    } else {
        Some(left)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum EchoParse {
    Ipv4(Ipv4Addr),
    Ipv6,
    Invalid,
}

fn parse_echo_ip(text: &str) -> EchoParse {
    match text.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => EchoParse::Ipv4(ip),
        Ok(IpAddr::V6(_)) => EchoParse::Ipv6,
        Err(_) => EchoParse::Invalid,
    }
}

/// Layanan echo IPv4 polos yang dicoba berurutan untuk observasi exit nyata.
/// Rantai ini meningkatkan ketahanan observasi tanpa melemahkan verifikasi:
/// IP yang dikembalikan selalu IP publik sebenarnya yang dipakai proxy.
const EXIT_ECHO_TARGETS: [&str; 3] = ["api.ipify.org", "ifconfig.me", "icanhazip.com"];

async fn observed_exit_ip(
    candidate: &ProxyCandidate,
    tls: &TlsConfig,
    deadline: Instant,
    logger: &Logger,
) -> std::result::Result<Option<Ipv4Addr>, &'static str> {
    for host in EXIT_ECHO_TARGETS {
        let Some(limit) = remaining(deadline) else {
            return Err("timeout");
        };
        let request = Request {
            method: Method::Get,
            target: Target::new(host, 443, host),
            path: "/".to_owned(),
            host_header: None,
            headers: Vec::new(),
            body: Vec::new(),
        };
        let response = match send(&Route::Proxy(candidate.clone()), tls, &request, limit).await {
            Ok(response) => response,
            Err(error) => {
                if logger.debug_enabled() {
                    logger.debug(
                        "probe",
                        "exit teramati gagal terhubung",
                        &[
                            ("proxy", candidate.display_safe()),
                            ("host", host.to_string()),
                            ("error", error.to_string()),
                        ],
                    );
                }
                continue;
            }
        };
        if response.status != 200 {
            if logger.debug_enabled() {
                logger.debug(
                    "probe",
                    "exit teramati HTTP non-200",
                    &[
                        ("proxy", candidate.display_safe()),
                        ("host", host.to_string()),
                        ("status", response.status.to_string()),
                    ],
                );
            }
            continue;
        }
        let text = match std::str::from_utf8(&response.body) {
            Ok(text) => text,
            Err(error) => {
                if logger.debug_enabled() {
                    logger.debug(
                        "probe",
                        "exit teramati bukan UTF-8",
                        &[
                            ("proxy", candidate.display_safe()),
                            ("host", host.to_string()),
                            ("error", error.to_string()),
                        ],
                    );
                }
                continue;
            }
        };
        match parse_echo_ip(text) {
            EchoParse::Ipv4(ip) => return Ok(Some(ip)),
            EchoParse::Ipv6 => {
                if logger.debug_enabled() {
                    logger.debug(
                        "probe",
                        "exit teramati IPv6 tidak didukung",
                        &[
                            ("proxy", candidate.display_safe()),
                            ("host", host.to_string()),
                        ],
                    );
                }
                return Err("ipv6_exit");
            }
            EchoParse::Invalid => {
                if logger.debug_enabled() {
                    logger.debug(
                        "probe",
                        "exit teramati bukan IP",
                        &[
                            ("proxy", candidate.display_safe()),
                            ("host", host.to_string()),
                        ],
                    );
                }
            }
        }
    }
    if remaining(deadline).is_none() {
        Err("timeout")
    } else {
        Ok(None)
    }
}

#[derive(Clone, Copy, Debug)]
struct ResolvedHost {
    ipv4: Option<Ipv4Addr>,
    special: bool,
}

/// Pilih IP exit: host kandidat ber-alamat khusus tetap ditolak kecuali endpoint
/// lokal diizinkan. Di produksi exit teramati melalui proxy wajib ada dan publik
/// (ADR-0040/0047); test-mode boleh memakai IP host.
fn select_exit_ip(
    resolved: ResolvedHost,
    observed: Option<Ipv4Addr>,
    allow_local_proxy: bool,
    test_mode: bool,
) -> Result<Ipv4Addr, &'static str> {
    let allow_special_host = allow_local_proxy || test_mode;
    if !allow_special_host && resolved.special {
        return Err("special_ip");
    }
    if let Some(ip) = observed {
        return if is_special_ip(ip) {
            Err("special_ip")
        } else {
            Ok(ip)
        };
    }
    if test_mode {
        return resolved.ipv4.ok_or("resolve");
    }
    Err("observed_exit")
}

async fn resolve_host(candidate: &ProxyCandidate, deadline: Instant) -> ResolvedHost {
    if let Ok(ip) = candidate.host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => ResolvedHost {
                ipv4: Some(v4),
                special: is_special_ip(v4),
            },
            IpAddr::V6(v6) => ResolvedHost {
                ipv4: None,
                special: is_special_ipv6(v6),
            },
        };
    }
    let mut resolved = ResolvedHost {
        ipv4: None,
        special: false,
    };
    let Some(limit) = remaining(deadline) else {
        return resolved;
    };
    let lookup = tokio::time::timeout(
        limit,
        tokio::net::lookup_host((candidate.host.as_str(), candidate.port)),
    );
    let Ok(Ok(addresses)) = lookup.await else {
        return resolved;
    };
    for address in addresses {
        match address.ip() {
            IpAddr::V4(ip) => {
                resolved.ipv4.get_or_insert(ip);
                resolved.special |= is_special_ip(ip);
            }
            IpAddr::V6(ip) => resolved.special |= is_special_ipv6(ip),
        }
    }
    resolved
}

fn is_special_ip(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
    let benchmark = octets[0] == 198 && matches!(octets[1], 18 | 19);
    let ietf = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
    let doc1 = octets[0] == 192 && octets[1] == 0 && octets[2] == 2;
    let doc2 = octets[0] == 198 && octets[1] == 51 && octets[2] == 100;
    let doc3 = octets[0] == 203 && octets[1] == 0 && octets[2] == 113;
    let relay = octets[0] == 192 && octets[1] == 88 && octets[2] == 99;
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || octets[0] == 0
        || octets[0] >= 240
        || cgnat
        || benchmark
        || ietf
        || doc1
        || doc2
        || doc3
        || relay
}

fn is_special_ipv6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    let first = segments[0];
    let mapped = segments[..5] == [0, 0, 0, 0, 0] && segments[5] == 0xffff;
    let nat64 = first == 0x0064 && segments[1] == 0xff9b && segments[2..6] == [0, 0, 0, 0];
    let discard = first == 0x0100 && segments[1..4] == [0, 0, 0];
    let documentation = first == 0x2001 && segments[1] == 0x0db8;
    let unique_local = (first & 0xfe00) == 0xfc00;
    let link_local = (first & 0xffc0) == 0xfe80;
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || mapped
        || nat64
        || discard
        || documentation
        || unique_local
        || link_local
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::{Duration, Instant};

    use super::{
        is_special_ip, is_special_ipv6, observed_exit_ip, parse_echo_ip, probe_one, remaining,
        resolve_host, select_exit_ip, EchoParse, Ipv4Addr, Ipv6Addr, ProbeOptions, ResolvedHost,
    };
    use crate::cli::TestArgs;
    use crate::country::CountryPolicy;
    use crate::obs::{LogFormat, LogLevel, Logger};
    use crate::proxy::{ProxyCandidate, ProxyScheme};
    use crate::runtime::Endpoints;
    use crate::transport::tls::TlsConfig;

    fn ip(teks: &str) -> Ipv4Addr {
        teks.parse().expect("ipv4")
    }

    fn host(teks: &str) -> ResolvedHost {
        let ip = ip(teks);
        ResolvedHost {
            ipv4: Some(ip),
            special: is_special_ip(ip),
        }
    }

    const TANPA_HOST: ResolvedHost = ResolvedHost {
        ipv4: None,
        special: false,
    };

    #[test]
    fn ip_khusus_menolak_cgnat_benchmark_dan_rentang_iana() {
        assert!(is_special_ip(ip("100.64.0.1")));
        assert!(is_special_ip(ip("100.127.255.254")));
        assert!(!is_special_ip(ip("100.63.255.255")));
        assert!(!is_special_ip(ip("100.128.0.1")));
        assert!(is_special_ip(ip("198.18.0.1")));
        assert!(is_special_ip(ip("198.19.255.254")));
        assert!(!is_special_ip(ip("198.20.0.1")));
        assert!(is_special_ip(ip("192.168.1.1")));
        assert!(is_special_ip(ip("169.254.1.1")));
        assert!(is_special_ip(ip("0.1.2.3")));
        assert!(is_special_ip(ip("192.0.0.1")));
        assert!(is_special_ip(ip("192.0.2.1")));
        assert!(is_special_ip(ip("198.51.100.1")));
        assert!(is_special_ip(ip("203.0.113.1")));
        assert!(is_special_ip(ip("192.88.99.1")));
        assert!(!is_special_ip(ip("8.8.8.8")));
        assert!(!is_special_ip(ip("1.0.0.1")));
    }

    #[test]
    fn ipv6_khusus_dan_mapped_ditolak() {
        let v6 = |teks: &str| teks.parse::<Ipv6Addr>().expect("ipv6");
        assert!(is_special_ipv6(v6("::")));
        assert!(is_special_ipv6(v6("::1")));
        assert!(is_special_ipv6(v6("::ffff:8.8.8.8")));
        assert!(is_special_ipv6(v6("64:ff9b::808:808")));
        assert!(is_special_ipv6(v6("100::1")));
        assert!(is_special_ipv6(v6("2001:db8::1")));
        assert!(is_special_ipv6(v6("fc00::1")));
        assert!(is_special_ipv6(v6("fd12::1")));
        assert!(is_special_ipv6(v6("fe80::1")));
        assert!(is_special_ipv6(v6("ff02::1")));
        assert!(!is_special_ipv6(v6("2001:4860:4860::8888")));
        assert!(!is_special_ipv6(v6("2606:4700:4700::1111")));
    }

    #[test]
    fn exit_teramati_diutamakan_dan_alamat_khusus_butuh_izin() {
        let public = ip("8.8.8.8");
        let private = ip("192.168.1.10");
        let host_private = host("192.168.1.10");
        let host_public = host("8.8.8.8");
        let host_ipv6_khusus = ResolvedHost {
            ipv4: None,
            special: true,
        };
        assert_eq!(
            select_exit_ip(host_private, Some(public), false, false),
            Err("special_ip")
        );
        assert_eq!(
            select_exit_ip(host_private, Some(public), false, true),
            Ok(public)
        );
        assert_eq!(
            select_exit_ip(host_private, Some(public), true, false),
            Ok(public)
        );
        assert_eq!(
            select_exit_ip(host_private, Some(private), true, false),
            Err("special_ip")
        );
        assert_eq!(
            select_exit_ip(host_private, None, true, false),
            Err("observed_exit")
        );
        assert_eq!(select_exit_ip(host_private, None, true, true), Ok(private));
        assert_eq!(
            select_exit_ip(host_private, None, false, false),
            Err("special_ip")
        );
        assert_eq!(
            select_exit_ip(host_public, Some(public), false, false),
            Ok(public)
        );
        assert_eq!(
            select_exit_ip(host_public, None, false, false),
            Err("observed_exit")
        );
        assert_eq!(
            select_exit_ip(host_ipv6_khusus, Some(public), false, false),
            Err("special_ip")
        );
        assert_eq!(
            select_exit_ip(host_ipv6_khusus, Some(public), true, false),
            Ok(public)
        );
        assert_eq!(
            select_exit_ip(TANPA_HOST, Some(public), false, false),
            Ok(public)
        );
        assert_eq!(
            select_exit_ip(TANPA_HOST, None, false, false),
            Err("observed_exit")
        );
        assert_eq!(select_exit_ip(TANPA_HOST, None, true, true), Err("resolve"));
    }

    fn kandidat_probe() -> ProxyCandidate {
        ProxyCandidate {
            scheme: ProxyScheme::Http,
            host: "192.0.2.1".to_owned(),
            port: 8080,
            credentials: None,
        }
    }

    #[tokio::test]
    async fn probe_one_tanpa_sisa_waktu_langsung_timeout() {
        let options = ProbeOptions {
            concurrency: 1,
            timeout: Duration::ZERO,
            allow_local_proxy: true,
        };
        let tls = TlsConfig::new(None).expect("tls");
        let endpoints = Endpoints::from_test(&TestArgs::default(), true).expect("endpoints");
        let policy = CountryPolicy::new(None).expect("policy");
        let logger = Logger::new(LogLevel::Error, LogFormat::Text);
        let banned = BTreeSet::new();
        let outcome = probe_one(
            kandidat_probe(),
            &banned,
            &tls,
            &endpoints,
            &policy,
            options,
            &logger,
        )
        .await;
        assert_eq!(outcome.reason, Some("timeout"));
        assert!(!outcome.control_ok);
        assert!(!outcome.data_plane_ok);
        assert!(!outcome.geo_ok);
        assert!(outcome.verified.is_none());
    }

    #[tokio::test]
    async fn observasi_exit_menghormati_deadline_dan_menolak_ipv6() {
        let tls = TlsConfig::new(None).expect("tls");
        let logger = Logger::new(LogLevel::Error, LogFormat::Text);
        let observed = observed_exit_ip(&kandidat_probe(), &tls, Instant::now(), &logger).await;
        assert_eq!(observed, Err("timeout"));
        assert_eq!(
            parse_echo_ip("203.0.113.10\n"),
            EchoParse::Ipv4("203.0.113.10".parse().expect("ipv4"))
        );
        assert_eq!(parse_echo_ip("2001:4860:4860::8888\n"), EchoParse::Ipv6);
        assert_eq!(parse_echo_ip("bukan-ip"), EchoParse::Invalid);
        assert!(remaining(Instant::now() + Duration::from_secs(5)).is_some());
        assert!(remaining(Instant::now()).is_none());
    }

    #[tokio::test]
    async fn resolve_host_menghormati_deadline() {
        let candidate = ProxyCandidate {
            scheme: ProxyScheme::Http,
            host: "contoh.invalid".to_owned(),
            port: 8080,
            credentials: None,
        };
        let resolved = resolve_host(&candidate, Instant::now()).await;
        assert!(resolved.ipv4.is_none());
        assert!(!resolved.special);
    }

    #[test]
    fn tanpa_observasi_produksi_ditolak() {
        let private = ip("192.168.1.10");
        assert_eq!(
            select_exit_ip(host("8.8.8.8"), None, false, false),
            Err("observed_exit")
        );
        assert_eq!(
            select_exit_ip(host("192.168.1.10"), None, false, false),
            Err("special_ip")
        );
        assert_eq!(
            select_exit_ip(host("192.168.1.10"), None, true, false),
            Err("observed_exit")
        );
        assert_eq!(
            select_exit_ip(TANPA_HOST, None, false, false),
            Err("observed_exit")
        );
        assert_eq!(
            select_exit_ip(host("8.8.8.8"), Some(private), false, false),
            Err("special_ip")
        );
    }
}
