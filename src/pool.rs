use std::collections::{BTreeSet, HashSet};
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::client::fetch_text;
use crate::country::{CountryCode, CountryPolicy};
use crate::data::DataDir;
use crate::error::Result;
use crate::obs::Logger;
use crate::proxy::{ProxyBatch, ProxyCandidate, ProxyScheme};
use crate::proxy_api::fetch_metadata_candidates;
use crate::runtime::Endpoints;
use crate::transport::tls::TlsConfig;

/// Umur ban proxy sebelum kandidat boleh diuji ulang oleh maintainer/discovery.
/// Ban legacy tanpa timestamp tetap permanen demi kompatibilitas ke belakang.
pub const BAN_TTL: std::time::Duration = std::time::Duration::from_secs(7 * 24 * 60 * 60);

/// Serialisasi rewrite `proxies_banned.txt` dalam satu proses; antarproses sudah dijaga
/// lock instance `.earnappd.lock`.
static BAN_FILE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[derive(Debug, Default)]
pub struct Discovery {
    pub batch: ProxyBatch,
    pub banned: BTreeSet<String>,
    pub source_errors: usize,
}

#[derive(Clone, Debug)]
pub struct VerifiedExit {
    pub candidate: ProxyCandidate,
    pub country: CountryCode,
    pub ip: Ipv4Addr,
}

pub async fn discover(
    data_dir: &DataDir,
    proxy_file: Option<&Path>,
    auto_proxy: bool,
    tls: &TlsConfig,
    endpoints: &Endpoints,
    policy: &CountryPolicy,
    logger: &Logger,
) -> Result<Discovery> {
    let mut discovery = Discovery::default();
    let mut candidates = Vec::new();
    if let Some(path) = proxy_file {
        if path.is_file() {
            let content = std::fs::read_to_string(path)?;
            let mut batch = ProxyBatch::parse(&content);
            discovery.batch.parse_errors = discovery
                .batch
                .parse_errors
                .saturating_add(batch.parse_errors);
            candidates.append(&mut batch.candidates);
        }
    }
    if auto_proxy {
        // Override uji (`--test-proxy-source`) tetap berupa daftar teks per baris.
        for url in &endpoints.proxy_sources {
            match fetch_text(tls, url).await {
                Ok(content) => {
                    let mut batch = ProxyBatch::parse(&content);
                    discovery.batch.parse_errors = discovery
                        .batch
                        .parse_errors
                        .saturating_add(batch.parse_errors);
                    candidates.append(&mut batch.candidates);
                }
                Err(_) => discovery.source_errors = discovery.source_errors.saturating_add(1),
            }
        }
        // Sumber publik produksi berupa penyedia JSON ber-metadata IP + negara.
        // Label negara hanya mempersempit suplai; kandidat tanpa negara tetap
        // dilanjutkan dan negaranya ditentukan dari exit teramati saat probe.
        // Pada test-mode sumber eksternal dilewati agar tes tetap hermetic.
        if !endpoints.test_mode {
            let mut metadata = fetch_metadata_candidates(tls, policy, logger).await;
            candidates.append(&mut metadata);
        }
    }
    let banned_path = data_dir.root().join("proxies_banned.txt");
    if banned_path.is_file() {
        let content = std::fs::read_to_string(banned_path)?;
        discovery.banned = active_bans(&content, epoch_ms());
    }
    let banned = &discovery.banned;
    let mut seen = HashSet::new();
    let filtered = candidates
        .into_iter()
        .filter(|candidate| {
            !banned.contains(&candidate.endpoint()) && seen.insert(candidate_key(candidate))
        })
        .collect();
    discovery.batch.candidates = filtered;
    Ok(discovery)
}

pub fn select_exit(exits: &[VerifiedExit], policy: &CountryPolicy) -> Option<VerifiedExit> {
    if exits.is_empty() {
        return None;
    }
    if !policy.is_random() {
        return exits.first().cloned();
    }
    let countries = exits
        .iter()
        .map(|exit| exit.country.clone())
        .collect::<BTreeSet<_>>();
    let countries = countries.into_iter().collect::<Vec<_>>();
    let mut rng = fastrand::Rng::with_seed(policy.seed.unwrap_or_else(|| fastrand::u64(..)));
    let country = countries.get(rng.usize(..countries.len()))?.clone();
    let matching = exits
        .iter()
        .filter(|exit| exit.country == country)
        .collect::<Vec<_>>();
    matching
        .get(rng.usize(..matching.len()))
        .map(|exit| (*exit).clone())
}

pub fn ban(data_dir: &DataDir, exit: &VerifiedExit) -> Result<()> {
    let _guard = BAN_FILE_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let path = data_dir.root().join("proxies_banned.txt");
    let existing = std::fs::read_to_string(&path).unwrap_or_default();
    let now = epoch_ms();
    let ttl_ms = u64::try_from(BAN_TTL.as_millis()).unwrap_or(u64::MAX);
    let target = exit.candidate.endpoint();
    let mut kept: Vec<String> = Vec::new();
    let mut found = false;
    for line in existing.lines() {
        let line = line.trim();
        let Some((endpoint, banned_at)) = parse_ban_line(line) else {
            continue;
        };
        if endpoint == target {
            found = true;
            kept.push(format!("{target}#{now}"));
        } else if banned_at.is_none_or(|at| now.saturating_sub(at) < ttl_ms) {
            // Ban legacy permanen dan ban yang masih aktif dipertahankan apa adanya.
            kept.push(line.to_owned());
        }
        // Ban kedaluwarsa dibuang saat penulisan ulang sehingga file tetap terbatas.
    }
    if !found {
        kept.push(format!("{target}#{now}"));
    }
    let mut body = kept.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    data_dir.atomic_write(&path, body.as_bytes())
}

/// Parse satu baris `proxies_banned.txt`. Format baru: `host:port#epoch_ms`; format lama
/// `host:port` (tanpa timestamp) dianggap ban permanen. Baris kosong/komentar diabaikan.
fn parse_ban_line(line: &str) -> Option<(String, Option<u64>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (endpoint, timestamp) = match line.split_once('#') {
        Some((endpoint, timestamp)) => (endpoint.trim(), Some(timestamp.trim())),
        None => (line, None),
    };
    if endpoint.is_empty() {
        return None;
    }
    let parsed = timestamp.and_then(|value| value.parse::<u64>().ok());
    Some((endpoint.to_owned(), parsed))
}

/// Kumpulan endpoint yang masih banned: ban legacy permanen + ban ber-timestamp yang
/// umurnya masih di bawah `BAN_TTL`.
pub fn active_bans(content: &str, now_ms: u64) -> BTreeSet<String> {
    let ttl_ms = u64::try_from(BAN_TTL.as_millis()).unwrap_or(u64::MAX);
    content
        .lines()
        .map(str::trim)
        .filter_map(parse_ban_line)
        .filter(|(_, banned_at)| banned_at.is_none_or(|at| now_ms.saturating_sub(at) < ttl_ms))
        .map(|(endpoint, _)| endpoint)
        .collect()
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn candidate_key(candidate: &ProxyCandidate) -> String {
    let scheme = match candidate.scheme {
        ProxyScheme::Http => "http",
        ProxyScheme::Socks4 => "socks4",
        ProxyScheme::Socks4a => "socks4a",
        ProxyScheme::Socks5 => "socks5",
    };
    format!("{scheme}://{}", candidate.endpoint())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{
        active_bans, ban, discover, parse_ban_line, DataDir, ProxyCandidate, ProxyScheme,
        VerifiedExit,
    };
    use crate::cli::TestArgs;
    use crate::country::CountryPolicy;
    use crate::obs::{LogFormat, LogLevel, Logger};
    use crate::runtime::Endpoints;
    use crate::transport::tls::TlsConfig;

    const WEEK_MS: u64 = 7 * 24 * 60 * 60 * 1000;

    fn test_exit(endpoint: &str) -> VerifiedExit {
        let (host, port) = endpoint.rsplit_once(':').expect("host:port");
        VerifiedExit {
            candidate: ProxyCandidate {
                scheme: ProxyScheme::Http,
                host: host.to_owned(),
                port: port.parse().expect("port"),
                credentials: None,
            },
            country: "DE".parse().expect("kode negara"),
            ip: Ipv4Addr::LOCALHOST,
        }
    }

    fn temporary_dir() -> DataDir {
        DataDir::new(std::env::temp_dir().join(format!(
            "earnappd-pool-{}-{}",
            std::process::id(),
            fastrand::u64(..)
        )))
    }

    #[test]
    fn parse_ban_legacy_dan_timestamp() {
        assert_eq!(
            parse_ban_line("192.0.2.1:80"),
            Some(("192.0.2.1:80".to_owned(), None))
        );
        assert_eq!(
            parse_ban_line("192.0.2.1:80#1700000000000"),
            Some(("192.0.2.1:80".to_owned(), Some(1_700_000_000_000)))
        );
        assert_eq!(parse_ban_line("# komentar"), None);
        assert_eq!(parse_ban_line("   "), None);
        // Timestamp rusak diperlakukan sebagai ban permanen (fail-closed).
        assert_eq!(
            parse_ban_line("192.0.2.1:80#bukan-angka"),
            Some(("192.0.2.1:80".to_owned(), None))
        );
    }

    #[test]
    fn active_bans_mengikuti_ttl() {
        let now = 1_700_000_000_000;
        let content = format!(
            "192.0.2.1:80\n\
             192.0.2.2:80#{}\n\
             192.0.2.3:80#{}\n\
             192.0.2.4:80#{}\n\
             192.0.2.5:80#rusak\n",
            now - 1_000,
            now - WEEK_MS - 1,
            now + 1_000,
        );
        let bans = active_bans(&content, now);
        assert!(bans.contains("192.0.2.1:80"));
        assert!(bans.contains("192.0.2.2:80"));
        assert!(!bans.contains("192.0.2.3:80"));
        assert!(bans.contains("192.0.2.4:80"));
        assert!(bans.contains("192.0.2.5:80"));
    }

    #[test]
    fn ban_menulis_timestamp_mengganti_dan_membuang_kedaluwarsa() {
        let dir = temporary_dir();
        dir.ensure().expect("ensure data dir");
        let path = dir.root().join("proxies_banned.txt");
        let initial = format!(
            "192.0.2.1:80\n192.0.2.2:80#{}\n",
            1_700_000_000_000 - WEEK_MS - 1
        );
        std::fs::write(&path, initial).expect("write awal");
        ban(&dir, &test_exit("192.0.2.3:80")).expect("ban baru");
        ban(&dir, &test_exit("192.0.2.3:80")).expect("ban ganda");
        let text = std::fs::read_to_string(&path).expect("baca");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines.contains(&"192.0.2.1:80"));
        assert!(lines.iter().any(|line| line.starts_with("192.0.2.3:80#")));
        std::fs::remove_dir_all(dir.root()).expect("cleanup");
    }

    #[tokio::test]
    async fn discover_menyaring_banned_sebelum_batas_kandidat() {
        let dir = temporary_dir();
        dir.ensure().expect("ensure data dir");
        let proxy_file = dir.root().join("proxies.txt");
        std::fs::write(
            &proxy_file,
            "http://192.0.2.1:8080\nhttp://192.0.2.2:8081\nhttp://192.0.2.3:8082\n\
             http://192.0.2.4:8083\nhttp://192.0.2.5:8084\nhttp://192.0.2.6:8085\n",
        )
        .expect("tulis proxy file");
        std::fs::write(
            dir.root().join("proxies_banned.txt"),
            "192.0.2.1:8080\n192.0.2.2:8081\n192.0.2.3:8082\n",
        )
        .expect("tulis banned");
        let endpoints = Endpoints::from_test(&TestArgs::default(), true).expect("endpoints");
        let tls = TlsConfig::new(None).expect("tls");
        let policy = CountryPolicy::new(None).expect("policy");
        let logger = Logger::new(LogLevel::Error, LogFormat::Text);
        let discovery = discover(
            &dir,
            Some(&proxy_file),
            false,
            &tls,
            &endpoints,
            &policy,
            &logger,
        )
        .await
        .expect("discover");
        assert_eq!(discovery.batch.candidates.len(), 3);
        assert_eq!(discovery.batch.candidates[0].host, "192.0.2.4");
        assert_eq!(discovery.batch.candidates[2].host, "192.0.2.6");
        let mut limit_satu = discovery.batch.candidates.clone();
        limit_satu.truncate(1);
        assert_eq!(limit_satu[0].host, "192.0.2.4");
        std::fs::remove_dir_all(dir.root()).expect("cleanup");
    }
}
