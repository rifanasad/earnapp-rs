use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use crate::country::CountryPolicy;
use crate::data::DataDir;
use crate::obs::Logger;
use crate::pool::{discover, VerifiedExit};
use crate::pool_manager::PoolManager;
use crate::pool_probe::{probe_all, ProbeOptions};
use crate::proxy::{ProxyCandidate, ProxyScheme};
use crate::runtime::Endpoints;
use crate::transport::tls::TlsConfig;

#[derive(Clone)]
pub struct MaintainerConfig {
    pub data_dir: DataDir,
    pub proxy_file: Option<PathBuf>,
    pub auto_proxy: bool,
    pub tls: TlsConfig,
    pub endpoints: Endpoints,
    pub policy: CountryPolicy,
    pub pool: Arc<PoolManager>,
    pub logger: Arc<Logger>,
    pub cancel: CancellationToken,
    /// Jumlah worker aktif; dipakai menentukan kapasitas kandidat yang dipertahankan maintainer.
    pub worker_count: usize,
    pub test_mode: bool,
    pub allow_local_proxy: bool,
}

/// Kapasitas kandidat proxy yang dipertahankan maintainer. Skala dengan jumlah worker
/// (2×) agar pool per-worker/failover punya ruang, dengan batas bawah 32 dan atas 128
/// supaya biaya probe tetap terbatas.
pub const fn candidate_limit(worker_count: usize) -> usize {
    if worker_count > 64 {
        128
    } else if worker_count > 16 {
        worker_count * 2
    } else {
        32
    }
}

pub async fn run(config: MaintainerConfig) {
    let period = if config.test_mode {
        Duration::from_secs(2)
    } else {
        Duration::from_secs(60)
    };
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    let mut cursor = 0_usize;
    loop {
        tokio::select! {
            _ = config.cancel.cancelled() => break,
            _ = ticker.tick() => refresh(&config, &mut cursor).await,
        }
    }
}

/// Ambil `limit` kandidat mulai dari `cursor` secara berputar agar kandidat di luar
/// jendela awal tetap mendapat giliran probe, lalu majukan `cursor` ke jendela berikutnya.
fn rotated_window(
    mut candidates: Vec<ProxyCandidate>,
    limit: usize,
    cursor: &mut usize,
) -> Vec<ProxyCandidate> {
    let total = candidates.len();
    if total == 0 || limit == 0 {
        candidates.clear();
        *cursor = 0;
        return candidates;
    }
    if total <= limit {
        *cursor = 0;
        return candidates;
    }
    let start = *cursor % total;
    candidates.rotate_left(start);
    candidates.truncate(limit);
    *cursor = (start + limit) % total;
    candidates
}

async fn refresh(config: &MaintainerConfig, cursor: &mut usize) {
    let mut discovery = match discover(
        &config.data_dir,
        config.proxy_file.as_deref(),
        config.auto_proxy,
        &config.tls,
        &config.endpoints,
        &config.policy,
        config.logger.as_ref(),
    )
    .await
    {
        Ok(discovery) => discovery,
        Err(error) => {
            config.logger.warn(
                "pool",
                "maintainer gagal menemukan kandidat",
                &[("error", error.to_string())],
            );
            return;
        }
    };
    let banned = discovery.banned.clone();
    let mut candidates = config
        .pool
        .exits()
        .await
        .into_iter()
        .filter(|exit| !banned.contains(&exit.candidate.endpoint()))
        .map(|exit| exit.candidate)
        .collect::<Vec<_>>();
    candidates.append(&mut discovery.batch.candidates);
    let mut seen = HashSet::new();
    candidates.retain(|candidate| seen.insert(candidate_key(candidate)));
    let limit = if config.test_mode {
        8
    } else {
        candidate_limit(config.worker_count)
    };
    let candidates = rotated_window(candidates, limit, cursor);
    discovery.batch.candidates = candidates;
    let options = ProbeOptions {
        concurrency: if config.test_mode {
            4
        } else if limit > 32 {
            16
        } else {
            8
        },
        timeout: if config.test_mode {
            Duration::from_secs(2)
        } else {
            Duration::from_secs(5)
        },
        allow_local_proxy: config.allow_local_proxy,
    };
    let (report, verified) = probe_all(
        discovery,
        options,
        &config.tls,
        &config.endpoints,
        &config.policy,
        config.logger.as_ref(),
    )
    .await;
    config.logger.info(
        "pool",
        "maintainer selesai",
        &[
            ("candidates", report.candidates.to_string()),
            ("eligible", report.eligible.to_string()),
        ],
    );
    if verified.is_empty() {
        config.logger.warn(
            "pool",
            "maintainer mempertahankan pool lama karena hasil kosong",
            &[],
        );
        return;
    }
    let existing = config
        .pool
        .exits()
        .await
        .into_iter()
        .filter(|exit| !banned.contains(&exit.candidate.endpoint()))
        .collect::<Vec<_>>();
    let merged = merge_exits(existing, verified);
    config.pool.replace_exits(merged).await;
}

/// Gabungkan exit lama dengan hasil probe baru. Exit lama di luar jendela probe
/// tetap dipertahankan; metadata hasil verifikasi terbaru menimpa entri lama untuk
/// endpoint yang sama.
fn merge_exits(existing: Vec<VerifiedExit>, verified: Vec<VerifiedExit>) -> Vec<VerifiedExit> {
    let mut merged: Vec<VerifiedExit> = Vec::new();
    let mut positions: HashMap<String, usize> = HashMap::new();
    for exit in existing.into_iter().chain(verified) {
        let key = candidate_key(&exit.candidate);
        if let Some(&position) = positions.get(&key) {
            merged[position] = exit;
        } else {
            positions.insert(key, merged.len());
            merged.push(exit);
        }
    }
    merged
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

    use super::{candidate_limit, merge_exits, rotated_window};
    use crate::pool::VerifiedExit;
    use crate::proxy::{ProxyCandidate, ProxyScheme};

    fn kandidat(jumlah: usize) -> Vec<ProxyCandidate> {
        (0..jumlah)
            .map(|index| ProxyCandidate {
                scheme: ProxyScheme::Http,
                host: format!("p{index}.test"),
                port: 8080,
                credentials: None,
            })
            .collect()
    }

    fn hosts(candidates: &[ProxyCandidate]) -> Vec<&str> {
        candidates
            .iter()
            .map(|candidate| candidate.host.as_str())
            .collect()
    }

    #[test]
    fn kapasitas_kandidat_menurut_worker_dan_dibatasi() {
        assert_eq!(candidate_limit(0), 32);
        assert_eq!(candidate_limit(16), 32);
        assert_eq!(candidate_limit(17), 34);
        assert_eq!(candidate_limit(30), 60);
        assert_eq!(candidate_limit(64), 128);
        assert_eq!(candidate_limit(65), 128);
        assert_eq!(candidate_limit(1000), 128);
    }

    #[test]
    fn jendela_kandidat_berputar_dan_melanjutkan_cursor() {
        let pool = kandidat(5);
        let mut cursor = 0;
        let first = rotated_window(pool.clone(), 2, &mut cursor);
        assert_eq!(hosts(&first), ["p0.test", "p1.test"]);
        assert_eq!(cursor, 2);
        let second = rotated_window(pool.clone(), 2, &mut cursor);
        assert_eq!(hosts(&second), ["p2.test", "p3.test"]);
        assert_eq!(cursor, 4);
        let third = rotated_window(pool.clone(), 2, &mut cursor);
        assert_eq!(hosts(&third), ["p4.test", "p0.test"]);
        assert_eq!(cursor, 1);
    }

    #[test]
    fn jendela_kandidat_penuh_mereset_cursor_dan_limit_nol_kosong() {
        let pool = kandidat(3);
        let mut cursor = 3;
        let all = rotated_window(pool.clone(), 8, &mut cursor);
        assert_eq!(hosts(&all), ["p0.test", "p1.test", "p2.test"]);
        assert_eq!(cursor, 0);
        let mut cursor = 2;
        let empty = rotated_window(pool, 0, &mut cursor);
        assert!(empty.is_empty());
        assert_eq!(cursor, 0);
        let mut cursor = 5;
        assert!(rotated_window(Vec::new(), 4, &mut cursor).is_empty());
        assert_eq!(cursor, 0);
    }

    fn exit_terverifikasi(port: u16, negara: &str, ip: &str) -> VerifiedExit {
        VerifiedExit {
            candidate: ProxyCandidate {
                scheme: ProxyScheme::Http,
                host: "192.0.2.10".to_owned(),
                port,
                credentials: None,
            },
            country: negara.parse().expect("negara"),
            ip: ip.parse::<Ipv4Addr>().expect("ip"),
        }
    }

    #[test]
    fn merge_exits_mempertahankan_exit_lama_di_luar_jendela() {
        let existing = vec![
            exit_terverifikasi(8001, "DE", "203.0.113.1"),
            exit_terverifikasi(8002, "DE", "203.0.113.2"),
        ];
        let verified = vec![
            exit_terverifikasi(8002, "US", "198.51.100.2"),
            exit_terverifikasi(8003, "US", "198.51.100.3"),
        ];
        let merged = merge_exits(existing, verified);
        let ports: Vec<u16> = merged.iter().map(|exit| exit.candidate.port).collect();
        assert_eq!(ports, [8001, 8002, 8003]);
        assert_eq!(merged[0].country.as_str(), "DE");
        assert_eq!(merged[1].country.as_str(), "US");
        assert_eq!(merged[1].ip, "198.51.100.2".parse::<Ipv4Addr>().expect("ip"));
        assert_eq!(merged[2].country.as_str(), "US");
    }

    #[test]
    fn merge_exits_dedupe_endpoint_dan_scheme_berbeda() {
        let mut socks = exit_terverifikasi(8001, "DE", "203.0.113.1");
        socks.candidate.scheme = ProxyScheme::Socks5;
        let existing = vec![exit_terverifikasi(8001, "DE", "203.0.113.1")];
        let verified = vec![
            exit_terverifikasi(8001, "US", "198.51.100.1"),
            socks,
        ];
        let merged = merge_exits(existing, verified);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].candidate.scheme, ProxyScheme::Http);
        assert_eq!(merged[0].country.as_str(), "US");
        assert_eq!(merged[1].candidate.scheme, ProxyScheme::Socks5);
    }
}
