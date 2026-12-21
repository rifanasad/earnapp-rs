//! Validasi target tunnel `tun` sebelum koneksi data-plane dibuka.
//!
//! Perilaku mengikuti kelas blokir resmi EarnApp 1.665.73 (port 25 + CIDR
//! reserved/loopback/link-local/CGNAT/benchmark) dengan disiplin fail-closed:
//! alamat yang tidak dapat diurai atau hasil DNS yang kosong dianggap gagal,
//! bukan allow. IPv4-mapped IPv6 dinormalisasi ke IPv4 sebelum pemeriksaan
//! untuk menghindari kelas bug parser resmi.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

const DNS_TIMEOUT: Duration = Duration::from_secs(8);

/// CIDR IPv4 yang tidak boleh menjadi target tunnel (parity perilaku resmi).
const BLOCKED_V4: [(u32, u8); 9] = [
    (0x0000_0000, 32), // 0.0.0.0
    (0x0A00_0000, 8),  // 10.0.0.0/8
    (0xC612_0000, 15), // 198.18.0.0/15 (benchmarking)
    (0xA9FE_0000, 16), // 169.254.0.0/16 (link-local)
    (0xFFFF_FFFF, 32), // 255.255.255.255
    (0x6440_0000, 10), // 100.64.0.0/10 (CGNAT)
    (0x7F00_0000, 8),  // 127.0.0.0/8
    (0xAC10_0000, 12), // 172.16.0.0/12
    (0xC0A8_0000, 16), // 192.168.0.0/16
];

/// true bila `ip` termasuk daftar blokir IPv4 resmi.
pub fn ipv4_blocked(ip: Ipv4Addr) -> bool {
    let value = u32::from(ip);
    BLOCKED_V4.iter().any(|(network, prefix)| {
        let mask = if *prefix == 0 {
            0
        } else {
            !0u32 << (32 - u32::from(*prefix))
        };
        value & mask == *network
    })
}

/// true bila `ip` IPv6 termasuk kelas yang tidak boleh dituju: unspecified,
/// loopback, link-local, ULA, site-local usang, dokumentasi 2001:db8::/32,
/// atau IPv4-compatible usang `::/96` (fail-closed).
pub fn ipv6_blocked(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_unicast_link_local() || ip.is_unique_local()
    {
        return true;
    }
    let segments = ip.segments();
    // 2001:db8::/32 (documentation)
    if segments[0] == 0x2001 && segments[1] == 0x0db8 {
        return true;
    }
    // fec0::/10 (site-local usang; official menolak)
    if segments[0] & 0xffc0 == 0xfec0 {
        return true;
    }
    // ::/96 (IPv4-compatible usang; fail-closed)
    if segments[..6].iter().all(|segment| *segment == 0) {
        return true;
    }
    false
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// true bila alamat (setelah normalisasi IPv4-mapped) termasuk blokir;
/// loopback boleh diizinkan khusus harness pengujian (`--test-mode`),
/// sedangkan loopback produksi tetap diblokir.
pub fn address_blocked_with(ip: IpAddr, allow_loopback: bool) -> bool {
    let ip = normalize_ip(ip);
    if allow_loopback && is_loopback(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => ipv4_blocked(v4),
        IpAddr::V6(v6) => ipv6_blocked(v6),
    }
}

/// Validasi port sebelum DNS/koneksi. Official hanya memblokir port 25.
pub fn validate_port(port: u16) -> Result<(), &'static str> {
    if port == 25 {
        return Err("Blocked port 25");
    }
    Ok(())
}

/// Resolusi DNS terfilter sesuai `resolve_type` (`resolve4` default, `resolve6`)
/// tanpa validasi blokir; dipakai `resolve_target` dan jalur `tun` yang perlu
/// mencatat event timeline `dns` setelah resolusi berhasil.
pub async fn resolve_host(
    host: &str,
    port: u16,
    resolve_type: Option<&str>,
) -> Result<Vec<IpAddr>, String> {
    let want_v6 = match resolve_type {
        None | Some("resolve4") => false,
        Some("resolve6") => true,
        Some(other) => return Err(format!("DNS failed: resolve_type tidak didukung: {other}")),
    };
    let lookup = tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host, port))).await;
    let addresses = match lookup {
        Ok(Ok(addresses)) => addresses,
        Ok(Err(error)) => return Err(format!("DNS failed: {error}")),
        Err(_) => return Err("DNS failed: timeout".to_owned()),
    };
    Ok(addresses
        .map(|address| address.ip())
        .filter(|ip| ip.is_ipv6() == want_v6)
        .collect())
}

/// Mengacak daftar alamat lalu memilih satu (paritas `rand_subset` resmi).
pub fn shuffle_pick(mut addresses: Vec<IpAddr>) -> Option<IpAddr> {
    if addresses.is_empty() {
        return None;
    }
    let mut rng = fastrand::Rng::new();
    for index in (1..addresses.len()).rev() {
        let swap = rng.usize(..=index);
        addresses.swap(index, swap);
    }
    addresses.first().copied()
}

/// Resolve host (literal IP atau DNS) lalu validasi alamat terpilih.
///
/// Parity dengan perilaku resmi: `resolve_type` default `resolve4`
/// (hanya IPv4); `resolve6` memilih IPv6. Hasil DNS di-shuffle lalu satu
/// alamat pertama dipilih; bila alamat itu diblokir, request gagal
/// (fail-closed), bukan beralih diam-diam ke alamat lain.
#[cfg(test)]
pub async fn resolve_target(
    host: &str,
    port: u16,
    resolve_type: Option<&str>,
    allow_loopback: bool,
) -> Result<IpAddr, String> {
    validate_port(port).map_err(str::to_owned)?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        if address_blocked_with(ip, allow_loopback) {
            return Err(format!("Blocked IP {ip}"));
        }
        return Ok(ip);
    }
    let addresses = resolve_host(host, port, resolve_type).await?;
    let ip = shuffle_pick(addresses).ok_or_else(|| "DNS failed: no results".to_owned())?;
    if address_blocked_with(ip, allow_loopback) {
        return Err(format!("Blocked IP {ip}"));
    }
    Ok(ip)
}

#[cfg(test)]
mod tests {
    use super::{address_blocked_with, ipv4_blocked, ipv6_blocked, resolve_target, validate_port};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn port_25_ditolak_port_lain_diterima() {
        assert_eq!(validate_port(25), Err("Blocked port 25"));
        assert!(validate_port(2525).is_ok());
        assert!(validate_port(80).is_ok());
        assert!(validate_port(443).is_ok());
    }

    #[test]
    fn ipv4_cidr_reserved_ditolak() {
        for ip in [
            "0.0.0.0",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "169.254.169.254",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "255.255.255.255",
        ] {
            let ip: Ipv4Addr = ip.parse().expect("ipv4 valid");
            assert!(ipv4_blocked(ip), "harus diblokir: {ip}");
        }
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "9.255.255.255",
            "100.128.0.1",
            "172.32.0.1",
            "198.20.0.1",
            "192.169.1.1",
            "203.0.113.1",
        ] {
            let ip: Ipv4Addr = ip.parse().expect("ipv4 valid");
            assert!(!ipv4_blocked(ip), "harus diterima: {ip}");
        }
    }

    #[test]
    fn ipv6_spesial_ditolak_publik_diterima() {
        for ip in [
            "::",
            "::1",
            "fe80::1",
            "fec0::1",
            "fc00::1",
            "fd12:3456::1",
            "2001:db8::1",
            "::192.168.1.1",
        ] {
            let ip: Ipv6Addr = ip.parse().expect("ipv6 valid");
            assert!(ipv6_blocked(ip), "harus diblokir: {ip}");
        }
        for ip in [
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "2001:db9::1",
        ] {
            let ip: Ipv6Addr = ip.parse().expect("ipv6 valid");
            assert!(!ipv6_blocked(ip), "harus diterima: {ip}");
        }
    }

    #[test]
    fn ipv4_mapped_dinormalisasi_sebelum_cek() {
        assert!(address_blocked_with(
            "::ffff:127.0.0.1".parse().expect("ip"),
            false
        ));
        assert!(address_blocked_with(
            "::ffff:192.168.1.1".parse().expect("ip"),
            false
        ));
        assert!(address_blocked_with(
            "::ffff:100.64.0.1".parse().expect("ip"),
            false
        ));
        assert!(!address_blocked_with(
            "::ffff:8.8.8.8".parse().expect("ip"),
            false
        ));
        assert!(!address_blocked_with(
            "2001:4860:4860::8888".parse().expect("ip"),
            false
        ));
        assert!(address_blocked_with(IpAddr::V4(Ipv4Addr::LOCALHOST), false));
    }

    #[tokio::test]
    async fn loopback_hanya_boleh_saat_test_mode() {
        assert_eq!(
            resolve_target("127.0.0.1", 443, None, false).await,
            Err("Blocked IP 127.0.0.1".to_owned())
        );
        assert_eq!(
            resolve_target("127.0.0.1", 443, None, true).await,
            Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        assert!(resolve_target("::1", 443, None, true).await.is_ok());
        assert_eq!(
            resolve_target("10.0.0.1", 443, None, true).await,
            Err("Blocked IP 10.0.0.1".to_owned())
        );
        assert_eq!(
            resolve_target("8.8.8.8", 25, None, false).await,
            Err("Blocked port 25".to_owned())
        );
        // Literal IP tidak memakai resolve_type (paritas resmi); hostname tidak didukung.
        assert_eq!(
            resolve_target("8.8.8.8", 443, Some("resolve9"), false).await,
            Ok(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
        );
        assert_eq!(
            resolve_target("contoh.invalid", 443, Some("resolve9"), false).await,
            Err("DNS failed: resolve_type tidak didukung: resolve9".to_owned())
        );
    }
}
