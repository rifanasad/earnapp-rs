use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::config::{DurationValue, Mode};
use crate::obs::{LogFormat, LogLevel};

#[derive(Debug, Parser)]
#[command(
    name = "earnappd",
    version,
    about = "Peer EarnApp/Bright Data mode foreground",
    subcommand_required = true,
    arg_required_else_help = true,
    after_help = "Contoh:\n  earnappd register --count 1   daftarkan node pertama, buka URL di new_node_urls.txt\n  earnappd                      jalankan peer di foreground (setara `earnappd run`, mode proxy)\n  earnappd run --mode direct    pakai IP perangkat ini tanpa proxy\n  earnappd run -sc US           batasi exit proxy hanya dari negara US\n\nPeer berjalan selama proses hidup; hentikan dengan Ctrl+C (SIGINT) atau SIGTERM."
)]
pub struct Cli {
    /// Direktori data (default $XDG_DATA_HOME/earnappd atau ~/.local/share/earnappd)
    #[arg(long, env = "EARNAPPD_DATA_DIR", global = true)]
    pub data_dir: Option<PathBuf>,
    /// Tingkat log
    #[arg(
        long,
        env = "EARNAPPD_LOG",
        value_enum,
        default_value = "info",
        global = true
    )]
    pub log_level: LogLevel,
    /// Format log
    #[arg(
        long,
        env = "EARNAPPD_LOG_FORMAT",
        value_enum,
        default_value = "text",
        global = true
    )]
    pub log_format: LogFormat,
    /// Jumlah thread runtime Tokio (1-16; default min(4, jumlah core))
    #[arg(
        long,
        env = "EARNAPPD_THREADS",
        value_parser = clap::value_parser!(u8).range(1..=16),
        global = true
    )]
    pub threads: Option<u8>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Jalankan peer di foreground sampai Ctrl+C atau SIGTERM
    #[command(
        after_help = "Contoh:\n  earnappd run                      semua node terdaftar, mode proxy\n  earnappd run --mode direct        IP perangkat ini tanpa proxy\n  earnappd run --single-country US  batasi exit proxy hanya negara US (alias: -sc)\n  earnappd run --dry-run            validasi rencana tanpa jaringan"
    )]
    Run(RunArgs),
    /// Daftarkan node baru dan catat URL asosiasinya
    #[command(
        after_help = "Contoh:\n  earnappd register --count 1       daftarkan 1 node + catat URL asosiasi"
    )]
    Register(RegisterArgs),
    /// Uji dan klasifikasi proxy di pool
    #[command(
        after_help = "Contoh:\n  earnappd probe                    uji pool saat ini\n  earnappd probe --json             ringkasan mesin"
    )]
    Probe(ProbeArgs),
    /// Periksa konfigurasi dan egress lewat jaringan
    #[command(
        after_help = "Contoh:\n  earnappd doctor --mode direct     preflight IP perangkat\n  earnappd doctor --egress-ip      negara egress perangkat\n  earnappd doctor --mode proxy --json  keluaran mesin"
    )]
    Doctor(DoctorArgs),
    /// Salin file data dari data dir lama
    #[command(hide = true)]
    Migrate(MigrateArgs),
    /// Cetak versi dan commit (sama dengan -V)
    #[command(hide = true)]
    Version,
}

#[derive(Args, Debug, Default)]
pub struct RunArgs {
    /// File daftar node (default <data-dir>/nodes.txt)
    #[arg(short = 'n', long, value_name = "PATH")]
    pub nodes: Option<PathBuf>,
    /// Batasi worker aktif bersamaan; node terdaftar lain mengantre dan mulai
    /// saat slot terbuka (default tanpa batas)
    #[arg(long, env = "EARNAPPD_MAX_WORKERS")]
    pub max_workers: Option<usize>,
    /// Mode koneksi: proxy (lewat pool) atau direct (IP perangkat ini)
    #[arg(long, value_enum, default_value = "proxy")]
    pub mode: Mode,
    /// File daftar proxy (default <data-dir>/proxies.txt atau penyedia JSON publik bawaan)
    #[arg(long)]
    pub proxy_file: Option<PathBuf>,
    /// Izinkan endpoint proxy lokal/privat (mis. HTTP/SOCKS5 di loopback/LAN).
    /// Exit nyata tetap wajib publik dan lolos geo; hanya untuk uji/tunnel lokal.
    #[arg(long, hide = true)]
    pub allow_local_proxy: bool,
    /// File pin SPKI SHA-256 (JSON `{host: [base64]}`); opsional, default nonaktif. Lihat ADR-0021.
    #[arg(long, value_name = "PATH", hide = true)]
    pub pin_file: Option<PathBuf>,
    /// Batasi exit proxy ke negara tertentu (hanya proxy); nilai berupa kode
    /// negara ISO alpha-2: CC, CC,CC, atau random. Tanpa flag ini semua negara
    /// (di luar deny-list) dipakai. Alias singkat: `-sc`.
    #[arg(long, value_name = "COUNTRY")]
    pub single_country: Option<String>,
    /// Override interval heartbeat 5s-24h (default dari sdk_config)
    #[arg(long, hide = true)]
    pub heartbeat_interval: Option<DurationValue>,
    /// Validasi konfigurasi lalu cetak rencana JSON tanpa jaringan dan tanpa menulis file
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long, hide = true)]
    pub test_mode: bool,
    #[arg(long = "new", hide = true)]
    pub new: Option<u32>,
    #[arg(long, hide = true)]
    pub direct: bool,
    /// Batas frame antrean per stream (tuning internal)
    #[arg(long, default_value_t = 16, hide = true)]
    pub pcq_frames: usize,
    /// Batas byte antrean per stream (tuning internal)
    #[arg(long, default_value_t = 262144, hide = true)]
    pub pcq_bytes: usize,
    /// Batas byte antrean total per tunnel (tuning internal)
    #[arg(long, default_value_t = 1048576, hide = true)]
    pub pcq_tunnel_bytes: usize,
    /// Batas stream aktif per tunnel (tuning internal)
    #[arg(long, default_value_t = 64, hide = true)]
    pub pcq_max_streams: usize,
    /// Batas tunnel aktif bersamaan per worker (tuning internal)
    #[arg(long, default_value_t = 8, hide = true)]
    pub max_tunnels: usize,
    #[arg(skip)]
    pub data_dir_was_explicit: bool,
    #[command(flatten)]
    pub test: TestArgs,
}

#[derive(Args, Clone, Debug, Default)]
pub struct TestArgs {
    #[arg(long, hide = true)]
    pub test_control: Option<String>,
    #[arg(long, hide = true)]
    pub test_sni: Option<String>,
    #[arg(long, hide = true)]
    pub test_ca: Option<PathBuf>,
    #[arg(long, hide = true)]
    pub test_client_host: Option<String>,
    #[arg(long, hide = true)]
    pub test_geo_url: Option<String>,
    #[arg(long, hide = true)]
    pub test_register_host: Option<String>,
    #[arg(long, hide = true)]
    pub test_config_url: Option<String>,
    #[arg(long = "test-proxy-source", hide = true)]
    pub test_proxy_source: Vec<String>,
    #[arg(long, hide = true)]
    pub test_echo: Option<String>,
    /// Interval polling recv kontrol (default 30 s). Hanya untuk regresi test-mode:
    /// memperpendek nilai agar jalur "server diam" tereksekusi sebelum stall supervisor.
    #[arg(long, hide = true)]
    pub test_control_recv_timeout: Option<DurationValue>,
}

#[derive(Args, Clone, Debug)]
pub struct RegisterArgs {
    /// Jumlah node baru yang didaftarkan (wajib, >= 1)
    #[arg(long)]
    pub count: u32,
    /// Jumlah worker registrasi paralel (1-16)
    #[arg(long, default_value_t = 6, hide = true)]
    pub concurrency: u8,
    /// Jumlah percobaan per node
    #[arg(long, default_value_t = 3, hide = true)]
    pub retries: u8,
    /// Cetak rencana JSON tanpa menghubungi jaringan
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long, hide = true)]
    pub test_mode: bool,
    #[arg(long, hide = true)]
    pub test_ca: Option<PathBuf>,
    #[arg(long, hide = true)]
    pub test_register_host: Option<String>,
    #[arg(long, hide = true)]
    pub test_client_host: Option<String>,
    #[arg(long, hide = true)]
    pub test_sni: Option<String>,
}

#[derive(Args, Debug)]
pub struct ProbeArgs {
    /// File daftar proxy (default <data-dir>/proxies.txt atau penyedia JSON publik bawaan)
    #[arg(long)]
    pub proxy_file: Option<PathBuf>,
    /// Izinkan endpoint proxy lokal/privat (exit nyata tetap wajib publik dan lolos geo)
    #[arg(long, hide = true)]
    pub allow_local_proxy: bool,
    /// Filter negara exit (allow-list): CC, CC,CC, atau random. Alias singkat: `-sc`.
    #[arg(long, value_name = "COUNTRY")]
    pub single_country: Option<String>,
    /// Tulis proxy eligible ke file (satu URL per baris, izin 600)
    #[arg(long, hide = true, value_name = "PATH")]
    pub export_eligible: Option<PathBuf>,
    /// Jumlah koneksi paralel (1-256)
    #[arg(long, default_value_t = 32, hide = true)]
    pub concurrency: u16,
    /// Batas waktu tiap uji (1s-60s)
    #[arg(long, default_value = "8s", hide = true)]
    pub timeout: DurationValue,
    /// Uji hanya N kandidat pertama
    #[arg(long, hide = true)]
    pub limit: Option<usize>,
    /// Keluaran ringkasan JSON
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub test: TestArgs,
    #[arg(long, hide = true)]
    pub test_mode: bool,
}

#[derive(Args, Debug)]
pub struct DoctorArgs {
    /// Mode yang diperiksa: proxy atau direct
    #[arg(long, value_enum, default_value = "proxy")]
    pub mode: Mode,
    /// Tampilkan negara egress: IP publik perangkat (direct) atau exit proxy (proxy)
    #[arg(long)]
    pub egress_ip: bool,
    /// File daftar proxy untuk --mode proxy (default <data-dir>/proxies.txt)
    #[arg(long)]
    pub proxy_file: Option<PathBuf>,
    /// Izinkan endpoint proxy lokal/privat (exit nyata tetap wajib publik dan lolos geo)
    #[arg(long, hide = true)]
    pub allow_local_proxy: bool,
    /// Filter negara exit untuk --mode proxy (allow-list): CC, CC,CC, atau random.
    /// Alias singkat: `-sc`.
    #[arg(long, value_name = "COUNTRY")]
    pub single_country: Option<String>,
    /// Probe hanya N kandidat proxy pertama (default 3)
    #[arg(long, default_value_t = 3, hide = true)]
    pub limit: usize,
    /// Keluaran terstruktur JSON
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub test: TestArgs,
    #[arg(long, hide = true)]
    pub test_mode: bool,
}

#[derive(Args, Debug)]
pub struct MigrateArgs {
    /// Direktori sumber berisi state lama (tidak diubah)
    #[arg(long)]
    pub from: PathBuf,
    /// Direktori tujuan (default <data-dir>)
    #[arg(long)]
    pub to: Option<PathBuf>,
    /// Timpa file yang sudah ada di tujuan
    #[arg(long)]
    pub force: bool,
}

pub fn normalize_legacy_args<I, T>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let args = args
        .into_iter()
        .map(Into::into)
        .map(|arg| {
            let Some(text) = arg.to_str() else {
                return arg;
            };
            if text == "-sc" {
                return OsString::from("--single-country");
            }
            if let Some(value) = text.strip_prefix("-sc=") {
                return OsString::from(format!("--single-country={value}"));
            }
            arg
        })
        .collect::<Vec<_>>();
    if args.iter().skip(1).any(is_subcommand) {
        return args;
    }
    let has_legacy = args.iter().skip(1).any(|arg| {
        arg.to_str().is_some_and(|text| {
            matches!(
                text,
                "-n" | "--nodes" | "--new" | "--single-country" | "--direct"
            ) || text.starts_with("--single-country=")
        })
    });
    let asks_help_or_version = args.iter().skip(1).any(|arg| {
        matches!(
            arg.to_str(),
            Some("-h" | "--help" | "-V" | "--version" | "help")
        )
    });
    if asks_help_or_version && !has_legacy {
        return args;
    }
    let mut normalized = Vec::with_capacity(args.len() + 1);
    normalized.extend(args.first().cloned());
    normalized.push(OsString::from("run"));
    normalized.extend(args.into_iter().skip(1));
    normalized
}

fn is_subcommand(arg: &OsString) -> bool {
    matches!(
        arg.to_str(),
        Some("run" | "register" | "probe" | "doctor" | "migrate" | "version")
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use clap::Parser;

    use super::{normalize_legacy_args, Cli, Command};

    #[test]
    fn tanpa_subcommand_menjadi_run_dan_help_tetap() {
        let cli = Cli::try_parse_from(normalize_legacy_args(["earnappd"])).expect("cli");
        assert!(matches!(cli.command, Command::Run(_)));
        let cli = Cli::try_parse_from(normalize_legacy_args([
            "earnappd",
            "--data-dir",
            "/tmp/earnappd-test",
            "--dry-run",
        ]))
        .expect("cli");
        let Command::Run(args) = cli.command else {
            panic!("command harus run");
        };
        assert!(args.dry_run);
        assert_eq!(
            cli.data_dir.as_deref(),
            Some(Path::new("/tmp/earnappd-test"))
        );
        let error =
            Cli::try_parse_from(normalize_legacy_args(["earnappd", "--help"])).expect_err("help");
        assert_eq!(error.exit_code(), 0);
        let version =
            Cli::try_parse_from(normalize_legacy_args(["earnappd", "version"])).expect("version");
        assert!(matches!(version.command, Command::Version));
    }

    #[test]
    fn alias_top_level_disuntikkan_ke_run() {
        let cli = Cli::try_parse_from(normalize_legacy_args([
            "earnappd",
            "-n",
            "/tmp/nodes.txt",
            "--direct",
        ]))
        .expect("cli");
        let Command::Run(args) = cli.command else {
            panic!("command harus run");
        };
        assert_eq!(args.nodes.as_deref(), Some(Path::new("/tmp/nodes.txt")));
        assert!(args.direct);
    }

    #[test]
    fn durasi_invalid_ditolak_parser() {
        assert!(Cli::try_parse_from(["earnappd", "run", "--heartbeat-interval", "10"]).is_err());
        assert!(Cli::try_parse_from(["earnappd", "run", "--heartbeat-interval", "10s"]).is_ok());
        // Konsep daemon/--shutdown-grace sudah dihapus: flag tidak dikenal (exit 2).
        let error = Cli::try_parse_from(["earnappd", "run", "--shutdown-grace", "10s"])
            .expect_err("flag lama harus ditolak");
        assert_eq!(error.exit_code(), 2);
        let status = Cli::try_parse_from(["earnappd", "status"]).expect_err("status dihapus");
        assert_eq!(status.exit_code(), 2);
    }

    #[test]
    fn izin_proxy_lokal_diterima_run_probe_doctor() {
        let cli =
            Cli::try_parse_from(["earnappd", "run", "--allow-local-proxy"]).expect("run lokal");
        let Command::Run(args) = cli.command else {
            panic!("command harus run");
        };
        assert!(args.allow_local_proxy);
        let cli =
            Cli::try_parse_from(["earnappd", "probe", "--allow-local-proxy"]).expect("probe lokal");
        let Command::Probe(args) = cli.command else {
            panic!("command harus probe");
        };
        assert!(args.allow_local_proxy);
        let cli = Cli::try_parse_from(["earnappd", "doctor", "--allow-local-proxy"])
            .expect("doctor lokal");
        let Command::Doctor(args) = cli.command else {
            panic!("command harus doctor");
        };
        assert!(args.allow_local_proxy);
    }

    #[test]
    fn alias_sc_dinormalkan_ke_single_country() {
        let normalized = normalize_legacy_args(["earnappd", "run", "-sc", "US"]);
        let cli = Cli::try_parse_from(normalized).expect("cli");
        let Command::Run(args) = cli.command else {
            panic!("command harus run");
        };
        assert_eq!(args.single_country.as_deref(), Some("US"));
        let normalized = normalize_legacy_args(["earnappd", "-sc=DE", "--dry-run"]);
        let cli = Cli::try_parse_from(normalized).expect("cli");
        let Command::Run(args) = cli.command else {
            panic!("command harus run");
        };
        assert_eq!(args.single_country.as_deref(), Some("DE"));
        assert!(args.dry_run);
        let normalized = normalize_legacy_args(["earnappd", "-sc=US", "--help"]);
        let error = Cli::try_parse_from(normalized).expect_err("help ditampilkan");
        assert_eq!(error.exit_code(), 0);
        assert!(error.to_string().contains("--single-country"));
        let normalized = normalize_legacy_args(["earnappd", "run", "--single-ip", "US"]);
        let error = Cli::try_parse_from(normalized).expect_err("flag lama ditolak");
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn doctor_menerima_flag_proxy_single_country_dan_limit() {
        let cli = Cli::try_parse_from([
            "earnappd",
            "doctor",
            "--mode",
            "proxy",
            "--single-country",
            "DE",
            "--proxy-file",
            "/tmp/proxies.txt",
            "--limit",
            "5",
        ])
        .expect("cli");
        let Command::Doctor(args) = cli.command else {
            panic!("command harus doctor");
        };
        assert_eq!(args.single_country.as_deref(), Some("DE"));
        assert_eq!(args.limit, 5);
        assert_eq!(
            args.proxy_file.as_deref(),
            Some(Path::new("/tmp/proxies.txt"))
        );
        let cli = Cli::try_parse_from(["earnappd", "doctor"]).expect("cli");
        let Command::Doctor(args) = cli.command else {
            panic!("command harus doctor");
        };
        assert_eq!(args.limit, 3);
        assert!(args.single_country.is_none());
        assert!(args.proxy_file.is_none());
    }
}
