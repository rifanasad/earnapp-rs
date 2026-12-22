use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

use crate::cli::{DoctorArgs, ProbeArgs, RunArgs};
use crate::config::{Mode, RunConfig};
use crate::country::CountryPolicy;
use crate::data::DataDir;
use crate::direct::preflight;
use crate::error::{AppError, Result};
use crate::geo::{geo_country, geo_lookup};
use crate::obs::Logger;
use crate::output;
use crate::pool::discover;
use crate::pool_probe::{probe_all, ProbeOptions, ProbeReport};
use crate::runner;
use crate::runtime::Endpoints;
use crate::transport::tls::TlsConfig;
use crate::VERSION;

pub async fn run(
    args: &mut RunArgs,
    data_dir: PathBuf,
    explicit: bool,
    logger: &Logger,
) -> Result<()> {
    if args.direct {
        logger.warn(
            "cli",
            "flag deprecated digunakan",
            &[
                ("flag", "--direct".to_owned()),
                ("ganti", "--mode direct".to_owned()),
            ],
        );
    }
    if args.new.is_some() {
        logger.warn(
            "cli",
            "flag deprecated digunakan",
            &[
                ("flag", "--new".to_owned()),
                ("ganti", "register --count N".to_owned()),
            ],
        );
    }
    args.data_dir_was_explicit = explicit;
    let config = RunConfig::from_args(std::mem::take(args), data_dir)?;
    if config.dry_run {
        let mut nodes_dir = DataDir::new(config.data_dir.clone());
        nodes_dir.set_nodes_file(config.nodes_file.clone());
        let nodes_registered = nodes_dir.load_nodes()?.len();
        let plan = serde_json::json!({
            "dry_run": true,
            "mode": config.mode,
            "nodes_file": config.nodes_file,
            "max_workers": config.max_workers,
            "nodes_registered": nodes_registered,
            "registered": nodes_registered > 0,
            "data_dir": config.data_dir,
            "proxy_file": config.proxy_file,
            "allow_local_proxy": config.allow_local_proxy,
            "auto_proxy": config.auto_proxy,
            "country": config.country.summary(),
            "register_first": config.register_first,
            "test_mode": config.test_mode,
            "pcq": {
                "frames": config.pcq.frames,
                "bytes": config.pcq.bytes,
                "tunnel_bytes": config.pcq.tunnel_bytes,
                "max_streams": config.pcq.max_streams,
            },
        });
        output::line(format_args!("{}", serde_json::to_string_pretty(&plan)?));
        return Ok(());
    }
    runner::run(config, Arc::new(logger.clone())).await
}

pub async fn probe(args: &ProbeArgs, data_dir: &Path, logger: &Logger) -> Result<()> {
    validate_probe(args)?;
    let endpoints = Endpoints::from_test(&args.test, args.test_mode)?;
    let tls = TlsConfig::new(args.test.test_ca.as_deref())
        .map_err(|error| AppError::Runtime(error.to_string()))?;
    let policy = CountryPolicy::new(args.single_country.as_deref())?;
    let (proxy_file, auto_proxy) = proxy_source(args, data_dir)?;
    let mut discovery = discover(
        &DataDir::new(data_dir.to_path_buf()),
        proxy_file.as_deref(),
        auto_proxy,
        &tls,
        &endpoints,
        &policy,
        logger,
    )
    .await?;
    if let Some(limit) = args.limit {
        discovery.batch.candidates.truncate(limit);
    }
    let options = ProbeOptions {
        concurrency: usize::from(args.concurrency),
        timeout: args.timeout.0,
        allow_local_proxy: args.allow_local_proxy,
    };
    let (report, verified) = probe_all(discovery, options, &tls, &endpoints, &policy, logger).await;
    if args.json {
        output::line(format_args!("{}", serde_json::to_string_pretty(&report)?));
    } else {
        print_report(&report);
    }
    if let Some(path) = &args.export_eligible {
        let mut text = String::new();
        for exit in &verified {
            text.push_str(&exit.candidate.to_url());
            text.push('\n');
        }
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|error| AppError::Runtime(format!("gagal menulis export: {error}")))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|error| AppError::Runtime(format!("gagal izin export: {error}")))?;
        file.write_all(text.as_bytes())
            .map_err(|error| AppError::Runtime(format!("gagal menulis export: {error}")))?;
    }
    if verified.is_empty() {
        return Err(AppError::Runtime(
            "tidak ada proxy eligible; periksa koneksi, --proxy-file, atau --single-country"
                .to_owned(),
        ));
    }
    Ok(())
}

pub async fn doctor(args: &DoctorArgs, data_dir: &Path, logger: &Logger) -> Result<()> {
    if matches!(args.mode, Mode::Direct)
        && (args.proxy_file.is_some() || args.allow_local_proxy || args.single_country.is_some())
    {
        return Err(AppError::Config(
            "--proxy-file/--allow-local-proxy/--single-country hanya untuk --mode proxy".to_owned(),
        ));
    }
    if args.limit == 0 {
        return Err(AppError::Config("--limit minimal 1".to_owned()));
    }
    if args.test_mode && std::env::var("EARNAPPD_TEST_MODE").as_deref() != Ok("1") {
        return Err(AppError::Config(
            "--test-mode memerlukan EARNAPPD_TEST_MODE=1".to_owned(),
        ));
    }
    let dir = DataDir::new(data_dir.to_path_buf());
    let nodes = dir.load_nodes()?.len();
    let endpoints = Endpoints::from_test(&args.test, args.test_mode)?;
    let tls = TlsConfig::new(args.test.test_ca.as_deref())
        .map_err(|error| AppError::Runtime(error.to_string()))?;
    let mut eligible = None;
    let mut proxy_exit = None;
    match args.mode {
        Mode::Direct => preflight(&endpoints, &tls).await?,
        Mode::Proxy => {
            let policy = CountryPolicy::new(args.single_country.as_deref())?;
            let (proxy_file, auto_proxy) = explicit_or_default(args.proxy_file.as_ref(), data_dir)?;
            let mut discovery = discover(
                &DataDir::new(data_dir.to_path_buf()),
                proxy_file.as_deref(),
                auto_proxy,
                &tls,
                &endpoints,
                &policy,
                logger,
            )
            .await?;
            discovery.batch.candidates.truncate(args.limit);
            let (report, verified) = probe_all(
                discovery,
                ProbeOptions {
                    allow_local_proxy: args.allow_local_proxy,
                    ..ProbeOptions::default()
                },
                &tls,
                &endpoints,
                &policy,
                logger,
            )
            .await;
            eligible = Some(report.eligible);
            if verified.is_empty() {
                let message = if args.single_country.is_some() {
                    "tidak ada proxy eligible; periksa koneksi, --proxy-file, atau --single-country"
                } else {
                    "tidak ada proxy eligible"
                };
                return Err(AppError::Preflight {
                    stage: "proxy",
                    message: message.to_owned(),
                });
            }
            proxy_exit = verified.first().cloned();
        }
    }
    let country = if args.egress_ip {
        match args.mode {
            Mode::Direct => Some(
                geo_lookup(&tls, &endpoints, "")
                    .await
                    .map_err(|error| AppError::Preflight {
                        stage: "egress_ip",
                        message: error.to_string(),
                    })?
                    .country
                    .to_string(),
            ),
            Mode::Proxy => {
                let exit = proxy_exit.ok_or_else(|| AppError::Preflight {
                    stage: "egress_ip",
                    message: "exit proxy tidak tersedia".to_owned(),
                })?;
                Some(
                    geo_country(&tls, &endpoints, &exit.ip.to_string())
                        .await
                        .map_err(|error| AppError::Preflight {
                            stage: "egress_ip",
                            message: error.to_string(),
                        })?
                        .country
                        .to_string(),
                )
            }
        }
    } else {
        None
    };
    let report = DoctorReport {
        nodes,
        version: VERSION,
        eligible,
        country,
    };
    print_doctor(&report, args.json)
}

#[derive(Serialize)]
struct DoctorReport<'a> {
    nodes: usize,
    version: &'a str,
    eligible: Option<usize>,
    country: Option<String>,
}

fn print_doctor(report: &DoctorReport<'_>, json: bool) -> Result<()> {
    if json {
        output::line(format_args!("{}", serde_json::to_string_pretty(report)?));
        return Ok(());
    }
    output::line(format_args!(
        "nodes={} version={} eligible={:?} country={:?}",
        report.nodes, report.version, report.eligible, report.country
    ));
    Ok(())
}

fn print_report(report: &ProbeReport) {
    output::line(format_args!(
        "candidates={} parse_errors={} control_ok={} data_plane_ok={} geo_ok={} eligible={}",
        report.candidates,
        report.parse_errors,
        report.control_ok,
        report.data_plane_ok,
        report.geo_ok,
        report.eligible
    ));
    output::line(format_args!(
        "by_country={:?} rejected={:?}",
        report.by_country, report.rejected
    ));
}

fn validate_probe(args: &ProbeArgs) -> Result<()> {
    if !(1..=256).contains(&args.concurrency) {
        return Err(AppError::Config("--concurrency harus 1..256".to_owned()));
    }
    if !(Duration::from_secs(1)..=Duration::from_secs(60)).contains(&args.timeout.0) {
        return Err(AppError::Config("--timeout harus 1s..60s".to_owned()));
    }
    if args.test_mode && std::env::var("EARNAPPD_TEST_MODE").as_deref() != Ok("1") {
        return Err(AppError::Config(
            "--test-mode memerlukan EARNAPPD_TEST_MODE=1".to_owned(),
        ));
    }
    Ok(())
}

fn proxy_source(args: &ProbeArgs, data_dir: &Path) -> Result<(Option<PathBuf>, bool)> {
    explicit_or_default(args.proxy_file.as_ref(), data_dir)
}

fn explicit_or_default(
    explicit: Option<&PathBuf>,
    data_dir: &Path,
) -> Result<(Option<PathBuf>, bool)> {
    if let Some(path) = explicit {
        if !path.is_file() {
            return Err(AppError::Config(format!(
                "--proxy-file {} tidak dapat dibaca",
                path.display()
            )));
        }
        return Ok((Some(path.clone()), false));
    }
    let default = data_dir.join("proxies.txt");
    Ok((default.is_file().then_some(default), true))
}
