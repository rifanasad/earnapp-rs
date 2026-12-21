use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use clap::ValueEnum;
use serde::Serialize;

use crate::cli::RunArgs;
use crate::country::CountryPolicy;
use crate::error::{AppError, Result};
use crate::tunnel_queue::PcqConfig;

#[derive(Clone, Copy, Debug, Default, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Proxy,
    Direct,
}

#[derive(Clone, Copy, Debug)]
pub struct DurationValue(pub Duration);

impl Default for DurationValue {
    fn default() -> Self {
        Self(Duration::ZERO)
    }
}

impl FromStr for DurationValue {
    type Err = AppError;

    fn from_str(input: &str) -> Result<Self> {
        let split = input
            .find(|character: char| !character.is_ascii_digit())
            .ok_or_else(|| {
                AppError::Config(format!("durasi '{input}' wajib memakai satuan ms/s/m/h"))
            })?;
        let (number, unit) = input.split_at(split);
        let value = number
            .parse::<u64>()
            .map_err(|_| AppError::Config(format!("durasi '{input}' tidak valid")))?;
        let duration = match unit {
            "ms" => Duration::from_millis(value),
            "s" => Duration::from_secs(value),
            "m" => Duration::from_secs(value.saturating_mul(60)),
            "h" => Duration::from_secs(value.saturating_mul(3600)),
            _ => {
                return Err(AppError::Config(format!(
                    "satuan durasi '{unit}' tidak dikenal"
                )))
            }
        };
        Ok(Self(duration))
    }
}

#[derive(Clone, Debug)]
pub struct RunConfig {
    pub data_dir: PathBuf,
    pub nodes_file: Option<PathBuf>,
    pub max_workers: Option<usize>,
    pub mode: Mode,
    pub proxy_file: Option<PathBuf>,
    pub allow_local_proxy: bool,
    pub pin_file: Option<PathBuf>,
    pub auto_proxy: bool,
    pub country: CountryPolicy,
    pub shared_exit: bool,
    pub heartbeat: Option<Duration>,
    pub dry_run: bool,
    pub test_mode: bool,
    pub test: crate::cli::TestArgs,
    pub register_first: Option<u32>,
    pub pcq: PcqConfig,
    pub max_tunnels: usize,
}

impl RunConfig {
    pub fn from_args(args: RunArgs, data_dir: PathBuf) -> Result<Self> {
        let nodes_file = match &args.nodes {
            Some(path) if !path.is_file() => {
                return Err(AppError::Config(format!(
                    "--nodes {} bukan file terbaca",
                    path.display(),
                )));
            }
            Some(path) => {
                std::fs::File::open(path).map_err(|error| {
                    AppError::Config(format!(
                        "--nodes {} tidak dapat dibaca: {error}",
                        path.display(),
                    ))
                })?;
                Some(path.clone())
            }
            None => None,
        };
        if args.max_workers == Some(0) {
            return Err(AppError::Config("--max-workers harus >= 1".to_owned()));
        }
        let mode = if args.direct { Mode::Direct } else { args.mode };
        let shared_exit = args.single_ip.is_some();
        if matches!(mode, Mode::Direct)
            && (args.proxy_file.is_some() || args.allow_local_proxy || shared_exit)
        {
            return Err(AppError::Config(
                "--mode direct konflik dengan --proxy-file/--allow-local-proxy/--single-ip"
                    .to_owned(),
            ));
        }
        let country = CountryPolicy::new(args.single_ip.as_deref())?;
        let mut auto_proxy = matches!(mode, Mode::Proxy);
        let proxy_file = match mode {
            Mode::Proxy => {
                if let Some(path) = args.proxy_file {
                    if !path.is_file() {
                        return Err(AppError::Config(format!(
                            "--proxy-file {} tidak dapat dibaca",
                            path.display()
                        )));
                    }
                    auto_proxy = false;
                    Some(path)
                } else {
                    let default = data_dir.join("proxies.txt");
                    default.is_file().then_some(default)
                }
            }
            Mode::Direct => None,
        };
        if let Some(heartbeat) = &args.heartbeat_interval {
            if !(Duration::from_secs(5)..=Duration::from_secs(86_400)).contains(&heartbeat.0) {
                return Err(AppError::Config(
                    "--heartbeat-interval harus 5s..24h".to_owned(),
                ));
            }
        }
        if args.test_mode && std::env::var("EARNAPPD_TEST_MODE").as_deref() != Ok("1") {
            return Err(AppError::Config(
                "--test-mode memerlukan EARNAPPD_TEST_MODE=1".to_owned(),
            ));
        }
        if args.test_mode && !args.data_dir_was_explicit {
            return Err(AppError::Config(
                "--test-mode memerlukan --data-dir sementara eksplisit".to_owned(),
            ));
        }
        let pcq = PcqConfig {
            frames: args.pcq_frames,
            bytes: args.pcq_bytes,
            tunnel_bytes: args.pcq_tunnel_bytes,
            max_streams: args.pcq_max_streams,
            ..PcqConfig::default()
        };
        pcq.validate().map_err(AppError::Config)?;
        if !(1..=64).contains(&args.max_tunnels) {
            return Err(AppError::Config("--max-tunnels harus 1..64".to_owned()));
        }
        Ok(Self {
            data_dir,
            nodes_file,
            max_workers: args.max_workers,
            mode,
            proxy_file,
            allow_local_proxy: args.allow_local_proxy,
            pin_file: args.pin_file,
            auto_proxy,
            country,
            shared_exit,
            heartbeat: args.heartbeat_interval.map(|value| value.0),
            dry_run: args.dry_run,
            test_mode: args.test_mode,
            test: args.test,
            register_first: args.new,
            pcq,
            max_tunnels: args.max_tunnels,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::DurationValue;

    #[test]
    fn durasi_tanpa_satuan_ditolak() {
        assert!("600".parse::<DurationValue>().is_err());
        assert_eq!(
            "600s"
                .parse::<DurationValue>()
                .expect("duration")
                .0
                .as_secs(),
            600
        );
        assert_eq!(
            "10m"
                .parse::<DurationValue>()
                .expect("duration")
                .0
                .as_secs(),
            600
        );
    }
}
