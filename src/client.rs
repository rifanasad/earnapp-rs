use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{stream, StreamExt};
use serde::Deserialize;
use serde_json::Value;

use crate::cli::{RegisterArgs, TestArgs};
use crate::config::DurationValue;
use crate::data::{new_uuid, DataDir};
use crate::error::{AppError, Result};
use crate::proto::control::registration;
use crate::proto::status::Thresholds;
use crate::reggate::{GateDecision, RegGate, RegGateConfig};
use crate::runtime::{parse_https_url, Endpoints};
use crate::transport::http::{send, Method, Request};
use crate::transport::tls::TlsConfig;
use crate::transport::{Route, TransportError};

#[derive(Clone, Debug)]
pub struct SdkConfig {
    pub activity_interval: Duration,
    /// Ambang `idle_metrics` hanya ada bila `sdk_config` menyediakannya;
    /// tanpa objek tersebut `idle` mengikuti perilaku resmi (`true`). ADR-0032.
    pub thresholds: Option<Thresholds>,
}

impl Default for SdkConfig {
    fn default() -> Self {
        Self {
            activity_interval: Duration::from_secs(600),
            thresholds: None,
        }
    }
}

/// Klasifikasi kegagalan registrasi (ADR-0022).
///
/// Kegagalan transient (HTTP 429/5xx, timeout, error transport) tidak
/// membatalkan kelayakan sesi — node umumnya sudah terdaftar di sisi server;
/// kegagalan permanen (4xx lain) adalah masalah konfigurasi dan tetap
/// fail-closed.
#[derive(Clone, Debug)]
pub enum RegError {
    Transient {
        message: String,
        retry_after: Option<Duration>,
    },
    Permanent {
        message: String,
    },
}

impl std::fmt::Display for RegError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transient {
                message,
                retry_after,
            } => match retry_after {
                Some(value) => write!(formatter, "{message} (retry_after={}s)", value.as_secs()),
                None => write!(formatter, "{message}"),
            },
            Self::Permanent { message } => write!(formatter, "{message}"),
        }
    }
}

/// Parsing `Retry-After` format detik; HTTP-date dan nilai invalid diabaikan.
fn parse_retry_after(header: Option<&str>) -> Option<Duration> {
    let seconds = header?.trim().parse::<u64>().ok()?;
    Some(Duration::from_secs(seconds.min(3600)))
}

fn classify_status(prefix: &str, status: u16, retry_after: Option<&str>) -> RegError {
    if status == 429 || status >= 500 {
        RegError::Transient {
            message: format!("{prefix} HTTP {status}"),
            retry_after: if status == 429 {
                parse_retry_after(retry_after)
            } else {
                None
            },
        }
    } else {
        RegError::Permanent {
            message: format!("{prefix} HTTP {status}"),
        }
    }
}

/// Konfirmasi body HTTP 200 `/install_device` (paritas `operator.js` resmi):
/// `ok` atau `preinstall` truthy berarti node terdaftar. Body lain (mis.
/// `{"ok":0}` atau bukan JSON) tidak mengonfirmasi registrasi sehingga
/// diperlakukan transient: sesi kontrol tetap jalan, tetapi node tidak
/// ditandai fresh agar verifikasi diulang.
fn confirm_registration(body: &[u8]) -> std::result::Result<(), RegError> {
    let value: Value = serde_json::from_slice(body).map_err(|_| RegError::Transient {
        message: "registrasi HTTP 200: body bukan JSON".to_owned(),
        retry_after: None,
    })?;
    if value.get("ok").is_some_and(js_truthy) || value.get("preinstall").is_some_and(js_truthy) {
        return Ok(());
    }
    Err(RegError::Transient {
        message: "registrasi HTTP 200: ok/preinstall tidak dikonfirmasi".to_owned(),
        retry_after: None,
    })
}

/// Truthiness JavaScript untuk field `ok`/`preinstall` (`0`, `false`, string
/// kosong, `null` falsy; array/objek truthy).
fn js_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|number| number != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// Registrasi satu node dengan pacing lewat `gate` dan retry terbatas. Sleep
/// antar percobaan aman terhadap pembatalan karena pemanggil membungkus
/// seluruh future ini dalam select `CancellationToken` (ADR-0022).
pub async fn register_one(
    route: &Route,
    tls: &TlsConfig,
    endpoints: &Endpoints,
    uuid: &str,
    retries: u8,
    gate: &RegGate,
) -> std::result::Result<(), RegError> {
    let attempts = retries.max(1);
    let mut last = RegError::Transient {
        message: "percobaan registrasi habis".to_owned(),
        retry_after: None,
    };
    for attempt in 0..attempts {
        if let GateDecision::BreakerOpen { retry_in } = gate.acquire().await {
            return Err(RegError::Transient {
                message: format!(
                    "breaker registrasi terbuka; coba lagi dalam {}s",
                    retry_in.as_secs()
                ),
                retry_after: Some(retry_in),
            });
        }
        match register_attempt(route, tls, endpoints, uuid).await {
            Ok(()) => {
                gate.report_success().await;
                return Ok(());
            }
            Err(reg_error) => {
                let transient = matches!(reg_error, RegError::Transient { .. });
                if transient {
                    gate.report_transient().await;
                    last = reg_error;
                } else {
                    gate.report_permanent().await;
                    return Err(reg_error);
                }
                if attempt + 1 < attempts {
                    let seconds = 3_u64.saturating_add(u64::from(attempt) * 4);
                    let mut delay = crate::backoff::jitter(seconds);
                    if let RegError::Transient {
                        retry_after: Some(after),
                        ..
                    } = &last
                    {
                        delay = delay.max((*after).min(Duration::from_secs(15)));
                    }
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
    Err(last)
}

async fn register_attempt(
    route: &Route,
    tls: &TlsConfig,
    endpoints: &Endpoints,
    uuid: &str,
) -> std::result::Result<(), RegError> {
    let body = serde_json::to_vec(&registration(uuid)).map_err(|error| RegError::Permanent {
        message: format!("payload registrasi: {error}"),
    })?;
    let request = Request {
        method: Method::Post,
        target: endpoints.register.clone(),
        path: "/install_device".to_owned(),
        host_header: Some("client.earnapp.com".to_owned()),
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        body,
    };
    match send(route, tls, &request, Duration::from_secs(12)).await {
        Ok(response) if response.status == 200 => confirm_registration(&response.body),
        Ok(response) => Err(classify_status(
            "registrasi",
            response.status,
            response.header("retry-after"),
        )),
        Err(error) => {
            let Some(target) = endpoints.register_fallback.clone() else {
                return Err(RegError::Transient {
                    message: format!("transport registrasi: {error}"),
                    retry_after: None,
                });
            };
            let mut fallback = request;
            fallback.target = target;
            match send(route, tls, &fallback, Duration::from_secs(12)).await {
                Ok(response) if response.status == 200 => confirm_registration(&response.body),
                Ok(response) => Err(classify_status(
                    "fallback registrasi",
                    response.status,
                    response.header("retry-after"),
                )),
                Err(error) => Err(RegError::Transient {
                    message: format!("transport fallback registrasi: {error}"),
                    retry_after: None,
                }),
            }
        }
    }
}

pub async fn register_batch(args: &RegisterArgs, data_dir: &DataDir) -> Result<Vec<String>> {
    let test = TestArgs {
        test_ca: args.test_ca.clone(),
        test_register_host: args.test_register_host.clone(),
        test_client_host: args.test_client_host.clone(),
        test_sni: args.test_sni.clone(),
        ..TestArgs::default()
    };
    let endpoints = Endpoints::from_test(&test, args.test_mode)?;
    let tls = TlsConfig::new(args.test_ca.as_deref())
        .map_err(|error| AppError::Registration(error.to_string()))?;
    // Satu gate bersama semua job: batch registrasi ikut dipacing agar tidak
    // memicu rate-limit server (ADR-0022). Semantik ketat tidak berubah.
    let gate_config = if args.test_mode {
        RegGateConfig::for_test()
    } else {
        RegGateConfig::default()
    };
    let gate = Arc::new(RegGate::new(gate_config));
    let jobs = (0..args.count).map(|_| {
        let route = Route::Direct;
        let tls = tls.clone();
        let endpoints = endpoints.clone();
        let retries = args.retries;
        let gate = Arc::clone(&gate);
        async move {
            let uuid = new_uuid()?;
            register_one(&route, &tls, &endpoints, &uuid, retries, &gate)
                .await
                .map_err(|error| AppError::Registration(error.to_string()))?;
            Ok::<String, AppError>(uuid)
        }
    });
    let mut jobs = stream::iter(jobs).buffer_unordered(usize::from(args.concurrency));
    let mut successes = Vec::new();
    let mut failures = 0_u32;
    while let Some(result) = jobs.next().await {
        match result {
            Ok(uuid) => successes.push(uuid),
            Err(_) => failures = failures.saturating_add(1),
        }
    }
    if successes.is_empty() {
        return Err(AppError::Registration(format!(
            "semua {failures} registrasi gagal; periksa log di atas, koneksi, atau coba lagi"
        )));
    }
    let mut nodes = data_dir.load_nodes()?;
    nodes.extend(successes.iter().cloned());
    data_dir.save_nodes(&nodes)?;
    for uuid in &successes {
        data_dir.append_install_url(uuid)?;
    }
    Ok(successes)
}

pub async fn fetch_sdk_config(
    route: &Route,
    tls: &TlsConfig,
    endpoints: &Endpoints,
) -> std::result::Result<SdkConfig, TransportError> {
    let request = Request {
        method: Method::Get,
        target: endpoints.config.clone(),
        path: endpoints.config_path.clone(),
        host_header: None,
        headers: Vec::new(),
        body: Vec::new(),
    };
    let response = send(route, tls, &request, Duration::from_secs(10)).await?;
    if response.status != 200 {
        return Err(TransportError::Http(format!(
            "sdk_config HTTP {}",
            response.status
        )));
    }
    let raw: RawSdkConfig = serde_json::from_slice(&response.body)
        .map_err(|error| TransportError::Http(error.to_string()))?;
    Ok(raw.into_config())
}

#[derive(Deserialize)]
struct RawSdkConfig {
    sharing: Option<RawSharing>,
    idle_metrics: Option<RawIdleMetrics>,
}

#[derive(Deserialize)]
struct RawSharing {
    activity_intervals: Option<RawIntervals>,
}

#[derive(Deserialize)]
struct RawIntervals {
    master: Option<String>,
}

#[derive(Deserialize)]
struct RawIdleMetrics {
    max_cpu_usage: Option<f64>,
    max_mem_usage: Option<f64>,
    min_battery: Option<f64>,
}

impl RawSdkConfig {
    fn into_config(self) -> SdkConfig {
        let mut config = SdkConfig::default();
        if let Some(master) = self
            .sharing
            .and_then(|sharing| sharing.activity_intervals)
            .and_then(|intervals| intervals.master)
        {
            if let Ok(duration) = DurationValue::from_str(&master) {
                config.activity_interval = duration.0;
            }
        }
        if let Some(metrics) = self.idle_metrics {
            let defaults = Thresholds::default();
            config.thresholds = Some(Thresholds {
                max_cpu: metrics.max_cpu_usage.unwrap_or(defaults.max_cpu),
                max_mem: metrics.max_mem_usage.unwrap_or(defaults.max_mem),
                min_battery: metrics
                    .min_battery
                    .map_or(defaults.min_battery, |value| value / 100.0),
            });
        }
        config
    }
}

pub async fn fetch_text(tls: &TlsConfig, url: &str) -> std::result::Result<String, TransportError> {
    let (target, path) =
        parse_https_url(url).map_err(|error| TransportError::Http(error.to_string()))?;
    let request = Request {
        method: Method::Get,
        target,
        path,
        host_header: None,
        headers: Vec::new(),
        body: Vec::new(),
    };
    let response = send(&Route::Direct, tls, &request, Duration::from_secs(12)).await?;
    if response.status != 200 {
        return Err(TransportError::Http(format!(
            "sumber HTTP {}",
            response.status
        )));
    }
    String::from_utf8(response.body).map_err(|error| TransportError::Http(error.to_string()))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{confirm_registration, RawSdkConfig, RegError};

    #[test]
    fn idle_metrics_menentukan_apakah_ambang_idle_dipakai() {
        let raw: RawSdkConfig = serde_json::from_str(
            r#"{"sharing":{"activity_intervals":{"master":"3h"}},"idle_metrics":null}"#,
        )
        .expect("json");
        let config = raw.into_config();
        assert_eq!(config.activity_interval, Duration::from_secs(10_800));
        assert!(config.thresholds.is_none());

        let raw: RawSdkConfig = serde_json::from_str(
            r#"{"idle_metrics":{"max_cpu_usage":55,"max_mem_usage":80,"min_battery":30}}"#,
        )
        .expect("json");
        let thresholds = raw.into_config().thresholds.expect("ambang idle");
        assert!((thresholds.max_cpu - 55.0).abs() < f64::EPSILON);
        assert!((thresholds.max_mem - 80.0).abs() < f64::EPSILON);
        assert!((thresholds.min_battery - 0.3).abs() < f64::EPSILON);
    }

    #[test]
    fn body_registrasi_ok_atau_preinstall_diterima() {
        let accepted: &[&[u8]] = &[
            br#"{"ok":1}"#,
            br#"{"ok":true}"#,
            br#"{"ok":"yes"}"#,
            br#"{"ok":1,"preinstall":0}"#,
            br#"{"preinstall":1}"#,
            br#"{"ok":0,"preinstall":true}"#,
        ];
        for body in accepted {
            assert!(
                confirm_registration(body).is_ok(),
                "harus diterima: {}",
                String::from_utf8_lossy(body)
            );
        }
        let rejected: &[&[u8]] = &[
            b"{}",
            br#"{"ok":0}"#,
            br#"{"ok":false}"#,
            br#"{"ok":""}"#,
            br#"{"preinstall":0}"#,
            b"not json",
            b"",
        ];
        for body in rejected {
            assert!(
                matches!(confirm_registration(body), Err(RegError::Transient { .. })),
                "harus ditolak: {}",
                String::from_utf8_lossy(body)
            );
        }
    }
}
