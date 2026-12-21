use std::fmt::Write;

use super::control::{APPID, SDK_VERSION};
use super::ProtoError;

#[derive(Clone, Copy, Debug)]
pub struct StatusSample {
    pub cpu_usage: f64,
    pub mem_usage: f64,
    pub raw_bw: f64,
    pub num_streams: u32,
    pub timestamp_ms: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct Thresholds {
    pub max_cpu: f64,
    pub max_mem: f64,
    pub min_battery: f64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            max_cpu: 70.0,
            max_mem: 90.0,
            min_battery: 0.2,
        }
    }
}

impl StatusSample {
    fn validate(&self) -> Result<(), ProtoError> {
        let values = [self.cpu_usage, self.mem_usage, self.raw_bw];
        if values
            .iter()
            .any(|value| !value.is_finite() || *value < 0.0)
        {
            return Err(ProtoError::NonFiniteMetric);
        }
        Ok(())
    }

    fn bw(&self) -> f64 {
        if self.raw_bw > 0.0 {
            self.raw_bw
        } else {
            1024.0
        }
    }

    /// `idle` mengikuti ambang `idle_metrics` hanya bila server
    /// menyediakannya (ADR-0032). Tanpa `idle_metrics` (live: `null`), klien
    /// resmi melaporkan `idle: true` konstan (`client.js: let idle = true`).
    pub fn idle(&self, thresholds: Option<Thresholds>) -> bool {
        thresholds.is_none_or(|thresholds| {
            self.cpu_usage < thresholds.max_cpu
                && self.mem_usage < thresholds.max_mem
                && 1.0 >= thresholds.min_battery
        })
    }
}

pub fn status_get_json(
    sample: &StatusSample,
    thresholds: Option<Thresholds>,
) -> Result<String, ProtoError> {
    sample.validate()?;
    let mut out = String::with_capacity(768);
    write!(
        out,
        "{{\"idle\":{},\"usage\":{{}},\"idle_state\":{{",
        sample.idle(thresholds)
    )?;
    write!(
        out,
        "\"cpu_usage\":{:.1},\"cpu_usage_ts\":{},\"mem_usage\":{:.1},\"mem_usage_ts\":{},\"num_streams\":{},\"num_streams_ts\":{},\"heap_usage\":10,\"heap_usage_ts\":{}",
        sample.cpu_usage, sample.timestamp_ms, sample.mem_usage, sample.timestamp_ms,
        sample.num_streams, sample.timestamp_ms, sample.timestamp_ms
    )?;
    write!(
        out,
        "}},\"bw\":{{\"bw\":{:.1},\"raw_bw\":{:.1}}},",
        sample.bw(),
        sample.raw_bw
    )?;
    out.push_str("\"battery_level\":1.00,\"using_battery\":false,\"screen_on\":false,\"on_call\":false,\"wifi_connected\":true,\"mobile_connected\":false,\"mobile_type\":\"none\",\"roaming\":false,\"ipv6_supported\":true,\"vpn_profile_enabled\":false,");
    write!(
        out,
        "\"appid\":\"{APPID}\",\"sdk_version\":\"{SDK_VERSION}\",\"platform\":\"node\"}}"
    )?;
    Ok(out)
}

pub fn heartbeat_json(
    sample: &StatusSample,
    thresholds: Option<Thresholds>,
    cid: Option<&str>,
) -> Result<String, ProtoError> {
    sample.validate()?;
    let mut out = String::with_capacity(640);
    write!(
        out,
        "{{\"idle\":{},\"cpu_usage\":{:.1},\"mem_usage\":{:.1},\"bw\":{:.1},\"raw_bw\":{:.1},",
        sample.idle(thresholds),
        sample.cpu_usage,
        sample.mem_usage,
        sample.bw(),
        sample.raw_bw
    )?;
    out.push_str("\"battery_level\":1.00,\"using_battery\":false,\"screen_on\":false,\"on_call\":false,\"wifi_connected\":true,\"mobile_connected\":false,\"roaming\":false,\"ipv6_supported\":true,\"vpn_profile_enabled\":false,");
    write!(out, "\"num_streams\":{},\"appid\":\"{APPID}\",\"sdk_version\":\"{SDK_VERSION}\",\"platform\":\"node\"", sample.num_streams)?;
    if let Some(cid) = cid {
        write!(out, ",\"cid\":{}", serde_json::to_string(cid)?)?;
    }
    out.push('}');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::{heartbeat_json, status_get_json, StatusSample, Thresholds};

    fn sample() -> StatusSample {
        StatusSample {
            cpu_usage: 12.34,
            mem_usage: 45.67,
            raw_bw: 0.0,
            num_streams: 3,
            timestamp_ms: 1_766_000_000_000,
        }
    }

    #[test]
    fn status_get_memenuhi_bentuk_dan_format_golden() {
        let json = status_get_json(&sample(), Some(Thresholds::default())).expect("status");
        assert!(json.contains("\"cpu_usage\":12.3"));
        assert!(json.contains("\"battery_level\":1.00"));
        assert!(json.contains("\"bw\":1024.0"));
        let value: Value = serde_json::from_str(&json).expect("valid json");
        assert_eq!(value["idle"], true);
        assert_eq!(value["idle_state"]["heap_usage"], 10);
        assert_eq!(value["idle_state"]["num_streams"], 3);
        assert_eq!(value["usage"], serde_json::json!({}));
    }

    #[test]
    fn heartbeat_cid_opsional_dan_diescape() {
        let thresholds = Some(Thresholds::default());
        let without = heartbeat_json(&sample(), thresholds, None).expect("heartbeat");
        assert!(!without.contains("\"cid\""));
        let with = heartbeat_json(&sample(), thresholds, Some("a\"b")).expect("heartbeat");
        let value: Value = serde_json::from_str(&with).expect("valid json");
        assert_eq!(value["cid"], "a\"b");
    }

    #[test]
    fn idle_mengikuti_ambang_hanya_bila_config_ada() {
        let mut high = sample();
        high.mem_usage = 99.0;
        let with_limits = status_get_json(&high, Some(Thresholds::default())).expect("status");
        let value: Value = serde_json::from_str(&with_limits).expect("valid json");
        assert_eq!(value["idle"], false);
        let without_limits = status_get_json(&high, None).expect("status");
        let value: Value = serde_json::from_str(&without_limits).expect("valid json");
        assert_eq!(value["idle"], true);
        let heartbeat = heartbeat_json(&high, None, None).expect("heartbeat");
        let value: Value = serde_json::from_str(&heartbeat).expect("valid json");
        assert_eq!(value["idle"], true);
    }

    #[test]
    fn metrik_nonfinite_ditolak() {
        let mut invalid = sample();
        invalid.cpu_usage = f64::NAN;
        assert!(status_get_json(&invalid, Some(Thresholds::default())).is_err());
    }
}
