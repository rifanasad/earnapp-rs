use std::time::{SystemTime, UNIX_EPOCH};

use super::status::StatusSample;

#[derive(Debug, Default)]
pub struct ProcSampler {
    previous_cpu: Option<(u64, u64)>,
    previous_bw: Option<(u64, u64)>,
}

impl ProcSampler {
    pub fn sample(&mut self, num_streams: u32) -> StatusSample {
        let timestamp_ms = epoch_ms();
        let cpu_usage = match read_cpu() {
            Some((total, idle)) => {
                let usage = self
                    .previous_cpu
                    .map_or(5.0, |(previous_total, previous_idle)| {
                        let total_delta = total.saturating_sub(previous_total);
                        let idle_delta = idle.saturating_sub(previous_idle);
                        if total_delta == 0 {
                            5.0
                        } else {
                            100.0 * (total_delta.saturating_sub(idle_delta)) as f64
                                / total_delta as f64
                        }
                    });
                self.previous_cpu = Some((total, idle));
                usage
            }
            None => 5.0,
        };
        let mem_usage = read_mem().unwrap_or(30.0);
        let raw_bw = match read_bw() {
            Some(bytes) => {
                let rate = self
                    .previous_bw
                    .map_or(0.0, |(previous_bytes, previous_ms)| {
                        let elapsed =
                            timestamp_ms.saturating_sub(previous_ms).max(1) as f64 / 1000.0;
                        bytes.saturating_sub(previous_bytes) as f64 / elapsed
                    });
                self.previous_bw = Some((bytes, timestamp_ms));
                rate
            }
            None => 0.0,
        };
        StatusSample {
            cpu_usage,
            mem_usage,
            raw_bw,
            num_streams,
            timestamp_ms,
        }
    }
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn read_cpu() -> Option<(u64, u64)> {
    let content = std::fs::read_to_string("/proc/stat").ok()?;
    parse_cpu(&content)
}

fn parse_cpu(content: &str) -> Option<(u64, u64)> {
    let values = content
        .lines()
        .next()?
        .strip_prefix("cpu ")?
        .split_whitespace()
        .filter_map(|value| value.parse::<u64>().ok())
        .take(8)
        .collect::<Vec<_>>();
    if values.len() < 4 {
        return None;
    }
    let idle = values
        .get(3)
        .copied()?
        .saturating_add(values.get(4).copied().unwrap_or(0));
    // Hanya 8 kolom dasar (user..steal): guest/guest_nice sudah termasuk user/nice.
    let total = values.iter().copied().fold(0_u64, u64::saturating_add);
    Some((total, idle))
}

fn read_mem() -> Option<f64> {
    let content = std::fs::read_to_string("/proc/meminfo").ok()?;
    parse_mem(&content)
}

fn parse_mem(content: &str) -> Option<f64> {
    let mut total = None;
    let mut available = None;
    for line in content.lines() {
        if let Some(value) = line.strip_prefix("MemTotal:") {
            total = value.split_whitespace().next()?.parse::<u64>().ok();
        } else if let Some(value) = line.strip_prefix("MemAvailable:") {
            available = value.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    let total = total?;
    let available = available?;
    if total == 0 || available > total {
        return None;
    }
    Some(100.0 * (total - available) as f64 / total as f64)
}

fn read_bw() -> Option<u64> {
    let content = std::fs::read_to_string("/proc/net/dev").ok()?;
    parse_bw(&content)
}

fn parse_bw(content: &str) -> Option<u64> {
    let mut total = 0_u64;
    let mut seen = false;
    for line in content.lines().skip(2) {
        let Some((interface, values)) = line.split_once(':') else {
            continue;
        };
        if interface.trim() == "lo" {
            continue;
        }
        let values = values
            .split_whitespace()
            .filter_map(|value| value.parse::<u64>().ok())
            .collect::<Vec<_>>();
        let Some(received) = values.first() else {
            continue;
        };
        let Some(transmitted) = values.get(8) else {
            continue;
        };
        total = total.saturating_add(*received).saturating_add(*transmitted);
        seen = true;
    }
    seen.then_some(total)
}

#[cfg(test)]
mod tests {
    use super::{parse_bw, parse_cpu, parse_mem};

    #[test]
    fn proc_cpu_mem_dan_bw_diparse_dari_fixture() {
        let cpu = parse_cpu("cpu  10 0 10 80 0 0 0 0 0 0\n").expect("cpu");
        assert_eq!(cpu, (100, 80));
        let mem = parse_mem("MemTotal:       1000 kB\nMemAvailable:    400 kB\n").expect("mem");
        assert_eq!(mem, 60.0);
        let bw =
            parse_bw("header\nheader2\n  lo: 100 0 0 0 0 0 0 0 50\n eth0: 100 0 0 0 0 0 0 0 50\n")
                .expect("bw");
        assert_eq!(bw, 150);
    }

    #[test]
    fn proc_cpu_mengabaikan_guest_dan_bw_tahan_baris_rusak() {
        let cpu = parse_cpu("cpu  10 0 10 80 0 0 0 0 99 99\n").expect("cpu");
        assert_eq!(cpu, (100, 80));
        let bw = parse_bw(
            "header\nheader2\nbaris tanpa kolom\n eth0: 100 0 0 0 0 0 0 0 50\n broken: 1 2\n",
        )
        .expect("bw");
        assert_eq!(bw, 150);
        assert_eq!(parse_bw("header\nheader2\n hanya header\n"), None);
    }
}
