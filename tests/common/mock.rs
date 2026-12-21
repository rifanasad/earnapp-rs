#![allow(dead_code)]

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::Value;
use tokio::time::Instant;

use super::util::{fail, parse_json, tail, TempDir, TestResult};

#[derive(Clone, Debug)]
pub struct Ready {
    pub api: u16,
    pub control: u16,
    pub redirect: u16,
    pub agent: u16,
    pub echo: u16,
    pub proxy_http: u16,
    pub proxy_socks: u16,
    pub proxy_bad: u16,
    pub ca: PathBuf,
    pub scenario: String,
}

pub struct MockOptions {
    scenario: &'static str,
    geo_mode: Option<&'static str>,
    heartbeat: Option<String>,
}

impl MockOptions {
    pub fn new(scenario: &'static str) -> Self {
        Self {
            scenario,
            geo_mode: None,
            heartbeat: None,
        }
    }

    pub fn geo_mode(mut self, mode: &'static str) -> Self {
        self.geo_mode = Some(mode);
        self
    }

    pub fn heartbeat(mut self, value: &str) -> Self {
        self.heartbeat = Some(value.to_owned());
        self
    }
}

pub struct Mock {
    child: Child,
    _dir: TempDir,
    ready: Ready,
    events_path: PathBuf,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

impl Mock {
    pub async fn start(options: MockOptions) -> TestResult<Self> {
        let dir = TempDir::new("mock")?;
        let ca = dir.join("ca.pem");
        let ready_path = dir.join("ready.json");
        let events_path = dir.join("events.jsonl");
        let stdout_path = dir.join("stdout.log");
        let stderr_path = dir.join("stderr.log");
        let stdout = File::create(&stdout_path)?;
        let stderr = File::create(&stderr_path)?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_earnappd-mock"));
        command.arg("--scenario").arg(options.scenario);
        if let Some(mode) = options.geo_mode {
            command.arg("--geo-mode").arg(mode);
        }
        if let Some(heartbeat) = &options.heartbeat {
            command.arg("--heartbeat").arg(heartbeat);
        }
        command
            .arg("--ca-out")
            .arg(&ca)
            .arg("--ready-out")
            .arg(&ready_path)
            .arg("--events")
            .arg(&events_path)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));
        let mut child = command.spawn()?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let ready = loop {
            if ready_path.is_file() {
                let bytes = std::fs::read(&ready_path)?;
                let value = parse_json(&bytes)?;
                break parse_ready(&value, &ca)?;
            }
            if let Some(status) = child.try_wait()? {
                let logs = std::fs::read_to_string(&stderr_path).unwrap_or_default();
                return Err(fail(format!(
                    "mock berhenti sebelum siap: {status}; stderr: {logs}"
                )));
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let logs = std::fs::read_to_string(&stderr_path).unwrap_or_default();
                return Err(fail(format!("timeout menunggu ready mock; stderr: {logs}")));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        Ok(Self {
            child,
            _dir: dir,
            ready,
            events_path,
            stdout_path,
            stderr_path,
        })
    }

    pub fn ready(&self) -> &Ready {
        &self.ready
    }

    pub fn events(&self) -> TestResult<Vec<Value>> {
        let text = match std::fs::read_to_string(&self.events_path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut events = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(value) = serde_json::from_str::<Value>(line) {
                events.push(value);
            }
        }
        Ok(events)
    }

    pub fn events_named(&self, name: &str) -> TestResult<Vec<Value>> {
        let mut matched = Vec::new();
        for event in self.events()? {
            if event.get("event").and_then(Value::as_str) == Some(name) {
                matched.push(event.get("details").cloned().unwrap_or(Value::Null));
            }
        }
        Ok(matched)
    }

    pub fn events_with_ts(&self, name: &str) -> TestResult<Vec<(u64, Value)>> {
        let mut matched = Vec::new();
        for event in self.events()? {
            if event.get("event").and_then(Value::as_str) != Some(name) {
                continue;
            }
            let ts_ms = event.get("ts_ms").and_then(Value::as_u64).unwrap_or(0);
            let details = event.get("details").cloned().unwrap_or(Value::Null);
            matched.push((ts_ms, details));
        }
        Ok(matched)
    }

    pub async fn wait_events(
        &self,
        name: &str,
        count: usize,
        limit: Duration,
    ) -> TestResult<Vec<Value>> {
        let deadline = Instant::now() + limit;
        loop {
            let matched = self.events_named(name)?;
            if matched.len() >= count {
                return Ok(matched);
            }
            if Instant::now() >= deadline {
                return Err(fail(format!(
                    "timeout {limit:?} menunggu {count} event '{name}' (ada {}); {}",
                    matched.len(),
                    self.diagnostics()
                )));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub fn stdout(&self) -> String {
        std::fs::read_to_string(&self.stdout_path).unwrap_or_default()
    }

    pub fn stderr(&self) -> String {
        std::fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }

    pub fn diagnostics(&self) -> String {
        let names = self
            .events()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.get("event").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        format!(
            "events=[{names}] stderr_tail={} stdout_tail={}",
            tail(&self.stderr(), 1500),
            tail(&self.stdout(), 400)
        )
    }

    pub fn kill(&mut self) -> TestResult<()> {
        let _ = self.child.kill();
        let _ = self.child.wait();
        Ok(())
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn parse_ready(value: &Value, ca: &Path) -> TestResult<Ready> {
    let port = |key: &str| -> TestResult<u16> {
        let raw = value
            .get(key)
            .and_then(Value::as_u64)
            .ok_or_else(|| fail(format!("ready tanpa port {key}: {value}")))?;
        u16::try_from(raw).map_err(|_| fail(format!("port {key} tidak valid: {raw}")))
    };
    let scenario = value
        .get("scenario")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    Ok(Ready {
        api: port("api")?,
        control: port("control")?,
        redirect: port("redirect")?,
        agent: port("agent")?,
        echo: port("echo")?,
        proxy_http: port("proxy_http")?,
        proxy_socks: port("proxy_socks")?,
        proxy_bad: port("proxy_bad")?,
        ca: ca.to_path_buf(),
        scenario,
    })
}
