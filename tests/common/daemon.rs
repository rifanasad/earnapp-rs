#![allow(dead_code)]

use std::fs::File;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Duration;

use super::mock::Ready;
use super::util::{fail, tail, TempDir, TestResult};

pub const TEST_UUID: &str = "sdk-node-0123456789abcdef0123456789abcdef";

pub fn write_nodes(data_dir: &Path) -> TestResult<()> {
    std::fs::create_dir_all(data_dir)?;
    std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700))?;
    let path = data_dir.join("nodes.txt");
    std::fs::write(&path, format!("{TEST_UUID}\n"))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

pub fn write_nodes_many(data_dir: &Path, count: usize) -> TestResult<()> {
    std::fs::create_dir_all(data_dir)?;
    std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700))?;
    let path = data_dir.join("nodes.txt");
    let mut body = String::new();
    for index in 0..count {
        body.push_str(&format!("sdk-node-{index:032x}\n"));
    }
    std::fs::write(&path, body)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

pub fn daemon_args(
    data_dir: &Path,
    ready: &Ready,
    mode: &str,
    include_ca: bool,
    extra: &[&str],
) -> Vec<String> {
    let mut args = vec![
        "--data-dir".to_owned(),
        data_dir.to_string_lossy().into_owned(),
        "run".to_owned(),
        "--mode".to_owned(),
        mode.to_owned(),
        "--test-mode".to_owned(),
        "--test-control".to_owned(),
        format!("127.0.0.1:{}", ready.control),
        "--test-register-host".to_owned(),
        format!("127.0.0.1:{}", ready.api),
        "--test-config-url".to_owned(),
        format!("https://localhost:{}/sdk_config_webos.json", ready.api),
        "--test-geo-url".to_owned(),
        format!("https://localhost:{}/geo", ready.api),
        "--test-echo".to_owned(),
        format!("127.0.0.1:{}", ready.echo),
        "--test-sni".to_owned(),
        "localhost".to_owned(),
    ];
    if include_ca {
        args.push("--test-ca".to_owned());
        args.push(ready.ca.to_string_lossy().into_owned());
    }
    if mode == "proxy" {
        args.push("--test-proxy-source".to_owned());
        args.push(format!("https://localhost:{}/proxies.txt", ready.api));
    }
    for item in extra {
        args.push((*item).to_owned());
    }
    args
}

pub fn probe_args(data_dir: &Path, ready: &Ready, extra: &[&str]) -> Vec<String> {
    let mut args = vec![
        "--data-dir".to_owned(),
        data_dir.to_string_lossy().into_owned(),
        "probe".to_owned(),
        "--test-mode".to_owned(),
        "--test-ca".to_owned(),
        ready.ca.to_string_lossy().into_owned(),
        "--test-control".to_owned(),
        format!("127.0.0.1:{}", ready.control),
        "--test-echo".to_owned(),
        format!("127.0.0.1:{}", ready.echo),
        "--test-sni".to_owned(),
        "localhost".to_owned(),
        "--test-geo-url".to_owned(),
        format!("https://localhost:{}/geo", ready.api),
        "--test-proxy-source".to_owned(),
        format!("https://localhost:{}/proxies.txt", ready.api),
        "--json".to_owned(),
        "--timeout".to_owned(),
        "4s".to_owned(),
    ];
    for item in extra {
        args.push((*item).to_owned());
    }
    args
}

pub struct Daemon {
    child: Child,
    _dir: TempDir,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

impl Daemon {
    pub fn spawn(args: &[String], test_mode: bool) -> TestResult<Self> {
        let dir = TempDir::new("daemon")?;
        let stdout_path = dir.join("stdout.log");
        let stderr_path = dir.join("stderr.log");
        let stdout = File::create(&stdout_path)?;
        let stderr = File::create(&stderr_path)?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_earnappd"));
        command.args(args);
        command.env_remove("EARNAPPD_TEST_MODE");
        command.env_remove("EARNAPPD_DATA_DIR");
        if test_mode {
            command.env("EARNAPPD_TEST_MODE", "1");
        }
        command
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr));
        let child = command.spawn()?;
        Ok(Self {
            child,
            _dir: dir,
            stdout_path,
            stderr_path,
        })
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn try_wait(&mut self) -> TestResult<Option<ExitStatus>> {
        Ok(self.child.try_wait()?)
    }

    pub async fn wait_exit(&mut self, limit: Duration) -> TestResult<ExitStatus> {
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            if tokio::time::Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                return Err(fail(format!(
                    "timeout menunggu daemon keluar; {}",
                    self.diagnostics()
                )));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub async fn signal(&self, name: &str) -> TestResult<()> {
        let status = Command::new("kill")
            .arg(format!("-{name}"))
            .arg(self.pid().to_string())
            .status()?;
        if !status.success() {
            return Err(fail(format!("kill -{name} gagal untuk pid {}", self.pid())));
        }
        Ok(())
    }

    pub fn stdout(&self) -> String {
        std::fs::read_to_string(&self.stdout_path).unwrap_or_default()
    }

    pub fn stderr(&self) -> String {
        std::fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }

    pub fn diagnostics(&self) -> String {
        format!(
            "stderr_tail={} stdout_tail={}",
            tail(&self.stderr(), 1500),
            tail(&self.stdout(), 400)
        )
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
