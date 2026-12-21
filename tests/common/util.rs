#![allow(dead_code)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub fn fail(message: impl Into<String>) -> Box<dyn std::error::Error> {
    let text: String = message.into();
    text.into()
}

pub fn ensure(condition: bool, message: impl Into<String>) -> TestResult<()> {
    if condition {
        Ok(())
    } else {
        Err(fail(message))
    }
}

pub fn ensure_exit(output: &Output, expected: i32) -> TestResult<()> {
    if output.status.code() == Some(expected) {
        return Ok(());
    }
    Err(fail(format!(
        "exit {:?}, diharapkan {expected}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )))
}

pub fn block_on<F>(future: F) -> TestResult
where
    F: std::future::Future<Output = TestResult>,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(future)
}

pub fn first<T>(items: &[T]) -> TestResult<&T> {
    items
        .first()
        .ok_or_else(|| fail("daftar tidak memuat item"))
}

pub fn field<'a>(value: &'a Value, key: &str) -> TestResult<&'a Value> {
    value
        .get(key)
        .ok_or_else(|| fail(format!("field '{key}' tidak ada pada {value}")))
}

pub fn ensure_bool(value: &Value, key: &str, expected: bool, label: &str) -> TestResult<()> {
    let actual = value.get(key).and_then(Value::as_bool);
    ensure(
        actual == Some(expected),
        format!("{label}: '{key}' harus {expected}, aktual {actual:?}; {value}"),
    )
}

pub fn ensure_true(value: &Value, key: &str, label: &str) -> TestResult<()> {
    ensure_bool(value, key, true, label)
}

pub fn ensure_u64(value: &Value, key: &str, expected: u64, label: &str) -> TestResult<()> {
    let actual = value.get(key).and_then(Value::as_u64);
    ensure(
        actual == Some(expected),
        format!("{label}: '{key}' harus {expected}, aktual {actual:?}; {value}"),
    )
}

pub fn ensure_eq_str(value: &Value, key: &str, expected: &str, label: &str) -> TestResult<()> {
    let actual = value.get(key).and_then(Value::as_str);
    ensure(
        actual == Some(expected),
        format!("{label}: '{key}' harus '{expected}', aktual {actual:?}; {value}"),
    )
}

pub fn run_cli_args(args: &[String], envs: &[(&str, &str)]) -> TestResult<Output> {
    let refs = args.iter().map(String::as_str).collect::<Vec<_>>();
    run_cli(&refs, envs)
}

pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(tag: &str) -> TestResult<Self> {
        let path = std::env::temp_dir().join(format!(
            "earnappd-e2e-{tag}-{}-{}",
            std::process::id(),
            fastrand::u64(..)
        ));
        std::fs::create_dir_all(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    pub fn text(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub fn write_file(path: &Path, content: &str) -> TestResult<()> {
    std::fs::write(path, content)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

pub fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

pub fn run_cli(args: &[&str], envs: &[(&str, &str)]) -> TestResult<Output> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_earnappd"));
    command.args(args);
    command.env_remove("EARNAPPD_TEST_MODE");
    command.env_remove("EARNAPPD_DATA_DIR");
    command.env_remove("EARNAPPD_LOG");
    command.env_remove("EARNAPPD_LOG_FORMAT");
    for (key, value) in envs {
        command.env(key, value);
    }
    Ok(command.output()?)
}

pub fn parse_json(bytes: &[u8]) -> TestResult<Value> {
    serde_json::from_slice(bytes).map_err(|error| {
        fail(format!(
            "JSON tidak valid: {error}; isi: {}",
            String::from_utf8_lossy(bytes)
        ))
    })
}

pub fn stdout_json(output: &Output) -> TestResult<Value> {
    parse_json(&output.stdout)
}

pub fn tail(text: &str, limit: usize) -> String {
    let chars = text.chars().collect::<Vec<_>>();
    if chars.len() <= limit {
        return text.to_owned();
    }
    chars[chars.len() - limit..].iter().collect()
}
