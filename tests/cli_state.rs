mod common;

use std::os::unix::fs::PermissionsExt;

use common::util::{
    ensure, ensure_bool, ensure_exit, ensure_u64, path_text, run_cli, run_cli_args, stdout_json,
    write_file, TempDir, TestResult,
};
use earnappd::data::DataDir;
use serde_json::Value;

const NODE: &str = "sdk-node-0123456789abcdef0123456789abcdef";
const NODE2: &str = "sdk-node-fedcba9876543210fedcba9876543210";

fn cli_args(dir: &TempDir, parts: &[&str]) -> Vec<String> {
    let mut args = vec!["--data-dir".to_owned(), path_text(dir.path())];
    args.extend(parts.iter().map(|item| (*item).to_owned()));
    args
}

fn meta_json(entries: &[(&str, u64)]) -> Value {
    let mut registered = serde_json::Map::new();
    for (uuid, at) in entries {
        registered.insert((*uuid).to_owned(), serde_json::json!(*at));
    }
    serde_json::json!({"registered": Value::Object(registered)})
}

#[test]
fn runner_fail_fast_tanpa_node() -> TestResult {
    let dir = TempDir::new("failfast")?;
    let out = run_cli_args(&cli_args(&dir, &["run", "--mode", "proxy"]), &[])?;
    ensure_exit(&out, 4)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    ensure(
        stderr.contains("node belum terdaftar"),
        format!("stderr: {stderr}"),
    )?;
    let entries = std::fs::read_dir(dir.path())?.count();
    ensure(
        entries == 0,
        format!("kegagalan tanpa node tidak boleh membuat file/direktori: {entries}"),
    )?;
    let out = run_cli_args(&cli_args(&dir, &["run", "--dry-run"]), &[])?;
    ensure_exit(&out, 0)?;
    let json = stdout_json(&out)?;
    ensure_u64(&json, "nodes_registered", 0, "dry-run")?;
    ensure_bool(&json, "registered", false, "dry-run")?;
    Ok(())
}

#[test]
fn lock_kedua_ditolak_dan_pulih_setelah_dilepas() -> TestResult {
    let dir = TempDir::new("lock")?;
    write_file(&dir.join("nodes.txt"), &format!("{NODE}\n"))?;
    let data_dir = DataDir::new(dir.path().to_path_buf());
    let lock = data_dir.acquire_lock()?;
    let out = run_cli_args(&cli_args(&dir, &["run", "--mode", "proxy"]), &[])?;
    ensure_exit(&out, 5)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    ensure(
        stderr.contains("memegang lock"),
        format!("stderr: {stderr}"),
    )?;
    let out = run_cli_args(
        &cli_args(&dir, &["run", "--mode", "proxy", "--new", "1"]),
        &[],
    )?;
    ensure_exit(&out, 5)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    ensure(
        stderr.contains("memegang lock"),
        format!("stderr register-first: {stderr}"),
    )?;
    drop(lock);
    let again = data_dir.acquire_lock()?;
    drop(again);
    Ok(())
}

#[test]
fn doctor_offline_dihapus() -> TestResult {
    let dir = TempDir::new("doctor-offline")?;
    let out = run_cli_args(&cli_args(&dir, &["doctor", "--offline", "--json"]), &[])?;
    ensure_exit(&out, 2)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    ensure(stderr.contains("--offline"), format!("stderr: {stderr}"))?;
    Ok(())
}

#[test]
fn migrate_menyalin_state_dengan_verifikasi_dan_konflik() -> TestResult {
    let root = TempDir::new("migrate")?;
    let from = root.join("from");
    let to = root.join("to");
    std::fs::create_dir_all(&from)?;
    write_file(&from.join("nodes.txt"), &format!("{NODE}\n"))?;
    let meta = meta_json(&[(NODE, 1_700_000_000_000_u64)]);
    write_file(
        &from.join("nodes_meta.json"),
        &serde_json::to_string(&meta)?,
    )?;
    write_file(&from.join("proxies.txt"), "http://127.0.0.1:8080\n")?;
    write_file(&from.join("catatan.txt"), "bukan state\n")?;
    let from_text = path_text(&from);
    let to_text = path_text(&to);
    let out = run_cli(&["migrate", "--from", &from_text, "--to", &to_text], &[])?;
    ensure_exit(&out, 0)?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    ensure(
        stdout.contains("migrasi selesai: 3 file"),
        format!("stdout: {stdout}"),
    )?;
    let copied_nodes = std::fs::read_to_string(to.join("nodes.txt"))?;
    ensure(
        copied_nodes == format!("{NODE}\n"),
        format!("nodes tujuan: {copied_nodes:?}"),
    )?;
    ensure(
        std::fs::read_to_string(to.join("proxies.txt"))? == "http://127.0.0.1:8080\n",
        "proxies tujuan berbeda",
    )?;
    ensure(
        std::fs::read_to_string(to.join("nodes_meta.json"))? == serde_json::to_string(&meta)?,
        "nodes_meta tujuan berbeda",
    )?;
    ensure(!to.join("catatan.txt").exists(), "file non-state tersalin")?;
    ensure(
        !to.join("state.json").exists(),
        "state.json tidak boleh ikut migrasi",
    )?;
    let mode = std::fs::metadata(to.join("nodes.txt"))?
        .permissions()
        .mode()
        & 0o777;
    ensure(mode == 0o600, format!("mode tujuan {mode:o}"))?;
    let out = run_cli(&["migrate", "--from", &from_text, "--to", &to_text], &[])?;
    ensure_exit(&out, 5)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    ensure(stderr.contains("sudah ada"), format!("stderr: {stderr}"))?;
    write_file(&from.join("nodes.txt"), &format!("{NODE}\n{NODE2}\n"))?;
    let out = run_cli(
        &["migrate", "--from", &from_text, "--to", &to_text, "--force"],
        &[],
    )?;
    ensure_exit(&out, 0)?;
    let copied_nodes = std::fs::read_to_string(to.join("nodes.txt"))?;
    ensure(
        copied_nodes == format!("{NODE}\n{NODE2}\n"),
        format!("nodes setelah force: {copied_nodes:?}"),
    )?;
    let source_nodes = std::fs::read_to_string(from.join("nodes.txt"))?;
    ensure(
        source_nodes == format!("{NODE}\n{NODE2}\n"),
        "sumber berubah",
    )?;
    let out = run_cli(&["migrate", "--from", &from_text, "--to", &from_text], &[])?;
    ensure_exit(&out, 5)?;
    let missing = path_text(&root.join("tidak-ada"));
    let out = run_cli(&["migrate", "--from", &missing, "--to", &to_text], &[])?;
    ensure_exit(&out, 5)?;
    Ok(())
}

#[test]
fn probe_dan_doctor_validasi_argumen() -> TestResult {
    let dir = TempDir::new("probe")?;
    let cases: &[&[&str]] = &[
        &["probe", "--concurrency", "0"],
        &["probe", "--concurrency", "257"],
        &["probe", "--timeout", "500ms"],
        &["probe", "--timeout", "61s"],
        &["probe", "--proxy-file", "/tidak-ada.txt"],
    ];
    for case in cases {
        let out = run_cli_args(&cli_args(&dir, case), &[])?;
        ensure_exit(&out, 2)?;
    }
    let bad = TempDir::new("doctor-bad-nodes")?;
    write_file(&bad.join("nodes.txt"), "bukan-uuid\n")?;
    let out = run_cli_args(
        &cli_args(&bad, &["doctor", "--mode", "proxy", "--json"]),
        &[],
    )?;
    ensure_exit(&out, 5)?;
    Ok(())
}
