mod common;

use common::util::{
    ensure, ensure_bool, ensure_eq_str, ensure_exit, ensure_true, ensure_u64, field, path_text,
    run_cli, run_cli_args, stdout_json, write_file, TempDir, TestResult,
};

const NODE: &str = "sdk-node-0123456789abcdef0123456789abcdef";
const NODE2: &str = "sdk-node-fedcba9876543210fedcba9876543210";

fn expect_run_config_error(dir: &TempDir, extra: &[&str]) -> TestResult {
    let mut args = vec!["--data-dir".to_owned(), path_text(dir.path())];
    args.push("run".to_owned());
    args.push("--dry-run".to_owned());
    args.extend(extra.iter().map(|item| (*item).to_owned()));
    let output = run_cli_args(&args, &[])?;
    ensure_exit(&output, 2)
}

fn cli_args(dir: &TempDir, parts: &[&str]) -> Vec<String> {
    let mut args = vec!["--data-dir".to_owned(), path_text(dir.path())];
    args.extend(parts.iter().map(|item| (*item).to_owned()));
    args
}

#[test]
fn bantuan_version_dan_alias() -> TestResult {
    let help = run_cli(&["--help"], &[])?;
    ensure_exit(&help, 0)?;
    let text = String::from_utf8_lossy(&help.stdout);
    ensure(
        text.contains("run")
            && text.contains("probe")
            && text.contains("doctor")
            && text.contains("Jalankan peer di foreground")
            && text.contains("mode foreground")
            && !text.contains("Ringkasan runtime daemon"),
        format!("help tidak lengkap: {text}"),
    )?;
    let run_help = run_cli(&["run", "--help"], &[])?;
    ensure_exit(&run_help, 0)?;
    let run_help_text = String::from_utf8_lossy(&run_help.stdout);
    ensure(
        run_help_text.contains("Mode koneksi")
            && !run_help_text.contains("--pcq-frames")
            && !run_help_text.contains("--shutdown-grace"),
        format!("help run tidak sesuai: {run_help_text}"),
    )?;
    let version = run_cli(&["version"], &[])?;
    ensure_exit(&version, 0)?;
    let text = String::from_utf8_lossy(&version.stdout);
    ensure(
        text.starts_with("earnappd 0.1.0 ("),
        format!("version tidak sesuai: {text}"),
    )?;
    let home = TempDir::new("bare")?;
    let home_text = home.text();
    let empty = run_cli(
        &[],
        &[
            ("HOME", home_text.as_str()),
            ("XDG_DATA_HOME", home_text.as_str()),
        ],
    )?;
    ensure_exit(&empty, 4)?;
    let stderr = String::from_utf8_lossy(&empty.stderr);
    ensure(
        stderr.contains("node belum terdaftar"),
        format!("stderr: {stderr}"),
    )?;
    let dir = TempDir::new("alias")?;
    let dir_text = dir.text();
    let alias_nodes = dir.join("alias-nodes.txt");
    write_file(&alias_nodes, &format!("{NODE}\n"))?;
    let alias_path = path_text(&alias_nodes);
    let out = run_cli(
        &[
            "--data-dir",
            dir_text.as_str(),
            "-n",
            alias_path.as_str(),
            "--dry-run",
        ],
        &[],
    )?;
    ensure_exit(&out, 0)?;
    let json = stdout_json(&out)?;
    ensure_true(&json, "dry_run", "alias")?;
    ensure_eq_str(&json, "mode", "proxy", "alias")?;
    ensure_eq_str(&json, "nodes_file", alias_path.as_str(), "alias")?;
    ensure_u64(&json, "nodes_registered", 1, "alias")?;
    Ok(())
}

#[test]
fn bantuan_merundingkan_hanya_flag_inti() -> TestResult {
    let run_help = run_cli(&["run", "--help"], &[])?;
    ensure_exit(&run_help, 0)?;
    let text = String::from_utf8_lossy(&run_help.stdout);
    ensure(
        text.contains("--mode")
            && text.contains("--single-country")
            && !text.contains("--single-ip")
            && !text.contains("--country")
            && text.contains("--nodes")
            && text.contains("--proxy-file")
            && text.contains("--dry-run")
            && text.contains("Contoh:")
            && !text.contains("--exit-policy")
            && !text.contains("--respect-deny")
            && !text.contains("--deny-country")
            && !text.contains("--pin-file")
            && !text.contains("--protocol-spoof"),
        format!("help run tidak ringkas: {text}"),
    )?;
    let register_help = run_cli(&["register", "--help"], &[])?;
    ensure_exit(&register_help, 0)?;
    let text = String::from_utf8_lossy(&register_help.stdout);
    ensure(
        text.contains("--count") && text.contains("--dry-run") && text.contains("Contoh:"),
        format!("help register tidak lengkap: {text}"),
    )?;
    ensure(
        !text.contains("--concurrency") && !text.contains("--retries"),
        format!("help register masih memuat tuning: {text}"),
    )?;
    let probe_help = run_cli(&["probe", "--help"], &[])?;
    ensure_exit(&probe_help, 0)?;
    let text = String::from_utf8_lossy(&probe_help.stdout);
    ensure(
        text.contains("--proxy-file")
            && text.contains("--single-country")
            && !text.contains("--single-ip")
            && text.contains("--json")
            && text.contains("Contoh:")
            && !text.contains("--country"),
        format!("help probe tidak lengkap: {text}"),
    )?;
    ensure(
        !text.contains("--concurrency")
            && !text.contains("--timeout")
            && !text.contains("--limit")
            && !text.contains("--protocol-spoof"),
        format!("help probe masih memuat tuning/spoof: {text}"),
    )?;
    let doctor_help = run_cli(&["doctor", "--help"], &[])?;
    ensure_exit(&doctor_help, 0)?;
    let text = String::from_utf8_lossy(&doctor_help.stdout);
    ensure(
        text.contains("--json")
            && text.contains("--proxy-file")
            && text.contains("--single-country")
            && !text.contains("--single-ip")
            && text.contains("Contoh:")
            && !text.contains("--country")
            && !text.contains("--offline")
            && !text.contains("--protocol-spoof"),
        format!("help doctor tidak lengkap: {text}"),
    )?;

    // Flag tuning tetap diterima walau tidak ditampilkan (kompatibilitas & otomasi).
    let dir = TempDir::new("hidden-flags")?;
    let out = run_cli_args(
        &cli_args(
            &dir,
            &[
                "register",
                "--count",
                "1",
                "--concurrency",
                "2",
                "--dry-run",
            ],
        ),
        &[],
    )?;
    ensure_exit(&out, 0)?;
    Ok(())
}

#[test]
fn flag_negara_dan_exit_policy_lama_ditolak() -> TestResult {
    let dir = TempDir::new("removed-flags")?;
    let cases: &[(&[&str], &str)] = &[
        (
            &["run", "--exit-policy", "shared", "--dry-run"],
            "--exit-policy",
        ),
        (
            &["run", "--country-seed", "42", "--dry-run"],
            "--country-seed",
        ),
        (&["run", "--respect-deny", "--dry-run"], "--respect-deny"),
        (
            &["run", "--deny-country", "US", "--dry-run"],
            "--deny-country",
        ),
        (&["probe", "--country-seed", "42"], "--country-seed"),
        (&["doctor", "--exit-policy", "shared"], "--exit-policy"),
        (&["run", "--single-ip", "US", "--dry-run"], "--single-ip"),
    ];
    for (parts, flag) in cases {
        let out = run_cli_args(&cli_args(&dir, parts), &[])?;
        ensure_exit(&out, 2)?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        ensure(
            stderr.contains(flag),
            format!("stderr tanpa {flag}: {stderr}"),
        )?;
    }
    Ok(())
}

#[test]
fn dry_run_pcq_dan_validasi_konfigurasi() -> TestResult {
    let dir = TempDir::new("dryrun")?;
    write_file(&dir.join("nodes.txt"), &format!("{NODE}\n"))?;
    let custom_nodes = dir.join("custom-nodes.txt");
    write_file(&custom_nodes, &format!("{NODE}\n{NODE2}\n"))?;
    let custom_path = path_text(&custom_nodes);
    let dir_text = dir.text();
    let out = run_cli(
        &[
            "--data-dir",
            dir_text.as_str(),
            "run",
            "--mode",
            "direct",
            "--dry-run",
            "--nodes",
            custom_path.as_str(),
            "--max-workers",
            "2",
            "--pcq-frames",
            "8",
            "--pcq-bytes",
            "8192",
            "--pcq-tunnel-bytes",
            "16384",
            "--pcq-max-streams",
            "4",
        ],
        &[],
    )?;
    ensure_exit(&out, 0)?;
    let json = stdout_json(&out)?;
    ensure_true(&json, "dry_run", "dry-run")?;
    ensure_eq_str(&json, "mode", "direct", "dry-run")?;
    ensure_eq_str(&json, "nodes_file", custom_path.as_str(), "dry-run")?;
    ensure_u64(&json, "max_workers", 2, "dry-run")?;
    ensure_u64(&json, "nodes_registered", 2, "dry-run")?;
    ensure_true(&json, "registered", "dry-run")?;
    ensure_bool(&json, "auto_proxy", false, "dry-run")?;
    ensure_bool(&json, "test_mode", false, "dry-run")?;
    let pcq = field(&json, "pcq")?;
    ensure_u64(pcq, "frames", 8, "pcq")?;
    ensure_u64(pcq, "bytes", 8192, "pcq")?;
    ensure_u64(pcq, "tunnel_bytes", 16384, "pcq")?;
    ensure_u64(pcq, "max_streams", 4, "pcq")?;

    let out = run_cli_args(
        &cli_args(&dir, &["run", "--single-country", "US,DE", "--dry-run"]),
        &[],
    )?;
    ensure_exit(&out, 0)?;
    let json = stdout_json(&out)?;
    ensure_eq_str(&json, "country", "DE,US", "single-country")?;
    ensure(
        json.get("exit_policy").is_none(),
        format!("dry-run tidak boleh memuat exit_policy: {json}"),
    )?;
    ensure(
        json.get("max_workers") == Some(&serde_json::Value::Null),
        format!("max_workers default harus null: {json}"),
    )?;
    ensure(
        json.get("nodes_file") == Some(&serde_json::Value::Null),
        format!("nodes_file default harus null: {json}"),
    )?;
    ensure_u64(&json, "nodes_registered", 1, "country")?;
    ensure(
        json.get("protocol_spoof").is_none(),
        format!("dry-run tidak boleh memuat protocol_spoof: {json}"),
    )?;

    let out = run_cli_args(&cli_args(&dir, &["run", "--dry-run"]), &[])?;
    ensure_exit(&out, 0)?;
    let json = stdout_json(&out)?;
    ensure_eq_str(&json, "country", "semua kecuali deny-list", "default")?;
    let out = run_cli_args(&cli_args(&dir, &["run", "-sc", "US", "--dry-run"]), &[])?;
    ensure_exit(&out, 0)?;
    let json = stdout_json(&out)?;
    ensure_eq_str(&json, "country", "US", "-sc")?;
    let out = run_cli_args(&cli_args(&dir, &["-sc=DE", "--dry-run"]), &[])?;
    ensure_exit(&out, 0)?;
    let json = stdout_json(&out)?;
    ensure_eq_str(&json, "country", "DE", "-sc=")?;

    let cases: &[&[&str]] = &[
        &["--pcq-frames", "0"],
        &["--pcq-frames", "1025"],
        &["--pcq-bytes", "4095"],
        &["--pcq-bytes", "16777217"],
        &["--pcq-tunnel-bytes", "16383"],
        &["--pcq-tunnel-bytes", "16384", "--pcq-bytes", "32768"],
        &["--pcq-max-streams", "0"],
        &["--pcq-max-streams", "1025"],
        &["--nodes", "/tidak-ada-nodes.txt"],
        &["--max-workers", "0"],
        &["--heartbeat-interval", "4s"],
        &["--heartbeat-interval", "25h"],
        &["--mode", "direct", "--single-country", "DE"],
        &["--mode", "direct", "--exit-policy", "shared"],
        &["--mode", "direct", "--proxy-file", "/tidak-ada.txt"],
        &["--single-country", "DE", "--country-seed", "42"],
        &["--single-country"],
        &["--respect-deny"],
        &["--single-country", "random,US"],
        &["--single-country", "XX"],
        &["--single-ip", "US"],
        &["--deny-country", "XX"],
        &["--proxy-file", "/tidak-ada-proxies.txt"],
    ];
    for case in cases {
        expect_run_config_error(&dir, case)?;
    }
    Ok(())
}

#[test]
fn test_mode_butuh_env_dan_data_dir_eksplisit() -> TestResult {
    let dir = TempDir::new("testmode")?;
    let dir_text = dir.text();
    let out = run_cli(
        &["--data-dir", &dir_text, "run", "--test-mode", "--dry-run"],
        &[],
    )?;
    ensure_exit(&out, 2)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    ensure(
        stderr.contains("EARNAPPD_TEST_MODE"),
        format!("stderr: {stderr}"),
    )?;
    let out = run_cli(
        &["run", "--test-mode", "--dry-run"],
        &[("EARNAPPD_TEST_MODE", "1")],
    )?;
    ensure_exit(&out, 2)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    ensure(stderr.contains("--data-dir"), format!("stderr: {stderr}"))?;
    let out = run_cli(
        &["--data-dir", &dir_text, "run", "--test-mode", "--dry-run"],
        &[("EARNAPPD_TEST_MODE", "1")],
    )?;
    ensure_exit(&out, 0)?;
    let json = stdout_json(&out)?;
    ensure_true(&json, "test_mode", "test-mode")?;
    for parts in [
        &["probe", "--test-mode"][..],
        &["doctor", "--test-mode", "--json"][..],
        &["register", "--count", "1", "--test-mode"][..],
    ] {
        let out = run_cli_args(&cli_args(&dir, parts), &[])?;
        ensure_exit(&out, 2)?;
    }
    Ok(())
}

#[test]
fn doctor_menolak_konflik_flag_dan_limit_nol() -> TestResult {
    let dir = TempDir::new("doctor-flags")?;
    let out = run_cli_args(
        &cli_args(
            &dir,
            &["doctor", "--mode", "direct", "--single-country", "DE"],
        ),
        &[],
    )?;
    ensure_exit(&out, 2)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    ensure(
        stderr.contains("--mode proxy"),
        format!("stderr dokter: {stderr}"),
    )?;
    let out = run_cli_args(
        &cli_args(&dir, &["doctor", "--mode", "proxy", "--limit", "0"]),
        &[],
    )?;
    ensure_exit(&out, 2)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    ensure(
        stderr.contains("--limit minimal 1"),
        format!("stderr dokter: {stderr}"),
    )?;
    Ok(())
}

#[test]
fn flag_protocol_spoof_ditolak() -> TestResult {
    let dir = TempDir::new("spoof")?;
    for args in [
        vec!["run", "--protocol-spoof", "--dry-run"],
        vec!["run", "--mode", "direct", "--protocol-spoof"],
        vec!["probe", "--protocol-spoof"],
        vec!["doctor", "--protocol-spoof"],
    ] {
        let out = run_cli_args(&cli_args(&dir, &args), &[])?;
        ensure_exit(&out, 2)?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        ensure(
            stderr.contains("--protocol-spoof"),
            format!("stderr {args:?} tanpa penolakan flag: {stderr}"),
        )?;
    }
    Ok(())
}

#[test]
fn register_dry_run_dan_validasi() -> TestResult {
    let dir = TempDir::new("register")?;
    let out = run_cli_args(
        &cli_args(&dir, &["register", "--count", "2", "--dry-run"]),
        &[],
    )?;
    ensure_exit(&out, 0)?;
    let json = stdout_json(&out)?;
    ensure_true(&json, "dry_run", "register")?;
    ensure_u64(&json, "count", 2, "register")?;
    ensure_eq_str(&json, "route", "direct", "register")?;
    let cases: &[&[&str]] = &[
        &["register", "--count", "0"],
        &["register", "--count", "1", "--concurrency", "17"],
        &["register", "--count", "1", "--retries", "0"],
    ];
    for case in cases {
        let out = run_cli_args(&cli_args(&dir, case), &[])?;
        ensure_exit(&out, 2)?;
    }
    Ok(())
}

#[test]
fn konsep_daemon_dan_flag_lama_ditolak() -> TestResult {
    let dir = TempDir::new("no-daemon")?;
    let out = run_cli_args(
        &cli_args(&dir, &["run", "--shutdown-grace", "10s", "--dry-run"]),
        &[],
    )?;
    ensure_exit(&out, 2)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    ensure(
        stderr.contains("--shutdown-grace"),
        format!("stderr: {stderr}"),
    )?;
    let out = run_cli_args(&cli_args(&dir, &["status", "--json"]), &[])?;
    ensure_exit(&out, 2)?;
    let out = run_cli_args(&cli_args(&dir, &["help"]), &[])?;
    ensure_exit(&out, 0)?;
    let help = String::from_utf8_lossy(&out.stdout);
    ensure(
        !help
            .lines()
            .any(|line| line.trim_start().starts_with("status ")),
        format!("status masih tampil di help: {help}"),
    )?;
    let out = run_cli_args(&cli_args(&dir, &["run", "--help"]), &[])?;
    ensure_exit(&out, 0)?;
    let run_help = String::from_utf8_lossy(&out.stdout);
    ensure(
        !run_help.contains("--shutdown-grace"),
        format!("--shutdown-grace masih tampil: {run_help}"),
    )?;
    let out = run_cli_args(&cli_args(&dir, &["doctor", "--offline", "--json"]), &[])?;
    ensure_exit(&out, 2)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    ensure(
        stderr.contains("--offline"),
        format!("stderr tanpa penolakan --offline: {stderr}"),
    )?;
    Ok(())
}
