mod common;

use std::time::Duration;

use common::daemon::{daemon_args, probe_args, write_nodes, Daemon};
use common::mock::{Mock, MockOptions};
use common::util::{
    block_on, ensure, ensure_eq_str, ensure_exit, ensure_true, ensure_u64, field, first,
    run_cli_args, stdout_json, TempDir, TestResult,
};
use serde_json::Value;

fn auth_services(mock: &Mock) -> TestResult<Vec<String>> {
    Ok(mock
        .events_named("proxy_auth_ok")?
        .iter()
        .filter_map(|details| {
            details
                .get("service")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect())
}

#[test]
fn proxy_auth_wajib_http_dan_socks() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("proxy_auth_required")).await?;
        let data = TempDir::new("proxy-auth")?;
        let args = probe_args(data.path(), mock.ready(), &["--single-country", "DE"]);
        let out = run_cli_args(&args, &[("EARNAPPD_TEST_MODE", "1")])?;
        ensure_exit(&out, 0)?;
        let json = stdout_json(&out)?;
        ensure_u64(&json, "candidates", 2, "probe")?;
        ensure_u64(&json, "control_ok", 2, "probe")?;
        ensure_u64(&json, "data_plane_ok", 2, "probe")?;
        ensure_u64(&json, "geo_ok", 2, "probe")?;
        ensure_u64(&json, "eligible", 2, "probe")?;
        let by_country = field(&json, "by_country")?;
        ensure_u64(by_country, "DE", 2, "by_country")?;
        let rejected = field(&json, "rejected")?;
        ensure(
            rejected.as_object().is_some_and(|map| map.is_empty()),
            format!("rejected harus kosong: {rejected}"),
        )?;
        let services = auth_services(&mock)?;
        ensure(
            services.iter().any(|name| name == "http")
                && services.iter().any(|name| name == "socks"),
            format!("proxy_auth_ok tidak lengkap: {services:?}"),
        )?;
        ensure(
            mock.events_named("proxy_auth_required")?.is_empty()
                && mock.events_named("proxy_auth_failed")?.is_empty(),
            "kredensial proxy seharusnya diterima tanpa kegagalan",
        )?;

        write_nodes(data.path())?;
        let args = daemon_args(data.path(), mock.ready(), "proxy", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        let done = mock
            .wait_events("agent_done", 1, Duration::from_secs(30))
            .await?;
        ensure_true(first(&done)?, "ok", "agent_done")?;
        daemon.signal("TERM").await?;
        let status = daemon.wait_exit(Duration::from_secs(10)).await?;
        ensure(
            status.code() == Some(0),
            format!("exit {:?}; {}", status.code(), daemon.diagnostics()),
        )?;
        ensure(
            !data.join("proxies.txt").exists(),
            "proxies.txt tidak boleh dibuat untuk sumber otomatis",
        )?;
        Ok(())
    })
}

#[test]
fn probe_menerima_hosting_dengan_negara_terverifikasi() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("happy_path").geo_mode("hosting")).await?;
        let data = TempDir::new("geo-hosting")?;
        let args = probe_args(data.path(), mock.ready(), &["--single-country", "DE"]);
        let out = run_cli_args(&args, &[("EARNAPPD_TEST_MODE", "1")])?;
        ensure_exit(&out, 0)?;
        let json = stdout_json(&out)?;
        ensure_u64(&json, "candidates", 2, "probe")?;
        ensure_u64(&json, "control_ok", 2, "probe")?;
        ensure_u64(&json, "data_plane_ok", 2, "probe")?;
        ensure_u64(&json, "geo_ok", 2, "probe")?;
        ensure_u64(&json, "eligible", 2, "probe")?;
        ensure_u64(field(&json, "by_country")?, "DE", 2, "probe")?;
        let rejected = field(&json, "rejected")?;
        ensure(
            rejected.as_object().is_some_and(|map| map.is_empty()),
            format!("rejected harus kosong: {rejected}"),
        )?;
        let geo_requests = mock.events_named("geo_request")?;
        ensure(
            geo_requests.len() == 2,
            format!("probe harus memanggil geo mock: {geo_requests:?}"),
        )?;
        ensure_eq_str(first(&geo_requests)?, "mode", "hosting", "geo_request")?;
        Ok(())
    })
}

#[test]
fn ext_ip_server_tanpa_verifikasi_geo_lokal() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("ext_ip_rotated")).await?;
        let data = TempDir::new("extip-ignored")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), mock.ready(), "proxy", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        let done = mock
            .wait_events("agent_done", 1, Duration::from_secs(30))
            .await?;
        ensure_true(first(&done)?, "ok", "agent_done")?;
        ensure(
            !data.join("proxies_banned.txt").exists(),
            "ext_ip server tidak boleh memicu ban lokal",
        )?;
        let geo = mock.events_named("geo_request")?;
        let ext_lookups = geo
            .iter()
            .filter(|item| item.get("path").and_then(Value::as_str) == Some("/geo/203.0.113.7"))
            .count();
        ensure(
            ext_lookups == 0,
            format!("daemon tidak boleh lookup geo ext_ip: {geo:?}"),
        )?;
        daemon.signal("TERM").await?;
        let status = daemon.wait_exit(Duration::from_secs(10)).await?;
        ensure(
            status.code() == Some(0),
            format!("exit {:?}; {}", status.code(), daemon.diagnostics()),
        )?;
        Ok(())
    })
}

#[test]
fn control_only_proxy_menolak_data_plane() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("control_only_proxy")).await?;
        let ready = mock.ready();
        let data = TempDir::new("control-only")?;
        let args = probe_args(data.path(), ready, &["--single-country", "DE"]);
        let out = run_cli_args(&args, &[("EARNAPPD_TEST_MODE", "1")])?;
        ensure_exit(&out, 0)?;
        let json = stdout_json(&out)?;
        ensure_u64(&json, "candidates", 2, "probe")?;
        ensure_u64(&json, "control_ok", 2, "probe")?;
        ensure_u64(&json, "data_plane_ok", 1, "probe")?;
        ensure_u64(&json, "geo_ok", 1, "probe")?;
        ensure_u64(&json, "eligible", 1, "probe")?;
        let by_country = field(&json, "by_country")?;
        ensure_u64(by_country, "DE", 1, "by_country")?;
        let rejected = field(&json, "rejected")?;
        ensure_u64(rejected, "data_plane", 1, "rejected")?;
        ensure(
            rejected.as_object().is_some_and(|map| map.len() == 1),
            format!("rejected tak terduga: {rejected}"),
        )?;
        let echo_target = format!("127.0.0.1:{}", ready.echo);
        let forbidden = mock.events_named("proxy_forbidden")?;
        ensure(
            forbidden.iter().any(|details| {
                details.get("target").and_then(Value::as_str) == Some(echo_target.as_str())
            }),
            format!("proxy_forbidden untuk echo tidak ada: {forbidden:?}"),
        )?;

        write_nodes(data.path())?;
        let args = daemon_args(data.path(), ready, "proxy", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        let done = mock
            .wait_events("agent_done", 1, Duration::from_secs(30))
            .await?;
        ensure_true(first(&done)?, "ok", "agent_done")?;
        daemon.signal("TERM").await?;
        let status = daemon.wait_exit(Duration::from_secs(10)).await?;
        ensure(
            status.code() == Some(0),
            format!("exit {:?}; {}", status.code(), daemon.diagnostics()),
        )?;
        Ok(())
    })
}

#[test]
fn probe_export_eligible_menulis_dua_baris_dan_izin_600() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("happy_path")).await?;
        let data = TempDir::new("export-eligible")?;
        let export_path = data.join("eligible.txt");
        let export_arg = export_path.to_string_lossy().into_owned();
        let args = probe_args(
            data.path(),
            mock.ready(),
            &["--single-country", "DE", "--export-eligible", &export_arg],
        );
        let out = run_cli_args(&args, &[("EARNAPPD_TEST_MODE", "1")])?;
        ensure_exit(&out, 0)?;
        let json = stdout_json(&out)?;
        ensure_u64(&json, "eligible", 2, "probe")?;
        let bytes = std::fs::read(&export_path)?;
        let text = String::from_utf8_lossy(&bytes);
        let lines: Vec<&str> = text.lines().collect();
        ensure(
            lines.len() == 2,
            format!("export harus 2 baris: {}", lines.len()),
        )?;
        ensure(text.ends_with('\n'), "export harus diakhiri newline")?;
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&export_path)?.permissions().mode() & 0o777;
        ensure(mode == 0o600, format!("mode export {mode:o}"))?;
        for line in lines {
            let parsed = earnappd::proxy::parse_line(line)
                .map_err(|error| format!("parse export: {error}"))?;
            let Some(parsed) = parsed else {
                return ensure(false, "baris export kosong/tidak valid");
            };
            ensure(
                matches!(
                    parsed.scheme,
                    earnappd::proxy::ProxyScheme::Http | earnappd::proxy::ProxyScheme::Socks5
                ),
                "skema export tidak dikenal",
            )?;
        }
        Ok(())
    })
}

#[test]
fn probe_export_eligible_kosong_tetap_membuat_file_600() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("happy_path").geo_mode("missing")).await?;
        let data = TempDir::new("export-empty")?;
        let export_path = data.join("eligible.txt");
        let export_arg = export_path.to_string_lossy().into_owned();
        let args = probe_args(
            data.path(),
            mock.ready(),
            &["--single-country", "US", "--export-eligible", &export_arg],
        );
        let out = run_cli_args(&args, &[("EARNAPPD_TEST_MODE", "1")])?;
        ensure_exit(&out, 4)?;
        let json = stdout_json(&out)?;
        ensure_u64(&json, "eligible", 0, "probe")?;
        let bytes = std::fs::read(&export_path)?;
        ensure(bytes.is_empty(), "export harus kosong saat eligible=0")?;
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&export_path)?.permissions().mode() & 0o777;
        ensure(mode == 0o600, format!("mode export {mode:o}"))?;
        Ok(())
    })
}
