mod common;

use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use common::daemon::{daemon_args, probe_args, write_nodes, Daemon};
use common::mock::{Mock, MockOptions};
use common::util::{
    block_on, ensure, ensure_eq_str, ensure_exit, ensure_true, ensure_u64, fail, field, first,
    path_text, run_cli_args, stdout_json, TempDir, TestResult,
};
use serde_json::Value;

fn services(mock: &Mock) -> TestResult<Vec<String>> {
    Ok(mock
        .events_named("accept_service")?
        .iter()
        .filter_map(|details| {
            details
                .get("service")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect())
}

fn valid_uuid(line: &str) -> bool {
    line.strip_prefix("sdk-node-").is_some_and(|suffix| {
        suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

#[test]
fn direct_mode_tanpa_proxy() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("direct_only")).await?;
        let data = TempDir::new("direct")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), mock.ready(), "direct", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        let done = mock
            .wait_events("agent_done", 1, Duration::from_secs(25))
            .await?;
        ensure_true(first(&done)?, "ok", "agent_done")?;
        ensure(
            mock.events_named("proxy_source_served")?.is_empty(),
            "direct tidak boleh mengambil sumber proxy",
        )?;
        for name in [
            "proxy_tunnel",
            "proxy_auth_ok",
            "proxy_auth_required",
            "proxy_forbidden",
            "proxy_connect_failed",
        ] {
            ensure(
                mock.events_named(name)?.is_empty(),
                format!("direct tidak boleh memicu {name}"),
            )?;
        }
        let names = services(&mock)?;
        ensure(
            !names.iter().any(|name| name.starts_with("proxy")),
            format!("service proxy terpakai pada mode direct: {names:?}"),
        )?;
        ensure(
            names.iter().any(|name| name == "control")
                && names.iter().any(|name| name == "agent")
                && names.iter().any(|name| name == "api"),
            format!("service direct tidak lengkap: {names:?}"),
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
fn direct_mode_memakai_nodes_file_eksternal() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("direct_only")).await?;
        let data = TempDir::new("external-nodes-data")?;
        let holder = TempDir::new("external-nodes-file")?;
        let external = holder.join("nodes.txt");
        std::fs::write(&external, format!("{}\n", common::daemon::TEST_UUID))?;
        let external_path = path_text(&external);
        let args = daemon_args(
            data.path(),
            mock.ready(),
            "direct",
            true,
            &["--nodes", external_path.as_str()],
        );
        let mut daemon = Daemon::spawn(&args, true)?;
        let done = mock
            .wait_events("agent_done", 1, Duration::from_secs(25))
            .await?;
        ensure_true(first(&done)?, "ok", "agent_done")?;
        ensure(
            !data.join("nodes.txt").exists(),
            "default nodes.txt tidak boleh dibuat saat --nodes dipakai",
        )?;
        daemon.signal("TERM").await?;
        let status = daemon.wait_exit(Duration::from_secs(10)).await?;
        ensure(
            status.code() == Some(0),
            format!("exit {:?}; {}", status.code(), daemon.diagnostics()),
        )?;
        let text = std::fs::read_to_string(&external)?;
        ensure(
            text.lines().any(|line| line == common::daemon::TEST_UUID),
            format!("nodes eksternal berubah tak terduga: {text:?}"),
        )?;
        Ok(())
    })
}

#[test]
fn direct_preflight_tls_gagal_exit_3() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("direct_fail_tls")).await?;
        let data = TempDir::new("failtls")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), mock.ready(), "direct", false, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        let status = daemon.wait_exit(Duration::from_secs(20)).await?;
        ensure(
            status.code() == Some(3),
            format!("exit {:?}; {}", status.code(), daemon.diagnostics()),
        )?;
        let stderr = daemon.stderr();
        ensure(
            stderr.contains("preflight gagal pada tls"),
            format!("stderr tidak memuat stage tls: {stderr}"),
        )?;
        ensure(
            mock.events_named("agent_session")?.is_empty(),
            "agent tidak boleh tersentuh saat preflight gagal",
        )?;
        ensure(
            mock.events_named("register_ok")?.is_empty(),
            "registrasi tidak boleh terjadi saat preflight gagal",
        )?;
        Ok(())
    })
}

#[test]
fn register_cli_sukses_dan_gagal() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("happy_path")).await?;
        let ready = mock.ready();
        let data = TempDir::new("register-ok")?;
        let ca = path_text(&ready.ca);
        let host = format!("127.0.0.1:{}", ready.api);
        let args = [
            "--data-dir".to_owned(),
            data.text(),
            "register".to_owned(),
            "--count".to_owned(),
            "2".to_owned(),
            "--test-mode".to_owned(),
            "--test-ca".to_owned(),
            ca.clone(),
            "--test-register-host".to_owned(),
            host.clone(),
            "--test-sni".to_owned(),
            "localhost".to_owned(),
        ];
        let out = run_cli_args(&args, &[("EARNAPPD_TEST_MODE", "1")])?;
        ensure_exit(&out, 0)?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        ensure(
            stdout.contains("registrasi berhasil: 2 node"),
            format!("stdout: {stdout}"),
        )?;
        mock.wait_events("register_ok", 2, Duration::from_secs(5))
            .await?;
        let nodes_text = std::fs::read_to_string(data.join("nodes.txt"))?;
        let nodes = nodes_text.lines().collect::<Vec<_>>();
        ensure(nodes.len() == 2, format!("nodes: {nodes:?}"))?;
        ensure(
            nodes.iter().all(|line| valid_uuid(line)) && nodes[0] != nodes[1],
            format!("uuid node tidak valid: {nodes:?}"),
        )?;
        let urls = std::fs::read_to_string(data.join("new_node_urls.txt"))?
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        ensure(urls.len() == 2, format!("install url: {urls:?}"))?;
        ensure(
            urls.iter()
                .all(|line| line.starts_with("https://earnapp.com/r/sdk-node-")),
            format!("install url tidak valid: {urls:?}"),
        )?;
        let mode = std::fs::metadata(data.join("nodes.txt"))?
            .permissions()
            .mode()
            & 0o777;
        ensure(mode == 0o600, format!("mode nodes.txt {mode:o}"))?;

        let failed = TempDir::new("register-fail")?;
        let echo_host = format!("127.0.0.1:{}", ready.echo);
        let args = [
            "--data-dir".to_owned(),
            failed.text(),
            "register".to_owned(),
            "--count".to_owned(),
            "2".to_owned(),
            "--retries".to_owned(),
            "1".to_owned(),
            "--test-mode".to_owned(),
            "--test-ca".to_owned(),
            ca,
            "--test-register-host".to_owned(),
            echo_host,
            "--test-sni".to_owned(),
            "localhost".to_owned(),
        ];
        let out = run_cli_args(&args, &[("EARNAPPD_TEST_MODE", "1")])?;
        ensure_exit(&out, 6)?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        ensure(
            stderr.contains("registrasi gagal"),
            format!("stderr: {stderr}"),
        )?;
        ensure(
            !failed.join("nodes.txt").exists(),
            "nodes.txt tidak boleh dibuat saat semua registrasi gagal",
        )?;
        Ok(())
    })
}

#[test]
fn geo_gate_negara_mengabaikan_flag_kualitas() -> TestResult {
    block_on(async {
        for mode in ["hosting", "proxy", "partial"] {
            let mock = Mock::start(MockOptions::new("geo_reject").geo_mode(mode)).await?;
            let data = TempDir::new("geo-accept")?;
            let args = probe_args(
                data.path(),
                mock.ready(),
                &["--single-country", "DE", "--limit", "1"],
            );
            let out = run_cli_args(&args, &[("EARNAPPD_TEST_MODE", "1")])?;
            ensure_exit(&out, 0).map_err(|error| fail(format!("{mode}: {error}")))?;
            let json = stdout_json(&out)?;
            ensure_u64(&json, "candidates", 1, mode)?;
            ensure_u64(&json, "control_ok", 1, mode)?;
            ensure_u64(&json, "data_plane_ok", 1, mode)?;
            ensure_u64(&json, "geo_ok", 1, mode)?;
            ensure_u64(&json, "eligible", 1, mode)?;
            ensure_u64(field(&json, "by_country")?, "DE", 1, mode)?;
            let rejected = field(&json, "rejected")?;
            ensure(
                rejected.as_object().is_some_and(|map| map.is_empty()),
                format!("{mode}: rejected harus kosong: {rejected}"),
            )?;
            let geo = mock.events_named("geo_request")?;
            ensure(!geo.is_empty(), format!("{mode}: geo_request kosong"))?;
            ensure_eq_str(first(&geo)?, "mode", mode, "geo_request")?;
        }
        for mode in ["missing", "fail", "malformed"] {
            let mock = Mock::start(MockOptions::new("geo_reject").geo_mode(mode)).await?;
            let data = TempDir::new("geo-reject")?;
            let args = probe_args(
                data.path(),
                mock.ready(),
                &["--single-country", "DE", "--limit", "1"],
            );
            let out = run_cli_args(&args, &[("EARNAPPD_TEST_MODE", "1")])?;
            ensure_exit(&out, 4).map_err(|error| fail(format!("{mode}: {error}")))?;
            let json = stdout_json(&out)?;
            ensure_u64(&json, "candidates", 1, mode)?;
            ensure_u64(&json, "control_ok", 1, mode)?;
            ensure_u64(&json, "data_plane_ok", 1, mode)?;
            ensure_u64(&json, "geo_ok", 0, mode)?;
            ensure_u64(&json, "eligible", 0, mode)?;
            let rejected = field(&json, "rejected")?;
            ensure_u64(rejected, "geo", 1, mode)?;
            let stderr = String::from_utf8_lossy(&out.stderr);
            ensure(
                stderr.contains("tidak ada proxy eligible"),
                format!("{mode}: stderr: {stderr}"),
            )?;
            let geo = mock.events_named("geo_request")?;
            ensure(!geo.is_empty(), format!("{mode}: geo_request kosong"))?;
            ensure_eq_str(first(&geo)?, "mode", mode, "geo_request")?;
        }
        let mock = Mock::start(MockOptions::new("geo_reject").geo_mode("missing")).await?;
        let data = TempDir::new("geo-daemon")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), mock.ready(), "proxy", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        let status = daemon.wait_exit(Duration::from_secs(25)).await?;
        ensure(
            status.code() == Some(4),
            format!("exit {:?}; {}", status.code(), daemon.diagnostics()),
        )?;
        let stderr = daemon.stderr();
        ensure(
            stderr.contains("tidak ada proxy eligible"),
            format!("stderr: {stderr}"),
        )?;
        ensure(
            mock.events_named("agent_session")?.is_empty(),
            "agent tidak boleh tersentuh tanpa proxy eligible",
        )?;
        Ok(())
    })
}

#[test]
fn register_fallback_ke_www_dengan_host_asli() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("happy_path")).await?;
        let ready = mock.ready();
        let data = TempDir::new("register-fallback")?;
        let ca = path_text(&ready.ca);
        let fail_host = format!("127.0.0.1:{}", ready.echo);
        let fallback_host = format!("127.0.0.1:{}", ready.api);
        let args = [
            "--data-dir".to_owned(),
            data.text(),
            "register".to_owned(),
            "--count".to_owned(),
            "1".to_owned(),
            "--retries".to_owned(),
            "1".to_owned(),
            "--test-mode".to_owned(),
            "--test-ca".to_owned(),
            ca,
            "--test-register-host".to_owned(),
            fail_host,
            "--test-client-host".to_owned(),
            fallback_host,
            "--test-sni".to_owned(),
            "localhost".to_owned(),
        ];
        let out = run_cli_args(&args, &[("EARNAPPD_TEST_MODE", "1")])?;
        ensure_exit(&out, 0)?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        ensure(
            stdout.contains("registrasi berhasil: 1 node"),
            format!("stdout: {stdout}"),
        )?;
        mock.wait_events("register_ok", 1, Duration::from_secs(5))
            .await?;
        let requests = mock.events_named("api_request")?;
        let installs = requests
            .iter()
            .filter(|item| item.get("path").and_then(Value::as_str) == Some("/install_device"))
            .collect::<Vec<_>>();
        ensure(
            installs.len() == 1,
            format!("jumlah /install_device: {installs:?}"),
        )?;
        ensure_eq_str(installs[0], "host", "client.earnapp.com", "Host fallback")?;
        let nodes = std::fs::read_to_string(data.join("nodes.txt"))?;
        ensure(
            nodes.lines().count() == 1 && valid_uuid(nodes.trim()),
            format!("nodes: {nodes:?}"),
        )?;
        Ok(())
    })
}

#[test]
fn ext_ip_server_diabaikan_semua_skenario() -> TestResult {
    block_on(async {
        for scenario in [
            "ext_ip_reject",
            "ext_ip_geo_fail",
            "ext_ip_mismatch",
            "ext_ip_rotated",
        ] {
            let mock = Mock::start(MockOptions::new(scenario)).await?;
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
                format!("{scenario}: ext_ip server tidak boleh memicu ban lokal"),
            )?;
            let geo = mock.events_named("geo_request")?;
            let ext_lookups = geo
                .iter()
                .filter(|item| item.get("path").and_then(Value::as_str) == Some("/geo/203.0.113.7"))
                .count();
            ensure(
                ext_lookups == 0,
                format!("{scenario}: daemon tidak boleh lookup geo ext_ip: {geo:?}"),
            )?;
            let stderr = daemon.stderr();
            ensure(
                !stderr.contains("ext_ip ditolak")
                    && !stderr.contains("geo ext_ip")
                    && !stderr.contains("ext_ip tidak cocok"),
                format!("{scenario}: masih ada jejak verifikasi ext_ip lokal: {stderr}"),
            )?;
            daemon.signal("TERM").await?;
            let status = daemon.wait_exit(Duration::from_secs(10)).await?;
            ensure(
                status.code() == Some(0),
                format!(
                    "{scenario}: exit {:?}; {}",
                    status.code(),
                    daemon.diagnostics()
                ),
            )?;
        }
        Ok(())
    })
}

#[test]
fn tunnel_init_tanpa_ext_ip_diterima() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("no_ext_ip")).await?;
        let data = TempDir::new("no-extip")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), mock.ready(), "proxy", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        let done = mock
            .wait_events("agent_done", 1, Duration::from_secs(30))
            .await?;
        ensure_true(first(&done)?, "ok", "agent_done")?;
        let sent = mock.events_named("tunnel_init_sent")?;
        ensure(
            sent.iter().any(|item| item.get("ext_ip").is_none()),
            format!("tidak ada tunnel_init tanpa ext_ip: {sent:?}"),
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
