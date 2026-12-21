mod common;

use std::time::Duration;

use common::daemon::{daemon_args, write_nodes, write_nodes_many, Daemon, TEST_UUID};
use common::mock::{Mock, MockOptions};
use common::util::{
    block_on, ensure, ensure_bool, ensure_eq_str, ensure_true, ensure_u64, first, TempDir,
    TestResult,
};
use earnappd::data::DataDir;
use serde_json::Value;

fn assert_registration_evidence(data: &TempDir) -> TestResult<()> {
    ensure(
        !data.join("state.json").exists(),
        "state.json tidak boleh dibuat (konsep daemon dihapus)",
    )?;
    let meta_raw = std::fs::read_to_string(data.join("nodes_meta.json"))?;
    let meta: Value = serde_json::from_str(&meta_raw)?;
    let at = meta
        .get("registered")
        .and_then(|value| value.get(TEST_UUID))
        .and_then(Value::as_u64);
    ensure(
        at.is_some_and(|value| value > 0),
        format!("nodes_meta tanpa bukti registrasi: {meta_raw}"),
    )?;
    let urls = std::fs::read_to_string(data.join("new_node_urls.txt"))?;
    let expected = format!("https://earnapp.com/r/{TEST_UUID}");
    ensure(
        urls.lines().count() == 1 && urls.trim() == expected,
        format!("new_node_urls tidak sesuai: {urls:?}"),
    )?;
    Ok(())
}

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

#[test]
fn happy_path_mode_proxy_skenario_penuh() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("happy_path")).await?;
        let data = TempDir::new("happy")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), mock.ready(), "proxy", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        let done = mock
            .wait_events("agent_done", 1, Duration::from_secs(30))
            .await?;
        ensure_true(first(&done)?, "ok", "agent_done")?;
        let echo = mock
            .wait_events("agent_echo", 1, Duration::from_secs(5))
            .await?;
        ensure_true(first(&echo)?, "ok", "agent_echo")?;
        ensure_u64(first(&echo)?, "len", 21, "agent_echo")?;
        let negative = mock
            .wait_events("agent_negative", 1, Duration::from_secs(5))
            .await?;
        ensure_true(first(&negative)?, "ok", "agent_negative")?;
        let dns = mock
            .wait_events("agent_dns", 1, Duration::from_secs(5))
            .await?;
        ensure_true(first(&dns)?, "ok", "agent_dns")?;
        let udp = mock
            .wait_events("agent_udp", 1, Duration::from_secs(5))
            .await?;
        ensure_true(first(&udp)?, "ok", "agent_udp")?;
        let init = mock
            .wait_events("agent_init_result", 1, Duration::from_secs(5))
            .await?;
        ensure_true(first(&init)?, "has_cid", "agent_init_result")?;
        let status = mock
            .wait_events("agent_status_result", 1, Duration::from_secs(5))
            .await?;
        ensure_bool(first(&status)?, "idle", true, "agent_status_result")?;
        let open = mock
            .wait_events("agent_tun_open", 1, Duration::from_secs(5))
            .await?;
        ensure_true(first(&open)?, "ok", "agent_tun_open")?;
        let sessions = mock
            .wait_events("control_worker_session", 1, Duration::from_secs(5))
            .await?;
        ensure_u64(first(&sessions)?, "session", 0, "control_worker_session")?;
        let connect = mock
            .wait_events("connect_requested", 1, Duration::from_secs(5))
            .await?;
        ensure_u64(
            first(&connect)?,
            "port",
            u64::from(mock.ready().agent),
            "connect_requested",
        )?;
        ensure(
            !mock.events_named("register_ok")?.is_empty(),
            "register_ok tidak ada",
        )?;
        let sdk = mock
            .wait_events("sdk_config_served", 1, Duration::from_secs(5))
            .await?;
        ensure_eq_str(first(&sdk)?, "heartbeat", "600s", "sdk_config")?;
        ensure(
            !mock.events_named("heartbeat_received")?.is_empty(),
            "heartbeat_received tidak ada",
        )?;
        ensure(
            !mock.events_named("status_result")?.is_empty(),
            "status_result tidak ada",
        )?;
        ensure(
            !mock.events_named("tun_close_sent")?.is_empty(),
            "tun_close_sent tidak ada",
        )?;
        ensure(
            !mock.events_named("proxy_source_served")?.is_empty(),
            "proxy_source_served tidak ada",
        )?;
        let tunnels = mock.events_named("proxy_tunnel")?;
        ensure(!tunnels.is_empty(), "proxy_tunnel tidak ada")?;
        let api_target = format!("127.0.0.1:{}", mock.ready().api);
        ensure(
            tunnels.iter().any(|item| {
                item.get("target").and_then(Value::as_str) == Some(api_target.as_str())
            }),
            format!("registrasi worker lewat proxy tidak tercatat: {tunnels:?}"),
        )?;
        ensure(
            mock.events_named("proxy_auth_required")?.is_empty(),
            "proxy_auth_required tidak diharapkan",
        )?;
        let names = services(&mock)?;
        ensure(
            names.iter().any(|name| name == "proxy_http")
                && names.iter().any(|name| name == "proxy_socks"),
            format!("service proxy tidak lengkap: {names:?}"),
        )?;
        ensure(
            !names
                .iter()
                .any(|name| name == "proxy_bad" || name == "proxy_http_auth"),
            format!("service proxy tak terduga: {names:?}"),
        )?;
        // Bukti foreground saat proses hidup: lock dipegang + registrasi per node
        // tercatat di data mentah (nodes_meta.json).
        ensure(
            DataDir::new(data.path().to_path_buf()).lock_held()?,
            "lock instance harus dipegang saat daemon hidup",
        )?;
        assert_registration_evidence(&data)?;
        daemon.signal("TERM").await?;
        let status = daemon.wait_exit(Duration::from_secs(12)).await?;
        ensure(
            status.code() == Some(0),
            format!("exit {:?}; {}", status.code(), daemon.diagnostics()),
        )?;
        let lock = DataDir::new(data.path().to_path_buf()).acquire_lock()?;
        drop(lock);
        ensure(
            !DataDir::new(data.path().to_path_buf()).lock_held()?,
            "lock instance harus lepas pasca-exit",
        )?;
        assert_registration_evidence(&data)?;
        ensure(
            daemon.stderr().contains("sesi kontrol terhubung"),
            format!("log sesi kontrol tidak ada: {}", daemon.diagnostics()),
        )?;
        Ok(())
    })
}

#[test]
fn heartbeat_interval_override_mengabaikan_sdk_config() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("heartbeat_cadence")).await?;
        let data = TempDir::new("hb-override")?;
        write_nodes(data.path())?;
        let args = daemon_args(
            data.path(),
            mock.ready(),
            "direct",
            true,
            &["--heartbeat-interval", "5s"],
        );
        let mut daemon = Daemon::spawn(&args, true)?;
        mock.wait_events("heartbeat_received", 3, Duration::from_secs(20))
            .await?;
        let config = mock
            .wait_events("sdk_config_served", 1, Duration::from_secs(5))
            .await?;
        ensure_eq_str(first(&config)?, "heartbeat", "600s", "sdk_config")?;
        let done = mock
            .wait_events("agent_done", 1, Duration::from_secs(10))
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
fn heartbeat_cadence_mengikuti_sdk_config() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("heartbeat_cadence").heartbeat("5s")).await?;
        let data = TempDir::new("hb-sdk")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), mock.ready(), "direct", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        mock.wait_events("heartbeat_received", 2, Duration::from_secs(12))
            .await?;
        let config = mock
            .wait_events("sdk_config_served", 1, Duration::from_secs(5))
            .await?;
        ensure_eq_str(first(&config)?, "heartbeat", "5s", "sdk_config")?;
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
fn max_workers_membatasi_worker_aktif_dan_mengantrekan_sisanya() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("happy_path")).await?;
        let data = TempDir::new("maxworkers")?;
        write_nodes_many(data.path(), 5)?;
        let args = daemon_args(
            data.path(),
            mock.ready(),
            "direct",
            true,
            &["--max-workers", "2"],
        );
        let mut daemon = Daemon::spawn(&args, true)?;
        let sessions = mock
            .wait_events("control_worker_session", 2, Duration::from_secs(30))
            .await?;
        ensure(sessions.len() >= 2, "sesi kontrol worker tidak cukup")?;
        // Jeda tenang: worker direct-mode yang sehat tidak selesai sehingga
        // worker antrean tidak naik (ADR-0039).
        tokio::time::sleep(Duration::from_secs(3)).await;
        let total = mock.events_named("control_worker_session")?.len();
        ensure(total == 2, format!("worker aktif harus 2, dapat {total}"))?;
        daemon.signal("TERM").await?;
        let status = daemon.wait_exit(Duration::from_secs(15)).await?;
        ensure(
            status.code() == Some(0),
            format!("exit {:?}; {}", status.code(), daemon.diagnostics()),
        )?;
        Ok(())
    })
}

#[test]
fn sigterm_dan_sigint_shutdown_bersih() -> TestResult {
    block_on(async {
        for signal in ["TERM", "INT"] {
            let mock = Mock::start(MockOptions::new("sigterm")).await?;
            let data = TempDir::new("sigterm")?;
            write_nodes(data.path())?;
            let args = daemon_args(data.path(), mock.ready(), "direct", true, &[]);
            let mut daemon = Daemon::spawn(&args, true)?;
            let done = mock
                .wait_events("agent_done", 1, Duration::from_secs(25))
                .await?;
            ensure_true(first(&done)?, "ok", "agent_done")?;
            daemon.signal(signal).await?;
            let status = daemon.wait_exit(Duration::from_secs(12)).await?;
            ensure(
                status.code() == Some(0),
                format!(
                    "{signal}: exit {:?}; {}",
                    status.code(),
                    daemon.diagnostics()
                ),
            )?;
            let lock = DataDir::new(data.path().to_path_buf()).acquire_lock()?;
            drop(lock);
            ensure(
                !DataDir::new(data.path().to_path_buf()).lock_held()?,
                "lock instance harus lepas pasca-sinyal",
            )?;
            ensure(
                daemon.stderr().contains("status registrasi awal"),
                format!("ringkasan startup tidak ada: {}", daemon.diagnostics()),
            )?;
            assert_registration_evidence(&data)?;
        }
        Ok(())
    })
}

#[test]
fn sinyal_saat_startup_shutdown_bersih() -> TestResult {
    block_on(async {
        for signal in ["TERM", "INT"] {
            let mock = Mock::start(MockOptions::new("sigterm")).await?;
            let data = TempDir::new("sigterm-startup")?;
            write_nodes(data.path())?;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let mut args = daemon_args(data.path(), mock.ready(), "direct", true, &[]);
            let position = args
                .iter()
                .position(|item| item == "--test-control")
                .ok_or_else(|| common::util::fail("--test-control tidak ditemukan"))?;
            let value = args
                .get_mut(position + 1)
                .ok_or_else(|| common::util::fail("nilai --test-control tidak ditemukan"))?;
            *value = address.to_string();
            let mut daemon = Daemon::spawn(&args, true)?;
            let (peer, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
                .await
                .map_err(|_| common::util::fail("daemon tidak menghubungi kontrol uji"))??;
            let _peer = peer;
            daemon.signal(signal).await?;
            let status = daemon.wait_exit(Duration::from_secs(5)).await?;
            ensure(
                status.code() == Some(0),
                format!(
                    "{signal}: exit {:?}; {}",
                    status.code(),
                    daemon.diagnostics()
                ),
            )?;
        }
        Ok(())
    })
}
