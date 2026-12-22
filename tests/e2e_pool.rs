mod common;

use std::time::Duration;

use common::daemon::{daemon_args, write_nodes, write_nodes_many, Daemon};
use common::mock::{Mock, MockOptions};
use common::util::{block_on, ensure, ensure_true, fail, tail, TempDir, TestResult};

async fn wait_route_sessions(daemon: &Daemon, expected: &str, limit: Duration) -> TestResult<()> {
    let deadline = tokio::time::Instant::now() + limit;
    let needle = format!("route={expected}");
    loop {
        let log = daemon.stderr();
        let count = log
            .lines()
            .filter(|line| line.contains("sesi kontrol terhubung") && line.contains(&needle))
            .count();
        if count >= 2 {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(fail(format!(
                "route {expected} belum terlihat pada 2 sesi (terlihat {count}): {}",
                tail(&log, 2000)
            )));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_log(daemon: &Daemon, needle: &str, limit: Duration) -> TestResult<()> {
    let deadline = tokio::time::Instant::now() + limit;
    while !daemon.stderr().contains(needle) {
        if tokio::time::Instant::now() >= deadline {
            return Err(fail(format!(
                "log '{needle}' tidak ditemukan: {}",
                daemon.diagnostics()
            )));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(())
}

#[test]
fn decline_memban_exit_dan_worker_berotasi_ke_exit_lain() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("decline_and_rotate")).await?;
        let data = TempDir::new("decline-rotate")?;
        write_nodes_many(data.path(), 2)?;
        let args = daemon_args(
            data.path(),
            mock.ready(),
            "proxy",
            true,
            &["--single-country", "DE"],
        );
        let mut daemon = Daemon::spawn(&args, true)?;
        mock.wait_events("decline_closed", 1, Duration::from_secs(25))
            .await?;
        mock.wait_events("control_worker_session", 3, Duration::from_secs(25))
            .await?;
        let done = mock
            .wait_events("agent_done", 2, Duration::from_secs(25))
            .await?;
        for event in &done {
            ensure_true(event, "ok", "agent_done")?;
        }
        let banned_text = std::fs::read_to_string(data.join("proxies_banned.txt"))?;
        let banned_line = banned_text.lines().next().unwrap_or_default();
        let banned = banned_line
            .split_once('#')
            .map_or(banned_line, |(endpoint, _)| endpoint)
            .to_owned();
        ensure(!banned.is_empty(), "endpoint banned kosong")?;
        ensure(
            banned_line.contains('#'),
            format!("ban baru harus ber-timestamp: {banned_line}"),
        )?;
        // Bukti route pasca-rotasi diambil dari log foreground (tanpa state.json):
        // worker yang ditolak mem-ban exit-nya lalu reconnect lewat exit lain;
        // worker kedua sudah memakai exit yang sama (negara DE) sehingga kedua sesi
        // tercatat lewat exit yang tidak di-ban.
        let ready = mock.ready();
        let http = format!("http://127.0.0.1:{}", ready.proxy_http);
        let socks = format!("socks5://127.0.0.1:{}", ready.proxy_socks);
        let expected = if banned == format!("127.0.0.1:{}", ready.proxy_http) {
            socks.clone()
        } else if banned == format!("127.0.0.1:{}", ready.proxy_socks) {
            http.clone()
        } else {
            return Err(fail(format!("endpoint banned tak terduga: {banned}")));
        };
        ensure(
            !expected.contains(&banned),
            format!("route {expected} memuat banned {banned}"),
        )?;
        wait_route_sessions(&daemon, &expected, Duration::from_secs(15)).await?;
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
fn single_country_memakai_beberapa_exit_dalam_negara_yang_sama() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("happy_path")).await?;
        let data = TempDir::new("single-country")?;
        write_nodes_many(data.path(), 2)?;
        let args = daemon_args(
            data.path(),
            mock.ready(),
            "proxy",
            true,
            &["--single-country", "DE"],
        );
        let mut daemon = Daemon::spawn(&args, true)?;
        let done = mock
            .wait_events("agent_done", 2, Duration::from_secs(30))
            .await?;
        for event in &done {
            ensure_true(event, "ok", "agent_done")?;
        }
        let log = daemon.stderr();
        let ready = mock.ready();
        let http_route = format!("http://127.0.0.1:{}", ready.proxy_http);
        let socks_route = format!("socks5://127.0.0.1:{}", ready.proxy_socks);
        ensure(
            log.contains(&format!("route={http_route}")),
            format!("worker tidak memakai exit HTTP DE: {}", tail(&log, 2000)),
        )?;
        ensure(
            log.contains(&format!("route={socks_route}")),
            format!("worker tidak memakai exit SOCKS DE: {}", tail(&log, 2000)),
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
fn maintainer_merefresh_sumber_dan_pool() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("happy_path")).await?;
        let data = TempDir::new("maintainer")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), mock.ready(), "proxy", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        mock.wait_events("proxy_source_served", 2, Duration::from_secs(15))
            .await?;
        let done = mock
            .wait_events("agent_done", 1, Duration::from_secs(20))
            .await?;
        ensure_true(common::util::first(&done)?, "ok", "agent_done")?;
        wait_log(&daemon, "maintainer selesai", Duration::from_secs(10)).await?;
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
fn supervisor_memaksa_reconnect_saat_worker_diam() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("supervisor_stall")).await?;
        let data = TempDir::new("supervisor")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), mock.ready(), "direct", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        mock.wait_events("control_worker_session", 2, Duration::from_secs(20))
            .await?;
        ensure(
            daemon
                .stderr()
                .contains("worker tidak aktif; reconnect dipaksa"),
            format!("log supervisor tidak ada: {}", daemon.diagnostics()),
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
fn recv_timeout_hening_server_bukan_disconnect() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("supervisor_stall")).await?;
        let data = TempDir::new("recv-timeout")?;
        write_nodes(data.path())?;
        let args = daemon_args(
            data.path(),
            mock.ready(),
            "direct",
            true,
            &["--test-control-recv-timeout", "2s"],
        );
        let mut daemon = Daemon::spawn(&args, true)?;
        mock.wait_events("control_worker_session", 1, Duration::from_secs(20))
            .await?;
        // Lewati recv timeout 2 s namun masih sebelum stall supervisor test-mode (7 s).
        // Pada kode lama (timeout = Err) sesi sudah reconnect di sini; pada kode baru
        // (parity C: keheningan = continue) sesi masih 1 dan tanpa error.
        tokio::time::sleep(Duration::from_secs(4)).await;
        let sessions = mock.events_named("control_worker_session")?.len();
        ensure(
            sessions == 1,
            format!(
                "sesi diputus recv timeout: sesi={sessions}; {}",
                daemon.diagnostics()
            ),
        )?;
        ensure(
            !daemon.stderr().contains("control recv timeout"),
            format!("recv timeout dianggap disconnect: {}", daemon.diagnostics()),
        )?;
        // Supervisor stall harus tetap bekerja (paritas WORKER_STALL_TIMEOUT_MS di C).
        mock.wait_events("control_worker_session", 2, Duration::from_secs(15))
            .await?;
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
fn idle_worker_tidak_reconnect_karena_stall() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("idle_worker")).await?;
        let data = TempDir::new("idle-worker")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), mock.ready(), "direct", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        mock.wait_events("control_worker_session", 1, Duration::from_secs(20))
            .await?;
        tokio::time::sleep(Duration::from_secs(9)).await;
        let sessions = mock.events_named("control_worker_session")?.len();
        ensure(
            sessions == 1,
            format!(
                "idle worker reconnect tak terduga: sesi={sessions}; {}",
                mock.diagnostics()
            ),
        )?;
        ensure(
            daemon.try_wait()?.is_none(),
            format!("daemon mati saat idle: {}", daemon.diagnostics()),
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
