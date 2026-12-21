mod common;

use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use common::daemon::{daemon_args, write_nodes, Daemon};
use common::mock::{Mock, MockOptions};
use common::util::{
    block_on, ensure, ensure_eq_str, ensure_true, ensure_u64, fail, first, tail, TempDir,
    TestResult,
};
use serde_json::Value;

async fn wait_service(mock: &Mock, service: &str, limit: Duration) -> TestResult<()> {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        let seen = mock
            .events_named("accept_service")?
            .iter()
            .any(|details| details.get("service").and_then(Value::as_str) == Some(service));
        if seen {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(fail(format!(
                "timeout menunggu service '{service}'; {}",
                mock.diagnostics()
            )));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn session_indexes(events: &[Value]) -> Vec<u64> {
    events
        .iter()
        .filter_map(|details| details.get("session").and_then(Value::as_u64))
        .collect()
}

#[test]
fn decline_dan_rotasi_proxy() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("decline_and_rotate")).await?;
        let ready = mock.ready();
        let data = TempDir::new("decline")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), ready, "proxy", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        mock.wait_events("decline_sent", 1, Duration::from_secs(25))
            .await?;
        mock.wait_events("decline_closed", 1, Duration::from_secs(5))
            .await?;
        let sessions = mock
            .wait_events("control_worker_session", 2, Duration::from_secs(20))
            .await?;
        ensure(
            session_indexes(&sessions) == [0_u64, 1],
            format!("sesi worker tidak berurutan: {sessions:?}"),
        )?;
        let closed_ts = mock
            .events_with_ts("decline_closed")?
            .first()
            .map(|entry| entry.0)
            .ok_or_else(|| fail("event decline_closed tanpa ts"))?;
        let second_ts = mock
            .events_with_ts("control_worker_session")?
            .into_iter()
            .find(|(_, details)| details.get("session").and_then(Value::as_u64) == Some(1))
            .map(|entry| entry.0)
            .ok_or_else(|| fail("event sesi kedua tanpa ts"))?;
        let waited_ms = second_ts.saturating_sub(closed_ts);
        ensure(
            waited_ms >= 400,
            format!("cooldown 500 ms tidak dihormati; reconnect setelah {waited_ms} ms"),
        )?;
        ensure(
            waited_ms < 5000,
            format!("reconnect terlalu lama setelah cooldown: {waited_ms} ms"),
        )?;
        ensure(
            daemon.stderr().contains("reason=mock decline"),
            format!("log decline tanpa reason; {}", tail(&daemon.stderr(), 600)),
        )?;
        let done = mock
            .wait_events("agent_done", 1, Duration::from_secs(25))
            .await?;
        ensure_true(first(&done)?, "ok", "agent_done")?;
        let banned_path = data.join("proxies_banned.txt");
        ensure(banned_path.is_file(), "proxies_banned.txt tidak dibuat")?;
        let banned = std::fs::read_to_string(&banned_path)?;
        let lines = banned
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>();
        let http = format!("127.0.0.1:{}", ready.proxy_http);
        let socks = format!("127.0.0.1:{}", ready.proxy_socks);
        let endpoint = lines
            .first()
            .map_or("", |line| line.split_once('#').map_or(*line, |(e, _)| e));
        ensure(
            lines.len() == 1 && (endpoint == http || endpoint == socks),
            format!("isi proxies_banned.txt tak terduga: {lines:?}"),
        )?;
        ensure(
            lines[0].contains('#'),
            format!("ban baru harus ber-timestamp: {:?}", lines[0]),
        )?;
        let mode = std::fs::metadata(&banned_path)?.permissions().mode() & 0o777;
        ensure(mode == 0o600, format!("mode proxies_banned.txt {mode:o}"))?;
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
fn redirect_ke_control_lain() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("redirect")).await?;
        let ready = mock.ready();
        let data = TempDir::new("redirect")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), ready, "direct", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        let redirect = mock
            .wait_events("redirect_sent", 1, Duration::from_secs(20))
            .await?;
        let expected = format!("localhost:{}", ready.redirect);
        ensure_eq_str(first(&redirect)?, "host", &expected, "redirect_sent")?;
        wait_service(&mock, "control_redirect", Duration::from_secs(10)).await?;
        let sessions = mock
            .wait_events("control_worker_session", 2, Duration::from_secs(20))
            .await?;
        ensure(
            session_indexes(&sessions) == [0_u64, 1],
            format!("sesi worker tidak berurutan: {sessions:?}"),
        )?;
        let done = mock
            .wait_events("agent_done", 1, Duration::from_secs(20))
            .await?;
        ensure_true(first(&done)?, "ok", "agent_done")?;
        let connect = mock
            .wait_events("connect_requested", 1, Duration::from_secs(5))
            .await?;
        ensure_u64(
            first(&connect)?,
            "port",
            u64::from(ready.agent),
            "connect_requested",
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
fn abrupt_close_backoff_lalu_sesi_baru() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("abrupt_close")).await?;
        let data = TempDir::new("abrupt")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), mock.ready(), "direct", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        mock.wait_events("abrupt_drop", 1, Duration::from_secs(20))
            .await?;
        let sessions = mock
            .wait_events("control_worker_session", 2, Duration::from_secs(20))
            .await?;
        ensure(
            session_indexes(&sessions) == [0_u64, 1],
            format!("sesi worker tidak berurutan: {sessions:?}"),
        )?;
        let done = mock
            .wait_events("agent_done", 1, Duration::from_secs(20))
            .await?;
        ensure_true(first(&done)?, "ok", "agent_done")?;
        ensure(
            daemon.stderr().contains("sesi worker gagal"),
            format!("log error sesi tidak ada: {}", daemon.diagnostics()),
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
