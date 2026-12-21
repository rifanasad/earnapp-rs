mod common;

use std::time::Duration;

use common::daemon::{daemon_args, write_nodes, Daemon, TEST_UUID};
use common::mock::{Mock, MockOptions};
use common::util::{block_on, ensure, ensure_u64, first, TempDir, TestResult};
use earnappd::data::DataDir;
use serde_json::Value;

async fn wait_until<F>(limit: Duration, mut check: F) -> TestResult<()>
where
    F: FnMut() -> TestResult<bool>,
{
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        if check()? {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(common::util::fail(format!(
                "kondisi tidak tercapai dalam {limit:?}"
            )));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

fn meta_registered_ms(data: &TempDir) -> TestResult<Option<u64>> {
    let raw = match std::fs::read_to_string(data.join("nodes_meta.json")) {
        Ok(raw) => raw,
        Err(_) => return Ok(None),
    };
    let meta: Value = serde_json::from_str(&raw)?;
    Ok(meta
        .get("registered")
        .and_then(|registered| registered.get(TEST_UUID))
        .and_then(Value::as_u64))
}

/// Registrasi selalu di-throttle (429): worker harus TETAP terhubung ke control
/// plane (best-effort, ADR-0022). Bukti diambil dari log foreground, event mock,
/// lock instance yang dipegang, dan ketiadaan bukti registrasi di nodes_meta.
#[test]
fn registrasi_throttle_sesi_tetap_terhubung() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("reg_throttle")).await?;
        let data = TempDir::new("regthrottle")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), mock.ready(), "direct", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        let sessions = mock
            .wait_events("control_worker_session", 1, Duration::from_secs(60))
            .await
            .map_err(|error| common::util::fail(format!("{error}; {}", daemon.diagnostics())))?;
        ensure_u64(first(&sessions)?, "session", 0, "control_worker_session")?;
        let heartbeats = mock
            .wait_events("heartbeat_received", 1, Duration::from_secs(90))
            .await?;
        ensure(
            !heartbeats.is_empty(),
            "heartbeat_received tidak ada saat throttle",
        )?;
        mock.wait_events("register_attempt", 1, Duration::from_secs(30))
            .await?;
        ensure(
            mock.events_named("register_ok")?.is_empty(),
            "register_ok tidak boleh ada saat throttle",
        )?;

        // Worker terhubung meski registrasi ditunda: lock instance tetap dipegang.
        ensure(
            DataDir::new(data.path().to_path_buf()).lock_held()?,
            "lock instance harus dipegang saat daemon hidup",
        )?;
        let log = daemon.stderr();
        ensure(
            log.contains("sesi kontrol terhubung") && log.contains("route=direct"),
            format!(
                "sesi kontrol tidak tercatat: {}",
                common::util::tail(&log, 1500)
            ),
        )?;
        ensure(
            log.contains("status registrasi awal")
                && log.contains("terdaftar=0")
                && log.contains("perlu_konfirmasi=1"),
            format!(
                "status registrasi awal keliru: {}",
                common::util::tail(&log, 1500)
            ),
        )?;
        ensure(
            !data.join("new_node_urls.txt").exists(),
            "new_node_urls.txt tidak boleh dibuat saat registrasi ditunda",
        )?;
        ensure(
            meta_registered_ms(&data)?.is_none(),
            "nodes_meta tidak boleh mencatat registrasi saat throttle",
        )?;
        daemon.signal("TERM").await?;
        let status = daemon.wait_exit(Duration::from_secs(15)).await?;
        ensure(
            status.code() == Some(0),
            format!("exit harus 0, dapat {status:?}; {}", daemon.diagnostics()),
        )?;
        Ok(())
    })
}

/// Node yang metadata registrasinya masih segar (<24 jam) tidak memanggil
/// `install_device` lagi saat restart, tetapi tetap terhubung.
#[test]
fn restart_dengan_meta_baru_tanpa_registrasi_ulang() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("happy_path")).await?;
        let data = TempDir::new("regfresh")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), mock.ready(), "direct", true, &[]);
        // Run 1: registrasi sukses, sidecar nodes_meta.json + URL ditulis.
        let mut daemon1 = Daemon::spawn(&args, true)?;
        let ok1 = mock
            .wait_events("register_ok", 1, Duration::from_secs(30))
            .await?;
        ensure(!ok1.is_empty(), "run 1: register_ok tidak ada")?;
        let sessions1 = mock
            .wait_events("control_worker_session", 1, Duration::from_secs(30))
            .await?;
        ensure(!sessions1.is_empty(), "run 1: sesi kontrol tidak ada")?;
        wait_until(Duration::from_secs(15), || {
            let registered = meta_registered_ms(&data)?.is_some();
            let urls = std::fs::read_to_string(data.join("new_node_urls.txt")).unwrap_or_default();
            let expected = format!("https://earnapp.com/r/{TEST_UUID}");
            Ok(registered && urls.lines().count() == 1 && urls.trim() == expected)
        })
        .await?;
        daemon1.signal("TERM").await?;
        let status = daemon1.wait_exit(Duration::from_secs(15)).await?;
        ensure(
            status.code() == Some(0),
            format!("run 1 exit {:?}; {}", status.code(), daemon1.diagnostics()),
        )?;
        ensure(
            !DataDir::new(data.path().to_path_buf()).lock_held()?,
            "lock instance harus lepas pasca-run1",
        )?;
        ensure(
            meta_registered_ms(&data)?.is_some(),
            "nodes_meta harus memuat registrasi run1",
        )?;
        // Run 2: data-dir sama → fresh → nol panggilan install_device baru.
        let attempts_before = mock.events_named("register_attempt")?.len();
        let mut daemon2 = Daemon::spawn(&args, true)?;
        let sessions2 = mock
            .wait_events("control_worker_session", 2, Duration::from_secs(30))
            .await?;
        ensure(sessions2.len() >= 2, "run 2: sesi kontrol kedua tidak ada")?;
        let attempts_after = mock.events_named("register_attempt")?.len();
        ensure(
            attempts_after == attempts_before,
            format!(
                "run 2 tidak boleh memanggil install_device ({attempts_before} -> {attempts_after})"
            ),
        )?;
        // Bukti skip-if-fresh dari log startup + lock live tanpa state.json.
        ensure(
            DataDir::new(data.path().to_path_buf()).lock_held()?,
            "lock instance harus dipegang saat run2",
        )?;
        let log2 = daemon2.stderr();
        ensure(
            log2.contains("status registrasi awal")
                && log2.contains("terdaftar=1")
                && log2.contains("perlu_konfirmasi=0"),
            format!(
                "log run2 tanpa bukti fresh: {}",
                common::util::tail(&log2, 1500)
            ),
        )?;
        daemon2.signal("TERM").await?;
        let status = daemon2.wait_exit(Duration::from_secs(15)).await?;
        ensure(
            status.code() == Some(0),
            format!("run 2 exit {:?}; {}", status.code(), daemon2.diagnostics()),
        )?;
        Ok(())
    })
}

/// `tunnel_init_decline` menginvalidasi metadata registrasi sehingga sesi
/// berikutnya registrasi ulang (jalur recovery node yang tidak dikenal server).
#[test]
fn decline_menginvalidasi_meta_dan_memicu_registrasi_ulang() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("decline_and_rotate")).await?;
        let data = TempDir::new("regdecline")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), mock.ready(), "direct", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        let ok1 = mock
            .wait_events("register_ok", 1, Duration::from_secs(30))
            .await?;
        ensure(!ok1.is_empty(), "register_ok pertama tidak ada")?;
        mock.wait_events("decline_sent", 1, Duration::from_secs(30))
            .await?;
        // Invalidation → sesi berikutnya registrasi ulang (pacing test-fast).
        let attempts = mock.events_named("register_attempt")?.len();
        ensure(
            attempts >= 1,
            "register_attempt pertama tidak ada sebelum decline",
        )?;
        wait_until(Duration::from_secs(45), || {
            Ok(mock.events_named("register_attempt")?.len() >= 2
                && mock.events_named("register_ok")?.len() >= 2)
        })
        .await?;
        // Metadata registrasi ulang tersimpan segar setelah recovery.
        wait_until(Duration::from_secs(15), || {
            Ok(meta_registered_ms(&data)?.is_some())
        })
        .await?;
        daemon.signal("TERM").await?;
        let status = daemon.wait_exit(Duration::from_secs(15)).await?;
        ensure(
            status.code() == Some(0),
            format!("exit {:?}; {}", status.code(), daemon.diagnostics()),
        )?;
        Ok(())
    })
}
