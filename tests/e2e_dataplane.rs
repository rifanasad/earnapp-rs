mod common;

use std::time::Duration;

use common::daemon::{daemon_args, write_nodes, Daemon};
use common::mock::{Mock, MockOptions};
use common::util::{block_on, ensure, ensure_true, ensure_u64, first, TempDir, TestResult};

#[test]
fn oversize_frame_pcq_dan_batas_ws() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("oversize_frame")).await?;
        let data = TempDir::new("oversize")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), mock.ready(), "direct", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        let sent_stream = mock
            .wait_events("oversize_stream_sent", 1, Duration::from_secs(20))
            .await?;
        ensure_u64(first(&sent_stream)?, "len", 307_200, "oversize_stream_sent")?;
        let stream = mock
            .wait_events("oversize_stream", 1, Duration::from_secs(8))
            .await?;
        ensure_true(first(&stream)?, "tun_destroy", "oversize_stream")?;
        ensure_true(first(&stream)?, "fin", "oversize_stream")?;
        let alive = mock
            .wait_events("oversize_alive", 1, Duration::from_secs(8))
            .await?;
        ensure_true(first(&alive)?, "ok", "oversize_alive")?;
        let sent = mock
            .wait_events("oversize_sent", 1, Duration::from_secs(8))
            .await?;
        let sent = first(&sent)?;
        ensure_u64(sent, "len", 1_048_640, "oversize_sent")?;
        ensure(
            sent.get("sent")
                .and_then(serde_json::Value::as_bool)
                .is_some(),
            format!("oversize_sent tanpa field sent: {sent}"),
        )?;
        let after = mock
            .wait_events("oversize_after", 1, Duration::from_secs(8))
            .await?;
        ensure_true(first(&after)?, "closed", "oversize_after")?;
        ensure(
            daemon.try_wait()?.is_none(),
            format!(
                "daemon mati setelah frame oversize: {}",
                daemon.diagnostics()
            ),
        )?;
        daemon.signal("TERM").await?;
        let status = daemon.wait_exit(Duration::from_secs(10)).await?;
        ensure(
            status.code() == Some(0),
            format!("exit {:?}; {}", status.code(), daemon.diagnostics()),
        )?;
        ensure(
            daemon.stderr().contains("tunnel berakhir karena error"),
            format!("log error tunnel tidak ada: {}", daemon.stderr()),
        )?;
        Ok(())
    })
}

#[test]
fn stream_bench_enam_puluh_empat_stream() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("stream_bench")).await?;
        let data = TempDir::new("stream-bench")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), mock.ready(), "direct", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        let result = mock
            .wait_events("stream_bench_result", 1, Duration::from_secs(40))
            .await?;
        let result = first(&result)?;
        ensure_true(result, "ok", "stream_bench_result")?;
        ensure_u64(result, "streams", 64, "stream_bench_result")?;
        ensure_u64(result, "sent_bytes", 8 * 64 * 16_384, "stream_bench_result")?;
        ensure_u64(
            result,
            "received_bytes",
            8 * 64 * 16_384,
            "stream_bench_result",
        )?;
        ensure_u64(result, "mismatches", 0, "stream_bench_result")?;
        ensure(
            daemon.try_wait()?.is_none(),
            format!("daemon mati saat stream bench: {}", daemon.diagnostics()),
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
fn slow_stream_pcq_backpressure() -> TestResult {
    block_on(async {
        let mock = Mock::start(MockOptions::new("slow_stream")).await?;
        let data = TempDir::new("slow")?;
        write_nodes(data.path())?;
        let args = daemon_args(data.path(), mock.ready(), "direct", true, &[]);
        let mut daemon = Daemon::spawn(&args, true)?;
        let result = mock
            .wait_events("slow_result", 1, Duration::from_secs(50))
            .await?;
        let result = first(&result)?;
        ensure_true(result, "ok", "slow_result")?;
        ensure_u64(result, "sent", 2_097_152, "slow_result")?;
        ensure_u64(result, "received", 2_097_152, "slow_result")?;
        ensure(
            daemon.try_wait()?.is_none(),
            format!("daemon mati saat slow stream: {}", daemon.diagnostics()),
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
