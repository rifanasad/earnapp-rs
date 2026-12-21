use std::sync::Arc;
use std::time::{Duration, Instant};

use super::PoolManager;
use crate::country::CountryPolicy;
use crate::pool::VerifiedExit;
use crate::proxy::{ProxyCandidate, ProxyScheme};
use crate::transport::Route;

fn exit(port: u16) -> VerifiedExit {
    VerifiedExit {
        candidate: ProxyCandidate {
            scheme: ProxyScheme::Http,
            host: "127.0.0.1".to_owned(),
            port,
            credentials: None,
        },
        country: "DE".parse().expect("country"),
        ip: "127.0.0.1".parse().expect("ip"),
    }
}

fn route(port: u16) -> Route {
    Route::Proxy(exit(port).candidate)
}

fn policy_de() -> CountryPolicy {
    CountryPolicy::new(Some("DE")).expect("policy")
}

fn manager() -> PoolManager {
    PoolManager::new(
        vec![exit(8001), exit(8002)],
        exit(8001),
        true,
        true,
        policy_de(),
    )
    .expect("pool")
}

async fn fail_four(manager: &PoolManager, port: u16) {
    for _ in 0..4 {
        manager.report_failure(&route(port)).await;
    }
}

#[tokio::test]
async fn sticky_dan_empat_kegagalan_mengendalikan_failover() {
    let manager = manager();
    let first = route(8001);
    manager.mark_data_ok(&first).await;
    for _ in 0..4 {
        assert!(!manager.report_failure(&first).await);
    }
    assert_eq!(manager.current_exit().await.candidate.port, 8001);
    manager.state.lock().await.sticky_until = Some(Instant::now() - Duration::from_millis(1));
    assert!(manager.report_failure(&first).await);
    assert_eq!(manager.current_exit().await.candidate.port, 8002);
}

#[tokio::test]
async fn cooldown_menahan_failover_berikutnya() {
    let manager = manager();
    let first = route(8001);
    for _ in 0..3 {
        assert!(!manager.report_failure(&first).await);
    }
    assert!(manager.report_failure(&first).await);
    assert_eq!(manager.current_exit().await.candidate.port, 8002);
    let second = route(8002);
    for _ in 0..4 {
        assert!(!manager.report_failure(&second).await);
    }
    assert_eq!(manager.current_exit().await.candidate.port, 8002);
    manager.state.lock().await.cooldown_until = Some(Instant::now() - Duration::from_millis(1));
    assert!(manager.report_failure(&second).await);
    assert_eq!(manager.current_exit().await.candidate.port, 8001);
}

#[tokio::test]
async fn failover_eksplisit_merotasi_berurutan_tanpa_ping_pong() {
    let manager = PoolManager::new(
        vec![exit(8001), exit(8002), exit(8003)],
        exit(8001),
        true,
        true,
        policy_de(),
    )
    .expect("pool");
    fail_four(&manager, 8001).await;
    assert_eq!(manager.current_exit().await.candidate.port, 8002);
    manager.state.lock().await.cooldown_until = Some(Instant::now() - Duration::from_millis(1));
    fail_four(&manager, 8002).await;
    assert_eq!(manager.current_exit().await.candidate.port, 8003);
    manager.state.lock().await.cooldown_until = Some(Instant::now() - Duration::from_millis(1));
    fail_four(&manager, 8003).await;
    assert_eq!(manager.current_exit().await.candidate.port, 8001);
}

#[tokio::test]
async fn decline_menghapus_exit_dan_memberitahu_shared_watch() {
    let manager = manager();
    let mut watch = manager.subscribe();
    assert!(manager.report_decline(&route(8001)).await);
    watch.changed().await.expect("route shared berubah");
    assert_eq!(manager.current_exit().await.candidate.port, 8002);
    assert!(!manager.report_decline(&route(8002)).await);
}

#[tokio::test]
async fn replace_exits_mempertahankan_current_shared() {
    let manager = manager();
    let mut watch = manager.subscribe();
    manager.replace_exits(vec![exit(8001), exit(8003)]).await;
    assert_eq!(manager.current_exit().await.candidate.port, 8001);

    manager.replace_exits(vec![exit(8003)]).await;
    assert_eq!(manager.current_exit().await.candidate.port, 8001);
    assert!(!watch.has_changed().expect("watch shared"));
    assert_eq!(manager.exits().await.len(), 1);

    for _ in 0..3 {
        assert!(!manager.report_failure(&route(8001)).await);
    }
    assert!(manager.report_failure(&route(8001)).await);
    watch
        .changed()
        .await
        .expect("route shared berubah setelah gagal");
    assert_eq!(manager.current_exit().await.candidate.port, 8003);
}

#[tokio::test]
async fn kegagalan_basi_di_luar_jendela_tidak_memicu_failover() {
    let mut manager = manager();
    manager.failure_window = Duration::from_millis(1);
    let first = route(8001);
    manager.report_failure(&first).await;
    manager.report_failure(&first).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    manager.report_failure(&first).await;
    manager.report_failure(&first).await;
    // Hanya dua kegagalan segar yang tersisa dalam jendela — di bawah ambang empat.
    assert_eq!(manager.current_exit().await.candidate.port, 8001);
    assert_eq!(manager.state.lock().await.failures.len(), 2);
}

#[tokio::test]
async fn failover_random_seeded_deterministik() {
    let exits = vec![exit(8001), exit(8002), exit(8003)];
    let manager = PoolManager::new(
        exits.clone(),
        exit(8001),
        true,
        true,
        CountryPolicy::new(Some("random"))
            .expect("policy")
            .with_seed(42),
    )
    .expect("pool");
    fail_four(&manager, 8001).await;
    let target = manager.current_exit().await.candidate.port;
    assert_ne!(target, 8001);
    let manager2 = PoolManager::new(
        exits,
        exit(8001),
        true,
        true,
        CountryPolicy::new(Some("random"))
            .expect("policy")
            .with_seed(42),
    )
    .expect("pool");
    fail_four(&manager2, 8001).await;
    assert_eq!(manager2.current_exit().await.candidate.port, target);
}

#[tokio::test]
async fn connect_shared_diserialkan_dengan_gap() {
    let manager = manager();
    manager.before_connect().await;
    let started = Instant::now();
    manager.before_connect().await;
    assert!(started.elapsed() >= Duration::from_millis(15));
}

#[tokio::test]
async fn state_tidak_tertahan_selama_before_connect_menunggu_gap() {
    let manager = Arc::new(
        PoolManager::new(
            vec![exit(8001), exit(8002)],
            exit(8001),
            true,
            false,
            policy_de(),
        )
        .expect("pool"),
    );
    manager.before_connect().await;
    let waiter = tokio::spawn({
        let manager = Arc::clone(&manager);
        async move { manager.before_connect().await }
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    let current = tokio::time::timeout(Duration::from_millis(50), manager.current_exit()).await;
    assert_eq!(
        current.expect("state tidak menunggu gap").candidate.port,
        8001
    );
    tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("before_connect kedua selesai")
        .expect("join");
}

#[tokio::test]
async fn watch_current_tidak_melewatkan_perubahan_berikutnya() {
    let manager = manager();
    let (exit, watch) = manager.watch_current().await;
    assert_eq!(exit.candidate.port, 8001);
    let mut watch = watch.expect("watch shared");
    assert!(manager.report_decline(&route(8001)).await);
    watch.changed().await.expect("perubahan route");
    assert_eq!(watch.borrow().candidate.port, 8002);
}
