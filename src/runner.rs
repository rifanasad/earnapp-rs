use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::client::{fetch_sdk_config, register_batch, SdkConfig};
use crate::config::{Mode, RunConfig};
use crate::data::{DataDir, RegBook, REGISTRATION_TTL};
use crate::direct::preflight;
use crate::error::{AppError, Result};
use crate::node::{run as run_node, NodeConfig};
use crate::node_state::WorkerActivity;
use crate::obs::Logger;
use crate::pool::{select_exit, VerifiedExit};
use crate::pool_maintainer::{self, MaintainerConfig};
use crate::pool_manager::PoolManager;
use crate::pool_probe::{probe_all, ProbeOptions};
use crate::reggate::{RegGate, RegGateConfig};
use crate::runtime::Endpoints;
use crate::signals::Signals;
use crate::transport::tls::TlsConfig;
use crate::transport::Route;

/// Batas waktu internal untuk drain worker saat sinyal berhenti diterima.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

pub async fn run(config: RunConfig, logger: Arc<Logger>) -> Result<()> {
    let mut data_dir = DataDir::new(config.data_dir.clone());
    data_dir.set_nodes_file(config.nodes_file.clone());
    let mut signals = Signals::install()?;
    // Register-first wajib memegang lock sebelum menulis registry agar tidak
    // balapan dengan instance lain; jalur tanpa registrasi memeriksa node dulu
    // supaya kegagalan "node belum terdaftar" tidak meninggalkan file lock.
    let held_lock = if config.register_first.is_some() {
        Some(data_dir.acquire_lock()?)
    } else {
        None
    };
    if let Some(count) = config.register_first {
        let args = crate::cli::RegisterArgs {
            count,
            concurrency: 6,
            retries: 3,
            dry_run: false,
            test_mode: config.test_mode,
            test_ca: config.test.test_ca.clone(),
            test_register_host: config.test.test_register_host.clone(),
            test_client_host: config.test.test_client_host.clone(),
            test_sni: config.test.test_sni.clone(),
        };
        tokio::select! {
            result = register_batch(&args, &data_dir) => {
                result?;
            }
            code = signals.wait() => {
                logger.info(
                    "runner",
                    "sinyal diterima saat registrasi; berhenti",
                    &[("exit", code.to_string())],
                );
                return Ok(());
            }
        }
    }
    let nodes = data_dir.load_nodes()?;
    if nodes.is_empty() {
        let dir = data_dir.root().display();
        return Err(AppError::Runtime(format!(
            "node belum terdaftar; jalankan `earnappd --data-dir {dir} register --count 1`, buka URL di new_node_urls.txt, lalu jalankan ulang"
        )));
    }
    logger.info(
        "runner",
        "registry node dimuat",
        &[("nodes", nodes.len().to_string())],
    );
    let _lock = match held_lock {
        Some(lock) => lock,
        None => data_dir.acquire_lock()?,
    };
    let worker_count = nodes.len();
    let startup = async {
        let endpoints = Endpoints::from_test(&config.test, config.test_mode)?;
        let pin_store = match &config.pin_file {
            Some(path) => {
                let bytes = std::fs::read(path).map_err(|error| {
                    AppError::Config(format!(
                        "pin file {} tidak terbaca: {error}",
                        path.display()
                    ))
                })?;
                crate::transport::pin::parse_pin_file(&bytes)?
            }
            None => crate::transport::pin::PinStore::empty(),
        };
        let tls = TlsConfig::new_with_pins(
            config.test.test_ca.as_deref(),
            pin_store,
            Some(Arc::clone(&logger)),
        )
        .map_err(|error| AppError::Runtime(error.to_string()))?;
        let mut exits = Vec::new();
        let mut selected_exit = None;
        let route = match config.mode {
            Mode::Direct => {
                preflight(&endpoints, &tls).await?;
                Route::Direct
            }
            Mode::Proxy => {
                let discovery = crate::pool::discover(
                    &data_dir,
                    config.proxy_file.as_deref(),
                    config.auto_proxy,
                    &tls,
                    &endpoints,
                    &config.country,
                    logger.as_ref(),
                )
                .await?;
                let (report, verified) = probe_all(
                    discovery,
                    ProbeOptions {
                        timeout: Duration::from_secs(60),
                        allow_local_proxy: config.allow_local_proxy,
                        ..ProbeOptions::default()
                    },
                    &tls,
                    &endpoints,
                    &config.country,
                    logger.as_ref(),
                )
                .await;
                logger.info(
                    "pool",
                    "probe awal selesai",
                    &[
                        ("candidates", report.candidates.to_string()),
                        ("eligible", report.eligible.to_string()),
                    ],
                );
                exits = verified;
                let selected = select_exit(&exits, &config.country).ok_or_else(|| {
                    AppError::Runtime(
                        "tidak ada proxy eligible; jalankan `earnappd probe` untuk memeriksa kandidat, longgarkan `--single-ip`, atau gunakan `earnappd run --mode direct`"
                            .to_owned(),
                    )
                })?;
                selected_exit = Some(selected.clone());
                Route::Proxy(selected.candidate)
            }
        };
        let pool = match config.mode {
            Mode::Direct => None,
            Mode::Proxy => Some(Arc::new(PoolManager::new(
                exits.clone(),
                selected_exit
                    .ok_or_else(|| AppError::Runtime("exit awal tidak tersedia".to_owned()))?,
                config.shared_exit,
                config.test_mode,
                config.country.clone(),
            )?)),
        };
        let sdk = match fetch_sdk_config(&route, &tls, &endpoints).await {
            Ok(sdk) => sdk,
            Err(error) => {
                logger.warn(
                    "config",
                    "sdk_config gagal; gunakan default",
                    &[("error", error.to_string())],
                );
                SdkConfig::default()
            }
        };
        Ok::<_, AppError>((endpoints, tls, exits, route, pool, sdk))
    };
    let started = tokio::select! {
        result = startup => Some(result?),
        code = signals.wait() => {
            logger.info(
                "runner",
                "sinyal diterima saat startup; berhenti",
                &[("exit", code.to_string())],
            );
            None
        }
    };
    let Some((endpoints, tls, exits, route, pool, mut sdk)) = started else {
        return Ok(());
    };
    if let Some(heartbeat) = config.heartbeat {
        sdk.activity_interval = heartbeat;
    }
    // Sidecar registrasi (ADR-0022): node yang berhasil diregistrasi dalam
    // 24 jam terakhir tidak dikonfirmasi ulang saat startup; hanya stale/hilang
    // yang registrasi ulang (terpace RegGate). Sidecar rusak = mulai kosong.
    let reg_book = match RegBook::load(&data_dir, REGISTRATION_TTL).await {
        Ok(book) => book,
        Err(error) => {
            logger.warn(
                "runner",
                "nodes_meta tidak terbaca; semua node akan diregistrasi ulang",
                &[("error", error.to_string())],
            );
            RegBook::empty(&data_dir, REGISTRATION_TTL)
        }
    };
    let activities = nodes
        .iter()
        .map(|_| WorkerActivity::new())
        .collect::<Vec<_>>();
    let reconnects = nodes
        .iter()
        .map(|_| Arc::new(Mutex::new(CancellationToken::new())))
        .collect::<Vec<_>>();
    let registered_map = {
        let mut map = Vec::with_capacity(nodes.len());
        for uuid in nodes.iter() {
            map.push(reg_book.last_registered(uuid).await);
        }
        map
    };
    let registered = registered_map
        .iter()
        .filter(|value| value.is_some())
        .count();
    let needing: Vec<String> = registered_map
        .iter()
        .enumerate()
        .filter(|(_, value)| value.is_none())
        .map(|(id, _)| id.to_string())
        .collect();
    logger.info(
        "runner",
        "status registrasi awal",
        &[
            ("terdaftar", registered.to_string()),
            ("perlu_konfirmasi", needing.len().to_string()),
            ("workers", needing.join(",")),
        ],
    );
    let cancel = CancellationToken::new();
    // Pacing + breaker registrasi global (ADR-0022): satu gate untuk semua
    // worker agar burst startup tidak memicu rate-limit `install_device`.
    let reg_gate = Arc::new(RegGate::new(if config.test_mode {
        RegGateConfig::for_test()
    } else {
        RegGateConfig::default()
    }));
    let control_recv_timeout = config
        .test
        .test_control_recv_timeout
        .map(|value| value.0)
        .unwrap_or(Duration::from_secs(30));
    // `--max-workers` (ADR-0039): maksimal N worker aktif bersamaan; node
    // terdaftar lainnya mengantre (FIFO) dan mulai saat slot terbuka.
    let spawn_worker = |id: usize, uuid: String, tasks: &mut JoinSet<()>| -> Result<()> {
        let activity = activities
            .get(id)
            .cloned()
            .ok_or_else(|| AppError::Runtime("aktivitas worker tidak tersedia".to_owned()))?;
        let reconnect = reconnects
            .get(id)
            .cloned()
            .ok_or_else(|| AppError::Runtime("slot reconnect worker tidak tersedia".to_owned()))?;
        let node_route = route_for_worker(id, &route, &exits, &config);
        let _ = tasks.spawn(run_node(NodeConfig {
            id,
            uuid,
            route: node_route,
            allow_loopback_targets: config.test_mode,
            endpoints: endpoints.clone(),
            tls: tls.clone(),
            sdk: sdk.clone(),
            logger: Arc::clone(&logger),
            cancel: cancel.child_token(),
            data_dir: data_dir.clone(),
            pool: pool.clone(),
            activity,
            reconnect,
            policy: config.country.clone(),
            pcq: config.pcq,
            reg_gate: Arc::clone(&reg_gate),
            reg_book: reg_book.clone(),
            control_recv_timeout,
            max_tunnels: config.max_tunnels,
        }));
        Ok(())
    };
    let mut tasks = JoinSet::new();
    let max_workers = config.max_workers.unwrap_or(usize::MAX);
    let mut queued_nodes: VecDeque<(usize, String)> = VecDeque::new();
    for (id, uuid) in nodes.into_iter().enumerate() {
        if tasks.len() < max_workers {
            spawn_worker(id, uuid, &mut tasks)?;
        } else {
            queued_nodes.push_back((id, uuid));
        }
    }
    let maintainer = pool.as_ref().map(|pool| {
        tokio::spawn(pool_maintainer::run(MaintainerConfig {
            data_dir: data_dir.clone(),
            proxy_file: config.proxy_file.clone(),
            auto_proxy: config.auto_proxy,
            tls: tls.clone(),
            endpoints: endpoints.clone(),
            policy: config.country.clone(),
            pool: Arc::clone(pool),
            logger: Arc::clone(&logger),
            cancel: cancel.child_token(),
            worker_count,
            test_mode: config.test_mode,
            allow_local_proxy: config.allow_local_proxy,
        }))
    });
    let mut supervisor = tokio::time::interval(if config.test_mode {
        Duration::from_secs(1)
    } else {
        Duration::from_secs(10)
    });
    supervisor.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let stall_ms = if config.test_mode {
        7_000
    } else {
        let interval_ms = u64::try_from(sdk.activity_interval.as_millis()).unwrap_or(u64::MAX);
        600_000.max(interval_ms.saturating_mul(2).saturating_add(60_000))
    };
    let mut forced_error = None;
    let mut signal_code = None;
    loop {
        tokio::select! {
            code = signals.wait() => {
                signal_code = Some(code);
                break;
            }
            _ = supervisor.tick() => {
                for (id, activity) in activities.iter().enumerate() {
                    if activity.idle_ms() <= stall_ms {
                        continue;
                    }
                    if let Some(slot) = reconnects.get(id) {
                        let token = slot.lock().await;
                        if !token.is_cancelled() {
                            logger.warn(
                                "supervisor",
                                "worker tidak aktif; reconnect dipaksa",
                                &[
                                    ("worker", id.to_string()),
                                    ("idle_ms", activity.idle_ms().to_string()),
                                ],
                            );
                            token.cancel();
                        }
                    }
                }
            }
            joined = tasks.join_next() => {
                if let Some(Err(error)) = joined {
                    logger.warn("runner", "worker join error", &[("error", error.to_string())]);
                }
                // Ganti worker dari antrean (`--max-workers`, ADR-0039): slot yang
                // terbuka diisi node terdaftar berikutnya. Saat shutdown antrean
                // tidak diisi lagi.
                if !cancel.is_cancelled() {
                    if let Some((id, uuid)) = queued_nodes.pop_front() {
                        logger.info(
                            "runner",
                            "worker antrean dimulai",
                            &[("worker", id.to_string())],
                        );
                        if let Err(error) = spawn_worker(id, uuid, &mut tasks) {
                            forced_error = Some(error);
                            break;
                        }
                    }
                }
                if tasks.is_empty() && (queued_nodes.is_empty() || cancel.is_cancelled()) {
                    forced_error = Some(AppError::Runtime("semua worker berhenti".to_owned()));
                    break;
                }
            }
        }
    }
    cancel.cancel();
    if signal_code.is_some() {
        drop(tokio::spawn(async move {
            let code = signals.wait().await;
            std::process::exit(code);
        }));
    }
    let drain = async { while tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(SHUTDOWN_GRACE, drain).await.is_err() {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    if let Some(mut handle) = maintainer {
        if tokio::time::timeout(SHUTDOWN_GRACE, &mut handle)
            .await
            .is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
    }
    if let Some(error) = forced_error {
        return Err(error);
    }
    Ok(())
}

fn route_for_worker(
    id: usize,
    shared: &Route,
    exits: &[VerifiedExit],
    config: &RunConfig,
) -> Route {
    match (config.mode, config.shared_exit) {
        (Mode::Direct, _) => Route::Direct,
        (Mode::Proxy, true) => shared.clone(),
        (Mode::Proxy, false) if config.country.is_random() => select_exit(exits, &config.country)
            .map(|exit| Route::Proxy(exit.candidate))
            .unwrap_or_else(|| shared.clone()),
        (Mode::Proxy, false) => exits
            .get(id % exits.len().max(1))
            .map(|exit| Route::Proxy(exit.candidate.clone()))
            .unwrap_or_else(|| shared.clone()),
    }
}
