use std::path::{Path, PathBuf};

use crate::cli::{Cli, Command, MigrateArgs, RegisterArgs};
use crate::data::DataDir;
use crate::error::{AppError, Result};
use crate::obs::Logger;
use crate::output;
use crate::{BUILD_COMMIT, VERSION};

const STATE_FILES: &[&str] = &[
    "nodes.txt",
    "nodes_meta.json",
    "proxies.txt",
    "proxies_banned.txt",
    "new_node_urls.txt",
];

pub async fn dispatch(mut cli: Cli, logger: &Logger) -> Result<()> {
    let data_dir = match cli.data_dir.clone() {
        Some(path) => path,
        None => DataDir::default_path()?,
    };
    let data_dir_was_explicit = cli.data_dir.is_some();
    match &mut cli.command {
        Command::Run(args) => {
            crate::commands_net::run(args, data_dir, data_dir_was_explicit, logger).await
        }
        Command::Register(args) => register(args, &data_dir).await,
        Command::Probe(args) => crate::commands_net::probe(args, &data_dir, logger).await,
        Command::Doctor(args) => crate::commands_net::doctor(args, &data_dir, logger).await,
        Command::Migrate(args) => migrate(args, data_dir),
        Command::Version => {
            output::line(format_args!("earnappd {VERSION} ({BUILD_COMMIT})"));
            Ok(())
        }
    }
}

async fn register(args: &RegisterArgs, data_dir: &Path) -> Result<()> {
    if args.count == 0 {
        return Err(AppError::Config("--count harus >= 1".to_owned()));
    }
    if !(1..=16).contains(&args.concurrency) {
        return Err(AppError::Config("--concurrency harus 1..16".to_owned()));
    }
    if args.retries == 0 {
        return Err(AppError::Config("--retries harus >= 1".to_owned()));
    }
    if args.test_mode && std::env::var("EARNAPPD_TEST_MODE").as_deref() != Ok("1") {
        return Err(AppError::Config(
            "--test-mode memerlukan EARNAPPD_TEST_MODE=1".to_owned(),
        ));
    }
    if args.dry_run {
        output::line(format_args!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "dry_run": true,
                "count": args.count,
                "concurrency": args.concurrency,
                "retries": args.retries,
                "data_dir": data_dir,
                "route": "direct",
            }))?
        ));
        return Ok(());
    }
    let data_dir = DataDir::new(data_dir.to_path_buf());
    let _lock = data_dir.acquire_lock()?;
    let registered = crate::client::register_batch(args, &data_dir).await?;
    output::line(format_args!(
        "registrasi berhasil: {} node",
        registered.len()
    ));
    if !registered.is_empty() {
        output::line(format_args!(
            "berikutnya: buka {} untuk asosiasi akun, lalu jalankan `earnappd`",
            data_dir.root().join("new_node_urls.txt").display()
        ));
    }
    Ok(())
}

fn migrate(args: &MigrateArgs, default_to: PathBuf) -> Result<()> {
    let from = std::path::absolute(&args.from)?;
    let to = std::path::absolute(args.to.as_ref().unwrap_or(&default_to))?;
    if from == to {
        return Err(AppError::Data("--from dan --to harus berbeda".to_owned()));
    }
    if !from.is_dir() {
        return Err(AppError::Data(format!(
            "sumber {} bukan direktori",
            from.display()
        )));
    }
    let destination = DataDir::new(to.clone());
    destination.ensure()?;
    for &name in STATE_FILES {
        let target = to.join(name);
        if target.exists() && !args.force {
            return Err(AppError::Data(format!(
                "tujuan {} sudah ada; gunakan --force untuk menimpa",
                target.display()
            )));
        }
    }
    let mut copied = 0_u32;
    for &name in STATE_FILES {
        let source = from.join(name);
        if !source.is_file() {
            continue;
        }
        let bytes = std::fs::read(&source)?;
        if bytes.len() > 16 * 1024 * 1024 {
            return Err(AppError::Data(format!(
                "file {} melebihi 16 MiB",
                source.display()
            )));
        }
        destination.atomic_write(&to.join(name), &bytes)?;
        let copied_bytes = std::fs::read(to.join(name))?;
        if copied_bytes != bytes {
            return Err(AppError::Data(format!("verifikasi salinan {} gagal", name)));
        }
        copied = copied.saturating_add(1);
    }
    output::line(format_args!(
        "migrasi selesai: {copied} file, sumber tidak diubah"
    ));
    Ok(())
}
