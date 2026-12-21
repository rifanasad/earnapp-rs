#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use earnappd::cli::{normalize_legacy_args, Cli};
use earnappd::obs::Logger;

fn main() -> ExitCode {
    let cli = match Cli::try_parse_from(normalize_legacy_args(std::env::args_os())) {
        Ok(cli) => cli,
        Err(error) => {
            let code = error.exit_code();
            let _ = error.print();
            return exit_code(code);
        }
    };
    let threads = cli.threads.map(usize::from).unwrap_or_else(default_threads);
    let logger = Logger::new(cli.log_level, cli.log_format);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .thread_name("earnappd")
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            logger.error(
                "runtime",
                "gagal membuat runtime Tokio",
                &[("error", error.to_string())],
            );
            return ExitCode::from(1);
        }
    };
    match runtime.block_on(earnappd::commands::dispatch(cli, &logger)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            logger.error(
                "commands",
                "perintah gagal",
                &[("error", error.to_string())],
            );
            ExitCode::from(error.exit_code())
        }
    }
}

fn default_threads() -> usize {
    std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(2)
        .clamp(2, 4)
}

fn exit_code(code: i32) -> ExitCode {
    let Ok(value) = u8::try_from(code) else {
        return ExitCode::from(2);
    };
    ExitCode::from(value)
}
