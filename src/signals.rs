use tokio::signal::unix::{signal, Signal, SignalKind};

use crate::error::{AppError, Result};

/// Handler sinyal yang dipasang sebelum pekerjaan jaringan apa pun agar SIGTERM/SIGINT
/// selama startup tetap berakhir wajar (exit 0), bukan mematikan proses secara default.
pub struct Signals {
    interrupt: Signal,
    terminate: Signal,
}

impl Signals {
    pub fn install() -> Result<Self> {
        let interrupt = signal(SignalKind::interrupt())
            .map_err(|error| AppError::Runtime(error.to_string()))?;
        let terminate = signal(SignalKind::terminate())
            .map_err(|error| AppError::Runtime(error.to_string()))?;
        Ok(Self {
            interrupt,
            terminate,
        })
    }

    /// Menunggu sinyal berikutnya; mengembalikan 130 untuk SIGINT dan 143 untuk SIGTERM.
    pub async fn wait(&mut self) -> i32 {
        tokio::select! {
            _ = self.interrupt.recv() => 130,
            _ = self.terminate.recv() => 143,
        }
    }
}
