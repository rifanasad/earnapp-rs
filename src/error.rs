use thiserror::Error;

pub type Result<T> = std::result::Result<T, AppError>;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("konfigurasi tidak valid: {0}")]
    Config(String),
    #[error("preflight gagal pada {stage}: {message}")]
    Preflight {
        stage: &'static str,
        message: String,
    },
    #[error("kegagalan runtime: {0}")]
    Runtime(String),
    #[error("state/data: {0}")]
    Data(String),
    #[error("registrasi gagal: {0}")]
    Registration(String),
    #[error("JSON tidak valid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
}

impl AppError {
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Config(_) => 2,
            Self::Preflight { .. } => 3,
            Self::Runtime(_) => 4,
            Self::Data(_) | Self::Json(_) | Self::Io(_) => 5,
            Self::Registration(_) => 6,
        }
    }
}
