pub mod control;
pub mod envelope;
pub mod mux;
pub mod sampler;
pub mod status;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("JSON IPC tidak valid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("format payload status gagal: {0}")]
    Format(#[from] std::fmt::Error),
    #[error("metrik status harus finite dan non-negatif")]
    NonFiniteMetric,
}
