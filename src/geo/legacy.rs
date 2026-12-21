use serde::Deserialize;

use super::GeoInfo;
use crate::error::AppError;

/// Parser geo legacy (test-mode). Sejak ADR-0052 hanya negara yang wajib valid;
/// flag kualitas IP (`hosting`/`proxy`/`vpn`/`tor`/`relay`) tidak menolak
/// eligibility karena keputusan akhir berada di gerbang server EarnApp.
pub(super) fn parse_legacy(bytes: &[u8]) -> Result<GeoInfo, String> {
    let wire: LegacyWire = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    if wire.success == Some(false) {
        return Err("provider geo melaporkan kegagalan".to_owned());
    }
    let country = wire
        .country_code
        .or(wire.country_code_snake)
        .ok_or_else(|| "countryCode tidak tersedia".to_owned())?
        .parse()
        .map_err(|error: AppError| error.to_string())?;
    Ok(GeoInfo { country })
}

#[derive(Deserialize)]
struct LegacyWire {
    success: Option<bool>,
    #[serde(rename = "countryCode")]
    country_code: Option<String>,
    #[serde(rename = "country_code")]
    country_code_snake: Option<String>,
}
