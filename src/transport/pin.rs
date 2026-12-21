//! Certificate pinning SPKI SHA-256 (opsional, per-host, default nonaktif).
//! Lihat ADR-0021. Mekanisme: wrapper `ServerCertVerifier` yang mendelegasi ke
//! `WebPkiServerVerifier` (rantai + hostname + expiry + roots tetap diverifikasi webpki),
//! lalu mencocokkan pin SPKI end-entity/intermediate terhadap host SNI. Ekstraksi SPKI
//! hand-rolled (DER walker pure std) agar tanpa dependency baru; hash via `ring::digest`
//! (ring sudah ter-link via rustls → nol kenaikan ukuran).

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::Engine;
use ring::digest::{self, SHA256};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};

use crate::error::AppError;
use crate::obs::Logger;
use crate::transport::TransportError;

/// Kumpulan pin SPKI SHA-256 per host (base64 → 32 byte). Host tanpa entri tidak di-pin.
#[derive(Clone, Debug, Default)]
pub struct PinStore {
    per_host: BTreeMap<String, Vec<[u8; 32]>>,
}

impl PinStore {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.per_host.is_empty()
    }

    pub fn pins_for(&self, host: &str) -> Option<&[[u8; 32]]> {
        self.per_host.get(host).map(Vec::as_slice)
    }
}

/// Parse file pin JSON `{ "host": ["base64spki256", ...] }`; fail-closed bila rusak.
pub fn parse_pin_file(bytes: &[u8]) -> Result<PinStore, AppError> {
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|error| AppError::Config(format!("pin file bukan JSON valid: {error}")))?;
    let object = value.as_object().ok_or_else(|| {
        AppError::Config("pin file harus objek JSON {host: [pin base64]}".to_owned())
    })?;
    let mut per_host = BTreeMap::new();
    for (host, pins) in object {
        let array = pins.as_array().ok_or_else(|| {
            AppError::Config(format!("pin untuk '{host}' harus array string base64"))
        })?;
        let mut decoded = Vec::with_capacity(array.len());
        for pin in array {
            let text = pin.as_str().ok_or_else(|| {
                AppError::Config(format!("pin untuk '{host}' harus string base64"))
            })?;
            let raw = base64::engine::general_purpose::STANDARD
                .decode(text)
                .map_err(|error| {
                    AppError::Config(format!("pin base64 tidak valid untuk '{host}': {error}"))
                })?;
            let raw_len = raw.len();
            let hash = <[u8; 32]>::try_from(raw).map_err(|_| {
                AppError::Config(format!(
                    "pin '{host}' harus SHA-256 (32 byte), dapat {raw_len} byte"
                ))
            })?;
            decoded.push(hash);
        }
        if decoded.is_empty() {
            return Err(AppError::Config(format!("pin untuk '{host}' kosong")));
        }
        per_host.insert(host.clone(), decoded);
    }
    Ok(PinStore { per_host })
}

fn bad_der() -> TransportError {
    TransportError::Tls("ekstraksi SPKI sertifikat gagal (DER tidak valid)".to_owned())
}

/// Baca satu TLV DER pada `offset`; kembalikan (tag, awal_value, akhir_value).
/// Fail-closed: panjang indefinite (0x80) atau > 8 byte panjang ditolak.
fn read_tlv(bytes: &[u8], offset: usize) -> Option<(u8, usize, usize)> {
    let mut i = offset.checked_add(1)?;
    let tag = *bytes.get(offset)?;
    let first = *bytes.get(i)?;
    i = i.checked_add(1)?;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 8 {
            return None;
        }
        let mut len = 0usize;
        for _ in 0..count {
            let byte = *bytes.get(i)?;
            i = i.checked_add(1)?;
            len = (len << 8) | usize::from(byte);
        }
        len
    };
    let value_start = i;
    let value_end = value_start.checked_add(len)?;
    if value_end > bytes.len() {
        return None;
    }
    Some((tag, value_start, value_end))
}

/// SHA-256 dari SubjectPublicKeyInfo DER (TLV lengkap sebagaimana tertanam di sertifikat).
///
/// Struktur TBSCertificate (RFC 5280): `[0] version` (opsional, 0xA0), serialNumber,
/// signature, issuer, validity, subject, lalu **subjectPublicKeyInfo** (yang di-hash).
pub fn spki_sha256(cert: &CertificateDer<'_>) -> Result<[u8; 32], TransportError> {
    let der = cert.as_ref();
    let (_, outer_value, _) = read_tlv(der, 0)
        .filter(|(tag, _, _)| *tag == 0x30)
        .ok_or_else(bad_der)?;
    let (tbs_tag, tbs_value, _) = read_tlv(der, outer_value).ok_or_else(bad_der)?;
    if tbs_tag != 0x30 {
        return Err(bad_der());
    }
    let mut i = tbs_value;
    if let Some((tag, _, next)) = read_tlv(der, i) {
        if tag == 0xA0 {
            i = next; // lewati [0] version bila ada
        }
    }
    for _ in 0..5 {
        // serialNumber, signature, issuer, validity, subject
        let (_, _, next) = read_tlv(der, i).ok_or_else(bad_der)?;
        i = next;
    }
    let (spki_tag, _, spki_end) = read_tlv(der, i).ok_or_else(bad_der)?;
    if spki_tag != 0x30 {
        return Err(bad_der());
    }
    let spki_der = der.get(i..spki_end).ok_or_else(bad_der)?;
    let hash = digest::digest(&SHA256, spki_der);
    hash.as_ref()
        .try_into()
        .map_err(|_| TransportError::Tls("hash SPKI bukan 32 byte".to_owned()))
}

/// Verifier sisi klien: delegasi webpki + cek pin SPKI per-host (fail-closed).
pub struct PinningVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pins: PinStore,
    logger: Option<Arc<Logger>>,
}

impl PinningVerifier {
    pub fn new(
        inner: Arc<WebPkiServerVerifier>,
        pins: PinStore,
        logger: Option<Arc<Logger>>,
    ) -> Self {
        Self {
            inner,
            pins,
            logger,
        }
    }
}

impl std::fmt::Debug for PinningVerifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PinningVerifier")
            .field("pinned_hosts", &self.pins.per_host.len())
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for PinningVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // Rantai + hostname + expiry + roots diverifikasi webpki terlebih dahulu.
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let host = server_name.to_str();
        let pins = match self.pins.pins_for(&host) {
            None => return Ok(verified), // host tidak di-pin → perilaku webpki murni
            Some(pins) => pins,
        };
        let matched = std::iter::once(end_entity)
            .chain(intermediates.iter())
            .filter_map(|cert| spki_sha256(cert).ok())
            .any(|hash| pins.contains(&hash));
        if matched {
            return Ok(verified);
        }
        if let Some(logger) = &self.logger {
            logger.error(
                "tls",
                "certificate pin tidak cocok (fail-closed)",
                &[("host", host.into_owned())],
            );
        }
        Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_pin_file, spki_sha256, PinStore};
    use base64::Engine;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;

    // Golden independen: sertifikat di bawah di-hash dengan OpenSSL 4.1.1 DAN walker DER
    // Python (keduanya sepakat), bukan oleh extractor Rust ini (hindari sirkularitas).
    const GOLDEN_CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIDHzCCAgegAwIBAgIUUuY5Ppn5oMdyhxD7cL+TD/dawCYwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxOTA1NDMyOVoXDTM2MTIx
NjA1NDMyOVowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAuBoHKKBJuBLhPhXb9UVWjEgQb2QBGkck1kie/2eeqcWp
boBWc2L7zmdxgEHAQTJqEdMnzCvhyfv9O6NmM+OA85lwWpxYFej9lJJENWz7XzmG
FGQz20flNP0dqfJTGr0Qdt/3Ysjur9EGzCtpMRMHBTG23uhmVAFC2SUmFGpvXxXb
UhG1Gl8JuZH4OMSwGbwRmXITh3hsTqeYC99NGKTxPreoEspHCWe0besmoeQtvaiS
YpQyd0Sl27+dcKs72ynB3fYH059Ndm2ioJiATNINm31H9PsPMDx5T70EIwNSiT66
W9/wc9gthNtdQpYvcWzf4SdDnG8HHDes5B3w9R/ViQIDAQABo2kwZzAdBgNVHQ4E
FgQUC/wqhH0zngR+nmFNlNCupXyDUIowHwYDVR0jBBgwFoAUC/wqhH0zngR+nmFN
lNCupXyDUIowDwYDVR0TAQH/BAUwAwEB/zAUBgNVHREEDTALgglsb2NhbGhvc3Qw
DQYJKoZIhvcNAQELBQADggEBAJyNS1VLsSI7BKZ1q9xiEY3533bGI6pJCK79MTKy
KQNCLUjxzwxLaIeZ/DJggkLkxFFrwDcuat7SZtuIt7NAEQbOsKJ6ajvTpbDtFiab
EPdeOwqJ8SDF37rrUccLJYZUBaYZChqFTBoiRyp84lWzfpF40sAqL2uR4hn87Hot
uBHwz4GPybjJVXy6FAQ+Jpixq6XLjpAEgVp3Hv5IppjjSqTiA5l1bRPfAA0Tj9Vb
6Tk5HPSFpYyOezFUuMeuonyit03uRgHKO1i6QYU2Sp27ViMxbXgYjM9sDEH5xRt2
UCMFSLbkkOEFYy71hJT4AIVNXQxQxf7uevTgYlHFV65oth4=
-----END CERTIFICATE-----
"#;
    const GOLDEN_SPKI_B64: &str = "fB9dxL9hvffHQ6GOPx7mSuUHX18yYVYRznbsUmfxLLc=";

    fn golden_cert() -> CertificateDer<'static> {
        let mut certs = CertificateDer::pem_slice_iter(GOLDEN_CERT_PEM.as_bytes())
            .map(|result| result.expect("pem golden"))
            .collect::<Vec<_>>();
        certs.pop().expect("satu sertifikat golden")
    }

    #[test]
    fn spki_hash_cocok_golden_openssl() {
        let hash = spki_sha256(&golden_cert()).expect("hash");
        let expected = base64::engine::general_purpose::STANDARD
            .decode(GOLDEN_SPKI_B64)
            .expect("base64");
        assert_eq!(hash.as_slice(), expected.as_slice());
    }

    #[test]
    fn der_cacat_dierror_bukan_panic() {
        // SEQUENCE kosong, panjang long-form tapi value terpotong, panjang indefinite.
        for bad in [
            vec![0x30, 0x00],
            vec![0x30, 0x82, 0x00, 0x10],
            vec![0x30, 0x80],
        ] {
            let cert = CertificateDer::from(bad.clone());
            assert!(
                spki_sha256(&cert).is_err(),
                "DER cacat harus error: {bad:?}"
            );
        }
    }

    #[test]
    fn parse_pin_file_valid() {
        let valid = format!(r#"{{"localhost":["{GOLDEN_SPKI_B64}"]}}"#);
        let store = parse_pin_file(valid.as_bytes()).expect("valid");
        assert!(!store.is_empty());
        assert_eq!(store.pins_for("localhost").map(|pins| pins.len()), Some(1));
        assert!(store.pins_for("lain.example").is_none());
    }

    #[test]
    fn parse_pin_file_rusak_fail_closed() {
        // base64 rusak
        assert!(parse_pin_file(br#"{"h":["!!!not-base64!!!"]}"#).is_err());
        // panjang salah (bukan 32 byte)
        let short = base64::engine::general_purpose::STANDARD.encode([0u8; 16]);
        assert!(parse_pin_file(format!(r#"{{"h":["{short}"]}}"#).as_bytes()).is_err());
        // bukan objek / JSON rusak / array pin kosong
        assert!(parse_pin_file(b"[]").is_err());
        assert!(parse_pin_file(b"{not json").is_err());
        assert!(parse_pin_file(br#"{"h":[]}"#).is_err());
        // value bukan string
        assert!(parse_pin_file(br#"{"h":[123]}"#).is_err());
    }

    #[test]
    fn pin_store_kosong_default() {
        let store = PinStore::empty();
        assert!(store.is_empty());
        assert!(store.pins_for("apa pun").is_none());
    }
}
