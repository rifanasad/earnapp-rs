use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::ServerCertVerifier;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::obs::Logger;

use super::pin::{PinStore, PinningVerifier};
use super::{BoxStream, Target, TransportError};

#[derive(Clone)]
pub struct TlsConfig {
    config: Arc<ClientConfig>,
}

impl TlsConfig {
    pub fn new(extra_ca: Option<&Path>) -> Result<Self, TransportError> {
        Self::new_with_pins(extra_ca, PinStore::empty(), None)
    }

    /// Seperti ADR-0021: `pins` kosong → jalur lama identik (tanpa wrapper verifier);
    /// pins terisi → wrapper `PinningVerifier` (delegasi webpki + cek SPKI per-host).
    pub fn new_with_pins(
        extra_ca: Option<&Path>,
        pins: PinStore,
        logger: Option<Arc<Logger>>,
    ) -> Result<Self, TransportError> {
        let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(path) = extra_ca {
            let bytes = std::fs::read(path)?;
            let certificates = CertificateDer::pem_slice_iter(&bytes)
                .collect::<Result<Vec<CertificateDer<'static>>, _>>()
                .map_err(|error| TransportError::Tls(error.to_string()))?;
            if certificates.is_empty() {
                return Err(TransportError::Tls(
                    "file CA tidak memuat sertifikat".to_owned(),
                ));
            }
            for certificate in certificates {
                roots
                    .add(certificate)
                    .map_err(|error| TransportError::Tls(error.to_string()))?;
            }
        }
        #[allow(
            deprecated,
            reason = "ring dipilih untuk ukuran/cross-build; lihat ADR-0002"
        )]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = if pins.is_empty() {
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|error| TransportError::Tls(error.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        } else {
            let inner =
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                    .build()
                    .map_err(|error| TransportError::Tls(error.to_string()))?;
            let verifier: Arc<dyn ServerCertVerifier> =
                Arc::new(PinningVerifier::new(inner, pins, logger));
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|error| TransportError::Tls(error.to_string()))?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        };
        Ok(Self {
            config: Arc::new(config),
        })
    }

    pub async fn connect(
        &self,
        stream: BoxStream,
        target: &Target,
        limit: Duration,
    ) -> Result<BoxStream, TransportError> {
        timeout(limit, self.connect_inner(stream, target))
            .await
            .map_err(|_| TransportError::Timeout("tls"))?
    }

    async fn connect_inner(
        &self,
        stream: BoxStream,
        target: &Target,
    ) -> Result<BoxStream, TransportError> {
        let server_name = ServerName::try_from(target.server_name.clone())
            .map_err(|error| TransportError::Tls(error.to_string()))?;
        let connector = TlsConnector::from(Arc::clone(&self.config));
        let stream = connector.connect(server_name, stream).await?;
        Ok(Box::new(stream))
    }
}

#[cfg(all(test, feature = "mock"))]
mod tests {
    #![allow(clippy::expect_used)]

    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::ServerConfig;
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsAcceptor;

    use base64::Engine;

    use super::TlsConfig;
    use crate::transport::pin::{parse_pin_file, PinStore};
    use crate::transport::{BoxStream, Target};

    struct Fixture {
        ca_path: PathBuf,
        acceptor: TlsAcceptor,
        leaf_pin: [u8; 32],
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.ca_path);
        }
    }

    fn build_fixture(not_before_year: i32, not_after_year: i32) -> Fixture {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "earnappd test root CA");
        ca_params.key_usages.push(KeyUsagePurpose::KeyCertSign);
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("ca self signed");
        let ca_path = std::env::temp_dir().join(format!(
            "earnappd-tls-ca-{}-{}.pem",
            std::process::id(),
            fastrand::u64(..)
        ));
        std::fs::write(&ca_path, ca_cert.pem()).expect("tulis ca");
        let issuer = Issuer::new(ca_params, ca_key);

        let mut leaf_params =
            CertificateParams::new(vec!["localhost".to_owned()]).expect("leaf params");
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        leaf_params.not_before = rcgen::date_time_ymd(not_before_year, 1, 1);
        leaf_params.not_after = rcgen::date_time_ymd(not_after_year, 1, 1);
        leaf_params.use_authority_key_identifier_extension = true;
        leaf_params
            .key_usages
            .push(KeyUsagePurpose::DigitalSignature);
        leaf_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        let leaf_key = KeyPair::generate().expect("leaf key");
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer)
            .expect("leaf signed");
        let cert_der = CertificateDer::from(leaf_cert.der().to_vec());
        let leaf_pin = crate::transport::pin::spki_sha256(&cert_der).expect("leaf spki pin");
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        #[allow(
            deprecated,
            reason = "ring dipilih untuk ukuran/cross-build; lihat ADR-0002"
        )]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .expect("server config");
        Fixture {
            ca_path,
            acceptor: TlsAcceptor::from(Arc::new(config)),
            leaf_pin,
        }
    }

    async fn try_connect(
        fixture: &Fixture,
        server_name: &str,
        trust_ca: bool,
    ) -> Result<BoxStream, String> {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let acceptor = fixture.acceptor.clone();
        let server = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let _ = acceptor.accept(stream).await;
            }
        });
        let tls = TlsConfig::new(trust_ca.then_some(fixture.ca_path.as_path())).expect("tls");
        let stream = TcpStream::connect(address).await.expect("tcp");
        let target = Target::new("localhost", address.port(), server_name);
        let result = tls
            .connect(Box::new(stream), &target, Duration::from_secs(5))
            .await
            .map_err(|error| error.to_string());
        server.abort();
        result
    }

    #[tokio::test]
    async fn sertifikat_valid_hostname_cocok_diterima() {
        let fixture = build_fixture(2024, 2035);
        assert!(fixture.ca_path.is_file());
        let result = try_connect(&fixture, "localhost", true).await;
        assert!(
            result.is_ok(),
            "handshake seharusnya lulus: {:?}",
            result.as_ref().err()
        );
    }

    #[tokio::test]
    async fn hostname_tidak_cocok_ditolak() {
        let fixture = build_fixture(2024, 2035);
        let result = try_connect(&fixture, "salah.example", true).await;
        assert!(result.is_err(), "hostname salah seharusnya ditolak");
    }

    #[tokio::test]
    async fn sertifikat_kedaluwarsa_ditolak() {
        let fixture = build_fixture(2020, 2021);
        let result = try_connect(&fixture, "localhost", true).await;
        assert!(result.is_err(), "sertifikat kedaluwarsa seharusnya ditolak");
    }

    #[tokio::test]
    async fn ca_tidak_dikenal_ditolak() {
        let fixture = build_fixture(2024, 2035);
        let result = try_connect(&fixture, "localhost", false).await;
        assert!(result.is_err(), "CA tidak dikenal seharusnya ditolak");
    }

    fn store_for(host: &str, pin: &[u8; 32]) -> PinStore {
        let encoded = base64::engine::general_purpose::STANDARD.encode(pin);
        let json = format!(r#"{{"{host}":["{encoded}"]}}"#);
        parse_pin_file(json.as_bytes()).expect("pin store")
    }

    async fn try_connect_with_pins(
        fixture: &Fixture,
        server_name: &str,
        pins: PinStore,
    ) -> Result<BoxStream, String> {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let acceptor = fixture.acceptor.clone();
        let server = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let _ = acceptor.accept(stream).await;
            }
        });
        let tls =
            TlsConfig::new_with_pins(Some(fixture.ca_path.as_path()), pins, None).expect("tls");
        let stream = TcpStream::connect(address).await.expect("tcp");
        let target = Target::new("localhost", address.port(), server_name);
        let result = tls
            .connect(Box::new(stream), &target, Duration::from_secs(5))
            .await
            .map_err(|error| error.to_string());
        server.abort();
        result
    }

    #[tokio::test]
    async fn pin_cocok_diterima() {
        let fixture = build_fixture(2024, 2035);
        let pins = store_for("localhost", &fixture.leaf_pin);
        let result = try_connect_with_pins(&fixture, "localhost", pins).await;
        assert!(
            result.is_ok(),
            "pin cocok seharusnya diterima: {:?}",
            result.as_ref().err()
        );
    }

    #[tokio::test]
    async fn pin_tidak_cocok_ditolak() {
        let fixture = build_fixture(2024, 2035);
        let pins = store_for("localhost", &[0u8; 32]);
        let result = try_connect_with_pins(&fixture, "localhost", pins).await;
        assert!(
            result.is_err(),
            "pin tidak cocok seharusnya ditolak (fail-closed)"
        );
    }

    #[tokio::test]
    async fn pin_host_lain_tidak_diterapkan() {
        let fixture = build_fixture(2024, 2035);
        // Pin untuk host lain; "localhost" tidak di-pin → hanya webpki yang berlaku.
        let pins = store_for("lain.example", &fixture.leaf_pin);
        let result = try_connect_with_pins(&fixture, "localhost", pins).await;
        assert!(
            result.is_ok(),
            "pin host lain tidak boleh berlaku untuk localhost: {:?}",
            result.as_ref().err()
        );
    }

    #[tokio::test]
    async fn pins_kosong_sama_dengan_jalur_lama() {
        let fixture = build_fixture(2024, 2035);
        let result = try_connect_with_pins(&fixture, "localhost", PinStore::empty()).await;
        assert!(
            result.is_ok(),
            "pins kosong = jalur lama (diterima): {:?}",
            result.as_ref().err()
        );
    }
}
