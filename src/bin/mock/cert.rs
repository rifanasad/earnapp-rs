use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

pub fn make_acceptor(ca_out: &Path) -> io::Result<TlsAcceptor> {
    let mut ca_params = CertificateParams::new(Vec::<String>::new())
        .map_err(|error| io::Error::other(error.to_string()))?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "earnappd mock root CA");
    ca_params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    ca_params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    ca_params.key_usages.push(KeyUsagePurpose::CrlSign);
    let ca_key = KeyPair::generate().map_err(|error| io::Error::other(error.to_string()))?;
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|error| io::Error::other(error.to_string()))?;
    if let Some(parent) = ca_out.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(ca_out, ca_cert.pem())?;
    let issuer = Issuer::new(ca_params, ca_key);

    let mut leaf_params = CertificateParams::new(vec![
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
        "www.earnapp.com".to_owned(),
        "client.earnapp.com".to_owned(),
        "proxyjs.brdtnet.com".to_owned(),
    ])
    .map_err(|error| io::Error::other(error.to_string()))?;
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    leaf_params.use_authority_key_identifier_extension = true;
    leaf_params
        .key_usages
        .push(KeyUsagePurpose::DigitalSignature);
    leaf_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let leaf_key = KeyPair::generate().map_err(|error| io::Error::other(error.to_string()))?;
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .map_err(|error| io::Error::other(error.to_string()))?;
    let cert_der = CertificateDer::from(leaf_cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    #[allow(
        deprecated,
        reason = "ring dipilih untuk ukuran/cross-build; lihat ADR-0002"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| io::Error::other(error.to_string()))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|error| io::Error::other(error.to_string()))?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}
