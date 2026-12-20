use std::sync::Arc;

use apm_crypto::pqc::{
    TlsX25519MlKem768ClientState, X25519MLKEM768_CLIENT_SHARE_LEN, X25519MLKEM768_SERVER_SHARE_LEN,
    tls_x25519mlkem768_client_finish, tls_x25519mlkem768_client_start,
    tls_x25519mlkem768_server_accept,
};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::{Error as TlsError, NamedGroup};

/// Hybrid Post-Quantum TLS 1.3 Key Exchange (`X25519MLKEM768`, code point `0x11EC`).
#[derive(Debug)]
pub struct X25519MlKem768Group;

pub static X25519_MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768Group;

struct ActiveX25519MlKem768 {
    state: TlsX25519MlKem768ClientState,
}

impl std::fmt::Debug for ActiveX25519MlKem768 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveX25519MlKem768")
            .finish_non_exhaustive()
    }
}

impl SupportedKxGroup for X25519MlKem768Group {
    fn start(&self) -> std::result::Result<Box<dyn ActiveKeyExchange>, TlsError> {
        Ok(Box::new(ActiveX25519MlKem768 {
            state: tls_x25519mlkem768_client_start(),
        }))
    }

    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> std::result::Result<CompletedKeyExchange, TlsError> {
        if peer_pub_key.len() != X25519MLKEM768_CLIENT_SHARE_LEN {
            return Err(TlsError::General(
                "invalid X25519MLKEM768 client share length".into(),
            ));
        }
        let (server_share, secret) = tls_x25519mlkem768_server_accept(peer_pub_key)
            .map_err(|_| TlsError::General("X25519MLKEM768 server accept failed".into()))?;
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key: server_share,
            secret: SharedSecret::from(secret.as_ref()),
        })
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<SharedSecret, TlsError> {
        if peer_pub_key.len() != X25519MLKEM768_SERVER_SHARE_LEN {
            return Err(TlsError::General(
                "invalid X25519MLKEM768 server share length".into(),
            ));
        }
        let secret = tls_x25519mlkem768_client_finish(self.state, peer_pub_key)
            .map_err(|_| TlsError::General("X25519MLKEM768 client finish failed".into()))?;
        Ok(SharedSecret::from(secret.as_ref()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.state.client_share
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// Build a `rustls` CryptoProvider preferring Hybrid Post-Quantum `X25519MLKEM768` first,
/// followed by classical `ring` key-exchange groups.
#[allow(deprecated)] // Wrapping ring's classical provider to prepend X25519MLKEM768 PQC group.
pub fn pqc_tls_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    let mut kx = vec![X25519_MLKEM768];
    kx.extend(provider.kx_groups);
    provider.kx_groups = kx;
    Arc::new(provider)
}

/// Generate a dev self-signed TLS certificate (`localhost`, `127.0.0.1`) and return
/// `(der_cert, der_private_key, sha256_hex_fingerprint)`.
pub fn generate_dev_tls_identity() -> std::result::Result<
    (
        rustls_pki_types::CertificateDer<'static>,
        rustls_pki_types::PrivateKeyDer<'static>,
        String,
    ),
    rcgen::Error,
> {
    use sha2::{Digest, Sha256};

    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])?;
    let cert_der = certified.cert.der().clone();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&Sha256::digest(cert_der.as_ref()));
    let fp_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let key_der =
        rustls_pki_types::PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());
    Ok((cert_der, key_der, fp_hex))
}
