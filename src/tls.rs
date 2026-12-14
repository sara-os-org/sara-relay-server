//! Built-in TLS, two ways:
//! - files: PEM certificate chain and key (for example from certbot). SIGHUP reloads them,
//!   so a renewal hook can run `systemctl reload sara-relay-server`.
//! - ACME: a Let's Encrypt certificate for `SARA_RELAY_DOMAIN`, obtained and renewed with the
//!   TLS-ALPN-01 challenge on port 443, cached in `<state>/acme`.

use futures_util::StreamExt;
use rustls_acme::{caches::DirCache, AcmeConfig};
use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::{
    path::PathBuf,
    sync::{Arc, RwLock},
};
use tokio_rustls::{rustls, server::TlsStream, TlsAcceptor};

#[derive(Clone)]
pub struct Tls {
    files: Option<(PathBuf, PathBuf)>,
    acceptor: Arc<RwLock<TlsAcceptor>>,
}

const ACME_ALPN: &[u8] = b"acme-tls/1";

#[allow(deprecated)] // ring: the provider the rest of Sara's servers use (no aws-lc build).
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

impl Tls {
    pub fn files(cert: PathBuf, key: PathBuf) -> Result<Self, String> {
        let acceptor = build(&cert, &key)?;
        Ok(Tls {
            files: Some((cert, key)),
            acceptor: Arc::new(RwLock::new(acceptor)),
        })
    }

    /// Starts the ACME client (in the background) and returns a TLS setup that serves its
    /// certificate and answers its challenges.
    pub fn acme(
        domain: String,
        email: Option<String>,
        cache: PathBuf,
        staging: bool,
    ) -> Result<Self, String> {
        let mut config = AcmeConfig::new([domain])
            .cache(DirCache::new(cache))
            .directory_lets_encrypt(!staging);
        if let Some(email) = email {
            config = config.contact_push(format!("mailto:{email}"));
        }
        let mut state = config.state();
        let resolver = state.resolver();
        tokio::spawn(async move {
            while let Some(event) = state.next().await {
                match event {
                    Ok(ok) => eprintln!("certificate: {ok:?}"),
                    Err(err) => eprintln!("certificate error: {err}"),
                }
            }
        });
        let mut server = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        server.alpn_protocols = vec![b"http/1.1".to_vec(), ACME_ALPN.to_vec()];
        Ok(Tls {
            files: None,
            acceptor: Arc::new(RwLock::new(TlsAcceptor::from(Arc::new(server)))),
        })
    }

    pub fn reload(&self) -> Result<(), String> {
        let Some((cert, key)) = &self.files else {
            return Ok(());
        };
        let fresh = build(cert, key)?;
        *self.acceptor.write().unwrap_or_else(|e| e.into_inner()) = fresh;
        Ok(())
    }

    pub fn acceptor(&self) -> TlsAcceptor {
        self.acceptor
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The connection only answered an ACME challenge: close it.
    pub fn is_challenge<IO>(stream: &TlsStream<IO>) -> bool {
        stream.get_ref().1.alpn_protocol() == Some(ACME_ALPN)
    }
}

fn build(cert: &PathBuf, key: &PathBuf) -> Result<TlsAcceptor, String> {
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(|i| i.collect::<Result<Vec<_>, _>>())
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    if chain.is_empty() {
        return Err(format!("{}: no certificate", cert.display()));
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| format!("certificate and key do not match: {e}"))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}
