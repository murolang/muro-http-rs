//! rustls server configuration for optional TLS (ALPN `h2` / `http/1.1`).

use std::fs::File;
use std::io::{self, BufReader};
use std::path::Path;
use std::sync::Arc;

use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

/// A rustls server config with ALPN `h2` and `http/1.1`, in that order.
#[derive(Clone)]
pub struct ServerTls(pub Arc<ServerConfig>);

impl ServerTls {
    pub fn from_config(mut cfg: ServerConfig) -> Self {
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Self(Arc::new(cfg))
    }

    /// Load a PEM certificate chain and private key.
    pub fn from_pem_files(cert: &Path, key: &Path) -> io::Result<Self> {
        let mut cert_r = BufReader::new(File::open(cert)?);
        let mut key_r = BufReader::new(File::open(key)?);
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_r)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let key = rustls_pemfile::private_key(&mut key_r)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no private key in PEM"))?;
        Self::from_der(certs, key)
    }

    pub fn from_der(
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> io::Result<Self> {
        // `builder()` still installs the process-default provider selected
        // by crate features. `builder_with_provider` would make that choice
        // here, and the helper it replaced is not public.
        #[allow(deprecated)]
        let cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Self::from_config(cfg))
    }

    pub fn inner(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.0)
    }
}
