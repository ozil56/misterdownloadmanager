use std::path::Path;
use std::sync::Arc;

use anyhow::{Result, ensure};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const NAME: &str = "mdm-helper.local";

#[derive(Serialize, Deserialize)]
pub struct Identity {
    pub cert: Vec<u8>,
    key: Vec<u8>,
}

pub fn fingerprint(cert: &[u8]) -> String {
    hex::encode(Sha256::digest(cert))
}

impl Identity {
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join("identity.json");
        match std::fs::read(&path) {
            Ok(data) => Ok(serde_json::from_slice(&data)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(dir)?;
                let key = rcgen::KeyPair::generate()?;
                let params = rcgen::CertificateParams::new(vec![NAME.into()])?;
                let identity = Self {
                    cert: params.self_signed(&key)?.der().to_vec(),
                    key: key.serialize_der(),
                };
                mdm_ipc::private_write(&path, &serde_json::to_vec(&identity)?)?;
                Ok(identity)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(self.key.clone().into())
    }

    fn chain(&self) -> Vec<CertificateDer<'static>> {
        vec![self.cert.clone().into()]
    }

    pub fn client(&self, peer: &[u8]) -> Result<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(peer))?;
        Ok(ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(self.chain(), self.key())?)
    }

    pub fn server(&self, approved: &[Vec<u8>]) -> Result<ServerConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        for cert in approved {
            roots.add(CertificateDer::from(cert.as_slice()))?;
        }
        ensure!(!roots.is_empty());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()?;
        Ok(ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(self.chain(), self.key())?)
    }
}
