use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use std::{fs, io};

use anyhow::Context as _;
use arc_swap::ArcSwap;
use clap::Args;
use clickhouse::Client;
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Builder as HyperClientBuilder;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};
use secrecy::{ExposeSecret, SecretSlice};
use tokio::task::{JoinError, spawn_blocking};
use tokio::time::{MissedTickBehavior, interval};
use tracing::{Instrument, error, info, info_span, warn};
use url::Url;
use x509_parser::asn1_rs::FromDer;
use x509_parser::certificate::X509Certificate;

/// Period of TLS reload checking task.
const TLS_RELOAD_CHECK_INTERVAL: Duration = Duration::from_mins(1);

#[derive(Args)]
pub(crate) struct DatabaseConfig {
    /// ClickHouse server URL (must use the `https` scheme).
    #[arg(env, long, value_parser = parse_https_url)]
    database_url: Url,
    /// ClickHouse database name.
    #[arg(env, long)]
    database_name: String,
    /// ClickHouse username.
    #[arg(env, long)]
    database_user: String,
}

/// Parse a URL, only accepting the `https` scheme.
///
/// The HTTPS connector rejects other schemes only when connecting, with an error
/// buried in the client error chain, so check it early for a clear message.
fn parse_https_url(value: &str) -> Result<Url, String> {
    let url = Url::parse(value).map_err(|err| err.to_string())?;
    if url.scheme() != "https" {
        return Err(format!(
            "unsupported scheme `{}`, only `https` is allowed",
            url.scheme()
        ));
    }
    Ok(url)
}

#[derive(Clone, Args)]
pub(crate) struct DatabaseTlsConfig {
    /// Path to the PEM-encoded CA certificate used to verify the ClickHouse server.
    #[arg(env, long)]
    database_ca_file: PathBuf,
    /// Path to the PEM-encoded client certificate presented to ClickHouse.
    #[arg(env, long)]
    database_cert_file: PathBuf,
    /// Path to the PEM-encoded private key of the client certificate.
    #[arg(env, long)]
    database_key_file: PathBuf,
}

/// ClickHouse HTTPS client with periodic reloading of TLS material.
///
/// Cheap to clone: clones share the same underlying client and reload task.
#[derive(Clone)]
#[expect(dead_code, reason = "used by the upcoming LDAP synchronization")]
pub(crate) struct Database {
    /// Inner replaceable database client.
    client: Arc<ArcSwap<Client>>,
}

impl Database {
    /// Create a [`Database`] client from provided database and TLS configuration.
    ///
    /// Spawns a task to periodically reload TLS client configuration if certificates
    /// changed on disk.
    pub(crate) fn from_config(
        db_config: DatabaseConfig,
        tls_config: DatabaseTlsConfig,
    ) -> anyhow::Result<Self> {
        let (mut certificates, tls) = reload_tls_config(&tls_config, &Default::default())
            .context("Failed to load TLS client configuration")?
            .expect("loading TLS configuration from empty state should not be None");
        let client = Arc::new(ArcSwap::from_pointee(build_client(&db_config, tls)));

        let sent_client = Arc::clone(&client);
        tokio::spawn(
            async move {
                info!(msg = "started");

                let mut interval = interval(TLS_RELOAD_CHECK_INTERVAL);
                interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

                loop {
                    interval.tick().await;

                    let paths = tls_config.clone();
                    let loaded = certificates.clone();
                    let result = spawn_blocking(move || reload_tls_config(&paths, &loaded))
                        .await
                        .map_err(TlsConfigError::ReloadTask)
                        .flatten();
                    match result {
                        Ok(Some((new_certs, tls))) => {
                            certificates = new_certs;
                            let client = build_client(&db_config, tls);
                            sent_client.store(Arc::new(client));
                            info!(msg = "reloaded database client");
                        }
                        Ok(None) => {}
                        Err(err) => {
                            error!(msg = "failed to reload TLS configuration", %err);
                        }
                    }
                }
            }
            .instrument(info_span!(parent: None, "db_client_tls_reload_task")),
        );

        Ok(Self { client })
    }

    /// Get the current database client.
    ///
    /// The returned client keeps working with the TLS configuration it was built
    /// with, even if a reload happens meanwhile. Get a new one for each unit of
    /// work rather than storing it.
    #[expect(dead_code, reason = "used by the upcoming LDAP synchronization")]
    pub(crate) fn client(&self) -> Arc<Client> {
        self.client.load_full()
    }
}

/// Public TLS certificates used to detect changes in the client identity
/// or trusted CA.
///
/// The private key is intentionally excluded from change detection, as
/// key rotation necessarily requires issuing a new client certificate.
/// It is nevertheless reloaded whenever either certificate changes.
#[derive(Clone, Default, PartialEq, Eq)]
struct Certificates {
    /// PEM-encoded CA certificate chain used to verify the server.
    ca: Vec<u8>,
    /// PEM-encoded client certificate chain used for mutual TLS.
    client: Vec<u8>,
}

/// Errors that can occur when building TLS client config.
#[derive(Debug, thiserror::Error)]
enum TlsConfigError {
    #[error("invalid CA certificate: {0}")]
    Ca(rustls::pki_types::pem::Error),
    #[error("CA certificate not accepted as trust anchor: {0}")]
    TrustAnchor(rustls::Error),
    #[error("no CA certificate found")]
    NoCa,
    #[error("invalid client certificate: {0}")]
    ClientCert(rustls::pki_types::pem::Error),
    #[error("invalid client private key: {0}")]
    ClientKey(rustls::pki_types::pem::Error),
    #[error("client certificate and private key rejected: {0}")]
    ClientAuth(rustls::Error),
    #[error("error reading CA certificate file: {0}")]
    ReadCaCert(io::Error),
    #[error("error reading client certificate file: {0}")]
    ReadClientCert(io::Error),
    #[error("error reading client private key file: {0}")]
    ReadClientKey(io::Error),
    #[error("error joining TLS reload task: {0}")]
    ReloadTask(JoinError),
}

/// Build the TLS [`ClientConfig`], provided CA, cert, and key.
fn build_tls_config(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &SecretSlice<u8>,
) -> Result<ClientConfig, TlsConfigError> {
    let mut roots = RootCertStore::empty();
    for cert_result in CertificateDer::pem_slice_iter(ca_pem) {
        let cert = cert_result.map_err(TlsConfigError::Ca)?;
        roots.add(cert).map_err(TlsConfigError::TrustAnchor)?;
    }
    if roots.is_empty() {
        return Err(TlsConfigError::NoCa);
    }

    let chain = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(TlsConfigError::ClientCert)?;

    let cert_not_after = chain.first().map(|der| {
        X509Certificate::from_der(der.as_ref()).map(|(_, cert)| cert.validity.not_after)
    });

    let key = PrivateKeyDer::from_pem_slice(key_pem.expose_secret())
        .map_err(TlsConfigError::ClientKey)?;

    let provider = Arc::new(aws_lc_rs::default_provider());
    let client_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("default crypto provider should support default protocol versions")
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .map_err(TlsConfigError::ClientAuth)?;

    match cert_not_after {
        Some(Ok(not_after)) => {
            info!(msg = "loaded client certificate", %not_after);
        }
        Some(Err(err)) => {
            warn!(msg = "failed to parse client certificate", %err);
        }
        None => {}
    }

    Ok(client_config)
}

/// Reload TLS configuration, provided the configured paths and last loaded files
/// contents.
///
/// If TLS configuration was reloaded, returns the new certificates files contents
/// and the new TLS configuration, else return [`None`].
fn reload_tls_config(
    paths: &DatabaseTlsConfig,
    loaded: &Certificates,
) -> Result<Option<(Certificates, ClientConfig)>, TlsConfigError> {
    let ca = fs::read(&paths.database_ca_file).map_err(TlsConfigError::ReadCaCert)?;
    let client = fs::read(&paths.database_cert_file).map_err(TlsConfigError::ReadClientCert)?;

    let new_certs = Certificates { ca, client };

    if &new_certs == loaded {
        // Nothing changed, TLS configuration is not reloaded.
        return Ok(None);
    }

    let key = SecretSlice::from(
        fs::read(&paths.database_key_file).map_err(TlsConfigError::ReadClientKey)?,
    );

    let tls_config = build_tls_config(&new_certs.ca, &new_certs.client, &key)?;

    Ok(Some((new_certs, tls_config)))
}

/// Build the database client with TLS, provided the configuration and TLS config.
fn build_client(db_config: &DatabaseConfig, tls_config: ClientConfig) -> Client {
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls_config)
        .https_only()
        .enable_http1()
        .build();
    let hyper_client = HyperClientBuilder::new(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(2))
        .pool_timer(TokioTimer::new())
        .build(connector);
    Client::with_http_client(hyper_client)
        .with_url(db_config.database_url.as_str())
        .with_database(&db_config.database_name)
        .with_header("X-ClickHouse-User", &db_config.database_user)
        .with_setting("async_insert", "0")
        .with_header("X-ClickHouse-SSL-Certificate-Auth", "on")
}
