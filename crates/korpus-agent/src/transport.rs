//! HTTP transport abstraction and the pinned HTTPS implementation.

use std::error::Error;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::{Method, Request};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use korpus_crypto::{CertificatePin, PinnedCertVerifier};

/// A single HTTP exchange the agent needs from a transport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportResponse {
    /// HTTP status code returned by the server.
    pub status: u16,
    /// Response body bytes.
    pub body: Vec<u8>,
}

/// A failure to complete an HTTP exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportError {
    message: String,
}

impl TransportError {
    /// Creates a transport failure with a human-readable diagnostic.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for TransportError {}

/// An asynchronous HTTP POST transport.
///
/// The agent never depends on a concrete HTTP client: the binary supplies a
/// pinned HTTPS implementation and tests supply a recording fake.
#[allow(async_fn_in_trait)]
pub trait Transport: Send + Sync {
    /// Sends `body` to `url` with `headers` and returns the response.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] when the request could not be completed, for
    /// example because the TLS handshake failed or the server is unreachable.
    async fn post(
        &self,
        url: &str,
        body: Vec<u8>,
        headers: Vec<(String, String)>,
    ) -> Result<TransportResponse, TransportError>;
}

/// Installs the ring cryptography provider once per process.
///
/// A second installation fails harmlessly; every Korpus component uses ring.
/// The provider is deprecated upstream only because ring lacks post-quantum
/// algorithms, which this local-network deployment does not offer.
#[allow(deprecated)]
fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// The concrete pinned HTTPS client the agent uses.
type HttpsClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// A [`Transport`] over HTTPS that trusts only the pinned certificate.
pub(crate) struct HyperTransport {
    client: HttpsClient,
}

impl HyperTransport {
    /// Builds a client that accepts only the certificate matching `pin`.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] when `pin` is not 64 hexadecimal characters
    /// or the client cannot be constructed.
    pub fn new(pin: &str) -> Result<Self, TransportError> {
        install_crypto_provider();

        let pin = CertificatePin::from_sha256_hex(pin)
            .map_err(|error| TransportError::new(error.to_string()))?;
        let tls = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier::new(pin)))
            .with_no_client_auth();
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_only()
            .enable_http1()
            .build();
        let client = Client::builder(TokioExecutor::new()).build(connector);

        Ok(Self { client })
    }
}

impl Transport for HyperTransport {
    async fn post(
        &self,
        url: &str,
        body: Vec<u8>,
        headers: Vec<(String, String)>,
    ) -> Result<TransportResponse, TransportError> {
        let mut builder = Request::builder().method(Method::POST).uri(url);
        let mut has_content_type = false;
        for (name, value) in &headers {
            has_content_type |= name.eq_ignore_ascii_case("content-type");
            builder = builder.header(name.as_str(), value.as_str());
        }
        if !has_content_type {
            builder = builder.header("content-type", "application/json");
        }

        let request = builder
            .body(Full::new(Bytes::from(body)))
            .map_err(|error| TransportError::new(error.to_string()))?;
        let response = tokio::time::timeout(Duration::from_secs(10), self.client.request(request))
            .await
            .map_err(|_| TransportError::new("the request timed out"))?
            .map_err(|error| TransportError::new(error.to_string()))?;
        let status = response.status().as_u16();
        let body = response
            .into_body()
            .collect()
            .await
            .map_err(|error| TransportError::new(error.to_string()))?
            .to_bytes()
            .to_vec();

        Ok(TransportResponse { status, body })
    }
}
