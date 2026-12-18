//! Command-line entry point for the Korpus device agent.
//!
//! `enroll` claims a household with a one-time setup code, persisting the
//! device key and agent configuration. `run` loads that configuration and sends
//! a signed heartbeat every sixty seconds over pinned HTTPS.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use clap::{Parser, Subcommand};
use http_body_util::{BodyExt as _, Full};
use hyper::{Method, Request};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use korpus_agent::{
    AgentError, AgentPaths, Transport, TransportError, TransportResponse, enroll, heartbeat_once,
    load_config,
};
use korpus_crypto::{CertificatePin, PinnedCertVerifier};

/// How long the agent waits between heartbeats.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);

/// The device agent executable.
#[derive(Debug, Parser)]
#[command(name = "korpus-agent", version, about = "Korpus device agent")]
struct Cli {
    /// The operation to perform.
    #[command(subcommand)]
    command: Command,
}

/// The operations the executable offers.
#[derive(Debug, Subcommand)]
enum Command {
    /// Enrolls this device with a household server.
    Enroll {
        /// Base URL of the household server, for example `https://host:8443`.
        #[arg(long)]
        server: String,
        /// One-time setup code issued by the household administrator.
        #[arg(long)]
        code: String,
        /// SHA-256 certificate fingerprint as 64 hexadecimal characters.
        #[arg(long)]
        pin: String,
        /// Human-readable device name; defaults to the machine hostname.
        #[arg(long)]
        name: Option<String>,
        /// Directory that will hold the device key and configuration.
        #[arg(long, default_value = "./korpus-agent")]
        data_dir: PathBuf,
    },
    /// Sends signed heartbeats using a previously enrolled configuration.
    Run {
        /// Directory holding the device key and configuration.
        #[arg(long, default_value = "./korpus-agent")]
        data_dir: PathBuf,
    },
}

#[tokio::main]
async fn main() {
    let result = match Cli::parse().command {
        Command::Enroll {
            server,
            code,
            pin,
            name,
            data_dir,
        } => {
            let name = name.unwrap_or_else(default_device_name);
            enroll_command(data_dir, server, code, pin, name).await
        }
        Command::Run { data_dir } => run_command(data_dir).await,
    };

    if let Err(message) = result {
        eprintln!("{message}");
        std::process::exit(1);
    }
}

/// Enrolls the device and prints the assigned identity.
async fn enroll_command(
    data_dir: PathBuf,
    server: String,
    code: String,
    pin: String,
    name: String,
) -> Result<(), String> {
    let paths = AgentPaths::new(data_dir);
    let transport = HyperTransport::new(&pin).map_err(|error| error.to_string())?;

    let config = enroll(&paths, &server, &code, &pin, &name, &transport)
        .await
        .map_err(|error| error.user_message().to_owned())?;

    println!(
        "Enrolled \"{}\" as {} on {}.",
        config.name, config.device_id, config.server
    );
    Ok(())
}

/// Loads the saved configuration and sends heartbeats forever.
async fn run_command(data_dir: PathBuf) -> Result<(), String> {
    let paths = AgentPaths::new(data_dir);
    let config = load_config(&paths).map_err(|error| error.user_message().to_owned())?;
    let transport = HyperTransport::new(&config.pin).map_err(|error| error.to_string())?;

    println!(
        "Sending heartbeats for \"{}\" to {}.",
        config.name, config.server
    );

    loop {
        let now = unix_time();
        if let Err(error) = heartbeat_once(&paths, &config, &transport, now).await {
            eprintln!("{}", error.user_message());
            if matches!(
                &error,
                AgentError::DeviceRevoked | AgentError::UnknownDevice
            ) {
                return Ok(());
            }
        }
        tokio::time::sleep(HEARTBEAT_INTERVAL).await;
    }
}

/// Returns the current Unix time in seconds, or zero if the clock is before
/// the epoch.
fn unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

/// Returns a human-readable device name from the environment.
fn default_device_name() -> String {
    for key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(value) = std::env::var(key) {
            let value = value.trim();
            if !value.is_empty() {
                return value.to_owned();
            }
        }
    }
    "This device".to_owned()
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
struct HyperTransport {
    client: HttpsClient,
}

impl HyperTransport {
    /// Builds a client that accepts only the certificate matching `pin`.
    fn new(pin: &str) -> Result<Self, TransportError> {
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
