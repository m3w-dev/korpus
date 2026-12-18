//! Device agent that watches files and reports to the household server.
//!
//! This crate owns the device half of the Korpus agent/server boundary:
//! enrollment with a one-time setup code, the persistent device key and agent
//! configuration, and signed heartbeats. Transport is abstracted behind the
//! [`Transport`] trait so the protocol logic can be driven by the pinned HTTPS
//! client in the binary or by a fake in tests.

use std::error::Error;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use korpus_crypto::{DeviceKeyPair, encode_public_key, sign_request};
use korpus_proto::PROTOCOL_VERSION;
use korpus_proto::v1::{
    EnrollmentRequest, EnrollmentResponse, ErrorBody, ErrorCode, HEADER_DEVICE_ID,
    HEADER_SIGNATURE, HEADER_TIMESTAMP, HEARTBEAT_PATH, HeartbeatRequest, SIGNED_METHOD,
};

/// Path to the device's persistent Ed25519 seed inside the data directory.
const DEVICE_KEY_FILE: &str = "device.key";
/// Path to the JSON agent configuration inside the data directory.
const CONFIG_FILE: &str = "agent.json";
/// Request path used for enrollment.
const ENROLL_PATH: &str = "/v1/enroll";

/// Filesystem locations owned by the agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentPaths {
    /// Directory holding the device key and the agent configuration.
    pub data_dir: PathBuf,
}

impl AgentPaths {
    /// Creates paths rooted at `data_dir`.
    ///
    /// The directory is not created here; [`enroll`] and [`save_config`] create
    /// it when they first persist a file.
    #[must_use]
    pub fn new(data_dir: PathBuf) -> Self {
        Self { data_dir }
    }

    /// Returns the path of the persistent device seed.
    fn key_path(&self) -> PathBuf {
        self.data_dir.join(DEVICE_KEY_FILE)
    }

    /// Returns the path of the JSON agent configuration.
    fn config_path(&self) -> PathBuf {
        self.data_dir.join(CONFIG_FILE)
    }
}

/// The configuration persisted after a successful enrollment.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AgentConfig {
    /// Base address of the household server, for example `https://host:8443`.
    pub server: String,
    /// SHA-256 certificate pin as 64 hexadecimal characters.
    pub pin: String,
    /// Identifier the server assigned to this device, as 32 hexadecimal characters.
    pub device_id: String,
    /// Human-readable device name supplied at enrollment.
    pub name: String,
}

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

/// A failure during enrollment, heartbeat, or configuration storage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentError {
    /// The setup code was unknown, already used, or otherwise not accepted.
    SetupCodeRejected,
    /// The setup code expired before enrollment completed.
    SetupCodeExpired,
    /// The server's certificate did not match the pinned fingerprint.
    PinMismatch,
    /// The server could not be reached or the HTTP exchange failed.
    Transport(String),
    /// A local file could not be read or written.
    Io(String),
    /// The server returned a payload the agent could not understand.
    InvalidResponse,
    /// The server refused a heartbeat from this device.
    HeartbeatRejected(String),
    /// The server reports that this device has been revoked.
    DeviceRevoked,
    /// The server does not recognize this device.
    UnknownDevice,
}

impl AgentError {
    /// Returns the plain-language message shown to the person using the agent.
    #[must_use]
    pub fn user_message(&self) -> &'static str {
        match self {
            Self::SetupCodeRejected => {
                "That setup code didn't work. Create a new one and try again."
            }
            Self::SetupCodeExpired => {
                "That setup code has expired. Create a new one and try again."
            }
            Self::PinMismatch => {
                "Could not verify the server's certificate. Check the fingerprint."
            }
            Self::Transport(_) => {
                "Could not reach the server. Check that it is running and try again."
            }
            Self::Io(_) | Self::InvalidResponse => "Setup failed. Try again.",
            Self::HeartbeatRejected(_) => "The server refused this heartbeat. Try again.",
            Self::DeviceRevoked => {
                "This device was removed. Ask the household admin to add it again."
            }
            Self::UnknownDevice => {
                "This device is not registered. Ask the household admin to add it again."
            }
        }
    }
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SetupCodeRejected => f.write_str("the setup code was rejected"),
            Self::SetupCodeExpired => f.write_str("the setup code expired"),
            Self::PinMismatch => f.write_str("the server certificate pin did not match"),
            Self::Transport(message) => write!(f, "transport failure: {message}"),
            Self::Io(message) => write!(f, "I/O failure: {message}"),
            Self::InvalidResponse => f.write_str("the server returned an invalid response"),
            Self::HeartbeatRejected(message) => write!(f, "the heartbeat was rejected: {message}"),
            Self::DeviceRevoked => f.write_str("the device was revoked"),
            Self::UnknownDevice => f.write_str("the device is not registered"),
        }
    }
}

impl Error for AgentError {}

/// Enrolls this device with `server` using a one-time `code`.
///
/// Generates a fresh Ed25519 keypair, persists its seed to `device.key`, and
/// posts an [`EnrollmentRequest`] to `{server}/v1/enroll`. On success the
/// returned [`AgentConfig`] is also written to `agent.json`. On any failure no
/// configuration file is written.
///
/// # Errors
///
/// Returns [`AgentError::SetupCodeRejected`] or
/// [`AgentError::SetupCodeExpired`] when the server refuses the code,
/// [`AgentError::Transport`] when the exchange fails, and
/// [`AgentError::InvalidResponse`] or [`AgentError::Io`] when the reply or the
/// local files cannot be handled.
pub async fn enroll(
    paths: &AgentPaths,
    server: &str,
    code: &str,
    pin: &str,
    name: &str,
    transport: &impl Transport,
) -> Result<AgentConfig, AgentError> {
    let keypair = DeviceKeyPair::generate();
    write_private(&paths.key_path(), &keypair.to_seed_bytes())?;

    let request = EnrollmentRequest {
        version: PROTOCOL_VERSION,
        setup_code: code.to_owned(),
        device_name: name.to_owned(),
        public_key: encode_public_key(&keypair.public_key_bytes()),
    };
    let body = serde_json::to_vec(&request).map_err(|_| AgentError::InvalidResponse)?;
    let url = endpoint(server, ENROLL_PATH);

    let response = transport
        .post(&url, body, Vec::new())
        .await
        .map_err(|error| AgentError::Transport(error.to_string()))?;

    if response.status != 200 {
        return Err(enrollment_error(&response.body));
    }

    let enrolled: EnrollmentResponse =
        serde_json::from_slice(&response.body).map_err(|_| AgentError::InvalidResponse)?;

    let config = AgentConfig {
        server: server.to_owned(),
        pin: pin.to_owned(),
        device_id: enrolled.device_id,
        name: name.to_owned(),
    };
    save_config(paths, &config)?;
    Ok(config)
}

/// Sends one signed heartbeat for `config` at time `now`.
///
/// Loads the device seed, serializes a [`HeartbeatRequest`], signs the exact
/// body bytes with [`sign_request`], and posts them with the device,
/// timestamp, and signature headers.
///
/// # Errors
///
/// Returns [`AgentError::Io`] or [`AgentError::InvalidResponse`] when the local
/// key or device identifier is unusable, [`AgentError::Transport`] when the
/// exchange fails, and [`AgentError::HeartbeatRejected`] when the server
/// refuses the heartbeat.
pub async fn heartbeat_once(
    paths: &AgentPaths,
    config: &AgentConfig,
    transport: &impl Transport,
    now: i64,
) -> Result<(), AgentError> {
    let keypair = load_device_key(paths)?;
    let device_id = decode_device_id(&config.device_id)?;

    let request = HeartbeatRequest {
        device_id: config.device_id.clone(),
        sent_at: now,
    };
    let body = serde_json::to_vec(&request).map_err(|_| AgentError::InvalidResponse)?;

    let signature = sign_request(
        &keypair,
        SIGNED_METHOD,
        HEARTBEAT_PATH,
        &body,
        now,
        &device_id,
    );
    let headers = vec![
        (HEADER_DEVICE_ID.to_owned(), config.device_id.clone()),
        (HEADER_TIMESTAMP.to_owned(), now.to_string()),
        (HEADER_SIGNATURE.to_owned(), signature.to_hex()),
    ];
    let url = endpoint(&config.server, HEARTBEAT_PATH);

    let response = transport
        .post(&url, body, headers)
        .await
        .map_err(|error| AgentError::Transport(error.to_string()))?;

    if response.status == 200 {
        Ok(())
    } else {
        Err(heartbeat_error(&response.body))
    }
}

/// Persists `config` to `agent.json` in the data directory.
///
/// The file is written with owner-only permissions on Unix.
///
/// # Errors
///
/// Returns [`AgentError::Io`] when the directory or file cannot be written and
/// [`AgentError::InvalidResponse`] when the configuration cannot be serialized.
pub fn save_config(paths: &AgentPaths, config: &AgentConfig) -> Result<(), AgentError> {
    let bytes = serde_json::to_vec(config).map_err(|_| AgentError::InvalidResponse)?;
    write_private(&paths.config_path(), &bytes)
}

/// Loads the configuration previously written by [`enroll`] or [`save_config`].
///
/// # Errors
///
/// Returns [`AgentError::Io`] when the file is absent or unreadable and
/// [`AgentError::InvalidResponse`] when its contents are not valid configuration
/// JSON.
pub fn load_config(paths: &AgentPaths) -> Result<AgentConfig, AgentError> {
    let bytes = fs::read(paths.config_path()).map_err(io_error)?;
    serde_json::from_slice(&bytes).map_err(|_| AgentError::InvalidResponse)
}

/// Joins a server base address and an absolute request path.
fn endpoint(server: &str, path: &str) -> String {
    format!("{}{}", server.trim_end_matches('/'), path)
}

/// Converts an I/O failure to an [`AgentError`].
fn io_error(error: std::io::Error) -> AgentError {
    AgentError::Io(error.to_string())
}

/// Writes `bytes` to `path`, creating the parent directory and restricting the
/// file to its owner on Unix.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), AgentError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(io_error)?;
    }

    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(io_error)?;
        file.write_all(bytes).map_err(io_error)?;
        // Tighten an existing file that was created with broader permissions.
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(io_error)?;
    }

    #[cfg(not(unix))]
    {
        fs::write(path, bytes).map_err(io_error)?;
    }

    Ok(())
}

/// Loads the 32-byte device seed from `device.key`.
fn load_device_key(paths: &AgentPaths) -> Result<DeviceKeyPair, AgentError> {
    let bytes = fs::read(paths.key_path()).map_err(io_error)?;
    let seed: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| AgentError::InvalidResponse)?;
    Ok(DeviceKeyPair::from_seed(seed))
}

/// Decodes the configuration's device identifier into 16 raw bytes.
fn decode_device_id(encoded: &str) -> Result<[u8; 16], AgentError> {
    let mut bytes = [0u8; 16];
    hex::decode_to_slice(encoded, &mut bytes).map_err(|_| AgentError::InvalidResponse)?;
    Ok(bytes)
}

/// Chooses the enrollment error for a non-200 server reply.
fn enrollment_error(body: &[u8]) -> AgentError {
    match serde_json::from_slice::<ErrorBody>(body) {
        Ok(error) => match error.code {
            ErrorCode::TokenExpired => AgentError::SetupCodeExpired,
            ErrorCode::TokenUnknown | ErrorCode::TokenAlreadyConsumed | ErrorCode::Unauthorized => {
                AgentError::SetupCodeRejected
            }
            _ => AgentError::InvalidResponse,
        },
        Err(_) => AgentError::InvalidResponse,
    }
}

/// Chooses the heartbeat error for a non-200 server reply.
fn heartbeat_error(body: &[u8]) -> AgentError {
    match serde_json::from_slice::<ErrorBody>(body) {
        Ok(error) => match error.code {
            ErrorCode::DeviceRevoked => AgentError::DeviceRevoked,
            ErrorCode::UnknownDevice => AgentError::UnknownDevice,
            _ => AgentError::HeartbeatRejected(format!("{:?}: {}", error.code, error.message)),
        },
        Err(_) => AgentError::InvalidResponse,
    }
}
