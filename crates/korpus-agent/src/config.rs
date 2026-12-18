//! Agent paths, persisted configuration, and private file helpers.

use std::fs;
use std::path::{Path, PathBuf};

use korpus_crypto::DeviceKeyPair;

use crate::errors::AgentError;

/// Path to the device's persistent Ed25519 seed inside the data directory.
const DEVICE_KEY_FILE: &str = "device.key";
/// Path to the JSON agent configuration inside the data directory.
const CONFIG_FILE: &str = "agent.json";

/// Filesystem locations owned by the agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentPaths {
    /// Directory holding the device key and the agent configuration.
    pub data_dir: PathBuf,
}

impl AgentPaths {
    /// Creates paths rooted at `data_dir`.
    ///
    /// The directory is not created here; [`crate::enroll`] and [`save_config`]
    /// create it when they first persist a file.
    #[must_use]
    pub fn new(data_dir: PathBuf) -> Self {
        Self { data_dir }
    }

    /// Returns the path of the persistent device seed.
    pub(super) fn key_path(&self) -> PathBuf {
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

/// Loads the configuration previously written by [`crate::enroll`] or
/// [`save_config`].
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
pub(super) fn endpoint(server: &str, path: &str) -> String {
    format!("{}{}", server.trim_end_matches('/'), path)
}

/// Converts an I/O failure to an [`AgentError`].
pub(super) fn io_error(error: std::io::Error) -> AgentError {
    AgentError::Io(error.to_string())
}

/// Writes `bytes` to `path`, creating the parent directory and restricting the
/// file to its owner on Unix.
pub(super) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), AgentError> {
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
pub(super) fn load_device_key(paths: &AgentPaths) -> Result<DeviceKeyPair, AgentError> {
    let bytes = fs::read(paths.key_path()).map_err(io_error)?;
    let seed: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| AgentError::InvalidResponse)?;
    Ok(DeviceKeyPair::from_seed(seed))
}

/// Decodes the configuration's device identifier into 16 raw bytes.
pub(super) fn decode_device_id(encoded: &str) -> Result<[u8; 16], AgentError> {
    let mut bytes = [0u8; 16];
    hex::decode_to_slice(encoded, &mut bytes).map_err(|_| AgentError::InvalidResponse)?;
    Ok(bytes)
}
