//! Agent error types and household-facing messages.

use std::error::Error;
use std::fmt;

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
    /// The server refused a scan report from this device.
    ScanRejected(String),
    /// A local scan or scan setup step failed.
    ScanFailed(String),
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
            Self::ScanRejected(_) => "The server refused to save this file's result. Try again.",
            Self::ScanFailed(_) => {
                "The file could not be checked. Check that it exists and can be read."
            }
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
            Self::ScanRejected(message) => write!(f, "the scan report was rejected: {message}"),
            Self::ScanFailed(message) => write!(f, "scan failure: {message}"),
            Self::DeviceRevoked => f.write_str("the device was revoked"),
            Self::UnknownDevice => f.write_str("the device is not registered"),
        }
    }
}

impl Error for AgentError {}
