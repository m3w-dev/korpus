//! Wire-contract types for protocol version 1.
//!
//! These are plain data types: they carry no domain invariants and perform no
//! validation. All fields are exchanged as JSON across the agent/server
//! boundary, and unknown fields from newer peers must be tolerated.

use serde::{Deserialize, Serialize};

/// Protocol version implemented by this module.
pub const VERSION: u16 = 1;

/// Header carrying the calling device identifier.
pub const HEADER_DEVICE_ID: &str = "x-korpus-device";

/// Header carrying the request timestamp.
pub const HEADER_TIMESTAMP: &str = "x-korpus-timestamp";

/// Header carrying the request signature.
pub const HEADER_SIGNATURE: &str = "x-korpus-signature";

/// HTTP method bound into every signed device request.
pub const SIGNED_METHOD: &str = "POST";

/// Request path bound into every heartbeat signature.
pub const HEARTBEAT_PATH: &str = "/v1/heartbeat";

/// Enrollment request sent by an agent to claim a household.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentRequest {
    /// Wire protocol version of the sender.
    pub version: u16,
    /// One-time setup code authorizing enrollment.
    pub setup_code: String,
    /// Human-readable device name.
    pub device_name: String,
    /// Device public key.
    pub public_key: String,
}

/// Successful enrollment response returned by the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentResponse {
    /// Identifier assigned to the enrolling device.
    pub device_id: String,
    /// Identifier of the household the device joined.
    pub household_id: String,
    /// Server time when the response was produced, in Unix seconds.
    pub server_time: i64,
}

/// Heartbeat request sent by an enrolled device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatRequest {
    /// Identifier of the calling device.
    pub device_id: String,
    /// Client time when the request was sent, in Unix seconds.
    pub sent_at: i64,
}

/// Successful heartbeat response returned by the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatResponse {
    /// Server time when the response was produced, in Unix seconds.
    pub server_time: i64,
}

/// Machine-readable error payload returned on failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// Stable error classification.
    pub code: ErrorCode,
    /// Human-readable error description.
    pub message: String,
}

/// Stable error classifications exchanged across the boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The request payload was malformed or rejected by validation.
    InvalidRequest,
    /// The request lacked valid authentication.
    Unauthorized,
    /// The enrollment token was never issued.
    TokenUnknown,
    /// The enrollment or session token has expired.
    TokenExpired,
    /// The enrollment token has already been used.
    TokenAlreadyConsumed,
    /// The calling device has been revoked.
    DeviceRevoked,
    /// The calling device is not known to the server.
    UnknownDevice,
    /// The request timestamp is outside the accepted window.
    StaleTimestamp,
    /// The request was recognized as a replay.
    ReplayedRequest,
    /// An unexpected server-side failure occurred.
    Internal,
}
