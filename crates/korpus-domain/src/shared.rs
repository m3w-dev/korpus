//! Shared kernel: ids and cross-context values used by more than one context.
//!
//! A type moves here only when two contexts need it; no context redefines a
//! shared type.

/// A wall-clock instant, in whole seconds since the Unix epoch.
///
/// Domain code treats time as a value supplied by a [`Clock`]; it never reads
/// the system clock itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(i64);

impl Timestamp {
    /// Creates a timestamp from whole seconds since the Unix epoch.
    #[must_use]
    pub const fn from_secs(secs: i64) -> Self {
        Self(secs)
    }

    /// Returns the number of whole seconds since the Unix epoch.
    #[must_use]
    pub const fn as_secs(self) -> i64 {
        self.0
    }
}

/// The stable identity of an enrolled device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId([u8; 16]);

impl DeviceId {
    /// Creates a device id from its 16-byte representation.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the device id's 16-byte representation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// The stable identity of a household.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HouseholdId([u8; 16]);

impl HouseholdId {
    /// Creates a household id from its 16-byte representation.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the household id's 16-byte representation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// A device's Ed25519 public key.
///
/// The matching private key never leaves the device; this value is the public
/// half that Fleet records to bind a device to its identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceKey([u8; 32]);

impl DeviceKey {
    /// Creates a device key from its 32-byte public-key representation.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the key's 32-byte public-key representation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A SHA-256 digest of an artifact's bytes.
///
/// Domain code treats the hash as an opaque 32-byte value; hashing happens at
/// the shell edge and the digest is carried in as data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileHash([u8; 32]);

impl FileHash {
    /// Creates a file hash from its 32-byte digest.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the hash's 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The longest artifact path accepted by [`ArtifactPath::parse`], in characters.
const MAX_ARTIFACT_PATH_CHARS: usize = 4096;

/// The longest rule id accepted by [`RuleId::parse`], in characters.
const MAX_RULE_ID_CHARS: usize = 128;

/// A validated path identifying an artifact to scan.
///
/// Parsing rejects empty values, values longer than 4096 characters, and
/// values containing control characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactPath(String);

impl ArtifactPath {
    /// Parses and validates an artifact path.
    ///
    /// Returns `None` when `value` is empty, contains a control character, or
    /// exceeds 4096 characters.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        if is_valid_identifier(value, MAX_ARTIFACT_PATH_CHARS) {
            Some(Self(value.to_owned()))
        } else {
            None
        }
    }

    /// Returns the path as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A validated identifier for a detection rule.
///
/// Parsing rejects empty values, values longer than 128 characters, and values
/// containing control characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuleId(String);

impl RuleId {
    /// Parses and validates a rule id.
    ///
    /// Returns `None` when `value` is empty, contains a control character, or
    /// exceeds 128 characters.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        if is_valid_identifier(value, MAX_RULE_ID_CHARS) {
            Some(Self(value.to_owned()))
        } else {
            None
        }
    }

    /// Returns the rule id as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Returns whether `value` is a non-empty identifier within `max_chars` with
/// no control characters.
fn is_valid_identifier(value: &str, max_chars: usize) -> bool {
    !value.is_empty() && value.chars().count() <= max_chars && !value.chars().any(char::is_control)
}

/// Supplies the current instant to domain operations.
///
/// Ports and aggregates take time as a parameter; shells implement this trait
/// at their edge so the domain never reads the system clock.
pub trait Clock: Send + Sync {
    /// Returns the current instant.
    fn now(&self) -> Timestamp;
}
