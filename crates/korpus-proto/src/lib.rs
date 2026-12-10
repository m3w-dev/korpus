//! Versioned wire types for the Korpus agent/server boundary.
//!
//! Versioned wire types at the agent/server process boundary; no domain types
//! cross this boundary.

/// Current protocol version spoken at the agent/server boundary.
pub const PROTOCOL_VERSION: u16 = 1;

pub mod v1;
