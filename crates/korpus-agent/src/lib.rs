//! Device agent that watches files and reports to the household server.
//!
//! This crate owns the device half of the Korpus agent/server boundary:
//! enrollment with a one-time setup code, the persistent device key and agent
//! configuration, and signed heartbeats. Transport is abstracted behind the
//! [`Transport`] trait so the protocol logic can be driven by the pinned HTTPS
//! client in the binary or by a fake in tests.
//!
//! The library is split into configuration, error, enrollment, heartbeat,
//! transport, and CLI modules; the crate root re-exports the public API used by
//! callers and tests.

pub mod cli;
mod config;
mod enrollment;
mod errors;
mod heartbeat;
mod transport;

pub use config::{AgentConfig, AgentPaths, load_config, save_config};
pub use enrollment::enroll;
pub use errors::AgentError;
pub use heartbeat::heartbeat_once;
pub use transport::{Transport, TransportError, TransportResponse};
