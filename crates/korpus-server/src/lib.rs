//! Household server: enrollment, scan reporting, bundle hosting, and dashboard.
//!
//! This crate is the imperative shell. [`store`] is its SQLite adapter for the
//! Fleet context: it persists households, single-use enrollment tokens,
//! enrolled devices, heartbeats, and the append-only audit trail.

pub mod store;
