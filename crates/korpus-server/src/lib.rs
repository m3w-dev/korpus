//! Household server: enrollment, scan reporting, bundle hosting, and dashboard.
//!
//! This crate is the imperative shell. [`store`] is its SQLite adapter for the
//! Fleet context: it persists households, single-use enrollment tokens,
//! enrolled devices, heartbeats, and the append-only audit trail. [`auth`]
//! verifies administrator credentials and enforces lockout, while [`app`]
//! builds the HTTP router and its session-backed access control. [`service`]
//! holds the UI-agnostic operational and dashboard read-model seam that the
//! route handlers call. [`tls`] prepares and persists the self-signed identity
//! the listener presents.

pub mod app;
mod assets;
pub mod auth;
pub mod dashboard;
pub mod service;
pub mod store;
pub mod tls;
