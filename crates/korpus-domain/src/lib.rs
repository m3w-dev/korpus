//! Korpus bounded-context models.
//!
//! One module per core and supporting context: [`detection`], [`response`],
//! [`fleet`], [`distribution`], and [`telemetry`], plus [`shared`] for ids and
//! cross-context values.
//!
//! # Visibility rule
//!
//! A context exposes only its public API. Anything internal to a context is
//! declared `pub(in crate::<context>)` or left private; `pub` is reserved for
//! the API other contexts and shells are meant to call. Never reach into
//! another context's internals, and never re-export another context's
//! internals with `pub use`.
//! Do not use `pub(crate)` for a context's internals: it is visible to every context
//! in this crate, which is exactly the leak the rule forbids. Inside a context,
//! spell the restriction `pub(in crate::<context>)` rather than `pub(super)` so the
//! boundary is visible at the use site.
//!
//! Access is generic and is not a module here: key material and signing live
//! in `korpus-crypto`; sessions and request authentication live in
//! `korpus-server`.

pub mod detection;
pub mod distribution;
pub mod fleet;
pub mod response;
pub mod shared;
pub mod telemetry;
