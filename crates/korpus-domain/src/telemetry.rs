//! Telemetry (supporting context): records what happened, and presents device
//! and household status.
//!
//! Internals stay inside this context: use `pub(in crate::telemetry)` for items
//! the rest of Telemetry needs, and `pub` only for the API that other contexts
//! or shells call.
//! Do not use `pub(crate)` for a context's internals: it is visible to every context
//! in this crate, which is exactly the leak the rule forbids. Inside a context,
//! spell the restriction `pub(in crate::telemetry)` rather than `pub(super)` so the
//! boundary is visible at the use site.
