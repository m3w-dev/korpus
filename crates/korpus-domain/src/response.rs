//! Response (core context): decides and carries out what to do.
//!
//! Internals stay inside this context: use `pub(in crate::response)` for items
//! the rest of Response needs, and `pub` only for the API that other contexts
//! or shells call.
//! Do not use `pub(crate)` for a context's internals: it is visible to every context
//! in this crate, which is exactly the leak the rule forbids. Inside a context,
//! spell the restriction `pub(in crate::response)` rather than `pub(super)` so the
//! boundary is visible at the use site.
