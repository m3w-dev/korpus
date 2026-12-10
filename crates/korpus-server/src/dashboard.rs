//! View models for the household dashboard and the sign-in page.
//!
//! Each struct is rendered by the committed askama templates under
//! `templates/`. The fields are plain owned strings and counts so the
//! templates can borrow them with `as_deref`; the handlers in [`crate::app`]
//! are responsible for deriving them from domain status.
//!
//! [`crate::app`]: crate::app

use askama::Template;

/// The household dashboard page.
#[derive(Debug, Template)]
#[template(path = "dashboard.html")]
pub struct DashboardView {
    /// The household's overall status phrase, or the empty string when the
    /// household has no active devices (the template hides the badge).
    pub household_status: String,
    /// How many active devices fall into each status.
    pub device_counts: DeviceCounts,
    /// One row per device, including removed devices.
    pub devices: Vec<DeviceRow>,
    /// A setup code to show once, immediately after it is issued.
    pub issued_code: Option<String>,
    /// The address the household agents should enroll against.
    pub server_address: String,
    /// The pinned server certificate fingerprint.
    pub server_fingerprint: String,
    /// The CSRF token bound to the current session.
    pub csrf_token: String,
    /// A one-shot success message, such as a completed removal.
    pub flash: Option<String>,
    /// A one-shot error message for the household.
    pub error: Option<String>,
}

/// Active-device totals by derived status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeviceCounts {
    /// Devices whose status is `Protected`.
    pub protected: usize,
    /// Devices whose status is `Needs attention`.
    pub needs_attention: usize,
    /// Devices whose status is `Action needed`.
    pub action_needed: usize,
}

/// One rendered row of the device table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRow {
    /// The device's household-facing name.
    pub name: String,
    /// The status phrase shown in the status cell.
    pub status_phrase: String,
    /// A household phrase describing when the device last reported.
    pub last_seen_phrase: String,
    /// Whether the device has been removed from the household.
    pub is_removed: bool,
    /// The revoke endpoint for an active device, or `None` when it is removed.
    pub revoke_action: Option<String>,
}

/// The administrator sign-in page.
#[derive(Debug, Template)]
#[template(path = "sign_in.html")]
pub struct SignInView {
    /// The CSRF token bound to the current session.
    pub csrf_token: String,
    /// A sign-in failure message, when the page is shown after a refusal.
    pub error: Option<String>,
}
