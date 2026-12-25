//! UI-agnostic application service for administrative and device operations.
//!
//! Route handlers call this module instead of orchestrating the store and the
//! domain directly. That includes the device lookup heartbeat authentication
//! uses before verifying a signature. The service returns domain values and
//! read models only; it has no dependency on the HTTP or template layers, so
//! other shells can reuse the same operations.

use korpus_domain::fleet::{Device, Heartbeat};
use korpus_domain::shared::{DeviceId, HouseholdId, Timestamp};
use korpus_domain::telemetry::{
    DeviceSnapshot, DeviceStatus, HouseholdStatus, ScanReport, StatusThresholds, device_status,
    household_status,
};

use crate::store::{Store, StoreError};

/// How long an issued setup code stays valid, in seconds.
const SETUP_CODE_TTL_SECS: i64 = 900;

/// How many recent scan reports the dashboard read model includes.
const DASHBOARD_SCAN_REPORT_LIMIT: usize = 20;

/// One household device together with its domain-derived status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceOverview {
    /// The stored device, including revoked devices.
    pub device: Device,
    /// The status derived for the device at the read instant, or `None` when
    /// the device has been revoked.
    pub status: Option<DeviceStatus>,
}

/// The dashboard read model for one household at a point in time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardReadModel {
    /// The worst status among active devices, or `None` when the household has
    /// no active devices.
    pub household_status: Option<HouseholdStatus>,
    /// Every device in the household, including revoked devices, oldest
    /// enrollment first.
    pub devices: Vec<DeviceOverview>,
    /// The household's newest scan reports, newest appended first, up to
    /// twenty.
    pub recent_scan_reports: Vec<ScanReport>,
}

/// Issues a single-use enrollment token for `household_id` and returns its
/// expiry instant.
///
/// Only the token digest is persisted; the plaintext `code` is passed through
/// by the caller and returned to the caller's own one-shot display path.
///
/// # Errors
///
/// Returns [`StoreError::Database`] when the household is unknown, the code
/// was already issued, or the write fails.
pub async fn issue_setup_code(
    store: &Store,
    household_id: HouseholdId,
    code: &str,
    now: Timestamp,
    actor: &str,
) -> Result<Timestamp, StoreError> {
    store
        .issue_enrollment_token(household_id, code, now, SETUP_CODE_TTL_SECS, actor)
        .await?;
    Ok(Timestamp::from_secs(
        now.as_secs().saturating_add(SETUP_CODE_TTL_SECS),
    ))
}

/// Enrolls a device by consuming a single-use setup `code`.
///
/// # Errors
///
/// Returns [`StoreError::TokenUnknown`], [`StoreError::TokenExpired`], or
/// [`StoreError::TokenAlreadyConsumed`] when the code is not usable, or
/// [`StoreError::Database`] when the write fails. No device is created on any
/// error.
pub async fn enroll_device(
    store: &Store,
    code: &str,
    name: &str,
    public_key: &[u8; 32],
    now: Timestamp,
) -> Result<Device, StoreError> {
    store.enroll_with_token(code, name, public_key, now).await
}

/// Loads the device identified by `device_id`, including a revoked device.
///
/// Heartbeat authentication uses this lookup to obtain the stored public key
/// before verifying the request signature.
///
/// # Errors
///
/// Returns [`StoreError::Database`] when the read fails or a stored row cannot
/// be decoded.
pub async fn find_device(store: &Store, device_id: DeviceId) -> Result<Option<Device>, StoreError> {
    store.find_device(device_id).await
}

/// Records a heartbeat from `device_id` and returns the updated device.
///
/// # Errors
///
/// Returns the same refusals as [`Store::record_heartbeat`]:
/// [`StoreError::HeartbeatDeviceMismatch`], [`StoreError::DeviceUnknown`],
/// [`StoreError::DeviceRevoked`], [`StoreError::HeartbeatOutOfOrder`], or
/// [`StoreError::Database`].
pub async fn record_heartbeat(
    store: &Store,
    device_id: DeviceId,
    heartbeat: &Heartbeat,
    now: Timestamp,
) -> Result<Device, StoreError> {
    store.record_heartbeat(device_id, heartbeat, now).await
}

/// Records a scan report from `household_id`.
///
/// Reports are append-only; the store inserts a new row and never updates or
/// deletes earlier ones.
///
/// # Errors
///
/// Returns [`StoreError::Database`] when the write fails.
pub async fn record_scan_report(
    store: &Store,
    household_id: HouseholdId,
    report: &ScanReport,
    now: Timestamp,
) -> Result<(), StoreError> {
    store.insert_scan_report(household_id, report, now).await
}

/// Revokes a device in `household_id` and returns its updated state.
///
/// # Errors
///
/// Returns [`StoreError::DeviceUnknown`] when the device does not exist in
/// `household_id`, or [`StoreError::Database`] when the write fails.
pub async fn revoke_device(
    store: &Store,
    household_id: HouseholdId,
    device_id: DeviceId,
    now: Timestamp,
    actor: &str,
) -> Result<Device, StoreError> {
    store
        .revoke_device(household_id, device_id, now, actor)
        .await
}

/// Builds the dashboard read model for `household_id` at `now`.
///
/// The model contains the stored devices and their domain-derived statuses,
/// together with the household's newest scan reports. Presentation phrases and
/// view models are left to the shell.
///
/// # Errors
///
/// Returns [`StoreError::Database`] when a device or scan report read fails or
/// a stored row cannot be decoded.
pub async fn dashboard(
    store: &Store,
    household_id: HouseholdId,
    now: Timestamp,
) -> Result<DashboardReadModel, StoreError> {
    let devices = store.list_devices(household_id).await?;
    let recent_scan_reports = store
        .recent_scan_reports(household_id, DASHBOARD_SCAN_REPORT_LIMIT)
        .await?;
    let thresholds = StatusThresholds::default();
    let snapshots: Vec<DeviceSnapshot> = devices.iter().map(snapshot_of).collect();
    let household_status = household_status(&snapshots, now, &thresholds);

    let devices = devices
        .into_iter()
        .map(|device| {
            let snapshot = snapshot_of(&device);
            let status = device_status(&snapshot, now, &thresholds);
            DeviceOverview { device, status }
        })
        .collect();

    Ok(DashboardReadModel {
        household_status,
        devices,
        recent_scan_reports,
    })
}

/// Builds the status snapshot the domain evaluates for one device.
fn snapshot_of(device: &Device) -> DeviceSnapshot {
    DeviceSnapshot {
        device_id: device.id(),
        name: device.name().to_owned(),
        revoked: device.is_revoked(),
        last_seen_at: device.last_seen_at(),
        last_scan_at: None,
        last_update_at: None,
        has_open_action_needed_alert: false,
        has_open_alert: false,
    }
}
