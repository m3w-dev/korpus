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

use std::error::Error;

use crate::detection::Verdict;
use crate::shared::{ArtifactPath, DeviceId, FileHash, HouseholdId, Timestamp};

/// An immutable telemetry record of one scan completed by a device.
///
/// A report carries the device that scanned an artifact, the artifact's path,
/// size, optional SHA-256 fingerprint, the verdict derived during detection,
/// and the device-reported scan instant. Reports have no mutators; history is
/// append-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanReport {
    device_id: DeviceId,
    path: ArtifactPath,
    file_size: u64,
    file_hash: Option<FileHash>,
    verdict: Verdict,
    scanned_at: Timestamp,
}

impl ScanReport {
    /// Creates a scan report from its recorded fields.
    #[must_use]
    pub fn new(
        device_id: DeviceId,
        path: ArtifactPath,
        file_size: u64,
        file_hash: Option<FileHash>,
        verdict: Verdict,
        scanned_at: Timestamp,
    ) -> Self {
        Self {
            device_id,
            path,
            file_size,
            file_hash,
            verdict,
            scanned_at,
        }
    }

    /// Returns the device that produced the report.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Returns the scanned artifact's path.
    #[must_use]
    pub const fn path(&self) -> &ArtifactPath {
        &self.path
    }

    /// Returns the scanned artifact's size in bytes.
    #[must_use]
    pub const fn file_size(&self) -> u64 {
        self.file_size
    }

    /// Returns the scanned artifact's content hash, when one was computed.
    #[must_use]
    pub const fn file_hash(&self) -> Option<FileHash> {
        self.file_hash
    }

    /// Returns the verdict derived from the scan's evidence.
    #[must_use]
    pub const fn verdict(&self) -> &Verdict {
        &self.verdict
    }

    /// Returns the device-reported scan instant.
    #[must_use]
    pub const fn scanned_at(&self) -> Timestamp {
        self.scanned_at
    }
}

/// The inputs status evaluation needs for one device.
///
/// A snapshot is a read model: it is assembled from Fleet and Telemetry records
/// and never carries a hand-set status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSnapshot {
    /// The device's identity.
    pub device_id: DeviceId,
    /// The device's household-facing nickname.
    pub name: String,
    /// Whether the device has been removed from the household.
    pub revoked: bool,
    /// When the device last reported in, if it ever has.
    pub last_seen_at: Option<Timestamp>,
    /// When the device last completed a scan, if it ever has.
    pub last_scan_at: Option<Timestamp>,
    /// When the device last applied a protection update, if it ever has.
    pub last_update_at: Option<Timestamp>,
    /// Whether an open alert of the action-needed kind exists.
    pub has_open_action_needed_alert: bool,
    /// Whether any other open alert exists.
    pub has_open_alert: bool,
}

/// Freshness windows used when deriving status.
///
/// A record exactly at a threshold is stale; see [`device_status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusThresholds {
    /// A device is offline once it has not reported for this many seconds.
    pub offline_after_secs: i64,
    /// A scan is stale once it is this many seconds old.
    pub scan_stale_after_secs: i64,
    /// A protection update is stale once it is this many seconds old.
    pub update_stale_after_secs: i64,
}

impl Default for StatusThresholds {
    fn default() -> Self {
        Self {
            offline_after_secs: 300,
            scan_stale_after_secs: 604_800,
            update_stale_after_secs: 604_800,
        }
    }
}

/// The derived status of one device in a household.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStatus {
    /// The device is reporting, has no open alert, and its scan and update are fresh.
    Protected,
    /// The device needs follow-up but nothing is urgent.
    NeedsAttention,
    /// A dangerous file is unhandled or the device has stopped reporting.
    ActionNeeded,
}

/// The derived status of a household: the worst status among its devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HouseholdStatus {
    /// Every device in the household is protected.
    Protected,
    /// At least one device needs attention and none needs action.
    NeedsAttention,
    /// At least one device needs action.
    ActionNeeded,
}

impl From<DeviceStatus> for HouseholdStatus {
    fn from(status: DeviceStatus) -> Self {
        match status {
            DeviceStatus::Protected => Self::Protected,
            DeviceStatus::NeedsAttention => Self::NeedsAttention,
            DeviceStatus::ActionNeeded => Self::ActionNeeded,
        }
    }
}

/// Derives a device's status, or `None` when the device is revoked.
///
/// Evaluation takes the first matching state in this order:
///
/// 1. revoked → `None`;
/// 2. an open action-needed alert → [`DeviceStatus::ActionNeeded`];
/// 3. never reported, or not reported within `offline_after_secs` →
///    [`DeviceStatus::ActionNeeded`];
/// 4. any other open alert → [`DeviceStatus::NeedsAttention`];
/// 5. never scanned, or scanned at least `scan_stale_after_secs` ago →
///    [`DeviceStatus::NeedsAttention`];
/// 6. never updated, or updated at least `update_stale_after_secs` ago →
///    [`DeviceStatus::NeedsAttention`];
/// 7. otherwise [`DeviceStatus::Protected`].
///
/// Thresholds are inclusive: a record exactly `n` seconds old is stale. Ages
/// use saturating arithmetic, so a timestamp in the future counts as age zero
/// and is never stale.
#[must_use]
pub fn device_status(
    snapshot: &DeviceSnapshot,
    now: Timestamp,
    thresholds: &StatusThresholds,
) -> Option<DeviceStatus> {
    if snapshot.revoked {
        return None;
    }
    if snapshot.has_open_action_needed_alert {
        return Some(DeviceStatus::ActionNeeded);
    }
    match snapshot.last_seen_at {
        None => return Some(DeviceStatus::ActionNeeded),
        Some(last_seen_at) if is_stale(last_seen_at, now, thresholds.offline_after_secs) => {
            return Some(DeviceStatus::ActionNeeded);
        }
        Some(_) => {}
    }
    if snapshot.has_open_alert {
        return Some(DeviceStatus::NeedsAttention);
    }
    match snapshot.last_scan_at {
        None => return Some(DeviceStatus::NeedsAttention),
        Some(last_scan_at) if is_stale(last_scan_at, now, thresholds.scan_stale_after_secs) => {
            return Some(DeviceStatus::NeedsAttention);
        }
        Some(_) => {}
    }
    match snapshot.last_update_at {
        None => return Some(DeviceStatus::NeedsAttention),
        Some(last_update_at)
            if is_stale(last_update_at, now, thresholds.update_stale_after_secs) =>
        {
            return Some(DeviceStatus::NeedsAttention);
        }
        Some(_) => {}
    }

    Some(DeviceStatus::Protected)
}

/// Derives a household's status as the worst present device status.
///
/// Revoked devices contribute nothing; a household with no non-revoked devices
/// has no status.
#[must_use]
pub fn household_status(
    snapshots: &[DeviceSnapshot],
    now: Timestamp,
    thresholds: &StatusThresholds,
) -> Option<HouseholdStatus> {
    let mut worst: Option<HouseholdStatus> = None;
    for snapshot in snapshots {
        let Some(device_status) = device_status(snapshot, now, thresholds) else {
            continue;
        };
        let candidate = HouseholdStatus::from(device_status);
        worst = Some(match worst {
            Some(current) if rank(current) >= rank(candidate) => current,
            _ => candidate,
        });
    }
    worst
}

/// Returns whether `last` is at least `threshold_secs` old at `now`.
///
/// Saturating subtraction treats a future `last` as age zero, so clock skew
/// cannot make fresh data look stale.
fn is_stale(last: Timestamp, now: Timestamp, threshold_secs: i64) -> bool {
    now.as_secs().saturating_sub(last.as_secs()) >= threshold_secs
}

/// Ranks household statuses from least to most severe.
fn rank(status: HouseholdStatus) -> u8 {
    match status {
        HouseholdStatus::Protected => 0,
        HouseholdStatus::NeedsAttention => 1,
        HouseholdStatus::ActionNeeded => 2,
    }
}

/// The read port Telemetry needs to derive status for a household.
#[allow(async_fn_in_trait)]
pub trait DeviceSource {
    /// The adapter's error type.
    type Error: Error + Send + Sync + 'static;

    /// Returns one snapshot for every device in the household, including
    /// revoked devices (which status evaluation excludes).
    async fn snapshots_for_household(
        &self,
        household_id: HouseholdId,
    ) -> Result<Vec<DeviceSnapshot>, Self::Error>;
}
