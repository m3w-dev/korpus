//! Behavioural tests for the Korpus domain: enrollment tokens, heartbeat
//! handling, and device/household status.
//!
//! Every test uses the fixed clock value `NOW` and purely synthetic data; there
//! are no sleeps, real clock reads, or filesystem access.

use korpus_domain::fleet::{Device, EnrollmentToken, FleetError, Heartbeat};
use korpus_domain::shared::{DeviceId, DeviceKey, HouseholdId, Timestamp};
use korpus_domain::telemetry::{
    DeviceSnapshot, DeviceStatus, HouseholdStatus, StatusThresholds, device_status,
    household_status,
};

/// Fixed clock used by every test.
const NOW: i64 = 1_000_000;

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_secs(secs)
}

fn device_id(byte: u8) -> DeviceId {
    DeviceId::from_bytes([byte; 16])
}

fn household_id(byte: u8) -> HouseholdId {
    HouseholdId::from_bytes([byte; 16])
}

fn device_key(byte: u8) -> DeviceKey {
    DeviceKey::from_bytes([byte; 32])
}

/// Offline after 300s; scan and update data go stale after one week.
fn thresholds() -> StatusThresholds {
    StatusThresholds {
        offline_after_secs: 300,
        scan_stale_after_secs: 604_800,
        update_stale_after_secs: 604_800,
    }
}

/// A device that reported just now, with a fresh scan and update and no alerts.
fn protected_snapshot(id: u8) -> DeviceSnapshot {
    DeviceSnapshot {
        device_id: device_id(id),
        name: format!("Device {id}"),
        revoked: false,
        last_seen_at: Some(ts(NOW - 10)),
        last_scan_at: Some(ts(NOW - 10)),
        last_update_at: Some(ts(NOW - 10)),
        has_open_action_needed_alert: false,
        has_open_alert: false,
    }
}

/// A reporting device with a non-urgent open alert and fresh data.
fn needs_attention_snapshot(id: u8) -> DeviceSnapshot {
    let mut snapshot = protected_snapshot(id);
    snapshot.has_open_alert = true;
    snapshot
}

/// A device that has not reported within the offline threshold.
fn action_needed_snapshot(id: u8) -> DeviceSnapshot {
    let mut snapshot = protected_snapshot(id);
    snapshot.last_seen_at = Some(ts(NOW - 1_000));
    snapshot
}

fn revoked_snapshot(id: u8) -> DeviceSnapshot {
    let mut snapshot = protected_snapshot(id);
    snapshot.revoked = true;
    snapshot
}

// T-004: status ordering. Offline plus an action-needed alert dominates;
// a non-urgent alert beats protected; clean fresh data is protected.
#[test]
fn t004_status_ordering() {
    // (a) offline + open action-needed alert + never scanned + no update.
    let mut action = protected_snapshot(1);
    action.last_seen_at = Some(ts(NOW - 1_000));
    action.has_open_action_needed_alert = true;
    action.last_scan_at = None;
    action.last_update_at = None;
    assert_eq!(
        device_status(&action, ts(NOW), &thresholds()),
        Some(DeviceStatus::ActionNeeded)
    );

    // (b) reporting + open non-urgent alert + recent scan and update.
    assert_eq!(
        device_status(&needs_attention_snapshot(2), ts(NOW), &thresholds()),
        Some(DeviceStatus::NeedsAttention)
    );

    // (c) reporting + no alerts + recent scan and update.
    assert_eq!(
        device_status(&protected_snapshot(3), ts(NOW), &thresholds()),
        Some(DeviceStatus::Protected)
    );

    // (d) never reported (`last_seen_at = None`) + no alerts + recent data.
    let mut never_reported = protected_snapshot(4);
    never_reported.last_seen_at = None;
    assert_eq!(
        device_status(&never_reported, ts(NOW), &thresholds()),
        Some(DeviceStatus::ActionNeeded)
    );
}

// T-005: a device that has never scanned, or whose scan is stale, cannot be
// protected.
#[test]
fn t005_never_scanned_is_needs_attention() {
    let mut snapshot = protected_snapshot(1);
    snapshot.last_scan_at = None;
    assert_eq!(
        device_status(&snapshot, ts(NOW), &thresholds()),
        Some(DeviceStatus::NeedsAttention)
    );

    let mut stale = protected_snapshot(2);
    stale.last_scan_at = Some(ts(NOW - 604_801));
    assert_eq!(
        device_status(&stale, ts(NOW), &thresholds()),
        Some(DeviceStatus::NeedsAttention)
    );
}

// T-006: a device with no protection update, or a stale one, cannot be
// protected.
#[test]
fn t006_missing_protection_update_is_needs_attention() {
    let mut snapshot = protected_snapshot(1);
    snapshot.last_update_at = None;
    assert_eq!(
        device_status(&snapshot, ts(NOW), &thresholds()),
        Some(DeviceStatus::NeedsAttention)
    );

    let mut stale = protected_snapshot(2);
    stale.last_update_at = Some(ts(NOW - 604_801));
    assert_eq!(
        device_status(&stale, ts(NOW), &thresholds()),
        Some(DeviceStatus::NeedsAttention)
    );
}

// T-007: the household reports its worst device status, and no devices is None.
#[test]
fn t007_household_reports_worst_status() {
    assert_eq!(
        household_status(
            &[protected_snapshot(1), needs_attention_snapshot(2)],
            ts(NOW),
            &thresholds(),
        ),
        Some(HouseholdStatus::NeedsAttention)
    );

    assert_eq!(
        household_status(
            &[needs_attention_snapshot(1), action_needed_snapshot(2)],
            ts(NOW),
            &thresholds(),
        ),
        Some(HouseholdStatus::ActionNeeded)
    );

    assert_eq!(household_status(&[], ts(NOW), &thresholds()), None);
}

// T-008: revoked devices have no status and never contribute to the household.
#[test]
fn t008_revoked_devices_have_no_status() {
    assert_eq!(
        device_status(&revoked_snapshot(1), ts(NOW), &thresholds()),
        None
    );

    assert_eq!(
        household_status(&[revoked_snapshot(1)], ts(NOW), &thresholds()),
        None
    );

    assert_eq!(
        household_status(
            &[revoked_snapshot(1), protected_snapshot(2)],
            ts(NOW),
            &thresholds(),
        ),
        Some(HouseholdStatus::Protected)
    );
}

// T-009: an enrollment token can only be consumed once.
#[test]
fn t009_enrollment_token_is_single_use() {
    let mut token = EnrollmentToken::issue("enroll-code", household_id(1), ts(NOW), 60);

    assert_eq!(token.expires_at(), ts(NOW + 60));
    assert!(!token.is_expired(ts(NOW)));
    assert!(!token.is_consumed());

    assert!(
        token.consume(ts(NOW)).is_ok(),
        "first consume should succeed"
    );
    assert!(token.is_consumed());

    assert!(matches!(
        token.consume(ts(NOW)),
        Err(FleetError::TokenAlreadyConsumed)
    ));
}

// T-032: expiry is a strict boundary at `issued_at + ttl`, and a failed
// consume must not mark the token consumed.
#[test]
fn t032_enrollment_token_expiry_boundary() {
    let mut token = EnrollmentToken::issue("enroll-code", household_id(1), ts(NOW), 60);

    assert!(!token.is_expired(ts(NOW + 59)));
    assert!(token.is_expired(ts(NOW + 60)));

    assert!(matches!(
        token.consume(ts(NOW + 60)),
        Err(FleetError::TokenExpired)
    ));
    assert!(matches!(
        token.consume(ts(NOW + 61)),
        Err(FleetError::TokenExpired)
    ));

    assert!(!token.is_consumed());
}

// T-031: heartbeats must be strictly newer than the last one, must belong to
// the device, and are rejected once the device is revoked.
#[test]
fn t031_heartbeat_monotonicity_and_revocation() {
    let id = device_id(1);
    let mut device = Device::enroll(id, household_id(2), "Laptop", device_key(3), ts(NOW));

    assert!(
        device
            .record_heartbeat(&Heartbeat::new(id, ts(NOW)), ts(NOW))
            .is_ok()
    );
    assert_eq!(device.last_heartbeat_at(), Some(ts(NOW)));

    assert!(matches!(
        device.record_heartbeat(&Heartbeat::new(id, ts(NOW)), ts(NOW + 1)),
        Err(FleetError::HeartbeatOutOfOrder)
    ));

    assert!(matches!(
        device.record_heartbeat(&Heartbeat::new(id, ts(NOW - 1)), ts(NOW + 2)),
        Err(FleetError::HeartbeatOutOfOrder)
    ));

    assert!(
        device
            .record_heartbeat(&Heartbeat::new(id, ts(NOW + 10)), ts(NOW + 10))
            .is_ok()
    );
    assert_eq!(device.last_heartbeat_at(), Some(ts(NOW + 10)));

    assert!(matches!(
        device.record_heartbeat(&Heartbeat::new(device_id(9), ts(NOW + 20)), ts(NOW + 20)),
        Err(FleetError::HeartbeatDeviceMismatch)
    ));

    assert!(device.revoke(ts(NOW + 30)).is_ok());
    assert!(device.is_revoked());

    assert!(matches!(
        device.record_heartbeat(&Heartbeat::new(id, ts(NOW + 40)), ts(NOW + 40)),
        Err(FleetError::DeviceRevoked)
    ));
}

// Enrollment seeds the device: it has been seen at enrollment time, has no
// heartbeat yet, and carries the supplied identity and key. Revocation is
// idempotent: a second revoke succeeds and leaves the device revoked.
#[test]
fn enrollment_initial_state_and_revocation() {
    let key = device_key(7);
    let mut device = Device::enroll(device_id(1), household_id(2), "Laptop", key, ts(NOW));

    assert_eq!(device.id(), device_id(1));
    assert_eq!(device.household_id(), household_id(2));
    assert_eq!(device.name(), "Laptop");
    assert_eq!(device.key().as_bytes(), &[7u8; 32]);
    assert_eq!(device.last_seen_at(), Some(ts(NOW)));
    assert_eq!(device.last_heartbeat_at(), None);
    assert!(!device.is_revoked());

    assert!(device.revoke(ts(NOW)).is_ok());
    assert!(device.is_revoked());

    // Revocation is idempotent.
    assert!(device.revoke(ts(NOW + 1)).is_ok());
    assert!(device.is_revoked());
}
