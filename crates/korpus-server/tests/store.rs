//! Behavioural tests for the `korpus-server` SQLite store.
//!
//! Every test opens a real file inside a [`TempDir`]: concurrent enrollment,
//! restart persistence, and WAL durability cannot be exercised against
//! in-memory SQLite. Time is fixed at [`NOW`]; there are no sleeps or real
//! clock reads.

use std::sync::Arc;

use korpus_domain::fleet::{Device, Heartbeat};
use korpus_domain::shared::{DeviceId, HouseholdId, Timestamp};
use korpus_server::store::{AuditEntry, Store, StoreError};
use tempfile::TempDir;
use tokio::sync::Barrier;

/// Fixed clock used by every test.
const NOW: i64 = 1_000_000;
/// The setup code used by the enrollment tests.
const CODE: &str = "ABC123";
/// The public key the primary test device enrolls with.
const KEY: [u8; 32] = [7u8; 32];

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_secs(secs)
}

fn household_id() -> HouseholdId {
    HouseholdId::from_bytes([1u8; 16])
}

fn db_path(dir: &TempDir) -> String {
    dir.path()
        .join("korpus.sqlite")
        .to_str()
        .expect("the temporary path is valid UTF-8")
        .to_owned()
}

async fn open_store(dir: &TempDir) -> Store {
    Store::open(&db_path(dir)).await.expect("open the store")
}

async fn setup_store(dir: &TempDir) -> Store {
    let store = open_store(dir).await;
    store
        .ensure_household(household_id(), ts(NOW))
        .await
        .expect("ensure the household");
    // The contract says ensure_household is idempotent.
    store
        .ensure_household(household_id(), ts(NOW))
        .await
        .expect("ensure the household a second time");
    store
}

async fn issue_token(store: &Store) {
    store
        .issue_enrollment_token(household_id(), CODE, ts(NOW), 900, "admin")
        .await
        .expect("issue an enrollment token");
}

async fn enroll_laptop(store: &Store) -> Device {
    store
        .enroll_with_token(CODE, "Laptop", &KEY, ts(NOW))
        .await
        .expect("enroll the laptop")
}

fn actions(entries: &[AuditEntry]) -> Vec<&str> {
    entries.iter().map(|entry| entry.action.as_str()).collect()
}

// T-011: enrollment happy path. The device is persisted with its key and name,
// can be found and listed, and the token row stores only a 32-byte hash plus a
// consumption instant.
#[tokio::test(flavor = "multi_thread")]
async fn t_011_enroll_happy_path() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = setup_store(&dir).await;
    issue_token(&store).await;

    let device = enroll_laptop(&store).await;
    assert_eq!(device.name(), "Laptop");
    assert_eq!(device.key().as_bytes(), &KEY);
    assert_eq!(device.household_id(), household_id());

    let found = store
        .find_device(device.id())
        .await
        .expect("find the enrolled device")
        .expect("the enrolled device exists");
    assert_eq!(found, device);

    let listed = store
        .list_devices(household_id())
        .await
        .expect("list the household devices");
    assert_eq!(listed, vec![device]);

    let code_hash: Vec<u8> = sqlx::query_scalar("SELECT code_hash FROM enrollment_tokens LIMIT 1")
        .fetch_one(store.pool())
        .await
        .expect("read the stored code hash");
    let consumed_at: Option<i64> =
        sqlx::query_scalar("SELECT consumed_at FROM enrollment_tokens LIMIT 1")
            .fetch_one(store.pool())
            .await
            .expect("read the token's consumed_at");

    assert_eq!(
        code_hash.len(),
        32,
        "the token table must store a 32-byte SHA-256 digest"
    );
    assert_ne!(
        code_hash,
        CODE.as_bytes(),
        "the plaintext setup code must not be stored"
    );
    assert!(
        consumed_at.is_some(),
        "consuming the token must set consumed_at"
    );
}

// T-012: a setup code admits exactly one device; replaying it fails and does not
// create a second device.
#[tokio::test(flavor = "multi_thread")]
async fn t_012_reused_code_is_rejected() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = setup_store(&dir).await;
    issue_token(&store).await;
    enroll_laptop(&store).await;

    let reused = store
        .enroll_with_token(CODE, "Tablet", &[8u8; 32], ts(NOW))
        .await;

    assert!(matches!(reused, Err(StoreError::TokenAlreadyConsumed)));

    let devices = store
        .list_devices(household_id())
        .await
        .expect("list the household devices");
    assert_eq!(devices.len(), 1, "a rejected replay must not add a device");
}

// T-013: expiry is strict at issued_at + ttl_secs, and an expired code creates
// no device.
#[tokio::test(flavor = "multi_thread")]
async fn t_013_expired_code_is_rejected() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = setup_store(&dir).await;

    store
        .issue_enrollment_token(household_id(), CODE, ts(NOW), 60, "admin")
        .await
        .expect("issue a short-lived token");

    let expired = store
        .enroll_with_token(CODE, "Laptop", &KEY, ts(NOW + 60))
        .await;

    assert!(matches!(expired, Err(StoreError::TokenExpired)));

    let devices = store
        .list_devices(household_id())
        .await
        .expect("list the household devices");
    assert!(
        devices.is_empty(),
        "an expired code must not enroll a device"
    );
}

// Unknown code: a setup code that was never issued is rejected and creates no
// device.
#[tokio::test(flavor = "multi_thread")]
async fn t_unknown_code_is_rejected() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = setup_store(&dir).await;

    let unknown = store
        .enroll_with_token("NEVER-ISSUED", "Laptop", &KEY, ts(NOW))
        .await;

    assert!(matches!(unknown, Err(StoreError::TokenUnknown)));

    let devices = store
        .list_devices(household_id())
        .await
        .expect("list the household devices");
    assert!(
        devices.is_empty(),
        "an unknown code must not enroll a device"
    );
}

// T-014: atomic consumption. Eight tasks race on one setup code; exactly one
// wins and the other seven observe TokenAlreadyConsumed.
#[tokio::test(flavor = "multi_thread")]
async fn t_014_concurrent_enrollment_admits_one_device() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = setup_store(&dir).await;
    issue_token(&store).await;

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);

    for task in 0..8u8 {
        let store = store.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            let name = format!("Device {task}");
            let key = [task + 1; 32];
            barrier.wait().await;
            store.enroll_with_token(CODE, &name, &key, ts(NOW)).await
        }));
    }

    let mut successes = 0;
    let mut already_consumed = 0;

    for handle in handles {
        match handle.await.expect("the enrollment task must not panic") {
            Ok(_) => successes += 1,
            Err(error) => {
                assert!(
                    matches!(&error, StoreError::TokenAlreadyConsumed),
                    "a losing racer must fail with TokenAlreadyConsumed, got {error:?}"
                );
                already_consumed += 1;
            }
        }
    }

    assert_eq!(successes, 1, "exactly one racer must consume the code");
    assert_eq!(already_consumed, 7, "every other racer must be rejected");

    let devices = store
        .list_devices(household_id())
        .await
        .expect("list the household devices");
    assert_eq!(devices.len(), 1, "the race must create exactly one device");
}

// T-021: issuing a token and the first revocation are audited; a second,
// idempotent revocation adds no duplicate audit entry.
#[tokio::test(flavor = "multi_thread")]
async fn t_021_enrollment_and_revocation_are_audited() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = setup_store(&dir).await;
    issue_token(&store).await;
    let device = enroll_laptop(&store).await;

    let first = store
        .revoke_device(device.id(), ts(NOW + 1), "admin")
        .await
        .expect("revoke the device");
    let second = store
        .revoke_device(device.id(), ts(NOW + 2), "admin")
        .await
        .expect("revoking an already-revoked device succeeds");

    assert!(first.is_revoked());
    assert_eq!(first.revoked_at(), Some(ts(NOW + 1)));
    assert_eq!(
        second.revoked_at(),
        first.revoked_at(),
        "a repeated revoke must keep the original revocation instant"
    );

    let entries = store
        .audit_entries(household_id())
        .await
        .expect("read the audit trail");

    let issued: Vec<&AuditEntry> = entries
        .iter()
        .filter(|entry| entry.action == "enrollment_token_issued")
        .collect();
    assert_eq!(
        issued.len(),
        1,
        "the token issue must be audited exactly once"
    );
    assert_eq!(issued[0].actor, "admin");
    assert_eq!(issued[0].at, ts(NOW));

    let revoked: Vec<&AuditEntry> = entries
        .iter()
        .filter(|entry| entry.action == "device_revoked")
        .collect();
    assert_eq!(
        revoked.len(),
        1,
        "only the first revoke may write an audit entry"
    );
    assert_eq!(revoked[0].actor, "admin");
    assert_eq!(revoked[0].at, ts(NOW + 1));

    let all_actions = actions(&entries);
    assert!(all_actions.contains(&"enrollment_token_issued"));
    assert!(all_actions.contains(&"device_revoked"));
}

// T-033: revocation is enforced at heartbeat time, not merely returned to a
// caller that already holds a device.
#[tokio::test(flavor = "multi_thread")]
async fn t_033_revocation_takes_effect_at_heartbeat_time() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = setup_store(&dir).await;
    issue_token(&store).await;
    let device = enroll_laptop(&store).await;

    store
        .revoke_device(device.id(), ts(NOW + 1), "admin")
        .await
        .expect("revoke the device");

    let heartbeat = Heartbeat::new(device.id(), ts(NOW + 2));
    let result = store
        .record_heartbeat(device.id(), &heartbeat, ts(NOW + 2))
        .await;
    assert!(matches!(result, Err(StoreError::DeviceRevoked)));

    let found = store
        .find_device(device.id())
        .await
        .expect("find the revoked device")
        .expect("the device still exists");
    assert!(found.is_revoked());
    assert_eq!(found.revoked_at(), Some(ts(NOW + 1)));
}

// T-034: accepted heartbeat state survives a store restart, so a replayed
// heartbeat remains out of order and a newer one still advances.
#[tokio::test(flavor = "multi_thread")]
async fn t_034_heartbeat_state_survives_restart() {
    let dir = TempDir::new().expect("create a temporary directory");

    let device_id;
    {
        let store = setup_store(&dir).await;
        issue_token(&store).await;
        let device = enroll_laptop(&store).await;
        device_id = device.id();

        let heartbeat = Heartbeat::new(device_id, ts(NOW + 10));
        store
            .record_heartbeat(device_id, &heartbeat, ts(NOW + 10))
            .await
            .expect("record the first heartbeat");
    }

    let store = open_store(&dir).await;

    let replay = store
        .record_heartbeat(
            device_id,
            &Heartbeat::new(device_id, ts(NOW + 10)),
            ts(NOW + 10),
        )
        .await;
    assert!(
        matches!(replay, Err(StoreError::HeartbeatOutOfOrder)),
        "a replayed heartbeat must remain out of order after restart"
    );

    let newer = store
        .record_heartbeat(
            device_id,
            &Heartbeat::new(device_id, ts(NOW + 11)),
            ts(NOW + 11),
        )
        .await
        .expect("a newer heartbeat must be accepted after restart");
    assert_eq!(newer.last_heartbeat_at(), Some(ts(NOW + 11)));

    let found = store
        .find_device(device_id)
        .await
        .expect("find the device after restart")
        .expect("the device persisted");
    assert_eq!(found.last_heartbeat_at(), Some(ts(NOW + 11)));
}

// T-035: the store enables WAL, FULL synchronous durability, and a non-zero
// busy timeout.
#[tokio::test(flavor = "multi_thread")]
async fn t_035_durability_settings_are_applied() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = setup_store(&dir).await;

    let pool = store.pool();

    let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(pool)
        .await
        .expect("read journal_mode");
    let synchronous: i64 = sqlx::query_scalar("PRAGMA synchronous")
        .fetch_one(pool)
        .await
        .expect("read synchronous");
    let busy_timeout: i64 = sqlx::query_scalar("PRAGMA busy_timeout")
        .fetch_one(pool)
        .await
        .expect("read busy_timeout");

    assert_eq!(
        journal_mode.to_ascii_lowercase(),
        "wal",
        "the database must be in WAL mode"
    );
    assert_eq!(synchronous, 2, "synchronous must be FULL (2)");
    assert!(
        busy_timeout > 0,
        "the store must install a non-zero busy timeout"
    );
}

// T-036: heartbeat acceptance is atomic and ordered; a duplicate send time is
// rejected, and unknown-device errors are distinguished from mismatches.
#[tokio::test(flavor = "multi_thread")]
async fn t_036_heartbeat_is_ordered_and_device_scoped() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = setup_store(&dir).await;
    issue_token(&store).await;
    let device = enroll_laptop(&store).await;

    let first = store
        .record_heartbeat(
            device.id(),
            &Heartbeat::new(device.id(), ts(NOW + 5)),
            ts(NOW + 5),
        )
        .await
        .expect("the first heartbeat is accepted");
    assert_eq!(first.last_heartbeat_at(), Some(ts(NOW + 5)));

    let duplicate = store
        .record_heartbeat(
            device.id(),
            &Heartbeat::new(device.id(), ts(NOW + 5)),
            ts(NOW + 6),
        )
        .await;
    assert!(
        matches!(duplicate, Err(StoreError::HeartbeatOutOfOrder)),
        "a heartbeat must be strictly newer than the last accepted one"
    );

    let other_device_id = DeviceId::from_bytes([9u8; 16]);
    let mismatch = store
        .record_heartbeat(
            device.id(),
            &Heartbeat::new(other_device_id, ts(NOW + 6)),
            ts(NOW + 6),
        )
        .await;
    assert!(
        matches!(mismatch, Err(StoreError::HeartbeatDeviceMismatch)),
        "a heartbeat whose device id differs from the authenticated device must be a mismatch"
    );

    let unknown_device_id = DeviceId::from_bytes([8u8; 16]);
    let unknown = store
        .record_heartbeat(
            unknown_device_id,
            &Heartbeat::new(unknown_device_id, ts(NOW + 7)),
            ts(NOW + 7),
        )
        .await;
    assert!(
        matches!(unknown, Err(StoreError::DeviceUnknown)),
        "a heartbeat for an unknown device must be reported as unknown"
    );
}
