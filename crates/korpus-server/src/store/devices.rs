//! Device persistence: enrollment, lookup, heartbeats, and revocation.

use korpus_domain::fleet::{Device, Heartbeat};
use korpus_domain::shared::{DeviceId, DeviceKey, HouseholdId, Timestamp};
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use super::audit::insert_audit;
use super::tokens::{diagnose_token, hash_code};
use super::{Store, StoreError, database_error, fixed_bytes, hex};

/// Every column needed to rebuild a [`Device`] from a row.
const SELECT_DEVICE_BY_ID: &str = "SELECT id, household_id, name, public_key, enrolled_at, \
     last_seen_at, last_heartbeat_at, revoked_at FROM devices WHERE id = ?";

/// Every device in a household, oldest enrollment first.
const SELECT_DEVICES_BY_HOUSEHOLD: &str = "SELECT id, household_id, name, public_key, \
     enrolled_at, last_seen_at, last_heartbeat_at, revoked_at FROM devices \
     WHERE household_id = ? ORDER BY enrolled_at, id";

impl Store {
    /// Enrolls a device by consuming `code` in one transaction.
    ///
    /// The conditional `UPDATE` consumes the token only when it is unconsumed
    /// and unexpired, and exactly one affected row is required before the
    /// device is inserted. Two concurrent calls with the same code therefore
    /// produce exactly one device; the loser observes
    /// [`StoreError::TokenAlreadyConsumed`] and its transaction is rolled back.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::TokenUnknown`], [`StoreError::TokenExpired`], or
    /// [`StoreError::TokenAlreadyConsumed`] when the code is not usable, or
    /// [`StoreError::Database`] when the write fails. No device is created on
    /// any error.
    pub async fn enroll_with_token(
        &self,
        code: &str,
        name: &str,
        public_key: &[u8; 32],
        now: Timestamp,
    ) -> Result<Device, StoreError> {
        let code_hash = hash_code(code);
        let device_id = random_device_id()?;
        let now_secs = now.as_secs();

        let mut transaction = self.pool.begin().await.map_err(database_error)?;

        let consumed = sqlx::query(
            "UPDATE enrollment_tokens \
             SET consumed_at = ?, consumed_by_device_id = ? \
             WHERE code_hash = ? AND consumed_at IS NULL AND expires_at > ?",
        )
        .bind(now_secs)
        .bind(device_id.as_bytes().as_slice())
        .bind(code_hash.as_slice())
        .bind(now_secs)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;

        if consumed.rows_affected() == 0 {
            let error = diagnose_token(&mut transaction, &code_hash).await?;
            transaction.rollback().await.map_err(database_error)?;
            return Err(error);
        }

        if consumed.rows_affected() > 1 {
            transaction.rollback().await.map_err(database_error)?;
            return Err(StoreError::Database(
                "the enrollment code matched more than one token".into(),
            ));
        }

        let household_id: Vec<u8> =
            sqlx::query_scalar("SELECT household_id FROM enrollment_tokens WHERE code_hash = ?")
                .bind(code_hash.as_slice())
                .fetch_one(&mut *transaction)
                .await
                .map_err(database_error)?;
        let household_id = HouseholdId::from_bytes(fixed_bytes("household id", &household_id)?);

        sqlx::query(
            "INSERT INTO devices (id, household_id, name, public_key, enrolled_at, last_seen_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(device_id.as_bytes().as_slice())
        .bind(household_id.as_bytes().as_slice())
        .bind(name)
        .bind(public_key.as_slice())
        .bind(now_secs)
        .bind(now_secs)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;

        transaction.commit().await.map_err(database_error)?;

        Ok(Device::enroll(
            device_id,
            household_id,
            name,
            DeviceKey::from_bytes(*public_key),
            now,
        ))
    }

    /// Finds a device by identity.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] when the read fails or the stored row
    /// cannot be decoded.
    pub async fn find_device(&self, id: DeviceId) -> Result<Option<Device>, StoreError> {
        let row = sqlx::query(SELECT_DEVICE_BY_ID)
            .bind(id.as_bytes().as_slice())
            .fetch_optional(&self.pool)
            .await
            .map_err(database_error)?;
        row.as_ref().map(decode_device).transpose()
    }

    /// Lists every device in a household, including revoked devices, oldest
    /// enrollment first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] when the read fails or a stored row
    /// cannot be decoded.
    pub async fn list_devices(&self, household_id: HouseholdId) -> Result<Vec<Device>, StoreError> {
        let rows = sqlx::query(SELECT_DEVICES_BY_HOUSEHOLD)
            .bind(household_id.as_bytes().as_slice())
            .fetch_all(&self.pool)
            .await
            .map_err(database_error)?;
        rows.iter().map(decode_device).collect()
    }

    /// Records a heartbeat from `device_id` and returns the updated device.
    ///
    /// The heartbeat must belong to the authenticated device and must be
    /// strictly newer than the last accepted one. Revocation is enforced here,
    /// at effect time: a revoked device is refused even though the caller may
    /// already hold an earlier `Device` value. The accepted send time is
    /// persisted, so a replay is still refused after a restart.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::HeartbeatDeviceMismatch`] when the heartbeat names
    /// another device, [`StoreError::DeviceUnknown`] when the device does not
    /// exist, [`StoreError::DeviceRevoked`] when it has been revoked,
    /// [`StoreError::HeartbeatOutOfOrder`] when the send time is not newer, or
    /// [`StoreError::Database`] when the write fails.
    pub async fn record_heartbeat(
        &self,
        device_id: DeviceId,
        heartbeat: &Heartbeat,
        now: Timestamp,
    ) -> Result<Device, StoreError> {
        if heartbeat.device_id() != device_id {
            return Err(StoreError::HeartbeatDeviceMismatch);
        }

        let sent_at = heartbeat.sent_at().as_secs();
        let mut transaction = self.pool.begin().await.map_err(database_error)?;

        let updated = sqlx::query(
            "UPDATE devices SET last_seen_at = ?, last_heartbeat_at = ? \
             WHERE id = ? AND revoked_at IS NULL \
             AND (last_heartbeat_at IS NULL OR last_heartbeat_at < ?)",
        )
        .bind(now.as_secs())
        .bind(sent_at)
        .bind(device_id.as_bytes().as_slice())
        .bind(sent_at)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;

        if updated.rows_affected() == 0 {
            let error = diagnose_heartbeat(&mut transaction, device_id, sent_at).await?;
            transaction.rollback().await.map_err(database_error)?;
            return Err(error);
        }

        if updated.rows_affected() > 1 {
            transaction.rollback().await.map_err(database_error)?;
            return Err(StoreError::Database(
                "the heartbeat update matched more than one device".into(),
            ));
        }

        let device = select_device(&mut transaction, device_id)
            .await?
            .ok_or_else(|| StoreError::Database("the updated device disappeared".into()))?;

        transaction.commit().await.map_err(database_error)?;
        Ok(device)
    }

    /// Revokes a device in `household_id` and returns its updated state.
    ///
    /// The first revocation records `device_revoked` against `actor` and keeps
    /// `now` as the revocation instant. Revoking an already-revoked device is
    /// idempotent: it returns the device unchanged and writes no second audit
    /// entry. A device belonging to another household is treated as unknown.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::DeviceUnknown`] when the device does not exist in
    /// `household_id`, or [`StoreError::Database`] when the write fails.
    pub async fn revoke_device(
        &self,
        household_id: HouseholdId,
        id: DeviceId,
        now: Timestamp,
        actor: &str,
    ) -> Result<Device, StoreError> {
        let mut transaction = self.pool.begin().await.map_err(database_error)?;

        let updated = sqlx::query(
            "UPDATE devices SET revoked_at = ? \
             WHERE id = ? AND household_id = ? AND revoked_at IS NULL",
        )
        .bind(now.as_secs())
        .bind(id.as_bytes().as_slice())
        .bind(household_id.as_bytes().as_slice())
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;

        let Some(device) = select_device(&mut transaction, id).await? else {
            transaction.rollback().await.map_err(database_error)?;
            return Err(StoreError::DeviceUnknown);
        };
        if device.household_id() != household_id {
            transaction.rollback().await.map_err(database_error)?;
            return Err(StoreError::DeviceUnknown);
        }

        if updated.rows_affected() == 1 {
            let target = format!("device:{}", hex(id.as_bytes()));
            insert_audit(
                &mut transaction,
                device.household_id(),
                actor,
                "device_revoked",
                &target,
                now,
            )
            .await?;
        }

        transaction.commit().await.map_err(database_error)?;
        Ok(device)
    }
}

/// Chooses the refusal for a heartbeat that could not be recorded.
async fn diagnose_heartbeat(
    connection: &mut sqlx::SqliteConnection,
    device_id: DeviceId,
    sent_at: i64,
) -> Result<StoreError, StoreError> {
    let row = sqlx::query("SELECT revoked_at, last_heartbeat_at FROM devices WHERE id = ?")
        .bind(device_id.as_bytes().as_slice())
        .fetch_optional(connection)
        .await
        .map_err(database_error)?;

    let Some(row) = row else {
        return Ok(StoreError::DeviceUnknown);
    };

    let revoked_at: Option<i64> = row.try_get("revoked_at").map_err(database_error)?;
    if revoked_at.is_some() {
        return Ok(StoreError::DeviceRevoked);
    }

    let last_heartbeat_at: Option<i64> =
        row.try_get("last_heartbeat_at").map_err(database_error)?;
    if last_heartbeat_at.is_some_and(|last| last >= sent_at) {
        return Ok(StoreError::HeartbeatOutOfOrder);
    }

    Ok(StoreError::Database(
        "the heartbeat update matched no rows for an eligible device".into(),
    ))
}

/// Loads a device from the given connection.
async fn select_device(
    connection: &mut sqlx::SqliteConnection,
    id: DeviceId,
) -> Result<Option<Device>, StoreError> {
    let row = sqlx::query(SELECT_DEVICE_BY_ID)
        .bind(id.as_bytes().as_slice())
        .fetch_optional(connection)
        .await
        .map_err(database_error)?;
    row.as_ref().map(decode_device).transpose()
}

/// Rebuilds a [`Device`] from a stored row.
///
/// The domain deliberately has no persistence constructor, so the row is
/// replayed through the public aggregate API in the order the transitions
/// happened: enroll at `enrolled_at`, record the newest accepted heartbeat
/// using the stored `last_heartbeat_at` as its send time and `last_seen_at` as
/// the observation time, then revoke at `revoked_at`. The result is compared
/// against the row so an inconsistent row is reported rather than silently
/// returned in the wrong state.
fn decode_device(row: &SqliteRow) -> Result<Device, StoreError> {
    let id: Vec<u8> = row.try_get("id").map_err(database_error)?;
    let household_id: Vec<u8> = row.try_get("household_id").map_err(database_error)?;
    let name: String = row.try_get("name").map_err(database_error)?;
    let public_key: Vec<u8> = row.try_get("public_key").map_err(database_error)?;
    let enrolled_at: i64 = row.try_get("enrolled_at").map_err(database_error)?;
    let last_seen_at: Option<i64> = row.try_get("last_seen_at").map_err(database_error)?;
    let last_heartbeat_at: Option<i64> =
        row.try_get("last_heartbeat_at").map_err(database_error)?;
    let revoked_at: Option<i64> = row.try_get("revoked_at").map_err(database_error)?;

    let id = DeviceId::from_bytes(fixed_bytes("device id", &id)?);
    let household_id = HouseholdId::from_bytes(fixed_bytes("household id", &household_id)?);
    let key = DeviceKey::from_bytes(fixed_bytes("device public key", &public_key)?);

    let mut device = Device::enroll(
        id,
        household_id,
        name,
        key,
        Timestamp::from_secs(enrolled_at),
    );

    if let (Some(heartbeat_at), Some(seen_at)) = (last_heartbeat_at, last_seen_at) {
        let heartbeat = Heartbeat::new(id, Timestamp::from_secs(heartbeat_at));
        device
            .record_heartbeat(&heartbeat, Timestamp::from_secs(seen_at))
            .map_err(|error| {
                StoreError::Database(format!("stored heartbeat state is invalid: {error}"))
            })?;
    }

    if let Some(revoked_at) = revoked_at {
        device
            .revoke(Timestamp::from_secs(revoked_at))
            .map_err(|error| {
                StoreError::Database(format!("stored revocation state is invalid: {error}"))
            })?;
    }

    if device.last_seen_at() != last_seen_at.map(Timestamp::from_secs)
        || device.last_heartbeat_at() != last_heartbeat_at.map(Timestamp::from_secs)
        || device.revoked_at() != revoked_at.map(Timestamp::from_secs)
    {
        return Err(StoreError::Database(
            "the stored device state cannot be reproduced through the domain API".into(),
        ));
    }

    Ok(device)
}

/// Generates an opaque 16-byte device identity.
fn random_device_id() -> Result<DeviceId, StoreError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|error| StoreError::Database(format!("failed to read randomness: {error}")))?;
    Ok(DeviceId::from_bytes(bytes))
}
