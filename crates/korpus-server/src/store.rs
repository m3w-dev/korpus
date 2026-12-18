//! SQLite persistence for households, enrollment, devices, and audit history.
//!
//! The store is the Fleet context's adapter. It owns the atomicity that the
//! domain cannot: a setup code is consumed and its device inserted in one
//! transaction, and a heartbeat update is conditional on the stored state so
//! the database, not a stale in-memory `Device`, decides whether a request is
//! still authorized.
//!
//! Only the SHA-256 digest of a setup code is persisted. The plaintext code is
//! held in memory only long enough to show it once to the household admin.

use std::fmt;
use std::time::Duration;

use korpus_domain::fleet::{Device, Heartbeat};
use korpus_domain::shared::{DeviceId, DeviceKey, HouseholdId, Timestamp};
use sha2::{Digest, Sha256};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteRow, SqliteSynchronous,
};
use sqlx::{Row, SqlitePool};

/// Connections kept in the pool. SQLite allows one writer at a time, so a
/// handful of connections is enough for the dashboard and the request path.
const MAX_CONNECTIONS: u32 = 5;

/// How long a connection waits for a competing writer before returning
/// `SQLITE_BUSY`.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Every column needed to rebuild a [`Device`] from a row.
const SELECT_DEVICE_BY_ID: &str = "SELECT id, household_id, name, public_key, enrolled_at, \
     last_seen_at, last_heartbeat_at, revoked_at FROM devices WHERE id = ?";

/// Every device in a household, oldest enrollment first.
const SELECT_DEVICES_BY_HOUSEHOLD: &str = "SELECT id, household_id, name, public_key, \
     enrolled_at, last_seen_at, last_heartbeat_at, revoked_at FROM devices \
     WHERE household_id = ? ORDER BY enrolled_at, id";

/// Loads an administrative account by username.
const SELECT_USER_BY_USERNAME: &str = "SELECT id, username, password_hash, role, \
     failed_attempts, locked_until FROM users WHERE username = ? AND disabled_at IS NULL";

/// Loads an administrative account by row identity.
const SELECT_USER_BY_ID: &str = "SELECT id, username, password_hash, role, \
     failed_attempts, locked_until FROM users WHERE id = ? AND disabled_at IS NULL";

/// A handle to the server's SQLite database.
///
/// Cloning a store clones a handle to the same pool; every clone reads and
/// writes the same database.
#[derive(Clone)]
pub struct Store {
    pool: SqlitePool,
}

impl Store {
    /// Opens (creating when necessary) the SQLite database at `path` and applies
    /// every embedded migration.
    ///
    /// Journalling, durability, the busy timeout, and foreign-key enforcement
    /// are connection options, so every pooled connection gets them; behavior
    /// does not depend on which connection serves a request.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] when the database cannot be opened or a
    /// migration fails.
    pub async fn open(path: &str) -> Result<Self, StoreError> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .busy_timeout(BUSY_TIMEOUT)
            .foreign_keys(true);

        let pool = SqlitePoolOptions::new()
            .max_connections(MAX_CONNECTIONS)
            .connect_with(options)
            .await
            .map_err(database_error)?;

        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(database_error)?;

        Ok(Self { pool })
    }

    /// Returns the underlying connection pool.
    ///
    /// Exposed for the dashboard's read-only queries and for schema-level
    /// health checks.
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Ensures the household row exists, keeping the first creation instant.
    ///
    /// Calling this more than once for the same household is safe.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] when the write fails.
    pub async fn ensure_household(
        &self,
        id: HouseholdId,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO households (id, created_at) VALUES (?, ?) ON CONFLICT(id) DO NOTHING",
        )
        .bind(id.as_bytes().as_slice())
        .bind(now.as_secs())
        .execute(&self.pool)
        .await
        .map_err(database_error)?;
        Ok(())
    }

    /// Returns the household the server belongs to, creating one when the
    /// database has none.
    ///
    /// The oldest household is authoritative. When no household exists, a fresh
    /// 16-byte random identity is generated, inserted with `now` as its
    /// creation instant, and returned.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] when the read fails, randomness cannot
    /// be read, or the insert fails.
    pub async fn default_household(&self, now: Timestamp) -> Result<HouseholdId, StoreError> {
        let existing: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT id FROM households ORDER BY created_at, id LIMIT 1")
                .fetch_optional(&self.pool)
                .await
                .map_err(database_error)?;

        if let Some(id) = existing {
            return Ok(HouseholdId::from_bytes(fixed_bytes("household id", &id)?));
        }

        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes)
            .map_err(|error| StoreError::Database(format!("failed to read randomness: {error}")))?;
        let household_id = HouseholdId::from_bytes(bytes);
        self.ensure_household(household_id, now).await?;
        Ok(household_id)
    }

    /// Issues a single-use enrollment token for `household_id`.
    ///
    /// Only `SHA-256(code)` is stored, the token expires strictly at
    /// `now + ttl_secs`, and the issue is audited against `actor`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] when the household is unknown, the code
    /// was already issued, or the write fails.
    pub async fn issue_enrollment_token(
        &self,
        household_id: HouseholdId,
        code: &str,
        now: Timestamp,
        ttl_secs: i64,
        actor: &str,
    ) -> Result<(), StoreError> {
        let code_hash = hash_code(code);
        let expires_at = now.as_secs().saturating_add(ttl_secs);
        let target = format!("enrollment_token:{}", hex(&code_hash));

        let mut transaction = self.pool.begin().await.map_err(database_error)?;

        sqlx::query(
            "INSERT INTO enrollment_tokens (code_hash, household_id, created_at, expires_at) \
             VALUES (?, ?, ?, ?)",
        )
        .bind(code_hash.as_slice())
        .bind(household_id.as_bytes().as_slice())
        .bind(now.as_secs())
        .bind(expires_at)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;

        insert_audit(
            &mut transaction,
            household_id,
            actor,
            "enrollment_token_issued",
            &target,
            now,
        )
        .await?;

        transaction.commit().await.map_err(database_error)?;
        Ok(())
    }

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

    /// Creates or updates an administrative account, keyed by `username`.
    ///
    /// The Argon2 PHC string is stored verbatim; this method never hashes or
    /// re-hashes the password. An update replaces the stored hash and clears
    /// the failed-attempt counter and any active lockout, so a password change
    /// immediately restores a usable account.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] when the household is unknown or the
    /// write fails.
    pub async fn set_admin_password(
        &self,
        household_id: HouseholdId,
        username: &str,
        password_hash: &str,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO users (household_id, username, password_hash, created_at) \
             VALUES (?, ?, ?, ?) \
             ON CONFLICT(username) DO UPDATE SET \
             password_hash = excluded.password_hash, \
             failed_attempts = 0, \
             locked_until = NULL, \
             disabled_at = NULL",
        )
        .bind(household_id.as_bytes().as_slice())
        .bind(username)
        .bind(password_hash)
        .bind(now.as_secs())
        .execute(&self.pool)
        .await
        .map_err(database_error)?;
        Ok(())
    }

    /// Finds an administrative account by its unique username.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] when the read fails or the stored row
    /// cannot be decoded.
    pub async fn find_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<UserRecord>, StoreError> {
        let row = sqlx::query(SELECT_USER_BY_USERNAME)
            .bind(username)
            .fetch_optional(&self.pool)
            .await
            .map_err(database_error)?;
        row.as_ref().map(decode_user).transpose()
    }

    /// Finds an administrative account by its row identity.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] when the read fails or the stored row
    /// cannot be decoded.
    pub async fn find_user_by_id(&self, id: i64) -> Result<Option<UserRecord>, StoreError> {
        let row = sqlx::query(SELECT_USER_BY_ID)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(database_error)?;
        row.as_ref().map(decode_user).transpose()
    }

    /// Records one failed sign-in for `username`.
    ///
    /// An expired lockout is cleared before the counter is incremented, so a
    /// fresh sequence of failures must again reach `max_attempts` to lock the
    /// account. When the new count reaches `max_attempts`, the account is
    /// locked until `now + lock_secs`. Attempts against an unknown username are
    /// ignored.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] when the write fails.
    pub async fn record_failed_sign_in(
        &self,
        username: &str,
        now: Timestamp,
        max_attempts: u32,
        lock_secs: i64,
    ) -> Result<(), StoreError> {
        let now_secs = now.as_secs();
        let locked_until = now_secs.saturating_add(lock_secs);
        let mut transaction = self.pool.begin().await.map_err(database_error)?;

        sqlx::query(
            "UPDATE users SET failed_attempts = 0, locked_until = NULL \
             WHERE username = ? AND locked_until IS NOT NULL AND locked_until <= ?",
        )
        .bind(username)
        .bind(now_secs)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;

        sqlx::query(
            "UPDATE users SET \
             failed_attempts = failed_attempts + 1, \
             locked_until = CASE WHEN failed_attempts + 1 >= ? THEN ? ELSE locked_until END \
             WHERE username = ?",
        )
        .bind(i64::from(max_attempts))
        .bind(locked_until)
        .bind(username)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;

        transaction.commit().await.map_err(database_error)?;
        Ok(())
    }

    /// Clears the failed-attempt counter and any lockout for `username`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] when the write fails.
    pub async fn clear_failed_sign_ins(&self, username: &str) -> Result<(), StoreError> {
        sqlx::query("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE username = ?")
            .bind(username)
            .execute(&self.pool)
            .await
            .map_err(database_error)?;
        Ok(())
    }

    /// Reports whether `username` is currently locked out.
    ///
    /// A lock is active only while `locked_until` is strictly greater than
    /// `now`; the exact expiry instant is no longer locked. An unknown
    /// username is not locked.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] when the read fails.
    pub async fn is_locked(&self, username: &str, now: Timestamp) -> Result<bool, StoreError> {
        let locked_until = sqlx::query_scalar::<_, Option<i64>>(
            "SELECT locked_until FROM users WHERE username = ?",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await
        .map_err(database_error)?;
        Ok(locked_until
            .flatten()
            .is_some_and(|until| until > now.as_secs()))
    }

    /// Returns a household's audit trail in append order.
    ///
    /// Entries are append-only; callers never update or delete them.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] when the read fails.
    pub async fn audit_entries(
        &self,
        household_id: HouseholdId,
    ) -> Result<Vec<AuditEntry>, StoreError> {
        let rows = sqlx::query(
            "SELECT actor, action, target, at FROM audit_entries \
             WHERE household_id = ? ORDER BY id",
        )
        .bind(household_id.as_bytes().as_slice())
        .fetch_all(&self.pool)
        .await
        .map_err(database_error)?;

        rows.iter()
            .map(|row| {
                Ok(AuditEntry {
                    actor: row.try_get("actor").map_err(database_error)?,
                    action: row.try_get("action").map_err(database_error)?,
                    target: row.try_get("target").map_err(database_error)?,
                    at: Timestamp::from_secs(row.try_get("at").map_err(database_error)?),
                })
            })
            .collect()
    }
}

/// One append-only audit record, scoped to a household.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// The principal that performed the action.
    pub actor: String,
    /// The stable action name, such as `device_revoked`.
    pub action: String,
    /// The object the action targeted, such as `device:<hex id>`.
    pub target: String,
    /// The instant the action happened.
    pub at: Timestamp,
}

/// One administrative account as persisted in the `users` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRecord {
    /// The account's row identity.
    pub id: i64,
    /// The unique sign-in name.
    pub username: String,
    /// The Argon2 PHC string, stored verbatim.
    pub password_hash: String,
    /// The authorization role, `admin` by default.
    pub role: String,
    /// Consecutive failed sign-in attempts since the last success.
    pub failed_attempts: i64,
    /// The instant the account unlocks, when currently locked out.
    pub locked_until: Option<Timestamp>,
}

/// A refusal or failure from the SQLite store.
#[derive(Debug)]
pub enum StoreError {
    /// The presented setup code was never issued.
    TokenUnknown,
    /// The setup code's lifetime elapsed before enrollment.
    TokenExpired,
    /// The setup code was already consumed by an earlier enrollment.
    TokenAlreadyConsumed,
    /// The device id does not exist.
    DeviceUnknown,
    /// The device was revoked and may not authenticate.
    DeviceRevoked,
    /// The heartbeat is not newer than the last accepted heartbeat.
    HeartbeatOutOfOrder,
    /// The heartbeat belongs to a different device than the authenticated one.
    HeartbeatDeviceMismatch,
    /// The database rejected the operation.
    Database(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::TokenUnknown => "the enrollment code is unknown",
            Self::TokenExpired => "the enrollment code has expired",
            Self::TokenAlreadyConsumed => "the enrollment code has already been used",
            Self::DeviceUnknown => "the device is unknown",
            Self::DeviceRevoked => "the device has been revoked",
            Self::HeartbeatOutOfOrder => {
                "the heartbeat is not newer than the last accepted heartbeat"
            }
            Self::HeartbeatDeviceMismatch => "the heartbeat belongs to a different device",
            Self::Database(detail) => return write!(formatter, "database error: {detail}"),
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for StoreError {}

/// Chooses the refusal for a token that could not be consumed.
async fn diagnose_token(
    connection: &mut sqlx::SqliteConnection,
    code_hash: &[u8; 32],
) -> Result<StoreError, StoreError> {
    let row = sqlx::query("SELECT consumed_at FROM enrollment_tokens WHERE code_hash = ?")
        .bind(code_hash.as_slice())
        .fetch_optional(connection)
        .await
        .map_err(database_error)?;

    let Some(row) = row else {
        return Ok(StoreError::TokenUnknown);
    };

    let consumed_at: Option<i64> = row.try_get("consumed_at").map_err(database_error)?;
    if consumed_at.is_some() {
        return Ok(StoreError::TokenAlreadyConsumed);
    }

    // An unconsumed token that the conditional update refused is expired: the
    // update already checked `expires_at > now` inside this transaction.
    Ok(StoreError::TokenExpired)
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

/// Appends one audit entry inside the caller's transaction.
async fn insert_audit(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    household_id: HouseholdId,
    actor: &str,
    action: &str,
    target: &str,
    at: Timestamp,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO audit_entries (household_id, actor, action, target, at) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(household_id.as_bytes().as_slice())
    .bind(actor)
    .bind(action)
    .bind(target)
    .bind(at.as_secs())
    .execute(&mut **transaction)
    .await
    .map_err(database_error)?;
    Ok(())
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

/// Hashes a setup code; only this digest is persisted.
///
/// Codes are trimmed and ASCII-uppercased first so mixed-case or
/// whitespace-padded input matches the issued code.
fn hash_code(code: &str) -> [u8; 32] {
    let normalized = code.trim().to_ascii_uppercase();
    Sha256::digest(normalized.as_bytes()).into()
}

/// Generates an opaque 16-byte device identity.
fn random_device_id() -> Result<DeviceId, StoreError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|error| StoreError::Database(format!("failed to read randomness: {error}")))?;
    Ok(DeviceId::from_bytes(bytes))
}

/// Rebuilds a [`UserRecord`] from a stored row.
fn decode_user(row: &SqliteRow) -> Result<UserRecord, StoreError> {
    let locked_until: Option<i64> = row.try_get("locked_until").map_err(database_error)?;
    Ok(UserRecord {
        id: row.try_get("id").map_err(database_error)?,
        username: row.try_get("username").map_err(database_error)?,
        password_hash: row.try_get("password_hash").map_err(database_error)?,
        role: row.try_get("role").map_err(database_error)?,
        failed_attempts: row.try_get("failed_attempts").map_err(database_error)?,
        locked_until: locked_until.map(Timestamp::from_secs),
    })
}

/// Converts a stored blob to a fixed-size id or key.
fn fixed_bytes<const N: usize>(field: &str, bytes: &[u8]) -> Result<[u8; N], StoreError> {
    bytes
        .try_into()
        .map_err(|_| StoreError::Database(format!("the stored {field} must be {N} bytes")))
}

/// Lowercase hexadecimal, used for human-readable audit targets.
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";

    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    encoded
}

/// Wraps a lower-level failure as [`StoreError::Database`].
fn database_error(error: impl fmt::Display) -> StoreError {
    StoreError::Database(error.to_string())
}
