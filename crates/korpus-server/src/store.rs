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
//!
//! The public surface lives here; the implementation is split across child
//! modules by aggregate: device, token, user, and audit persistence.

use std::fmt;
use std::time::Duration;

use korpus_domain::shared::{HouseholdId, Timestamp};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};

mod audit;
mod devices;
mod scan_reports;
mod tokens;
mod users;

pub use audit::AuditEntry;
pub use users::UserRecord;

/// Connections kept in the pool. SQLite allows one writer at a time, so a
/// handful of connections is enough for the dashboard and the request path.
const MAX_CONNECTIONS: u32 = 5;

/// How long a connection waits for a competing writer before returning
/// `SQLITE_BUSY`.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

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
