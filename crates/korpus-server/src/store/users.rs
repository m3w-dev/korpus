//! Administrative-account persistence and lockout state.

use korpus_domain::shared::{HouseholdId, Timestamp};
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use super::{Store, StoreError, database_error};

/// Loads an administrative account by username.
const SELECT_USER_BY_USERNAME: &str = "SELECT id, username, password_hash, role, \
     failed_attempts, locked_until FROM users WHERE username = ? AND disabled_at IS NULL";

/// Loads an administrative account by row identity.
const SELECT_USER_BY_ID: &str = "SELECT id, username, password_hash, role, \
     failed_attempts, locked_until FROM users WHERE id = ? AND disabled_at IS NULL";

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

impl Store {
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
