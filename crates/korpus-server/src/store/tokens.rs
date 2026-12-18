//! Enrollment-token persistence and token-state diagnosis.

use korpus_domain::shared::{HouseholdId, Timestamp};
use sha2::{Digest, Sha256};

use super::audit::insert_audit;
use super::{Store, StoreError, database_error, hex};

impl Store {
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
}

/// Hashes a setup code; only this digest is persisted.
///
/// Codes are trimmed and ASCII-uppercased first so mixed-case or
/// whitespace-padded input matches the issued code.
pub(super) fn hash_code(code: &str) -> [u8; 32] {
    let normalized = code.trim().to_ascii_uppercase();
    Sha256::digest(normalized.as_bytes()).into()
}

/// Chooses the refusal for a token that could not be consumed.
pub(super) async fn diagnose_token(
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

    let consumed_at: Option<i64> =
        sqlx::Row::try_get(&row, "consumed_at").map_err(database_error)?;
    if consumed_at.is_some() {
        return Ok(StoreError::TokenAlreadyConsumed);
    }

    // An unconsumed token that the conditional update refused is expired: the
    // update already checked `expires_at > now` inside this transaction.
    Ok(StoreError::TokenExpired)
}
