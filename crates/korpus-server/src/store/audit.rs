//! Append-only audit persistence.

use korpus_domain::shared::{HouseholdId, Timestamp};
use sqlx::Row;

use super::{Store, StoreError, database_error};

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

impl Store {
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

/// Appends one audit entry inside the caller's transaction.
pub(super) async fn insert_audit(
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
