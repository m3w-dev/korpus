//! Append-only scan report persistence.
//!
//! Each accepted report is inserted as a new row; earlier rows are never
//! updated or deleted. A report's verdict is derived from its evidence, so the
//! classification is stored alongside the evidence fields and checked on decode
//! to reject inconsistent rows.

use korpus_domain::detection::{Classification, Evidence, Match, NotEvaluatedReason, Verdict};
use korpus_domain::shared::{ArtifactPath, DeviceId, FileHash, HouseholdId, RuleId, Timestamp};
use korpus_domain::telemetry::ScanReport;
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use super::{Store, StoreError, database_error, fixed_bytes};

/// Every column needed to rebuild a [`ScanReport`] from a row.
const SELECT_RECENT_SCAN_REPORTS: &str = "SELECT device_id, path, file_size, file_hash, \
     verdict, evidence_kind, evidence_hash, rule_id, rule_offset, not_evaluated, scanned_at \
     FROM scan_reports WHERE household_id = ? ORDER BY id DESC LIMIT ?";

/// Encoded verdict and evidence columns, borrowing text from the verdict.
type EncodedVerdict<'a> = (
    &'static str,
    &'static str,
    Option<&'a [u8]>,
    Option<&'a str>,
    Option<i64>,
    Option<&'static str>,
);

impl Store {
    /// Appends one scan report for `household_id`.
    ///
    /// Reports are append-only: a report is inserted as a new row and earlier
    /// rows are never updated or deleted. `received_at` records when the server
    /// accepted the report.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] when the report cannot be encoded or
    /// the write fails.
    pub async fn insert_scan_report(
        &self,
        household_id: HouseholdId,
        report: &ScanReport,
        received_at: Timestamp,
    ) -> Result<(), StoreError> {
        let (verdict, evidence_kind, evidence_hash, rule_id, rule_offset, not_evaluated) =
            encode_verdict(report.verdict())?;
        let file_size = i64::try_from(report.file_size())
            .map_err(|_| StoreError::Database("the scan report file size is too large".into()))?;
        let file_hash = report.file_hash();
        let file_hash_bytes = file_hash.as_ref().map(|hash| hash.as_bytes().as_slice());

        sqlx::query(
            "INSERT INTO scan_reports (household_id, device_id, path, file_size, file_hash, \
             verdict, evidence_kind, evidence_hash, rule_id, rule_offset, not_evaluated, \
             scanned_at, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(household_id.as_bytes().as_slice())
        .bind(report.device_id().as_bytes().as_slice())
        .bind(report.path().as_str())
        .bind(file_size)
        .bind(file_hash_bytes)
        .bind(verdict)
        .bind(evidence_kind)
        .bind(evidence_hash)
        .bind(rule_id)
        .bind(rule_offset)
        .bind(not_evaluated)
        .bind(report.scanned_at().as_secs())
        .bind(received_at.as_secs())
        .execute(&self.pool)
        .await
        .map_err(database_error)?;

        Ok(())
    }

    /// Returns up to `limit` of a household's most recently appended scan
    /// reports, newest first.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] when the read fails or a stored row
    /// cannot be decoded.
    pub async fn recent_scan_reports(
        &self,
        household_id: HouseholdId,
        limit: usize,
    ) -> Result<Vec<ScanReport>, StoreError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = sqlx::query(SELECT_RECENT_SCAN_REPORTS)
            .bind(household_id.as_bytes().as_slice())
            .bind(limit)
            .fetch_all(&self.pool)
            .await
            .map_err(database_error)?;
        rows.iter().map(decode_scan_report).collect()
    }
}

/// Maps a verdict's classification and evidence into the stored columns.
fn encode_verdict(verdict: &Verdict) -> Result<EncodedVerdict<'_>, StoreError> {
    let classification = classification_name(verdict.classification());
    let encoded = match verdict.evidence() {
        Evidence::HashMatch(hash) => (
            classification,
            "hash_match",
            Some(hash.as_bytes().as_slice()),
            None,
            None,
            None,
        ),
        Evidence::RuleMatch(matched) => {
            let offset = i64::try_from(matched.offset)
                .map_err(|_| StoreError::Database("the rule match offset is too large".into()))?;
            (
                classification,
                "rule_match",
                None,
                Some(matched.rule_id.as_str()),
                Some(offset),
                None,
            )
        }
        Evidence::NoMatch => (classification, "no_match", None, None, None, None),
        Evidence::NotEvaluated(reason) => (
            classification,
            "not_evaluated",
            None,
            None,
            None,
            Some(not_evaluated_name(*reason)),
        ),
    };
    Ok(encoded)
}

/// Returns the stable stored name for a verdict classification.
fn classification_name(classification: Classification) -> &'static str {
    match classification {
        Classification::KnownMalware => "known_malware",
        Classification::Suspicious => "suspicious",
        Classification::Clean => "clean",
        Classification::Unknown => "unknown",
    }
}

/// Returns the stable stored name for a not-evaluated reason.
fn not_evaluated_name(reason: NotEvaluatedReason) -> &'static str {
    match reason {
        NotEvaluatedReason::SizeCap => "size_cap",
        NotEvaluatedReason::TimeCap => "time_cap",
        NotEvaluatedReason::ConcurrencyCap => "concurrency_cap",
        NotEvaluatedReason::ReadError => "read_error",
    }
}

/// Rebuilds a [`ScanReport`] from a stored row.
fn decode_scan_report(row: &SqliteRow) -> Result<ScanReport, StoreError> {
    let device_id: Vec<u8> = row.try_get("device_id").map_err(database_error)?;
    let device_id = DeviceId::from_bytes(fixed_bytes("device id", &device_id)?);

    let path: String = row.try_get("path").map_err(database_error)?;
    let path = ArtifactPath::parse(&path)
        .ok_or_else(|| StoreError::Database("the stored scan report path is invalid".into()))?;

    let file_size: i64 = row.try_get("file_size").map_err(database_error)?;
    let file_size = u64::try_from(file_size)
        .map_err(|_| StoreError::Database("the stored scan report file size is negative".into()))?;

    let file_hash: Option<Vec<u8>> = row.try_get("file_hash").map_err(database_error)?;
    let file_hash = file_hash
        .as_deref()
        .map(|bytes| fixed_bytes::<32>("file hash", bytes).map(FileHash::from_bytes))
        .transpose()?;

    let verdict_name: String = row.try_get("verdict").map_err(database_error)?;
    let evidence_kind: String = row.try_get("evidence_kind").map_err(database_error)?;
    let evidence_hash: Option<Vec<u8>> = row.try_get("evidence_hash").map_err(database_error)?;
    let rule_id: Option<String> = row.try_get("rule_id").map_err(database_error)?;
    let rule_offset: Option<i64> = row.try_get("rule_offset").map_err(database_error)?;
    let not_evaluated: Option<String> = row.try_get("not_evaluated").map_err(database_error)?;

    let evidence = match evidence_kind.as_str() {
        "hash_match" => {
            let hash = evidence_hash.ok_or_else(|| {
                StoreError::Database("the stored hash match evidence has no hash".into())
            })?;
            reject_unexpected_columns(
                "hash match",
                &[
                    ("rule_id", rule_id.is_some()),
                    ("rule_offset", rule_offset.is_some()),
                    ("not_evaluated", not_evaluated.is_some()),
                ],
            )?;
            Evidence::HashMatch(FileHash::from_bytes(fixed_bytes("evidence hash", &hash)?))
        }
        "rule_match" => {
            let rule_id = rule_id.ok_or_else(|| {
                StoreError::Database("the stored rule match evidence has no rule id".into())
            })?;
            let rule_id = RuleId::parse(&rule_id).ok_or_else(|| {
                StoreError::Database("the stored rule match rule id is invalid".into())
            })?;
            let offset = rule_offset.ok_or_else(|| {
                StoreError::Database("the stored rule match evidence has no offset".into())
            })?;
            let offset = u64::try_from(offset).map_err(|_| {
                StoreError::Database("the stored rule match offset is negative".into())
            })?;
            reject_unexpected_columns(
                "rule match",
                &[
                    ("evidence_hash", evidence_hash.is_some()),
                    ("not_evaluated", not_evaluated.is_some()),
                ],
            )?;
            Evidence::RuleMatch(Match { rule_id, offset })
        }
        "no_match" => {
            reject_unexpected_columns(
                "no match",
                &[
                    ("evidence_hash", evidence_hash.is_some()),
                    ("rule_id", rule_id.is_some()),
                    ("rule_offset", rule_offset.is_some()),
                    ("not_evaluated", not_evaluated.is_some()),
                ],
            )?;
            Evidence::NoMatch
        }
        "not_evaluated" => {
            let reason = not_evaluated.ok_or_else(|| {
                StoreError::Database("the stored not-evaluated evidence has no reason".into())
            })?;
            reject_unexpected_columns(
                "not-evaluated",
                &[
                    ("evidence_hash", evidence_hash.is_some()),
                    ("rule_id", rule_id.is_some()),
                    ("rule_offset", rule_offset.is_some()),
                ],
            )?;
            Evidence::NotEvaluated(parse_not_evaluated_reason(&reason)?)
        }
        other => {
            return Err(StoreError::Database(format!(
                "the stored scan report has an unknown evidence kind: {other}"
            )));
        }
    };

    let expected_classification = parse_classification(&verdict_name)?;
    let verdict = Verdict::from_evidence(evidence);
    if verdict.classification() != expected_classification {
        return Err(StoreError::Database(
            "the stored scan report verdict does not match its evidence".into(),
        ));
    }

    let scanned_at: i64 = row.try_get("scanned_at").map_err(database_error)?;
    Ok(ScanReport::new(
        device_id,
        path,
        file_size,
        file_hash,
        verdict,
        Timestamp::from_secs(scanned_at),
    ))
}

/// Rejects a stored evidence row carrying a column that belongs to another
/// evidence variant.
fn reject_unexpected_columns(variant: &str, unexpected: &[(&str, bool)]) -> Result<(), StoreError> {
    for (column, present) in unexpected {
        if *present {
            return Err(StoreError::Database(format!(
                "the stored {variant} evidence unexpectedly carries {column}"
            )));
        }
    }
    Ok(())
}

/// Parses a stored verdict classification.
fn parse_classification(value: &str) -> Result<Classification, StoreError> {
    match value {
        "known_malware" => Ok(Classification::KnownMalware),
        "suspicious" => Ok(Classification::Suspicious),
        "clean" => Ok(Classification::Clean),
        "unknown" => Ok(Classification::Unknown),
        other => Err(StoreError::Database(format!(
            "the stored scan report has an unknown verdict: {other}"
        ))),
    }
}

/// Parses a stored not-evaluated reason.
fn parse_not_evaluated_reason(value: &str) -> Result<NotEvaluatedReason, StoreError> {
    match value {
        "size_cap" => Ok(NotEvaluatedReason::SizeCap),
        "time_cap" => Ok(NotEvaluatedReason::TimeCap),
        "concurrency_cap" => Ok(NotEvaluatedReason::ConcurrencyCap),
        "read_error" => Ok(NotEvaluatedReason::ReadError),
        other => Err(StoreError::Database(format!(
            "the stored scan report has an unknown not-evaluated reason: {other}"
        ))),
    }
}
