//! On-demand file scanning, resource caps, concurrency slots, and reporting.

use std::collections::HashSet;
use std::fs;
use std::io::{self, Read as _};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use korpus_crypto::sign_request;
use korpus_domain::detection::{
    Artifact, Evidence, Match, NotEvaluatedReason, RuleSet, ScanLimits, Verdict, evaluate,
};
use korpus_domain::shared::{ArtifactPath, FileHash, RuleId};
use korpus_proto::v1::{
    ErrorBody, ErrorCode, HEADER_DEVICE_ID, HEADER_SIGNATURE, HEADER_TIMESTAMP,
    NotEvaluatedReason as ProtoNotEvaluatedReason, SCAN_REPORT_PATH, SIGNED_METHOD, ScanEvidence,
    ScanReportRequest, ScanReportResponse, ScanVerdict,
};
use sha2::{Digest as _, Sha256};

use crate::config::{AgentConfig, AgentPaths, decode_device_id, endpoint, load_device_key};
use crate::errors::AgentError;
use crate::transport::Transport;

/// Size of each chunk read from a file while hashing and scanning it.
const CHUNK_SIZE: usize = 64 * 1024;

/// A permit holding one scan concurrency slot.
///
/// Dropping the permit releases the slot back to its [`ScanSlots`] pool.
pub struct ScanPermit<'a> {
    slots: &'a ScanSlots,
}

impl Drop for ScanPermit<'_> {
    fn drop(&mut self) {
        self.slots.release();
    }
}

/// A pool of concurrent scan slots.
pub struct ScanSlots {
    max_concurrent: usize,
    active: Mutex<usize>,
}

impl ScanSlots {
    /// Creates a slot pool allowing up to `max_concurrent` simultaneous scans.
    #[must_use]
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            max_concurrent,
            active: Mutex::new(0),
        }
    }

    /// Tries to claim a scan slot without waiting.
    ///
    /// Returns a [`ScanPermit`] when a slot is free, or `None` when every
    /// slot is currently held.
    #[must_use]
    pub fn try_acquire(&self) -> Option<ScanPermit<'_>> {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *active >= self.max_concurrent {
            return None;
        }
        *active += 1;
        Some(ScanPermit { slots: self })
    }

    /// Releases one previously claimed slot.
    fn release(&self) {
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *active = active.saturating_sub(1);
    }
}

/// The outcome of scanning one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOutcome {
    /// Path of the scanned file as a validated artifact path.
    pub path: ArtifactPath,
    /// Size of the scanned file in bytes as reported by its metadata.
    pub file_size: u64,
    /// SHA-256 digest of the whole file when it was read completely.
    pub file_hash: Option<FileHash>,
    /// Verdict produced for the file.
    pub verdict: Verdict,
}

/// Scans files against a rule set under resource caps.
pub struct ScanEngine {
    rule_set: RuleSet,
    limits: ScanLimits,
    elapsed: Arc<dyn Fn() -> Duration + Send + Sync>,
    slots: ScanSlots,
    rules: Option<yara_x::Rules>,
}

impl ScanEngine {
    /// Builds a scan engine, compiling `rule_set`'s rules for YARA scanning.
    ///
    /// An empty rule list compiles nothing and skips YARA scanning. The
    /// `elapsed` closure is not called here; the first call happens inside
    /// [`ScanEngine::scan_file`].
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::ScanFailed`] when a rule in `rule_set` cannot be
    /// compiled.
    pub fn new(
        rule_set: RuleSet,
        limits: ScanLimits,
        elapsed: Arc<dyn Fn() -> Duration + Send + Sync>,
    ) -> Result<Self, AgentError> {
        let rules = if rule_set.rules().is_empty() {
            None
        } else {
            let mut compiler = yara_x::Compiler::new();
            for rule in rule_set.rules() {
                compiler.add_source(rule.source()).map_err(|error| {
                    AgentError::ScanFailed(format!(
                        "could not compile rule {}: {error}",
                        rule.id().as_str()
                    ))
                })?;
            }
            let compiled = compiler.build();
            let identifiers: HashSet<&str> =
                compiled.iter().map(|rule| rule.identifier()).collect();
            for rule in rule_set.rules() {
                if !identifiers.contains(rule.id().as_str()) {
                    return Err(AgentError::ScanFailed(format!(
                        "rule {} did not compile to a YARA rule with that identifier",
                        rule.id().as_str()
                    )));
                }
            }
            Some(compiled)
        };
        let slots = ScanSlots::new(limits.max_concurrent_scans);
        Ok(Self {
            rule_set,
            limits,
            elapsed,
            slots,
            rules,
        })
    }

    /// Returns the engine's concurrency slot pool.
    #[must_use]
    pub fn slots(&self) -> &ScanSlots {
        &self.slots
    }

    /// Scans the file at `path`, applying the engine's resource caps.
    ///
    /// A missing path, a path that is not a regular file, a file that cannot
    /// be opened, or a path that cannot form an [`ArtifactPath`] is an error.
    /// Once metadata and the path are resolved, every capped or failed scan is
    /// returned as an [`Ok`] outcome carrying an unknown verdict.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError::ScanFailed`] when the path is missing, is not a
    /// regular file, cannot be opened, cannot be represented as an
    /// [`ArtifactPath`], or when YARA scanning fails for a reason other than
    /// the time cap.
    pub fn scan_file(&self, path: &Path) -> Result<ScanOutcome, AgentError> {
        let _ = (self.elapsed)();

        let metadata = fs::metadata(path).map_err(|error| {
            AgentError::ScanFailed(format!("could not inspect {}: {error}", path.display()))
        })?;
        if !metadata.is_file() {
            return Err(AgentError::ScanFailed(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        let path_text = path
            .to_str()
            .ok_or_else(|| AgentError::ScanFailed("the path is not valid UTF-8".to_owned()))?;
        let artifact_path = ArtifactPath::parse(path_text)
            .ok_or_else(|| AgentError::ScanFailed("the path cannot be represented".to_owned()))?;
        let file_size = metadata.len();

        if file_size > self.limits.max_bytes {
            return Ok(unknown_outcome(
                artifact_path,
                file_size,
                NotEvaluatedReason::SizeCap,
            ));
        }

        let mut last_elapsed = (self.elapsed)();
        if last_elapsed >= self.limits.max_duration {
            return Ok(unknown_outcome(
                artifact_path,
                file_size,
                NotEvaluatedReason::TimeCap,
            ));
        }

        let Some(_permit) = self.slots.try_acquire() else {
            return Ok(unknown_outcome(
                artifact_path,
                file_size,
                NotEvaluatedReason::ConcurrencyCap,
            ));
        };

        let mut file = fs::File::open(path).map_err(|error| {
            AgentError::ScanFailed(format!("could not open {}: {error}", path.display()))
        })?;

        let mut hasher = Sha256::new();
        let mut content = Vec::new();
        let mut buffer = vec![0u8; CHUNK_SIZE];
        let mut total = 0u64;
        loop {
            let read = match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    return Ok(unknown_outcome(
                        artifact_path,
                        file_size,
                        NotEvaluatedReason::ReadError,
                    ));
                }
            };
            let next_total = total.saturating_add(read as u64);
            if next_total > self.limits.max_bytes {
                let actual_size = file.metadata().map_or(file_size, |metadata| metadata.len());
                return Ok(unknown_outcome(
                    artifact_path,
                    actual_size,
                    NotEvaluatedReason::SizeCap,
                ));
            }
            total = next_total;
            hasher.update(&buffer[..read]);
            if self.rules.is_some() {
                content.extend_from_slice(&buffer[..read]);
            }
            last_elapsed = (self.elapsed)();
            if last_elapsed >= self.limits.max_duration {
                return Ok(unknown_outcome(
                    artifact_path,
                    file_size,
                    NotEvaluatedReason::TimeCap,
                ));
            }
        }

        let digest = hasher.finalize();
        let mut hash_bytes = [0u8; 32];
        hash_bytes.copy_from_slice(&digest);
        let file_hash = FileHash::from_bytes(hash_bytes);

        let mut matches = Vec::new();
        if let Some(rules) = &self.rules {
            let remaining = self.limits.max_duration.saturating_sub(last_elapsed);
            if remaining.is_zero() {
                return Ok(unknown_outcome(
                    artifact_path,
                    file_size,
                    NotEvaluatedReason::TimeCap,
                ));
            }
            let mut scanner = yara_x::Scanner::new(rules);
            scanner.set_timeout(remaining);
            let results = match scanner.scan(&content) {
                Ok(results) => results,
                Err(yara_x::ScanError::Timeout) => {
                    return Ok(unknown_outcome(
                        artifact_path,
                        file_size,
                        NotEvaluatedReason::TimeCap,
                    ));
                }
                Err(error) => {
                    return Err(AgentError::ScanFailed(format!(
                        "could not scan {}: {error}",
                        path.display()
                    )));
                }
            };
            for rule in results.matching_rules() {
                let Some(rule_id) = RuleId::parse(rule.identifier()) else {
                    continue;
                };
                let offset = rule
                    .patterns()
                    .include_private(true)
                    .flat_map(|pattern| pattern.matches())
                    .map(|found| u64::try_from(found.range().start).unwrap_or(u64::MAX))
                    .min()
                    .unwrap_or(0);
                matches.push(Match { rule_id, offset });
            }
        }

        if (self.elapsed)() >= self.limits.max_duration {
            return Ok(unknown_outcome(
                artifact_path,
                file_size,
                NotEvaluatedReason::TimeCap,
            ));
        }

        let artifact = Artifact::new(artifact_path.clone(), file_hash);
        let verdict = evaluate(&artifact, &self.rule_set, &matches);
        Ok(ScanOutcome {
            path: artifact_path,
            file_size,
            file_hash: Some(file_hash),
            verdict,
        })
    }
}

/// Builds an outcome that was not evaluated for `reason`.
fn unknown_outcome(path: ArtifactPath, file_size: u64, reason: NotEvaluatedReason) -> ScanOutcome {
    ScanOutcome {
        path,
        file_size,
        file_hash: None,
        verdict: Verdict::from_evidence(Evidence::NotEvaluated(reason)),
    }
}

/// Reports a finished scan outcome to the household server.
///
/// The request carries only file metadata and the verdict/evidence, never the
/// scanned file's bytes. It is signed with the device's stored key and posted
/// to the scan-report endpoint.
///
/// # Errors
///
/// Returns [`AgentError::Io`] or [`AgentError::InvalidResponse`] when the local
/// key or configuration is unusable, [`AgentError::Transport`] when the
/// exchange fails, [`AgentError::DeviceRevoked`] or
/// [`AgentError::UnknownDevice`] when the server rejects the device, and
/// [`AgentError::ScanRejected`] when the server refuses the report for another
/// reason. A malformed server reply maps to [`AgentError::InvalidResponse`].
pub async fn report_scan(
    paths: &AgentPaths,
    config: &AgentConfig,
    transport: &impl Transport,
    outcome: &ScanOutcome,
    now: i64,
) -> Result<(), AgentError> {
    let keypair = load_device_key(paths)?;
    let device_id = decode_device_id(&config.device_id)?;

    let (verdict, evidence) = report_verdict(&outcome.verdict);
    let request = ScanReportRequest {
        device_id: config.device_id.clone(),
        scanned_at: now,
        path: outcome.path.as_str().to_owned(),
        file_size: outcome.file_size,
        file_hash: outcome.file_hash.map(|hash| hex::encode(hash.as_bytes())),
        verdict,
        evidence,
    };
    let body = serde_json::to_vec(&request).map_err(|_| AgentError::InvalidResponse)?;

    let signature = sign_request(
        &keypair,
        SIGNED_METHOD,
        SCAN_REPORT_PATH,
        &body,
        now,
        &device_id,
    );
    let headers = vec![
        (HEADER_DEVICE_ID.to_owned(), config.device_id.clone()),
        (HEADER_TIMESTAMP.to_owned(), now.to_string()),
        (HEADER_SIGNATURE.to_owned(), signature.to_hex()),
    ];
    let url = endpoint(&config.server, SCAN_REPORT_PATH);

    let response = transport
        .post(&url, body, headers)
        .await
        .map_err(|error| AgentError::Transport(error.to_string()))?;

    if response.status == 200 {
        serde_json::from_slice::<ScanReportResponse>(&response.body)
            .map_err(|_| AgentError::InvalidResponse)?;
        Ok(())
    } else {
        Err(scan_report_error(&response.body))
    }
}

/// Maps a domain verdict to its wire-report verdict and evidence.
fn report_verdict(verdict: &Verdict) -> (ScanVerdict, ScanEvidence) {
    match verdict.evidence() {
        Evidence::RuleMatch(found) => (
            ScanVerdict::KnownMalware,
            ScanEvidence::RuleMatch {
                rule_id: found.rule_id.as_str().to_owned(),
                offset: found.offset,
            },
        ),
        Evidence::HashMatch(hash) => (
            ScanVerdict::KnownMalware,
            ScanEvidence::HashMatch {
                hash: hex::encode(hash.as_bytes()),
            },
        ),
        Evidence::NoMatch => (ScanVerdict::Clean, ScanEvidence::NoMatch),
        Evidence::NotEvaluated(reason) => (
            ScanVerdict::Unknown,
            ScanEvidence::NotEvaluated {
                reason: proto_reason(*reason),
            },
        ),
    }
}

/// Maps a domain not-evaluated reason to its wire value.
fn proto_reason(reason: NotEvaluatedReason) -> ProtoNotEvaluatedReason {
    match reason {
        NotEvaluatedReason::SizeCap => ProtoNotEvaluatedReason::SizeCap,
        NotEvaluatedReason::TimeCap => ProtoNotEvaluatedReason::TimeCap,
        NotEvaluatedReason::ConcurrencyCap => ProtoNotEvaluatedReason::ConcurrencyCap,
        NotEvaluatedReason::ReadError => ProtoNotEvaluatedReason::ReadError,
    }
}

/// Chooses the report error for a non-200 server reply.
fn scan_report_error(body: &[u8]) -> AgentError {
    match serde_json::from_slice::<ErrorBody>(body) {
        Ok(error) => match error.code {
            ErrorCode::DeviceRevoked => AgentError::DeviceRevoked,
            ErrorCode::UnknownDevice => AgentError::UnknownDevice,
            _ => AgentError::ScanRejected(format!("{:?}: {}", error.code, error.message)),
        },
        Err(_) => AgentError::InvalidResponse,
    }
}
