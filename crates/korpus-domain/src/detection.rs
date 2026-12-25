//! Detection (core context): decides what an artifact is, from evidence.
//!
//! Evidence is hashed and rule-matched by a shell, then turned into an
//! immutable [`Verdict`] here. Evaluation prefers a rule match over a hash
//! match, and a hash match over a clean result; an artifact that could not be
//! evaluated gets an unknown verdict carrying a [`NotEvaluatedReason`].
//!
//! Internals stay inside this context: use `pub(in crate::detection)` for
//! items the rest of Detection needs, and `pub` only for the API that other
//! contexts or shells call.
//! Do not use `pub(crate)` for a context's internals: it is visible to every context
//! in this crate, which is exactly the leak the rule forbids. Inside a context,
//! spell the restriction `pub(in crate::detection)` rather than `pub(super)` so the
//! boundary is visible at the use site.

use std::time::Duration;

use crate::shared::{ArtifactPath, FileHash, RuleId};

/// Default maximum artifact size before a scan is refused: 100 MiB.
const DEFAULT_MAX_BYTES: u64 = 104_857_600;

/// Default maximum scan duration before evaluation is abandoned: 30 seconds.
const DEFAULT_MAX_DURATION: Duration = Duration::from_secs(30);

/// Default maximum number of scans that may run at once.
const DEFAULT_MAX_CONCURRENT_SCANS: usize = 2;

/// An artifact to evaluate: its path and content hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifact {
    path: ArtifactPath,
    hash: FileHash,
}

impl Artifact {
    /// Creates an artifact from its path and content hash.
    #[must_use]
    pub fn new(path: ArtifactPath, hash: FileHash) -> Self {
        Self { path, hash }
    }

    /// Returns the artifact's path.
    #[must_use]
    pub fn path(&self) -> &ArtifactPath {
        &self.path
    }

    /// Returns the artifact's content hash.
    #[must_use]
    pub const fn hash(&self) -> &FileHash {
        &self.hash
    }
}

/// Why an artifact was not evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotEvaluatedReason {
    /// The artifact exceeded the size cap.
    SizeCap,
    /// Evaluation exceeded the time cap.
    TimeCap,
    /// No scan slot was available within the concurrency cap.
    ConcurrencyCap,
    /// The artifact's bytes could not be read.
    ReadError,
}

/// A signature rule match within an artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    /// The rule that matched.
    pub rule_id: RuleId,
    /// The byte offset in the artifact where the rule matched.
    pub offset: u64,
}

/// What evaluating an artifact found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evidence {
    /// The artifact's hash is in the detection set.
    HashMatch(FileHash),
    /// A signature rule matched the artifact's bytes.
    RuleMatch(Match),
    /// The artifact was fully evaluated and matched nothing.
    NoMatch,
    /// The artifact was not evaluated, with the reason why.
    NotEvaluated(NotEvaluatedReason),
}

/// The verdict class of an evaluated artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classification {
    /// The artifact is known malware.
    KnownMalware,
    /// The artifact is suspicious but not confirmed; never produced by this
    /// context's evidence.
    Suspicious,
    /// The artifact was evaluated and found clean.
    Clean,
    /// The artifact could not be evaluated.
    Unknown,
}

/// An immutable verdict about one artifact.
///
/// The classification is derived from the evidence at construction and cannot
/// be changed afterward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    evidence: Evidence,
    classification: Classification,
}

impl Verdict {
    /// Creates a verdict whose classification follows its evidence.
    ///
    /// A hash or rule match is [`Classification::KnownMalware`], no match is
    /// [`Classification::Clean`], and not evaluated is
    /// [`Classification::Unknown`]. Evidence never yields
    /// [`Classification::Suspicious`].
    #[must_use]
    pub fn from_evidence(evidence: Evidence) -> Self {
        let classification = match evidence {
            Evidence::HashMatch(_) | Evidence::RuleMatch(_) => Classification::KnownMalware,
            Evidence::NoMatch => Classification::Clean,
            Evidence::NotEvaluated(_) => Classification::Unknown,
        };
        Self {
            evidence,
            classification,
        }
    }

    /// Returns the verdict's classification.
    #[must_use]
    pub const fn classification(&self) -> Classification {
        self.classification
    }

    /// Returns the evidence the verdict was derived from.
    #[must_use]
    pub const fn evidence(&self) -> &Evidence {
        &self.evidence
    }
}

/// A set of known-malware file hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectionSet {
    hashes: Vec<FileHash>,
}

impl DetectionSet {
    /// Creates a detection set from the given hashes.
    #[must_use]
    pub fn new(hashes: Vec<FileHash>) -> Self {
        Self { hashes }
    }

    /// Creates an empty detection set.
    #[must_use]
    pub fn empty() -> Self {
        Self { hashes: Vec::new() }
    }

    /// Returns whether the set contains `hash`.
    #[must_use]
    pub fn contains(&self, hash: &FileHash) -> bool {
        self.hashes.contains(hash)
    }
}

/// A signature rule: its identity and its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    id: RuleId,
    source: String,
}

impl Rule {
    /// Creates a rule from its id and signature source.
    #[must_use]
    pub fn new(id: RuleId, source: impl Into<String>) -> Self {
        Self {
            id,
            source: source.into(),
        }
    }

    /// Returns the rule's identity.
    #[must_use]
    pub fn id(&self) -> &RuleId {
        &self.id
    }

    /// Returns the rule's signature source.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }
}

/// The rules and known-malware hashes used to evaluate artifacts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSet {
    rules: Vec<Rule>,
    detection_set: DetectionSet,
}

impl RuleSet {
    /// Creates a rule set from its rules and detection set.
    #[must_use]
    pub fn new(rules: Vec<Rule>, detection_set: DetectionSet) -> Self {
        Self {
            rules,
            detection_set,
        }
    }

    /// Returns the rule set's signature rules.
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Returns the rule set's known-malware hash set.
    #[must_use]
    pub const fn detection_set(&self) -> &DetectionSet {
        &self.detection_set
    }
}

/// Evaluates an artifact against a rule set and its rule matches.
///
/// Precedence is: a rule match, then a hash match, then clean. When several
/// rules matched, the match at the earliest offset wins, with equal offsets
/// broken by the lexicographically smallest rule id.
#[must_use]
pub fn evaluate(artifact: &Artifact, rule_set: &RuleSet, matches: &[Match]) -> Verdict {
    if let Some(picked) = matches.iter().min_by(|left, right| {
        left.offset
            .cmp(&right.offset)
            .then_with(|| left.rule_id.as_str().cmp(right.rule_id.as_str()))
    }) {
        return Verdict::from_evidence(Evidence::RuleMatch(picked.clone()));
    }
    if rule_set.detection_set().contains(artifact.hash()) {
        return Verdict::from_evidence(Evidence::HashMatch(*artifact.hash()));
    }
    Verdict::from_evidence(Evidence::NoMatch)
}

/// Resource limits applied while scanning artifacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanLimits {
    /// Maximum artifact size in bytes; larger artifacts are not evaluated.
    ///
    /// Defaults to 100 MiB (`104_857_600` bytes).
    pub max_bytes: u64,
    /// Maximum duration of one evaluation before it is abandoned.
    ///
    /// Defaults to 30 seconds.
    pub max_duration: Duration,
    /// Maximum number of scans that may run concurrently.
    ///
    /// Defaults to 2.
    pub max_concurrent_scans: usize,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            max_duration: DEFAULT_MAX_DURATION,
            max_concurrent_scans: DEFAULT_MAX_CONCURRENT_SCANS,
        }
    }
}
