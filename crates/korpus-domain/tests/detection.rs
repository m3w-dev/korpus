//! Behavioural tests for the Korpus Detection domain: verdicts, evidence,
//! evaluation precedence, and identifier validation.
//!
//! Every test uses synthetic, platform-neutral artifact paths and hashes; there
//! are no sleeps, real clock reads, or filesystem access.

use korpus_domain::detection::{
    Artifact, Classification, DetectionSet, Evidence, Match, NotEvaluatedReason, Rule, RuleSet,
    Verdict, evaluate,
};
use korpus_domain::shared::{ArtifactPath, FileHash, RuleId};

fn hash(byte: u8) -> FileHash {
    FileHash::from_bytes([byte; 32])
}

fn path(value: &str) -> ArtifactPath {
    ArtifactPath::parse(value).expect("valid artifact path")
}

fn rule_id(value: &str) -> RuleId {
    RuleId::parse(value).expect("valid rule id")
}

fn artifact_with(hash: FileHash) -> Artifact {
    Artifact::new(path("artifacts/sample.bin"), hash)
}

fn rule_set(rules: Vec<Rule>, detected: Vec<FileHash>) -> RuleSet {
    RuleSet::new(rules, DetectionSet::new(detected))
}

fn sample_rules() -> Vec<Rule> {
    vec![
        Rule::new(rule_id("rule-a"), "signature-a"),
        Rule::new(rule_id("rule-b"), "signature-b"),
    ]
}

// T-001: a verdict's classification follows its evidence kind; match evidence
// is known malware, no-match is clean, and not-evaluated is unknown. KOR-6
// evidence never produces suspicious. Verdicts expose class and evidence
// read-only.
#[test]
fn t001_verdict_evidence_invariants() {
    let matched_hash = hash(1);

    let hash_verdict = Verdict::from_evidence(Evidence::HashMatch(matched_hash));
    assert_eq!(hash_verdict.classification(), Classification::KnownMalware);
    assert_ne!(hash_verdict.classification(), Classification::Suspicious);
    assert_eq!(hash_verdict.evidence(), &Evidence::HashMatch(matched_hash));

    let rule_verdict = Verdict::from_evidence(Evidence::RuleMatch(Match {
        rule_id: rule_id("rule-a"),
        offset: 17,
    }));
    assert_eq!(rule_verdict.classification(), Classification::KnownMalware);
    assert_ne!(rule_verdict.classification(), Classification::Suspicious);
    assert_eq!(
        rule_verdict.evidence(),
        &Evidence::RuleMatch(Match {
            rule_id: rule_id("rule-a"),
            offset: 17,
        })
    );

    let clean_verdict = Verdict::from_evidence(Evidence::NoMatch);
    assert_eq!(clean_verdict.classification(), Classification::Clean);
    assert_ne!(clean_verdict.classification(), Classification::Suspicious);
    assert_eq!(clean_verdict.evidence(), &Evidence::NoMatch);

    let unknown_verdict =
        Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::ReadError));
    assert_eq!(unknown_verdict.classification(), Classification::Unknown);
    assert_ne!(unknown_verdict.classification(), Classification::Suspicious);

    // Reading class and evidence repeatedly is stable; there is no mutator.
    assert_eq!(unknown_verdict.classification(), Classification::Unknown);
    assert_eq!(
        unknown_verdict.evidence(),
        &Evidence::NotEvaluated(NotEvaluatedReason::ReadError)
    );
}

// T-002: an unknown verdict carries a NotEvaluatedReason that names why the
// artifact was not evaluated and round-trips as a value.
#[test]
fn t002_not_evaluated_reason_round_trip() {
    let size_verdict = Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::SizeCap));
    assert_eq!(size_verdict.classification(), Classification::Unknown);
    assert_eq!(
        size_verdict.evidence(),
        &Evidence::NotEvaluated(NotEvaluatedReason::SizeCap)
    );

    let time_verdict = Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::TimeCap));
    assert_eq!(time_verdict.classification(), Classification::Unknown);
    assert_eq!(
        time_verdict.evidence(),
        &Evidence::NotEvaluated(NotEvaluatedReason::TimeCap)
    );

    let concurrency_verdict =
        Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::ConcurrencyCap));
    assert_eq!(
        concurrency_verdict.classification(),
        Classification::Unknown
    );
    assert_eq!(
        concurrency_verdict.evidence(),
        &Evidence::NotEvaluated(NotEvaluatedReason::ConcurrencyCap)
    );

    let read_verdict =
        Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::ReadError));
    assert_eq!(read_verdict.classification(), Classification::Unknown);
    assert_eq!(
        read_verdict.evidence(),
        &Evidence::NotEvaluated(NotEvaluatedReason::ReadError)
    );
}

// T-003: with an empty rule set, a hash in the detection set is known malware
// with HashMatch evidence naming that hash; an absent hash is clean with
// NoMatch because no rule matched.
#[test]
fn t003_hash_path_with_empty_ruleset() {
    let detected = hash(7);
    let absent = hash(8);
    let known = rule_set(Vec::new(), vec![detected]);
    assert!(known.detection_set().contains(&detected));
    assert!(!known.detection_set().contains(&absent));

    let known_verdict = evaluate(&artifact_with(detected), &known, &[]);
    assert_eq!(known_verdict.classification(), Classification::KnownMalware);
    assert_eq!(known_verdict.evidence(), &Evidence::HashMatch(detected));

    let clean_verdict = evaluate(&artifact_with(absent), &known, &[]);
    assert_eq!(clean_verdict.classification(), Classification::Clean);
    assert_eq!(clean_verdict.evidence(), &Evidence::NoMatch);
}

// T-004: evaluation precedence is rule match over hash match over clean. With
// several rule matches the earliest offset wins, and equal offsets are broken
// by the lexicographically smallest rule id.
#[test]
fn t004_rule_and_hash_precedence() {
    let detected = hash(3);
    let absent = hash(4);

    let with_hash = rule_set(sample_rules(), vec![detected]);
    let without_hash = rule_set(sample_rules(), Vec::new());

    // Rule match plus a detected hash: the rule match wins.
    let both = evaluate(
        &artifact_with(detected),
        &with_hash,
        &[Match {
            rule_id: rule_id("rule-a"),
            offset: 17,
        }],
    );
    assert_eq!(both.classification(), Classification::KnownMalware);
    assert_eq!(
        both.evidence(),
        &Evidence::RuleMatch(Match {
            rule_id: rule_id("rule-a"),
            offset: 17,
        })
    );

    // Rule match only, with the hash absent.
    let rule_only = evaluate(
        &artifact_with(absent),
        &without_hash,
        &[Match {
            rule_id: rule_id("rule-b"),
            offset: 21,
        }],
    );
    assert_eq!(rule_only.classification(), Classification::KnownMalware);
    assert_eq!(
        rule_only.evidence(),
        &Evidence::RuleMatch(Match {
            rule_id: rule_id("rule-b"),
            offset: 21,
        })
    );

    // Hash match only, with no rule matches.
    let hash_only = evaluate(&artifact_with(detected), &with_hash, &[]);
    assert_eq!(hash_only.classification(), Classification::KnownMalware);
    assert_eq!(hash_only.evidence(), &Evidence::HashMatch(detected));

    // Neither a rule match nor a detected hash.
    let neither = evaluate(&artifact_with(absent), &without_hash, &[]);
    assert_eq!(neither.classification(), Classification::Clean);
    assert_eq!(neither.evidence(), &Evidence::NoMatch);

    // Multiple rule matches: earliest offset wins regardless of input order.
    let earliest = evaluate(
        &artifact_with(detected),
        &with_hash,
        &[
            Match {
                rule_id: rule_id("rule-b"),
                offset: 50,
            },
            Match {
                rule_id: rule_id("rule-a"),
                offset: 10,
            },
        ],
    );
    assert_eq!(
        earliest.evidence(),
        &Evidence::RuleMatch(Match {
            rule_id: rule_id("rule-a"),
            offset: 10,
        })
    );

    // Equal offsets: the lexicographically smallest rule id wins.
    let tied = evaluate(
        &artifact_with(detected),
        &with_hash,
        &[
            Match {
                rule_id: rule_id("rule-b"),
                offset: 20,
            },
            Match {
                rule_id: rule_id("rule-a"),
                offset: 20,
            },
        ],
    );
    assert_eq!(
        tied.evidence(),
        &Evidence::RuleMatch(Match {
            rule_id: rule_id("rule-a"),
            offset: 20,
        })
    );

    let tied_reversed = evaluate(
        &artifact_with(detected),
        &with_hash,
        &[
            Match {
                rule_id: rule_id("rule-a"),
                offset: 20,
            },
            Match {
                rule_id: rule_id("rule-b"),
                offset: 20,
            },
        ],
    );
    assert_eq!(
        tied_reversed.evidence(),
        &Evidence::RuleMatch(Match {
            rule_id: rule_id("rule-a"),
            offset: 20,
        })
    );
}

// T-005: artifact paths and rule ids reject empty, control-character, and
// overlong values while accepting normal values at the length limits; file
// hashes are 32-byte values that preserve their bytes.
#[test]
fn t005_artifact_path_and_rule_id_validation() {
    // ArtifactPath accepts a normal path and preserves it.
    let valid_path = ArtifactPath::parse("artifacts/sample.bin").expect("valid path");
    assert_eq!(valid_path.as_str(), "artifacts/sample.bin");

    assert!(ArtifactPath::parse("").is_none());
    assert!(ArtifactPath::parse("artifacts/\u{0000}sample.bin").is_none());
    assert!(ArtifactPath::parse("artifacts/\nsample.bin").is_none());
    assert!(ArtifactPath::parse("artifacts/\u{007f}sample.bin").is_none());

    let max_path = "a".repeat(4096);
    assert!(ArtifactPath::parse(&max_path).is_some());
    let overlong_path = "a".repeat(4097);
    assert!(ArtifactPath::parse(&overlong_path).is_none());

    // RuleId accepts a normal id and preserves it.
    let valid_rule = RuleId::parse("rule-a").expect("valid rule id");
    assert_eq!(valid_rule.as_str(), "rule-a");

    assert!(RuleId::parse("").is_none());
    assert!(RuleId::parse("rule\u{0000}-a").is_none());
    assert!(RuleId::parse("rule\n-a").is_none());
    assert!(RuleId::parse("rule\u{007f}-a").is_none());

    let max_rule = "r".repeat(128);
    assert!(RuleId::parse(&max_rule).is_some());
    let overlong_rule = "r".repeat(129);
    assert!(RuleId::parse(&overlong_rule).is_none());

    // FileHash is a 32-byte value.
    let file_hash = FileHash::from_bytes([0xAB; 32]);
    assert_eq!(file_hash.as_bytes(), &[0xAB; 32]);
    assert_eq!(file_hash, FileHash::from_bytes([0xAB; 32]));
    assert_ne!(file_hash, FileHash::from_bytes([0xAC; 32]));
}
