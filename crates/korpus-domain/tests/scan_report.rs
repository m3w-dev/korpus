//! Behavioural tests for the Telemetry `ScanReport` record.
//!
//! A scan report is an immutable telemetry record: it carries the device that
//! scanned an artifact, the artifact's path, size, optional SHA-256
//! fingerprint, the verdict derived during detection, and the device-reported
//! scan instant. These tests pin the constructor, read accessors, and value
//! semantics; there are no sleeps, clock reads, or filesystem access.

use korpus_domain::detection::{Evidence, Match, NotEvaluatedReason, Verdict};
use korpus_domain::shared::{ArtifactPath, DeviceId, FileHash, RuleId, Timestamp};
use korpus_domain::telemetry::ScanReport;

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_secs(secs)
}

fn device_id() -> DeviceId {
    DeviceId::from_bytes([3u8; 16])
}

fn path(value: &str) -> ArtifactPath {
    ArtifactPath::parse(value).expect("valid artifact path")
}

fn hash(byte: u8) -> FileHash {
    FileHash::from_bytes([byte; 32])
}

fn rule_id(value: &str) -> RuleId {
    RuleId::parse(value).expect("valid rule id")
}

// T-006: the constructor stores every field and the read accessors return the
// exact values; two reports with equal fields compare equal, and the record is
// cloneable and debuggable.
#[test]
fn t006_scan_report_stores_constructor_values() {
    let verdict = Verdict::from_evidence(Evidence::NoMatch);
    let report = ScanReport::new(
        device_id(),
        path("artifacts/clean.bin"),
        1024,
        Some(hash(1)),
        verdict.clone(),
        ts(1_000_000),
    );

    assert_eq!(report.device_id(), device_id());
    assert_eq!(report.path(), &path("artifacts/clean.bin"));
    assert_eq!(report.file_size(), 1024);
    assert_eq!(report.file_hash(), Some(hash(1)));
    assert_eq!(report.verdict(), &verdict);
    assert_eq!(report.scanned_at(), ts(1_000_000));

    let clone = report.clone();
    assert_eq!(report, clone);
    assert!(
        format!("{report:?}").contains("ScanReport"),
        "the Debug output must name the record: {report:?}"
    );

    let different = ScanReport::new(
        device_id(),
        path("artifacts/clean.bin"),
        1024,
        Some(hash(2)),
        verdict,
        ts(1_000_000),
    );
    assert_ne!(
        report, different,
        "reports with different file hashes must not compare equal"
    );
}

// T-006: a report stores the verdict for a malicious rule match, a clean scan,
// and an unknown size-capped scan with no fingerprint, and repeated reads are
// stable because the record has no mutators.
#[test]
fn t006_scan_report_carries_malicious_clean_and_unknown_verdicts() {
    let malicious_verdict = Verdict::from_evidence(Evidence::RuleMatch(Match {
        rule_id: rule_id("rule-a"),
        offset: 17,
    }));
    let malicious = ScanReport::new(
        device_id(),
        path("artifacts/evil.bin"),
        4096,
        Some(hash(0xAA)),
        malicious_verdict.clone(),
        ts(1_000_000),
    );
    assert_eq!(malicious.verdict(), &malicious_verdict);
    assert_eq!(malicious.file_hash(), Some(hash(0xAA)));
    assert_eq!(malicious.file_size(), 4096);

    let clean_verdict = Verdict::from_evidence(Evidence::NoMatch);
    let clean = ScanReport::new(
        device_id(),
        path("artifacts/clean.bin"),
        512,
        Some(hash(0xBB)),
        clean_verdict.clone(),
        ts(1_000_000),
    );
    assert_eq!(clean.verdict(), &clean_verdict);
    assert_eq!(clean.file_hash(), Some(hash(0xBB)));

    let unknown_verdict =
        Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::SizeCap));
    let unknown = ScanReport::new(
        device_id(),
        path("artifacts/huge.bin"),
        200_000_000,
        None,
        unknown_verdict.clone(),
        ts(1_000_000),
    );
    assert_eq!(unknown.verdict(), &unknown_verdict);
    assert_eq!(
        unknown.file_hash(),
        None,
        "a size-capped report has no fingerprint"
    );
    assert_eq!(unknown.file_size(), 200_000_000);

    assert_ne!(malicious, clean);
    assert_ne!(clean, unknown);

    // Reading the accessors repeatedly is stable; the record exposes no
    // mutators.
    assert_eq!(malicious.verdict(), &malicious_verdict);
    assert_eq!(malicious.path(), &path("artifacts/evil.bin"));
    assert_eq!(malicious.scanned_at(), ts(1_000_000));
}
