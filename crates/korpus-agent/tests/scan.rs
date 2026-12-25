//! Behavioural tests for the C-005 on-demand scan boundary.
//!
//! Tests drive the real [`ScanEngine`] over files in a [`TempDir`] and the
//! real [`report_scan`] helper through a fake [`Transport`] that records the
//! outgoing request. Time is injected as a caller-supplied instant and elapsed
//! time is a deterministic closure, so no test reads the clock, sleeps, or
//! touches a real network. The two CLI tests spawn the compiled binary against
//! an unreachable loopback address and return immediately on connection
//! refusal.
//!
//! Requirement traceability:
//! - T-040: baseline rule set flags the EICAR fixture via rule match.
//! - T-041: a clean fixture yields clean/no-match.
//! - T-042: hash-only detection and rule-over-hash precedence.
//! - T-043: size-cap boundary.
//! - T-044: time cap from the injected elapsed-time closure, including a
//!   mid-read cap that leaves no hash.
//! - T-045: concurrency cap via the public slot API.
//! - T-046: signed scan-report wire request and verdict/evidence mapping.
//! - T-047: scan-report error mapping and plain-language messages.
//! - T-048: CLI scan errors exit non-zero without reporting.
//! - T-049: CLI scan prints the household verdict and warns on report failure.

use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use korpus_agent::{
    AgentConfig, AgentError, AgentPaths, ScanEngine, ScanOutcome, ScanSlots, Transport,
    TransportError, TransportResponse, baseline_rule_set, report_scan, save_config,
};
use korpus_crypto::{DeviceKeyPair, Signature, verify_request};
use korpus_domain::detection::{
    Classification, DetectionSet, Evidence, NotEvaluatedReason, RuleSet, ScanLimits, Verdict,
};
use korpus_domain::shared::{ArtifactPath, FileHash};
use korpus_proto::v1::{self, ErrorBody, ErrorCode, ScanEvidence, ScanReportRequest, ScanVerdict};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

/// A fixed server-supplied timestamp for every report request.
const NOW: i64 = 1_000_000;
/// The address the agent reports against in the report unit tests.
const SERVER: &str = "https://127.0.0.1:8443";
/// An address that refuses connections immediately for the CLI tests.
const UNREACHABLE_SERVER: &str = "https://127.0.0.1:1";
/// A well-formed 64-hex-character certificate pin.
const PIN: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
/// Device identifier the fake server assigned, as 16 bytes of lowercase hex.
const DEVICE_ID: &str = "0123456789abcdef0123456789abcdef";
/// Human-readable device name supplied at enrollment.
const NAME: &str = "Kitchen Sensor";
/// Deterministic Ed25519 seed used for device signatures.
const SEED: [u8; 32] = [11u8; 32];
/// Content of the clean fixture; none of its text may appear on the wire.
const CLEAN_CONTENT: &[u8] = b"distinct-clean-content-marker-do-not-send-7f3a";
/// Built-in rule id the baseline rule set must carry.
const EICAR_RULE_ID: &str = "korpus_eicar_test_file";

/// A request the fake transport observed.
#[derive(Clone, Debug)]
struct Call {
    url: String,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
}

/// The canned reply a [`FakeTransport`] hands back.
enum Reply {
    Response(TransportResponse),
    Failure(TransportError),
}

/// A [`Transport`] that records one request and returns a configured reply.
struct FakeTransport {
    reply: Mutex<Option<Reply>>,
    calls: Mutex<Vec<Call>>,
}

impl FakeTransport {
    /// Builds a transport that answers the next request with `response`.
    fn responding(response: TransportResponse) -> Self {
        Self {
            reply: Mutex::new(Some(Reply::Response(response))),
            calls: Mutex::new(Vec::new()),
        }
    }

    /// Builds a transport that fails the next request with `error`.
    fn failing(error: TransportError) -> Self {
        Self {
            reply: Mutex::new(Some(Reply::Failure(error))),
            calls: Mutex::new(Vec::new()),
        }
    }

    /// Returns the single request the transport recorded.
    fn take_call(&self) -> Call {
        let mut calls = self.calls.lock().expect("lock the recorded calls");
        assert_eq!(calls.len(), 1, "exactly one request must be sent");
        calls.remove(0)
    }
}

impl Transport for FakeTransport {
    async fn post(
        &self,
        url: &str,
        body: Vec<u8>,
        headers: Vec<(String, String)>,
    ) -> Result<TransportResponse, TransportError> {
        self.calls
            .lock()
            .expect("lock the recorded calls")
            .push(Call {
                url: url.to_owned(),
                body,
                headers,
            });
        measured_reply(self.reply.lock().expect("lock the reply").take())
    }
}

/// Unwraps the configured reply, failing loudly if a request was unexpected.
fn measured_reply(reply: Option<Reply>) -> Result<TransportResponse, TransportError> {
    match reply {
        Some(Reply::Response(response)) => Ok(response),
        Some(Reply::Failure(error)) => Err(error),
        None => panic!("the fake transport was called without a configured reply"),
    }
}

/// Builds a transport response with `status` and raw `body` bytes.
fn response(status: u16, body: Vec<u8>) -> TransportResponse {
    TransportResponse { status, body }
}

/// A 200 reply with the given JSON body bytes.
fn ok_json(body: Vec<u8>) -> TransportResponse {
    response(200, body)
}

/// A 200 reply carrying a successful [`v1::ScanReportResponse`].
fn report_ok() -> TransportResponse {
    ok_json(
        serde_json::to_vec(&v1::ScanReportResponse { server_time: NOW })
            .expect("serialize the scan report response"),
    )
}

/// An error reply carrying an [`ErrorBody`] with `code` and `message`.
fn json_error(status: u16, code: ErrorCode, message: &str) -> TransportResponse {
    response(
        status,
        serde_json::to_vec(&ErrorBody {
            code,
            message: message.to_owned(),
        })
        .expect("serialize the error body"),
    )
}

/// Decodes exactly `N` bytes of hexadecimal.
fn hex_decode<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), N * 2, "hex input must encode exactly {N} bytes");
    let mut bytes = [0u8; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
            .unwrap_or_else(|_| panic!("invalid hex in: {text}"));
    }
    bytes
}

/// Reads a recorded header by case-insensitive name.
fn header<'a>(call: &'a Call, name: &str) -> Option<&'a str> {
    call.headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// Computes the SHA-256 digest of `bytes`.
fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Builds a 32-byte file hash filled with `byte`.
fn file_hash(byte: u8) -> FileHash {
    FileHash::from_bytes([byte; 32])
}

/// Writes `bytes` to `name` inside `dir` and returns its full path.
fn write_fixture(dir: &TempDir, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, bytes).expect("write the fixture file");
    path
}

/// Returns `path` as UTF-8 text for use in [`ArtifactPath`] and reports.
fn path_text(path: &Path) -> String {
    path.to_str()
        .expect("temporary paths must be valid UTF-8")
        .to_owned()
}

/// Assembles the 68-byte EICAR test fixture at runtime from fragments.
///
/// The contiguous test signature is deliberately never written as one literal
/// in this source file.
fn eicar_bytes() -> Vec<u8> {
    let fragments = [
        "X5O!P%@AP[4\\PZ",
        "X54(P^)7CC)7}$",
        "EICAR-STANDARD-",
        "ANTIVIRUS-TEST-",
        "FILE!$H+H*",
    ];
    let mut bytes = Vec::new();
    for fragment in fragments {
        bytes.extend_from_slice(fragment.as_bytes());
    }
    assert_eq!(
        bytes.len(),
        68,
        "the EICAR fixture must be exactly 68 bytes"
    );
    bytes
}

/// Builds a scan engine that never reports elapsed time.
fn idle_engine(rule_set: RuleSet, limits: ScanLimits) -> ScanEngine {
    ScanEngine::new(rule_set, limits, Arc::new(|| Duration::ZERO))
        .expect("the rule set must compile")
}

/// Builds a scan engine using the baseline rule set and default limits.
fn baseline_engine() -> ScanEngine {
    idle_engine(baseline_rule_set(), ScanLimits::default())
}

// T-040: the baseline rule set compiles, carries the EICAR rule and hash, and
// flags an EICAR fixture with rule-match evidence at offset zero.
#[test]
fn t_040_baseline_rule_set_flags_eicar_with_rule_match() {
    let dir = TempDir::new().expect("create the temp directory");
    let bytes = eicar_bytes();
    let path = write_fixture(&dir, "eicar.txt", &bytes);

    let rule_set = baseline_rule_set();
    assert_eq!(
        rule_set.rules().len(),
        1,
        "the baseline rule set carries one rule"
    );
    assert_eq!(
        rule_set.rules()[0].id().as_str(),
        EICAR_RULE_ID,
        "the baseline rule uses the documented rule id"
    );
    let eicar_hash = FileHash::from_bytes(sha256(&bytes));
    assert!(
        rule_set.detection_set().contains(&eicar_hash),
        "the baseline detection set must include the EICAR hash"
    );

    let engine = idle_engine(rule_set, ScanLimits::default());
    let outcome = engine
        .scan_file(&path)
        .expect("scanning the EICAR fixture must succeed");

    assert_eq!(
        outcome.verdict.classification(),
        Classification::KnownMalware,
        "the EICAR fixture must be classified as known malware"
    );
    match outcome.verdict.evidence() {
        Evidence::RuleMatch(found) => {
            assert_eq!(
                found.rule_id.as_str(),
                EICAR_RULE_ID,
                "the match names the baseline rule"
            );
            assert_eq!(found.offset, 0, "the baseline rule matches at offset zero");
        }
        other => panic!("expected a rule match, got {other:?}"),
    }
}

// T-041: a clean fixture is evaluated fully and yields clean/no-match.
#[test]
fn t_041_clean_file_is_clean_with_no_match() {
    let dir = TempDir::new().expect("create the temp directory");
    let path = write_fixture(&dir, "clean.txt", CLEAN_CONTENT);

    let outcome = baseline_engine()
        .scan_file(&path)
        .expect("scanning the clean fixture must succeed");

    assert_eq!(
        outcome.verdict,
        Verdict::from_evidence(Evidence::NoMatch),
        "a clean file must yield a clean no-match verdict"
    );
    assert_eq!(
        outcome.path,
        ArtifactPath::parse(&path_text(&path)).expect("the fixture path is valid"),
        "the outcome records the scanned path"
    );
    assert_eq!(
        outcome.file_size,
        CLEAN_CONTENT.len() as u64,
        "the outcome records the file size"
    );
    assert_eq!(
        outcome.file_hash,
        Some(FileHash::from_bytes(sha256(CLEAN_CONTENT))),
        "the outcome records the full-file hash"
    );
}

// T-042: a hash-only rule set flags a fixture by hash match, while the baseline
// rule set still reports a rule match for EICAR (rule precedence over hash).
#[test]
fn t_042_hash_match_and_rule_precedence() {
    let dir = TempDir::new().expect("create the temp directory");
    let haystack = b"ordinary fixture bytes with no signature rule";
    let hash_path = write_fixture(&dir, "hash.txt", haystack);
    let fixture_hash = FileHash::from_bytes(sha256(haystack));

    let hash_only = RuleSet::new(Vec::new(), DetectionSet::new(vec![fixture_hash]));
    let outcome = idle_engine(hash_only, ScanLimits::default())
        .scan_file(&hash_path)
        .expect("scanning the hash-matched fixture must succeed");
    assert_eq!(
        outcome.verdict,
        Verdict::from_evidence(Evidence::HashMatch(fixture_hash)),
        "the hash path must produce hash-match evidence"
    );

    let eicar = eicar_bytes();
    let eicar_path = write_fixture(&dir, "eicar.txt", &eicar);
    let baseline = baseline_engine()
        .scan_file(&eicar_path)
        .expect("scanning the EICAR fixture must succeed");
    assert!(
        matches!(baseline.verdict.evidence(), Evidence::RuleMatch(found) if found.rule_id.as_str() == EICAR_RULE_ID),
        "the baseline rule match must win over the hash match, got {:?}",
        baseline.verdict.evidence()
    );
}

// T-043: a file of exactly the size cap is scanned; one byte over yields an
// unknown verdict with no hash.
#[test]
fn t_043_size_cap_boundary() {
    let dir = TempDir::new().expect("create the temp directory");
    let content = b"clean boundary fixture bytes";
    let limit = content.len() as u64;
    let engine = idle_engine(
        baseline_rule_set(),
        ScanLimits {
            max_bytes: limit,
            ..ScanLimits::default()
        },
    );

    let exact_path = write_fixture(&dir, "exact.txt", content);
    let exact = engine
        .scan_file(&exact_path)
        .expect("scanning a file at the cap must succeed");
    assert_eq!(
        exact.verdict,
        Verdict::from_evidence(Evidence::NoMatch),
        "a file exactly at the size cap must still be evaluated"
    );
    assert_eq!(
        exact.file_size, limit,
        "the exact-size outcome reports its size"
    );

    let mut larger = content.to_vec();
    larger.push(b'!');
    let over_path = write_fixture(&dir, "over.txt", &larger);
    let over = engine
        .scan_file(&over_path)
        .expect("scanning an over-cap file still returns an outcome");
    assert_eq!(
        over.verdict,
        Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::SizeCap)),
        "a file one byte over the cap must yield Unknown(SizeCap)"
    );
    assert_eq!(
        over.file_size,
        limit + 1,
        "the over-cap outcome reports its size"
    );
    assert_eq!(
        over.file_hash, None,
        "an over-cap file must not be hashed for the report"
    );
}

// T-044: the injected elapsed-time closure drives the time cap without waiting.
#[test]
fn t_044_time_cap_produces_unknown_verdict() {
    let dir = TempDir::new().expect("create the temp directory");
    let content = b"small fixture for the elapsed time cap";
    let path = write_fixture(&dir, "small.txt", content);
    let limits = ScanLimits {
        max_duration: Duration::from_secs(1),
        ..ScanLimits::default()
    };

    let calls = AtomicUsize::new(0);
    let elapsed: Arc<dyn Fn() -> Duration + Send + Sync> = Arc::new(move || {
        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            Duration::ZERO
        } else {
            Duration::from_secs(60)
        }
    });
    let engine = ScanEngine::new(baseline_rule_set(), limits, elapsed)
        .expect("the baseline rule set must compile");
    let outcome = engine
        .scan_file(&path)
        .expect("a time-capped scan still returns an outcome");

    assert_eq!(
        outcome.verdict,
        Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::TimeCap)),
        "crossing the time cap must yield Unknown(TimeCap)"
    );
    assert_eq!(
        outcome.verdict.classification(),
        Classification::Unknown,
        "a time-capped scan must be classified as unknown"
    );
    assert_eq!(
        outcome.file_hash, None,
        "a time-capped scan must not report a hash"
    );
}

// T-044: a time cap crossed between 64 KiB read chunks also yields
// Unknown(TimeCap) and leaves no whole-file hash.
#[test]
fn t_044b_time_cap_mid_read_leaves_no_hash() {
    let dir = TempDir::new().expect("create the temp directory");
    let content = vec![b'a'; 200 * 1024];
    let path = write_fixture(&dir, "large-clean.bin", &content);
    let limits = ScanLimits {
        max_duration: Duration::from_secs(1),
        ..ScanLimits::default()
    };

    // The engine calls the elapsed closure once at scan start, once at the
    // pre-read cap check, and then once after each 64 KiB chunk. Returning zero
    // for the first two calls and an over-budget duration from the third call
    // onward trips the cap mid-read rather than up front.
    let calls = AtomicUsize::new(0);
    let elapsed: Arc<dyn Fn() -> Duration + Send + Sync> = Arc::new(move || {
        if calls.fetch_add(1, Ordering::SeqCst) < 2 {
            Duration::ZERO
        } else {
            Duration::from_secs(60)
        }
    });
    let engine = ScanEngine::new(baseline_rule_set(), limits, elapsed)
        .expect("the baseline rule set must compile");
    let outcome = engine
        .scan_file(&path)
        .expect("a mid-read time-capped scan still returns an outcome");

    assert_eq!(
        outcome.verdict,
        Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::TimeCap)),
        "crossing the time cap mid-read must yield Unknown(TimeCap)"
    );
    assert_eq!(
        outcome.file_hash, None,
        "a mid-read time-capped scan must not report a hash of partial content"
    );
}

// T-045: the concurrency cap is deterministic through the public slot API.
#[test]
fn t_045_concurrency_cap_blocks_and_releases() {
    let slots = ScanSlots::new(1);
    let held = slots.try_acquire();
    assert!(held.is_some(), "the single slot must start free");
    assert!(
        slots.try_acquire().is_none(),
        "a held limit-1 slot set must refuse a second permit"
    );
    drop(held);
    assert!(
        slots.try_acquire().is_some(),
        "dropping the permit must release the slot"
    );

    let dir = TempDir::new().expect("create the temp directory");
    let path = write_fixture(&dir, "clean.txt", CLEAN_CONTENT);
    let engine = idle_engine(
        baseline_rule_set(),
        ScanLimits {
            max_concurrent_scans: 1,
            ..ScanLimits::default()
        },
    );

    let permit = engine
        .slots()
        .try_acquire()
        .expect("the engine's single slot must be free");
    let blocked = engine
        .scan_file(&path)
        .expect("a cap-blocked scan still returns an outcome");
    assert_eq!(
        blocked.verdict,
        Verdict::from_evidence(Evidence::NotEvaluated(NotEvaluatedReason::ConcurrencyCap)),
        "a scan with no slot must yield Unknown(ConcurrencyCap)"
    );

    drop(permit);
    let allowed = engine
        .scan_file(&path)
        .expect("scanning after releasing the slot must succeed");
    assert_eq!(
        allowed.verdict,
        Verdict::from_evidence(Evidence::NoMatch),
        "releasing the slot must let the scan evaluate the file"
    );
}

/// Supplies a persisted device key, config, and clean outcome for report tests.
struct ReportSetup {
    dir: TempDir,
    paths: AgentPaths,
    config: AgentConfig,
    outcome: ScanOutcome,
}

/// Creates an enrolled data directory and scans a clean fixture into it.
fn report_setup() -> ReportSetup {
    let dir = TempDir::new().expect("create the data directory");
    let paths = AgentPaths::new(dir.path().to_path_buf());
    let config = AgentConfig {
        server: SERVER.to_owned(),
        pin: PIN.to_owned(),
        device_id: DEVICE_ID.to_owned(),
        name: NAME.to_owned(),
    };
    save_config(&paths, &config).expect("persist the config");
    std::fs::write(dir.path().join("device.key"), SEED).expect("persist the device seed");

    let clean_path = write_fixture(&dir, "clean.txt", CLEAN_CONTENT);
    let outcome = baseline_engine()
        .scan_file(&clean_path)
        .expect("scanning the clean fixture must succeed");

    ReportSetup {
        dir,
        paths,
        config,
        outcome,
    }
}

/// Verifies the signed report request and decodes its body.
fn verified_report(call: &Call, now: i64) -> ScanReportRequest {
    assert!(
        call.url.ends_with(v1::SCAN_REPORT_PATH),
        "the report must POST to {}, got {}",
        v1::SCAN_REPORT_PATH,
        call.url
    );

    let device =
        header(call, v1::HEADER_DEVICE_ID).expect("the x-korpus-device header is required");
    let timestamp_text =
        header(call, v1::HEADER_TIMESTAMP).expect("the x-korpus-timestamp header is required");
    let signature_hex =
        header(call, v1::HEADER_SIGNATURE).expect("the x-korpus-signature header is required");
    assert_eq!(
        device, DEVICE_ID,
        "the device header names the configured device"
    );
    let timestamp: i64 = timestamp_text
        .parse()
        .expect("the timestamp header must be a decimal integer");
    assert_eq!(
        timestamp, now,
        "the report header carries the supplied time"
    );

    let keypair = DeviceKeyPair::from_seed(SEED);
    let signature = Signature::from_slice(&hex_decode::<64>(signature_hex))
        .expect("the signature header must be 64 bytes of hex");
    let device_bytes = hex_decode::<16>(DEVICE_ID);
    assert!(
        verify_request(
            &keypair.public_key_bytes(),
            v1::SIGNED_METHOD,
            v1::SCAN_REPORT_PATH,
            &call.body,
            timestamp,
            &device_bytes,
            &signature,
        ),
        "the report signature must verify over the exact body bytes"
    );

    serde_json::from_slice(&call.body).expect("the report body must be a ScanReportRequest")
}

// T-046: a clean scan report is signed over the exact wire body and carries
// only metadata, never the scanned file's content.
#[tokio::test]
async fn t_046_report_scan_clean_outcome() {
    let setup = report_setup();
    let transport = FakeTransport::responding(report_ok());

    report_scan(&setup.paths, &setup.config, &transport, &setup.outcome, NOW)
        .await
        .expect("a 200 report response must succeed");

    let call = transport.take_call();
    assert!(
        !call
            .body
            .windows(CLEAN_CONTENT.len())
            .any(|window| window == CLEAN_CONTENT),
        "the report body must not contain the scanned file's content"
    );

    let request = verified_report(&call, NOW);
    assert_eq!(
        request.device_id, DEVICE_ID,
        "the report names the configured device"
    );
    assert_eq!(
        request.scanned_at, NOW,
        "the report records the supplied scan time"
    );
    assert_eq!(
        request.path,
        setup.outcome.path.as_str(),
        "the report carries the scanned path"
    );
    assert_eq!(
        request.file_size,
        CLEAN_CONTENT.len() as u64,
        "the report carries the scanned file size"
    );
    assert_eq!(
        request.file_hash,
        Some(hex::encode(sha256(CLEAN_CONTENT))),
        "the report carries the lowercase hex file hash"
    );
    assert_eq!(request.verdict, ScanVerdict::Clean, "the verdict is clean");
    assert_eq!(
        request.evidence,
        ScanEvidence::NoMatch,
        "the evidence is no_match"
    );
    drop(setup.dir);
}

// T-046: a rule-match outcome reports known_malware with the rule id and offset.
#[tokio::test]
async fn t_046b_report_scan_rule_match_outcome() {
    let dir = TempDir::new().expect("create the data directory");
    let paths = AgentPaths::new(dir.path().to_path_buf());
    let config = AgentConfig {
        server: SERVER.to_owned(),
        pin: PIN.to_owned(),
        device_id: DEVICE_ID.to_owned(),
        name: NAME.to_owned(),
    };
    save_config(&paths, &config).expect("persist the config");
    std::fs::write(dir.path().join("device.key"), SEED).expect("persist the device seed");

    let eicar_path = write_fixture(&dir, "eicar.txt", &eicar_bytes());
    let outcome = baseline_engine()
        .scan_file(&eicar_path)
        .expect("scanning the EICAR fixture must succeed");
    let transport = FakeTransport::responding(report_ok());

    report_scan(&paths, &config, &transport, &outcome, NOW)
        .await
        .expect("a 200 report response must succeed");

    let call = transport.take_call();
    let request = verified_report(&call, NOW);
    assert_eq!(
        request.path,
        path_text(&eicar_path),
        "the report carries the EICAR fixture path"
    );
    assert_eq!(
        request.verdict,
        ScanVerdict::KnownMalware,
        "a rule match reports known_malware"
    );
    assert_eq!(
        request.evidence,
        ScanEvidence::RuleMatch {
            rule_id: EICAR_RULE_ID.to_owned(),
            offset: 0,
        },
        "the evidence names the matched rule and offset"
    );
}

// T-046: an unevaluated outcome reports unknown with the matching wire reason
// and no file hash.
#[tokio::test]
async fn t_046c_report_scan_not_evaluated_mapping() {
    let setup = report_setup();
    let reasons = [
        (NotEvaluatedReason::SizeCap, v1::NotEvaluatedReason::SizeCap),
        (NotEvaluatedReason::TimeCap, v1::NotEvaluatedReason::TimeCap),
        (
            NotEvaluatedReason::ConcurrencyCap,
            v1::NotEvaluatedReason::ConcurrencyCap,
        ),
        (
            NotEvaluatedReason::ReadError,
            v1::NotEvaluatedReason::ReadError,
        ),
    ];

    for (reason, wire_reason) in reasons {
        let outcome = ScanOutcome {
            path: setup.outcome.path.clone(),
            file_size: 4096,
            file_hash: None,
            verdict: Verdict::from_evidence(Evidence::NotEvaluated(reason)),
        };
        let transport = FakeTransport::responding(report_ok());
        report_scan(&setup.paths, &setup.config, &transport, &outcome, NOW)
            .await
            .expect("a 200 report response must succeed");

        let call = transport.take_call();
        let request = verified_report(&call, NOW);
        assert_eq!(
            request.verdict,
            ScanVerdict::Unknown,
            "a not-evaluated {reason:?} outcome must report an unknown verdict"
        );
        assert_eq!(
            request.evidence,
            ScanEvidence::NotEvaluated {
                reason: wire_reason,
            },
            "a not-evaluated {reason:?} outcome must carry its wire reason"
        );
        assert_eq!(
            request.file_hash, None,
            "a not-evaluated {reason:?} report must not carry a file hash"
        );
    }
    drop(setup.dir);
}

// T-046: a hash-match outcome reports known_malware with the lowercase hex hash
// in both evidence and the report fingerprint field.
#[tokio::test]
async fn t_046d_report_scan_hash_match_mapping() {
    let setup = report_setup();
    let fixture_hash = file_hash(0x5A);
    let expected_hash = hex::encode(fixture_hash.as_bytes());
    let outcome = ScanOutcome {
        path: setup.outcome.path.clone(),
        file_size: setup.outcome.file_size,
        file_hash: Some(fixture_hash),
        verdict: Verdict::from_evidence(Evidence::HashMatch(fixture_hash)),
    };
    let transport = FakeTransport::responding(report_ok());

    report_scan(&setup.paths, &setup.config, &transport, &outcome, NOW)
        .await
        .expect("a 200 report response must succeed");

    let call = transport.take_call();
    let request = verified_report(&call, NOW);
    assert_eq!(
        request.verdict,
        ScanVerdict::KnownMalware,
        "a hash match must report known_malware"
    );
    assert_eq!(
        request.evidence,
        ScanEvidence::HashMatch {
            hash: expected_hash.clone(),
        },
        "the evidence carries the lowercase hex file hash"
    );
    assert_eq!(
        request.file_hash,
        Some(expected_hash),
        "the report fingerprint carries the lowercase hex file hash"
    );
    drop(setup.dir);
}

/// Asserts that an error carries a non-empty household-facing message.
fn assert_user_message(error: &AgentError) {
    assert!(
        !error.user_message().trim().is_empty(),
        "every agent error must carry a plain-language user message, got {error:?}"
    );
}

/// Runs `report_scan` for `setup` and returns the expected error.
async fn report_error(setup: &ReportSetup, transport: &FakeTransport) -> AgentError {
    report_scan(&setup.paths, &setup.config, transport, &setup.outcome, NOW)
        .await
        .expect_err("the report must fail")
}

// T-047: server and transport failures map to typed errors with plain-language
// messages.
#[tokio::test]
async fn t_047_report_scan_error_mapping() {
    let setup = report_setup();

    let revoked = report_error(
        &setup,
        &FakeTransport::responding(json_error(
            401,
            ErrorCode::DeviceRevoked,
            "the device has been revoked",
        )),
    )
    .await;
    assert!(
        matches!(&revoked, AgentError::DeviceRevoked),
        "a revoked device must map to DeviceRevoked, got {revoked:?}"
    );
    assert_user_message(&revoked);

    let unknown = report_error(
        &setup,
        &FakeTransport::responding(json_error(
            401,
            ErrorCode::UnknownDevice,
            "the device is unknown",
        )),
    )
    .await;
    assert!(
        matches!(&unknown, AgentError::UnknownDevice),
        "an unknown device must map to UnknownDevice, got {unknown:?}"
    );
    assert_user_message(&unknown);

    let rejected = report_error(
        &setup,
        &FakeTransport::responding(json_error(
            400,
            ErrorCode::InvalidRequest,
            "the report payload was rejected",
        )),
    )
    .await;
    assert!(
        matches!(&rejected, AgentError::ScanRejected(_)),
        "an invalid request must map to ScanRejected, got {rejected:?}"
    );
    assert_user_message(&rejected);

    let bad_ok = report_error(
        &setup,
        &FakeTransport::responding(response(200, b"not json".to_vec())),
    )
    .await;
    assert!(
        matches!(&bad_ok, AgentError::InvalidResponse),
        "a non-JSON 200 body must map to InvalidResponse, got {bad_ok:?}"
    );
    assert_user_message(&bad_ok);

    let bad_server = report_error(
        &setup,
        &FakeTransport::responding(response(500, b"not json".to_vec())),
    )
    .await;
    assert!(
        matches!(&bad_server, AgentError::InvalidResponse),
        "a non-JSON 500 body must map to InvalidResponse, got {bad_server:?}"
    );
    assert_user_message(&bad_server);

    let transport_failure = report_error(
        &setup,
        &FakeTransport::failing(TransportError::new("connection refused")),
    )
    .await;
    assert!(
        matches!(&transport_failure, AgentError::Transport(_)),
        "a transport failure must map to Transport, got {transport_failure:?}"
    );
    assert_user_message(&transport_failure);
    drop(setup.dir);
}

/// Runs the compiled agent binary with `args` and captures its output.
fn run_agent(args: &[&str]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_korpus-agent"))
        .args(args)
        .output()
        .expect("spawn the korpus-agent binary")
}

/// Writes an enrolled device seed and config pointing at an unreachable server.
fn write_enrolled_data_dir(dir: &TempDir) {
    let paths = AgentPaths::new(dir.path().to_path_buf());
    let config = AgentConfig {
        server: UNREACHABLE_SERVER.to_owned(),
        pin: PIN.to_owned(),
        device_id: DEVICE_ID.to_owned(),
        name: NAME.to_owned(),
    };
    save_config(&paths, &config).expect("persist the agent config");
    std::fs::write(dir.path().join("device.key"), SEED).expect("persist the device seed");
}

/// Decodes captured bytes as lossy UTF-8 text.
fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

// T-048: CLI scan input and configuration errors exit 1 with plain-language
// stderr and no report attempt.
#[test]
fn t_048_cli_scan_errors_exit_one_without_reporting() {
    let data = TempDir::new().expect("create the data directory");
    write_enrolled_data_dir(&data);
    let data_dir = path_text(data.path());

    let missing = data.path().join("missing.txt");
    let missing_out = run_agent(&[
        "scan",
        missing.to_str().expect("path is UTF-8"),
        "--data-dir",
        data_dir.as_str(),
    ]);
    assert_eq!(
        missing_out.status.code(),
        Some(1),
        "a missing path must exit 1; stderr: {}",
        text(&missing_out.stderr)
    );
    let missing_err = text(&missing_out.stderr);
    assert!(
        !missing_err.trim().is_empty(),
        "a missing path must print a plain-language stderr message"
    );
    assert!(
        !missing_err.to_lowercase().contains("could not be sent"),
        "a missing path must fail before attempting to report: {missing_err}"
    );

    let files = TempDir::new().expect("create the fixture directory");
    let directory = files.path().join("a-directory");
    std::fs::create_dir(&directory).expect("create a directory fixture");
    let dir_out = run_agent(&[
        "scan",
        directory.to_str().expect("path is UTF-8"),
        "--data-dir",
        data_dir.as_str(),
    ]);
    assert_eq!(
        dir_out.status.code(),
        Some(1),
        "a directory path must exit 1; stderr: {}",
        text(&dir_out.stderr)
    );
    let dir_err = text(&dir_out.stderr);
    assert!(
        !dir_err.trim().is_empty(),
        "a directory path must print a plain-language stderr message"
    );
    assert!(
        !dir_err.to_lowercase().contains("could not be sent"),
        "a directory path must fail before attempting to report: {dir_err}"
    );

    let unconfigured = TempDir::new().expect("create an unconfigured data directory");
    let clean_path = write_fixture(&files, "note.txt", CLEAN_CONTENT);
    let unconfigured_out = run_agent(&[
        "scan",
        clean_path.to_str().expect("path is UTF-8"),
        "--data-dir",
        unconfigured.path().to_str().expect("path is UTF-8"),
    ]);
    assert_eq!(
        unconfigured_out.status.code(),
        Some(1),
        "an unenrolled data directory must exit 1; stderr: {}",
        text(&unconfigured_out.stderr)
    );
    let unconfigured_err = text(&unconfigured_out.stderr);
    assert!(
        !unconfigured_err.trim().is_empty(),
        "an unenrolled data directory must print a plain-language stderr message"
    );
    assert!(
        !unconfigured_err
            .to_lowercase()
            .contains("could not be sent"),
        "an unenrolled data directory must fail before attempting to report: {unconfigured_err}"
    );
}

// T-049: CLI scan prints the household verdict phrase and warns on stderr when
// the report cannot be delivered.
#[test]
fn t_049_cli_scan_prints_household_verdict_and_warns_on_report_failure() {
    let data = TempDir::new().expect("create the data directory");
    write_enrolled_data_dir(&data);
    let files = TempDir::new().expect("create the fixture directory");
    let clean_path = write_fixture(&files, "note.txt", b"a harmless household document");

    let output = run_agent(&[
        "scan",
        clean_path.to_str().expect("path is UTF-8"),
        "--data-dir",
        data.path().to_str().expect("path is UTF-8"),
    ]);

    let stdout = text(&output.stdout);
    let stderr = text(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "an undelivered scan report must exit 1; stdout: {stdout}; stderr: {stderr}"
    );
    assert!(
        stdout.contains("No threats found"),
        "stdout must contain the household clean verdict phrase: {stdout}"
    );
    assert!(
        stderr.to_lowercase().contains("could not be sent"),
        "stderr must warn that the result could not be sent: {stderr}"
    );
    for banned in [
        "Verdict",
        "Evidence",
        "Rule",
        "Hash",
        "ScanReport",
        "YARA",
        "EICAR",
        "Artifact",
    ] {
        assert!(
            !stdout.contains(banned),
            "stdout must not expose internal term {banned:?}: {stdout}"
        );
    }

    // T-049: an EICAR fixture prints the household dangerous-file verdict
    // phrase and keeps internal terms out of the household output.
    let eicar_path = write_fixture(&data, "eicar-fixture.txt", &eicar_bytes());
    let eicar_output = run_agent(&[
        "scan",
        eicar_path.to_str().expect("path is UTF-8"),
        "--data-dir",
        data.path().to_str().expect("path is UTF-8"),
    ]);
    let eicar_stdout = text(&eicar_output.stdout);
    let eicar_stderr = text(&eicar_output.stderr);
    assert_eq!(
        eicar_output.status.code(),
        Some(1),
        "an undelivered EICAR scan report must exit 1; stdout: {eicar_stdout}; stderr: {eicar_stderr}"
    );
    assert!(
        eicar_stdout.contains("Dangerous file"),
        "stdout must contain the household dangerous-file verdict phrase: {eicar_stdout}"
    );
    assert!(
        eicar_stderr.to_lowercase().contains("could not be sent"),
        "stderr must warn that the EICAR result could not be sent: {eicar_stderr}"
    );
    for banned in [
        "Verdict",
        "Evidence",
        "Rule",
        "Hash",
        "ScanReport",
        "YARA",
        "EICAR",
        "Artifact",
    ] {
        assert!(
            !eicar_stdout.contains(banned),
            "EICAR stdout must not expose internal term {banned:?}: {eicar_stdout}"
        );
    }

    // The size-cap Unknown CLI path: a sparse file just over the default
    // 100 MiB limit trips the pre-read metadata size check without writing
    // the file contents.
    let oversize_path = data.path().join("large-file.bin");
    let oversize_file = std::fs::File::create(&oversize_path).expect("create the oversize fixture");
    oversize_file
        .set_len(100 * 1024 * 1024 + 1)
        .expect("size the oversize fixture");
    drop(oversize_file);
    let oversize_output = run_agent(&[
        "scan",
        oversize_path.to_str().expect("path is UTF-8"),
        "--data-dir",
        data.path().to_str().expect("path is UTF-8"),
    ]);
    let oversize_stdout = text(&oversize_output.stdout);
    let oversize_stderr = text(&oversize_output.stderr);
    assert_eq!(
        oversize_output.status.code(),
        Some(1),
        "an undelivered oversize scan report must exit 1; stdout: {oversize_stdout}; stderr: {oversize_stderr}"
    );
    assert!(
        oversize_stdout.contains("We couldn't check this file"),
        "stdout must contain the household unknown verdict phrase: {oversize_stdout}"
    );
    assert!(
        oversize_stdout.contains("The file is too large to check."),
        "stdout must contain the plain-language size-cap reason line: {oversize_stdout}"
    );
    assert!(
        oversize_stderr.to_lowercase().contains("could not be sent"),
        "stderr must warn that the oversize result could not be sent: {oversize_stderr}"
    );
    for banned in [
        "Verdict",
        "Evidence",
        "Rule",
        "Hash",
        "ScanReport",
        "YARA",
        "EICAR",
        "Artifact",
    ] {
        assert!(
            !oversize_stdout.contains(banned),
            "oversize stdout must not expose internal term {banned:?}: {oversize_stdout}"
        );
    }
}
