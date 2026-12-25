//! Wire-contract tests for `korpus-proto` v1.
//!
//! These tests pin the JSON shape exchanged across the agent/server boundary:
//! round-trips, stable `snake_case` error codes, tolerant deserialization of
//! unknown fields, and the version/header constants. All payloads are
//! synthetic and every check is deterministic.

use korpus_proto::{PROTOCOL_VERSION, v1};

/// Compile-time contract: payload types are debuggable, cloneable, and
/// value-comparable.
fn assert_payload_traits<T: std::fmt::Debug + Clone + PartialEq + Eq>() {}

/// T-010a enrollment request round-trip.
#[test]
fn t_010a_enrollment_request_round_trip() {
    assert_payload_traits::<v1::EnrollmentRequest>();

    let request = v1::EnrollmentRequest {
        version: PROTOCOL_VERSION,
        setup_code: "SETUP-CODE-123".to_owned(),
        device_name: "Kitchen Sensor".to_owned(),
        public_key: "test-public-key".to_owned(),
    };

    let json = serde_json::to_string(&request).expect("serialize enrollment request");
    assert!(
        json.contains("\"version\":1"),
        "expected version 1 in serialized request: {json}"
    );

    let decoded: v1::EnrollmentRequest =
        serde_json::from_str(&json).expect("deserialize enrollment request");
    assert_eq!(request, decoded);
}

/// T-010b enrollment response round-trip.
#[test]
fn t_010b_enrollment_response_round_trip() {
    assert_payload_traits::<v1::EnrollmentResponse>();

    let response = v1::EnrollmentResponse {
        device_id: "device-abc".to_owned(),
        household_id: "household-xyz".to_owned(),
        server_time: 1_700_000_000,
    };

    let json = serde_json::to_string(&response).expect("serialize enrollment response");
    let decoded: v1::EnrollmentResponse =
        serde_json::from_str(&json).expect("deserialize enrollment response");
    assert_eq!(response, decoded);
}

/// T-010c heartbeat request and response round-trip.
#[test]
fn t_010c_heartbeat_round_trip() {
    assert_payload_traits::<v1::HeartbeatRequest>();
    assert_payload_traits::<v1::HeartbeatResponse>();

    let request = v1::HeartbeatRequest {
        device_id: "device-abc".to_owned(),
        sent_at: 1_700_000_000,
    };
    let request_json = serde_json::to_string(&request).expect("serialize heartbeat request");
    let decoded_request: v1::HeartbeatRequest =
        serde_json::from_str(&request_json).expect("deserialize heartbeat request");
    assert_eq!(request, decoded_request);

    let response = v1::HeartbeatResponse {
        server_time: 1_700_000_005,
    };
    let response_json = serde_json::to_string(&response).expect("serialize heartbeat response");
    let decoded_response: v1::HeartbeatResponse =
        serde_json::from_str(&response_json).expect("deserialize heartbeat response");
    assert_eq!(response, decoded_response);
}

/// T-010d error body round-trip and stable snake_case error codes.
#[test]
fn t_010d_error_body_round_trip() {
    fn assert_error_code_traits<T: std::fmt::Debug + Clone + Copy + PartialEq + Eq>() {}
    assert_error_code_traits::<v1::ErrorCode>();
    assert_payload_traits::<v1::ErrorBody>();

    let cases = [
        (v1::ErrorCode::InvalidRequest, "invalid_request"),
        (v1::ErrorCode::Unauthorized, "unauthorized"),
        (v1::ErrorCode::TokenExpired, "token_expired"),
        (
            v1::ErrorCode::TokenAlreadyConsumed,
            "token_already_consumed",
        ),
        (v1::ErrorCode::DeviceRevoked, "device_revoked"),
        (v1::ErrorCode::TokenUnknown, "token_unknown"),
        (v1::ErrorCode::UnknownDevice, "unknown_device"),
        (v1::ErrorCode::StaleTimestamp, "stale_timestamp"),
        (v1::ErrorCode::ReplayedRequest, "replayed_request"),
        (v1::ErrorCode::Internal, "internal"),
    ];

    for (code, expected) in cases {
        let json = serde_json::to_string(&code).expect("serialize error code");
        assert_eq!(json, format!("\"{expected}\""));
        let decoded: v1::ErrorCode = serde_json::from_str(&json).expect("deserialize error code");
        assert_eq!(code, decoded);
    }

    let body = v1::ErrorBody {
        code: v1::ErrorCode::Unauthorized,
        message: "missing signature".to_owned(),
    };
    let json = serde_json::to_string(&body).expect("serialize error body");
    let decoded: v1::ErrorBody = serde_json::from_str(&json).expect("deserialize error body");
    assert_eq!(body, decoded);
}

/// T-010e unknown JSON fields are tolerated.
#[test]
fn t_010e_unknown_fields_tolerated() {
    let json = r#"{
        "version": 1,
        "setup_code": "SETUP-CODE-123",
        "device_name": "Kitchen Sensor",
        "public_key": "test-public-key",
        "future_field": true
    }"#;

    let decoded: v1::EnrollmentRequest =
        serde_json::from_str(json).expect("unknown fields must be tolerated");
    assert_eq!(
        decoded,
        v1::EnrollmentRequest {
            version: PROTOCOL_VERSION,
            setup_code: "SETUP-CODE-123".to_owned(),
            device_name: "Kitchen Sensor".to_owned(),
            public_key: "test-public-key".to_owned(),
        }
    );
}

/// T-010f version constants, header names, and signed-request constants.
#[test]
fn t_010f_version_constants_and_headers() {
    assert_eq!(PROTOCOL_VERSION, 1u16);
    assert_eq!(v1::VERSION, 1u16);
    assert_eq!(v1::HEADER_DEVICE_ID, "x-korpus-device");
    assert_eq!(v1::HEADER_TIMESTAMP, "x-korpus-timestamp");
    assert_eq!(v1::HEADER_SIGNATURE, "x-korpus-signature");
    assert_eq!(
        v1::SIGNED_METHOD,
        "POST",
        "signed device requests must bind the POST method"
    );
    assert_eq!(
        v1::HEARTBEAT_PATH,
        "/v1/heartbeat",
        "signed heartbeats must bind the /v1/heartbeat path"
    );
}

/// T-010g scan report request and response round-trip.
#[test]
fn t_010g_scan_report_round_trip() {
    fn assert_serde_payload_traits<
        T: std::fmt::Debug + Clone + PartialEq + Eq + serde::Serialize + serde::de::DeserializeOwned,
    >() {
    }

    assert_serde_payload_traits::<v1::ScanReportRequest>();
    assert_serde_payload_traits::<v1::ScanReportResponse>();
    assert_payload_traits::<v1::ScanVerdict>();
    assert_payload_traits::<v1::ScanEvidence>();
    assert_payload_traits::<v1::NotEvaluatedReason>();

    let request = v1::ScanReportRequest {
        device_id: "device-abc".to_owned(),
        scanned_at: 1_700_000_010,
        path: "/home/user/Downloads/archive.zip".to_owned(),
        file_size: 4_096,
        file_hash: Some("64-lowercase-hex".to_owned()),
        verdict: v1::ScanVerdict::KnownMalware,
        evidence: v1::ScanEvidence::HashMatch {
            hash: "deadbeef".to_owned(),
        },
    };
    let request_json = serde_json::to_string(&request).expect("serialize scan report request");
    assert!(
        request_json.contains("\"file_hash\":\"64-lowercase-hex\""),
        "expected file_hash in serialized request: {request_json}"
    );
    let decoded_request: v1::ScanReportRequest =
        serde_json::from_str(&request_json).expect("deserialize scan report request");
    assert_eq!(request, decoded_request);
    assert_eq!(
        decoded_request.file_hash,
        Some("64-lowercase-hex".to_owned())
    );

    let response = v1::ScanReportResponse {
        server_time: 1_700_000_015,
    };
    let response_json = serde_json::to_string(&response).expect("serialize scan report response");
    let decoded_response: v1::ScanReportResponse =
        serde_json::from_str(&response_json).expect("deserialize scan report response");
    assert_eq!(response, decoded_response);
}

/// T-010h scan report request round-trip with absent file hash.
#[test]
fn t_010h_scan_report_request_without_file_hash_round_trip() {
    let request = v1::ScanReportRequest {
        device_id: "device-abc".to_owned(),
        scanned_at: 1_700_000_010,
        path: "/home/user/Downloads/archive.zip".to_owned(),
        file_size: 4_096,
        file_hash: None,
        verdict: v1::ScanVerdict::Unknown,
        evidence: v1::ScanEvidence::NotEvaluated {
            reason: v1::NotEvaluatedReason::ReadError,
        },
    };
    let request_json = serde_json::to_string(&request).expect("serialize scan report request");
    let decoded_request: v1::ScanReportRequest =
        serde_json::from_str(&request_json).expect("deserialize scan report request");
    assert_eq!(request, decoded_request);
    assert_eq!(decoded_request.file_hash, None);
}

/// T-011a scan verdict codes are stable snake_case and unknown codes are rejected.
#[test]
fn t_011a_scan_verdict_codes() {
    let cases = [
        (v1::ScanVerdict::KnownMalware, "known_malware"),
        (v1::ScanVerdict::Suspicious, "suspicious"),
        (v1::ScanVerdict::Clean, "clean"),
        (v1::ScanVerdict::Unknown, "unknown"),
    ];

    for (verdict, expected) in cases {
        let json = serde_json::to_string(&verdict).expect("serialize scan verdict");
        assert_eq!(json, format!("\"{expected}\""));
        let decoded: v1::ScanVerdict =
            serde_json::from_str(&json).expect("deserialize scan verdict");
        assert_eq!(verdict, decoded);
    }

    let unknown: Result<v1::ScanVerdict, _> = serde_json::from_str("\"not_a_verdict\"");
    assert!(
        unknown.is_err(),
        "unknown verdict codes must be rejected on decode"
    );
}

/// T-011b scan evidence kinds are stable snake_case and unknown kinds are rejected.
#[test]
fn t_011b_scan_evidence_kinds() {
    let cases = [
        (
            v1::ScanEvidence::HashMatch {
                hash: "deadbeef".to_owned(),
            },
            serde_json::json!({ "kind": "hash_match", "hash": "deadbeef" }),
        ),
        (
            v1::ScanEvidence::RuleMatch {
                rule_id: "rule-42".to_owned(),
                offset: 128,
            },
            serde_json::json!({ "kind": "rule_match", "rule_id": "rule-42", "offset": 128 }),
        ),
        (
            v1::ScanEvidence::NoMatch,
            serde_json::json!({ "kind": "no_match" }),
        ),
        (
            v1::ScanEvidence::NotEvaluated {
                reason: v1::NotEvaluatedReason::SizeCap,
            },
            serde_json::json!({ "kind": "not_evaluated", "reason": "size_cap" }),
        ),
    ];

    for (evidence, expected) in cases {
        let json = serde_json::to_value(&evidence).expect("serialize scan evidence");
        assert_eq!(json, expected);
        let decoded: v1::ScanEvidence =
            serde_json::from_value(json).expect("deserialize scan evidence");
        assert_eq!(evidence, decoded);
    }

    let unknown: Result<v1::ScanEvidence, _> = serde_json::from_str(r#"{"kind":"not_a_kind"}"#);
    assert!(
        unknown.is_err(),
        "unknown evidence kinds must be rejected on decode"
    );
}

/// T-011c not-evaluated reasons are stable snake_case and unknown reasons are rejected.
#[test]
fn t_011c_not_evaluated_reason_codes() {
    let cases = [
        (v1::NotEvaluatedReason::SizeCap, "size_cap"),
        (v1::NotEvaluatedReason::TimeCap, "time_cap"),
        (v1::NotEvaluatedReason::ConcurrencyCap, "concurrency_cap"),
        (v1::NotEvaluatedReason::ReadError, "read_error"),
    ];

    for (reason, expected) in cases {
        let json = serde_json::to_string(&reason).expect("serialize not-evaluated reason");
        assert_eq!(json, format!("\"{expected}\""));
        let decoded: v1::NotEvaluatedReason =
            serde_json::from_str(&json).expect("deserialize not-evaluated reason");
        assert_eq!(reason, decoded);
    }

    let unknown: Result<v1::NotEvaluatedReason, _> = serde_json::from_str("\"not_a_reason\"");
    assert!(
        unknown.is_err(),
        "unknown not-evaluated reasons must be rejected on decode"
    );
}

/// T-012 unknown JSON fields are tolerated on scan report request decode.
#[test]
fn t_012_scan_report_request_unknown_fields_tolerated() {
    let json = r#"{
        "device_id": "device-abc",
        "scanned_at": 1700000010,
        "path": "/home/user/Downloads/archive.zip",
        "file_size": 4096,
        "verdict": "clean",
        "evidence": { "kind": "no_match" },
        "future_field": true
    }"#;

    let decoded: v1::ScanReportRequest =
        serde_json::from_str(json).expect("unknown fields must be tolerated");
    assert_eq!(
        decoded,
        v1::ScanReportRequest {
            device_id: "device-abc".to_owned(),
            scanned_at: 1_700_000_010,
            path: "/home/user/Downloads/archive.zip".to_owned(),
            file_size: 4_096,
            file_hash: None,
            verdict: v1::ScanVerdict::Clean,
            evidence: v1::ScanEvidence::NoMatch,
        }
    );
}

/// T-012b scan report request omitting file_hash decodes to None (older peers).
#[test]
fn t_012b_scan_report_request_missing_file_hash_defaults_to_none() {
    let json = r#"{
        "device_id": "device-abc",
        "scanned_at": 1700000010,
        "path": "/home/user/Downloads/archive.zip",
        "file_size": 4096,
        "verdict": "clean",
        "evidence": { "kind": "no_match" }
    }"#;

    let decoded: v1::ScanReportRequest =
        serde_json::from_str(json).expect("missing optional file_hash must be tolerated");
    assert_eq!(decoded.file_hash, None);
    assert_eq!(
        decoded,
        v1::ScanReportRequest {
            device_id: "device-abc".to_owned(),
            scanned_at: 1_700_000_010,
            path: "/home/user/Downloads/archive.zip".to_owned(),
            file_size: 4_096,
            file_hash: None,
            verdict: v1::ScanVerdict::Clean,
            evidence: v1::ScanEvidence::NoMatch,
        }
    );
}

/// T-013 scan report path constant, distinct from heartbeat, bound to POST.
#[test]
fn t_013_scan_report_path_constant() {
    assert_eq!(
        v1::SCAN_REPORT_PATH,
        "/v1/scan-reports",
        "scan reports must bind the /v1/scan-reports path"
    );
    assert_ne!(
        v1::SCAN_REPORT_PATH,
        v1::HEARTBEAT_PATH,
        "scan reports must not reuse the heartbeat path"
    );
    assert_eq!(
        v1::SIGNED_METHOD,
        "POST",
        "signed device requests must bind the POST method"
    );
}
