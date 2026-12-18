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
