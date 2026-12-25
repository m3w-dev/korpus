//! Device-facing enrollment and heartbeat routes.

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use korpus_crypto::{Signature, decode_public_key, verify_request};
use korpus_domain::detection::{Evidence, Match, NotEvaluatedReason, Verdict};
use korpus_domain::fleet::Heartbeat;
use korpus_domain::shared::{ArtifactPath, DeviceId, FileHash, RuleId, Timestamp};
use korpus_domain::telemetry::ScanReport;
use korpus_proto::PROTOCOL_VERSION;
use korpus_proto::v1::{
    EnrollmentRequest, EnrollmentResponse, ErrorBody, ErrorCode, HEADER_DEVICE_ID,
    HEADER_SIGNATURE, HEADER_TIMESTAMP, HEARTBEAT_PATH, HeartbeatRequest, HeartbeatResponse,
    NotEvaluatedReason as WireNotEvaluatedReason, SCAN_REPORT_PATH, SIGNED_METHOD, ScanEvidence,
    ScanReportRequest, ScanReportResponse, ScanVerdict,
};

use crate::service;
use crate::store::StoreError;

use super::AppState;

/// Enrolls a device by consuming a single-use setup code.
///
/// The request must name the current [`PROTOCOL_VERSION`] and carry a base64
/// Ed25519 public key. Every refusal is an [`ErrorBody`]: unknown, expired, and
/// consumed setup codes are `400`, and a store failure is `500`. A device is
/// created only on success.
pub(super) async fn enroll(State(state): State<AppState>, body: Bytes) -> Response {
    let request: EnrollmentRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => return invalid_request("the enrollment request is not valid JSON"),
    };

    if request.version != PROTOCOL_VERSION {
        return invalid_request("the enrollment request names an unsupported protocol version");
    }

    let device_name = request.device_name.trim();
    if device_name.is_empty() {
        return invalid_request("the device name must not be empty");
    }
    if device_name.chars().count() > 64 {
        return invalid_request("the device name must be at most 64 characters");
    }
    if device_name.chars().any(char::is_control) {
        return invalid_request("the device name must not contain control characters");
    }

    let public_key = match decode_public_key(&request.public_key) {
        Ok(public_key) => public_key,
        Err(_) => return invalid_request("the device public key is not valid base64 for 32 bytes"),
    };

    let now = state.clock.now();
    match service::enroll_device(
        &state.store,
        &request.setup_code,
        device_name,
        &public_key,
        now,
    )
    .await
    {
        Ok(device) => {
            let response = EnrollmentResponse {
                device_id: hex::encode(device.id().as_bytes()),
                household_id: hex::encode(device.household_id().as_bytes()),
                server_time: now.as_secs(),
            };
            (StatusCode::OK, Json(response)).into_response()
        }
        Err(StoreError::TokenUnknown) => error_response(
            StatusCode::BAD_REQUEST,
            ErrorCode::TokenUnknown,
            "the enrollment code is unknown",
        ),
        Err(StoreError::TokenExpired) => error_response(
            StatusCode::BAD_REQUEST,
            ErrorCode::TokenExpired,
            "the enrollment code has expired",
        ),
        Err(StoreError::TokenAlreadyConsumed) => error_response(
            StatusCode::BAD_REQUEST,
            ErrorCode::TokenAlreadyConsumed,
            "the enrollment code has already been used",
        ),
        Err(error) => internal_error(&error),
    }
}

/// Records a signed heartbeat from an enrolled device.
///
/// The `x-korpus-device`, `x-korpus-timestamp`, and `x-korpus-signature`
/// headers are parsed before the store is read. The device must exist and not
/// be revoked, the timestamp must be within the configured heartbeat skew of
/// the injected clock, and the signature must cover the exact request body. The
/// heartbeat request must then name the same device as the header; a repeated
/// send time is refused as a replay by the store.
pub(super) async fn heartbeat(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(device_id_hex) = header_value(&headers, HEADER_DEVICE_ID) else {
        return invalid_request("the device id header is missing or not valid UTF-8");
    };
    let mut device_id_bytes = [0u8; 16];
    if hex::decode_to_slice(device_id_hex, &mut device_id_bytes).is_err() {
        return invalid_request("the device id header must be 16 bytes of hexadecimal");
    }
    let device_id = DeviceId::from_bytes(device_id_bytes);

    let Some(timestamp_text) = header_value(&headers, HEADER_TIMESTAMP) else {
        return invalid_request("the timestamp header is missing or not valid UTF-8");
    };
    let Ok(timestamp) = timestamp_text.parse::<i64>() else {
        return invalid_request("the timestamp header must be a decimal integer");
    };

    let Some(signature_hex) = header_value(&headers, HEADER_SIGNATURE) else {
        return invalid_request("the signature header is missing or not valid UTF-8");
    };
    let mut signature_bytes = [0u8; 64];
    if hex::decode_to_slice(signature_hex, &mut signature_bytes).is_err() {
        return invalid_request("the signature header must be 64 bytes of hexadecimal");
    }
    let signature = Signature::from_bytes(signature_bytes);

    let device = match service::find_device(&state.store, device_id).await {
        Ok(Some(device)) => device,
        Ok(None) => return unauthorized(ErrorCode::UnknownDevice, "the device is unknown"),
        Err(error) => return internal_error(&error),
    };
    if device.is_revoked() {
        return unauthorized(ErrorCode::DeviceRevoked, "the device has been revoked");
    }

    let now = state.clock.now();
    let skew = now.as_secs().saturating_sub(timestamp).saturating_abs();
    if skew > state.heartbeat_skew_secs {
        return unauthorized(
            ErrorCode::StaleTimestamp,
            "the request timestamp is outside the accepted window",
        );
    }

    let verified = verify_request(
        device.key().as_bytes(),
        SIGNED_METHOD,
        HEARTBEAT_PATH,
        &body,
        timestamp,
        &device_id_bytes,
        &signature,
    );
    if !verified {
        return unauthorized(ErrorCode::Unauthorized, "the request signature is invalid");
    }

    let request: HeartbeatRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => return invalid_request("the heartbeat request is not valid JSON"),
    };

    let mut request_device_id_bytes = [0u8; 16];
    if hex::decode_to_slice(&request.device_id, &mut request_device_id_bytes).is_err() {
        return invalid_request("the heartbeat device id must be 16 bytes of hexadecimal");
    }
    if request_device_id_bytes != device_id_bytes {
        return invalid_request("the heartbeat names a different device");
    }

    let body_skew = now
        .as_secs()
        .saturating_sub(request.sent_at)
        .saturating_abs();
    if body_skew > state.heartbeat_skew_secs {
        return unauthorized(
            ErrorCode::StaleTimestamp,
            "the request timestamp is outside the accepted window",
        );
    }

    let heartbeat = Heartbeat::new(device_id, Timestamp::from_secs(request.sent_at));
    match service::record_heartbeat(&state.store, device_id, &heartbeat, now).await {
        Ok(_) => (
            StatusCode::OK,
            Json(HeartbeatResponse {
                server_time: now.as_secs(),
            }),
        )
            .into_response(),
        Err(StoreError::HeartbeatOutOfOrder) => unauthorized(
            ErrorCode::ReplayedRequest,
            "the heartbeat is not newer than the last accepted heartbeat",
        ),
        Err(StoreError::DeviceRevoked) => {
            unauthorized(ErrorCode::DeviceRevoked, "the device has been revoked")
        }
        Err(StoreError::DeviceUnknown) => {
            unauthorized(ErrorCode::UnknownDevice, "the device is unknown")
        }
        Err(StoreError::HeartbeatDeviceMismatch) => {
            invalid_request("the heartbeat belongs to a different device")
        }
        Err(error) => internal_error(&error),
    }
}

/// Records a signed scan report from an enrolled device.
///
/// The signed headers are parsed first, then the device is looked up and must
/// exist and not be revoked. The header timestamp must be within the configured
/// heartbeat skew of the injected clock, and the signature must cover the exact
/// body bytes. The body is then parsed as a [`ScanReportRequest`], its device
/// id must match the header, its `scanned_at` must also be within the skew
/// window, and its path, hash, verdict, and evidence are validated before the
/// report is stored under the device's household.
pub(super) async fn scan_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(device_id_hex) = header_value(&headers, HEADER_DEVICE_ID) else {
        return invalid_request("the device id header is missing or not valid UTF-8");
    };
    let mut device_id_bytes = [0u8; 16];
    if hex::decode_to_slice(device_id_hex, &mut device_id_bytes).is_err() {
        return invalid_request("the device id header must be 16 bytes of hexadecimal");
    }
    let device_id = DeviceId::from_bytes(device_id_bytes);

    let Some(timestamp_text) = header_value(&headers, HEADER_TIMESTAMP) else {
        return invalid_request("the timestamp header is missing or not valid UTF-8");
    };
    let Ok(timestamp) = timestamp_text.parse::<i64>() else {
        return invalid_request("the timestamp header must be a decimal integer");
    };

    let Some(signature_hex) = header_value(&headers, HEADER_SIGNATURE) else {
        return invalid_request("the signature header is missing or not valid UTF-8");
    };
    let mut signature_bytes = [0u8; 64];
    if hex::decode_to_slice(signature_hex, &mut signature_bytes).is_err() {
        return invalid_request("the signature header must be 64 bytes of hexadecimal");
    }
    let signature = Signature::from_bytes(signature_bytes);

    let device = match service::find_device(&state.store, device_id).await {
        Ok(Some(device)) => device,
        Ok(None) => return unauthorized(ErrorCode::UnknownDevice, "the device is unknown"),
        Err(error) => return internal_error(&error),
    };
    if device.is_revoked() {
        return unauthorized(ErrorCode::DeviceRevoked, "the device has been revoked");
    }

    let now = state.clock.now();
    let header_skew = now.as_secs().saturating_sub(timestamp).saturating_abs();
    if header_skew > state.heartbeat_skew_secs {
        return unauthorized(
            ErrorCode::StaleTimestamp,
            "the request timestamp is outside the accepted window",
        );
    }

    let verified = verify_request(
        device.key().as_bytes(),
        SIGNED_METHOD,
        SCAN_REPORT_PATH,
        &body,
        timestamp,
        &device_id_bytes,
        &signature,
    );
    if !verified {
        return unauthorized(ErrorCode::Unauthorized, "the request signature is invalid");
    }

    let request: ScanReportRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(_) => return invalid_request("the scan report request is not valid JSON"),
    };

    let mut request_device_id_bytes = [0u8; 16];
    if hex::decode_to_slice(&request.device_id, &mut request_device_id_bytes).is_err() {
        return invalid_request("the scan report device id must be 16 bytes of hexadecimal");
    }
    if request_device_id_bytes != device_id_bytes {
        return invalid_request("the scan report names a different device");
    }

    let scanned_skew = now
        .as_secs()
        .saturating_sub(request.scanned_at)
        .saturating_abs();
    if scanned_skew > state.heartbeat_skew_secs {
        return unauthorized(
            ErrorCode::StaleTimestamp,
            "the scan timestamp is outside the accepted window",
        );
    }

    let report = match build_scan_report(device.id(), &request) {
        Ok(report) => report,
        Err(message) => return invalid_request(message),
    };

    match service::record_scan_report(&state.store, device.household_id(), &report, now).await {
        Ok(()) => (
            StatusCode::OK,
            Json(ScanReportResponse {
                server_time: now.as_secs(),
            }),
        )
            .into_response(),
        Err(error) => internal_error(&error),
    }
}

/// Validates a scan-report payload and converts it into a domain record.
fn build_scan_report(
    device_id: DeviceId,
    request: &ScanReportRequest,
) -> Result<ScanReport, &'static str> {
    let path = ArtifactPath::parse(&request.path).ok_or("the scan report path is invalid")?;
    if i64::try_from(request.file_size).is_err() {
        return Err("the scan report file size is too large");
    }
    let file_hash = request
        .file_hash
        .as_deref()
        .map(|value| {
            parse_lowercase_hex::<32>(value)
                .map(FileHash::from_bytes)
                .ok_or("the file hash must be 64 lowercase hexadecimal characters")
        })
        .transpose()?;
    let verdict = domain_verdict(request)?;

    Ok(ScanReport::new(
        device_id,
        path,
        request.file_size,
        file_hash,
        verdict,
        Timestamp::from_secs(request.scanned_at),
    ))
}

/// Validates that a scan report's verdict agrees with its evidence and builds
/// the domain [`Verdict`].
fn domain_verdict(request: &ScanReportRequest) -> Result<Verdict, &'static str> {
    if request.verdict == ScanVerdict::Suspicious {
        // KOR-6 never produces `Suspicious`, and the domain derives verdicts
        // only from evidence, which can never classify as suspicious.
        return Err("the suspicious verdict is not accepted");
    }

    let evidence = match &request.evidence {
        ScanEvidence::HashMatch { hash } => {
            require_verdict(
                request.verdict,
                ScanVerdict::KnownMalware,
                "a hash match requires a known_malware verdict",
            )?;
            let bytes = parse_lowercase_hex::<32>(hash)
                .ok_or("the hash match hash must be 64 lowercase hexadecimal characters")?;
            Evidence::HashMatch(FileHash::from_bytes(bytes))
        }
        ScanEvidence::RuleMatch { rule_id, offset } => {
            require_verdict(
                request.verdict,
                ScanVerdict::KnownMalware,
                "a rule match requires a known_malware verdict",
            )?;
            let rule_id = RuleId::parse(rule_id).ok_or("the rule match rule id is invalid")?;
            Evidence::RuleMatch(Match {
                rule_id,
                offset: *offset,
            })
        }
        ScanEvidence::NoMatch => {
            require_verdict(
                request.verdict,
                ScanVerdict::Clean,
                "no-match evidence requires a clean verdict",
            )?;
            Evidence::NoMatch
        }
        ScanEvidence::NotEvaluated { reason } => {
            require_verdict(
                request.verdict,
                ScanVerdict::Unknown,
                "not-evaluated evidence requires an unknown verdict",
            )?;
            Evidence::NotEvaluated(domain_reason(*reason))
        }
    };

    Ok(Verdict::from_evidence(evidence))
}

/// Requires `actual` to equal `expected`, otherwise returns `message`.
fn require_verdict(
    actual: ScanVerdict,
    expected: ScanVerdict,
    message: &'static str,
) -> Result<(), &'static str> {
    if actual == expected {
        Ok(())
    } else {
        Err(message)
    }
}

/// Maps a wire not-evaluated reason into its domain counterpart.
fn domain_reason(reason: WireNotEvaluatedReason) -> NotEvaluatedReason {
    match reason {
        WireNotEvaluatedReason::SizeCap => NotEvaluatedReason::SizeCap,
        WireNotEvaluatedReason::TimeCap => NotEvaluatedReason::TimeCap,
        WireNotEvaluatedReason::ConcurrencyCap => NotEvaluatedReason::ConcurrencyCap,
        WireNotEvaluatedReason::ReadError => NotEvaluatedReason::ReadError,
    }
}

/// Parses strictly lowercase hexadecimal of exactly `N` bytes.
fn parse_lowercase_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let mut bytes = [0u8; N];
    hex::decode_to_slice(value, &mut bytes).ok()?;
    Some(bytes)
}

/// Reads a required header as UTF-8 text, treating a missing or non-ASCII value
/// as absent.
fn header_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

/// Builds a `400 Bad Request` [`ErrorBody`] response.
fn invalid_request(message: &str) -> Response {
    error_response(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest, message)
}

/// Builds a `401 Unauthorized` [`ErrorBody`] response.
fn unauthorized(code: ErrorCode, message: &str) -> Response {
    error_response(StatusCode::UNAUTHORIZED, code, message)
}

/// Builds a `500 Internal Server Error` [`ErrorBody`] response without leaking
/// the underlying store detail.
fn internal_error(error: &StoreError) -> Response {
    eprintln!("internal server error: {error}");
    error_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        ErrorCode::Internal,
        "an internal server error occurred",
    )
}

/// Serializes an [`ErrorBody`] with `status`.
fn error_response(status: StatusCode, code: ErrorCode, message: &str) -> Response {
    let body = ErrorBody {
        code,
        message: message.to_owned(),
    };
    (status, Json(body)).into_response()
}
