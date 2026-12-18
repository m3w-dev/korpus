//! Device-facing enrollment and heartbeat routes.

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use korpus_crypto::{Signature, decode_public_key, verify_request};
use korpus_domain::fleet::Heartbeat;
use korpus_domain::shared::{DeviceId, Timestamp};
use korpus_proto::PROTOCOL_VERSION;
use korpus_proto::v1::{
    EnrollmentRequest, EnrollmentResponse, ErrorBody, ErrorCode, HEADER_DEVICE_ID,
    HEADER_SIGNATURE, HEADER_TIMESTAMP, HEARTBEAT_PATH, HeartbeatRequest, HeartbeatResponse,
    SIGNED_METHOD,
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
