//! Signed heartbeat reporting over the abstract transport.

use korpus_crypto::sign_request;
use korpus_proto::v1::{
    ErrorBody, ErrorCode, HEADER_DEVICE_ID, HEADER_SIGNATURE, HEADER_TIMESTAMP, HEARTBEAT_PATH,
    HeartbeatRequest, SIGNED_METHOD,
};

use crate::config::{AgentConfig, AgentPaths, decode_device_id, endpoint, load_device_key};
use crate::errors::AgentError;
use crate::transport::Transport;

/// Sends one signed heartbeat for `config` at time `now`.
///
/// Loads the device seed, serializes a [`HeartbeatRequest`], signs the exact
/// body bytes with [`sign_request`], and posts them with the device,
/// timestamp, and signature headers.
///
/// # Errors
///
/// Returns [`AgentError::Io`] or [`AgentError::InvalidResponse`] when the local
/// key or device identifier is unusable, [`AgentError::Transport`] when the
/// exchange fails, and [`AgentError::HeartbeatRejected`] when the server
/// refuses the heartbeat.
pub async fn heartbeat_once(
    paths: &AgentPaths,
    config: &AgentConfig,
    transport: &impl Transport,
    now: i64,
) -> Result<(), AgentError> {
    let keypair = load_device_key(paths)?;
    let device_id = decode_device_id(&config.device_id)?;

    let request = HeartbeatRequest {
        device_id: config.device_id.clone(),
        sent_at: now,
    };
    let body = serde_json::to_vec(&request).map_err(|_| AgentError::InvalidResponse)?;

    let signature = sign_request(
        &keypair,
        SIGNED_METHOD,
        HEARTBEAT_PATH,
        &body,
        now,
        &device_id,
    );
    let headers = vec![
        (HEADER_DEVICE_ID.to_owned(), config.device_id.clone()),
        (HEADER_TIMESTAMP.to_owned(), now.to_string()),
        (HEADER_SIGNATURE.to_owned(), signature.to_hex()),
    ];
    let url = endpoint(&config.server, HEARTBEAT_PATH);

    let response = transport
        .post(&url, body, headers)
        .await
        .map_err(|error| AgentError::Transport(error.to_string()))?;

    if response.status == 200 {
        Ok(())
    } else {
        Err(heartbeat_error(&response.body))
    }
}

/// Chooses the heartbeat error for a non-200 server reply.
fn heartbeat_error(body: &[u8]) -> AgentError {
    match serde_json::from_slice::<ErrorBody>(body) {
        Ok(error) => match error.code {
            ErrorCode::DeviceRevoked => AgentError::DeviceRevoked,
            ErrorCode::UnknownDevice => AgentError::UnknownDevice,
            _ => AgentError::HeartbeatRejected(format!("{:?}: {}", error.code, error.message)),
        },
        Err(_) => AgentError::InvalidResponse,
    }
}
