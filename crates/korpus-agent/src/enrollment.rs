//! Device enrollment over the abstract transport.

use korpus_crypto::{DeviceKeyPair, encode_public_key};
use korpus_proto::PROTOCOL_VERSION;
use korpus_proto::v1::{EnrollmentRequest, EnrollmentResponse, ErrorBody, ErrorCode};

use crate::config::{AgentConfig, AgentPaths, endpoint, save_config, write_private};
use crate::errors::AgentError;
use crate::transport::Transport;

/// Request path used for enrollment.
const ENROLL_PATH: &str = "/v1/enroll";

/// Enrolls this device with `server` using a one-time `code`.
///
/// Generates a fresh Ed25519 keypair, persists its seed to `device.key`, and
/// posts an [`EnrollmentRequest`] to `{server}/v1/enroll`. On success the
/// returned [`AgentConfig`] is also written to `agent.json`. On any failure no
/// configuration file is written.
///
/// # Errors
///
/// Returns [`AgentError::SetupCodeRejected`] or
/// [`AgentError::SetupCodeExpired`] when the server refuses the code,
/// [`AgentError::Transport`] when the exchange fails, and
/// [`AgentError::InvalidResponse`] or [`AgentError::Io`] when the reply or the
/// local files cannot be handled.
pub async fn enroll(
    paths: &AgentPaths,
    server: &str,
    code: &str,
    pin: &str,
    name: &str,
    transport: &impl Transport,
) -> Result<AgentConfig, AgentError> {
    let keypair = DeviceKeyPair::generate();
    write_private(&paths.key_path(), &keypair.to_seed_bytes())?;

    let request = EnrollmentRequest {
        version: PROTOCOL_VERSION,
        setup_code: code.to_owned(),
        device_name: name.to_owned(),
        public_key: encode_public_key(&keypair.public_key_bytes()),
    };
    let body = serde_json::to_vec(&request).map_err(|_| AgentError::InvalidResponse)?;
    let url = endpoint(server, ENROLL_PATH);

    let response = transport
        .post(&url, body, Vec::new())
        .await
        .map_err(|error| AgentError::Transport(error.to_string()))?;

    if response.status != 200 {
        return Err(enrollment_error(&response.body));
    }

    let enrolled: EnrollmentResponse =
        serde_json::from_slice(&response.body).map_err(|_| AgentError::InvalidResponse)?;

    let config = AgentConfig {
        server: server.to_owned(),
        pin: pin.to_owned(),
        device_id: enrolled.device_id,
        name: name.to_owned(),
    };
    save_config(paths, &config)?;
    Ok(config)
}

/// Chooses the enrollment error for a non-200 server reply.
fn enrollment_error(body: &[u8]) -> AgentError {
    match serde_json::from_slice::<ErrorBody>(body) {
        Ok(error) => match error.code {
            ErrorCode::TokenExpired => AgentError::SetupCodeExpired,
            ErrorCode::TokenUnknown | ErrorCode::TokenAlreadyConsumed | ErrorCode::Unauthorized => {
                AgentError::SetupCodeRejected
            }
            _ => AgentError::InvalidResponse,
        },
        Err(_) => AgentError::InvalidResponse,
    }
}
