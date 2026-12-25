//! Protected dashboard routes, view-model assembly, and issued-code map
//! helpers.

use std::collections::HashMap;

use axum::Form;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use korpus_domain::detection::{Classification, Evidence, NotEvaluatedReason};
use korpus_domain::shared::{DeviceId, Timestamp};
use korpus_domain::telemetry::{DeviceStatus, HouseholdStatus, ScanReport};
use tower_sessions::Session;

use crate::dashboard::{DashboardView, DeviceCounts, DeviceRow, ScanResultRow};
use crate::service;
use crate::store::StoreError;

use super::csrf::{CsrfForm, csrf_matches, csrf_token, session_csrf};
use super::extractors::FreshAdminSession;
use super::{
    AppError, AppState, FLASH_KEY, ISSUED_CODE_NONCE_KEY, IssuedCode, SETUP_CODE_ALPHABET,
    SETUP_CODE_LEN, render,
};

/// The protected dashboard entry point.
pub(super) async fn admin(
    State(state): State<AppState>,
    _fresh: FreshAdminSession,
    session: Session,
) -> Result<Response, AppError> {
    let nonce = session
        .remove::<String>(ISSUED_CODE_NONCE_KEY)
        .await
        .map_err(|error| AppError::new("reading the issued setup code nonce failed", error))?;
    let issued_code = match nonce {
        Some(nonce) => {
            let now = state.clock.now();
            take_issued_code(&state, &nonce, now)?
        }
        None => None,
    };
    render_dashboard(&state, &session, issued_code).await
}

/// Issues a single-use setup code and shows it once on the dashboard.
pub(super) async fn create_setup_code(
    State(state): State<AppState>,
    fresh: FreshAdminSession,
    session: Session,
    Form(form): Form<CsrfForm>,
) -> Result<Response, AppError> {
    if !csrf_matches(&session, form.csrf.as_deref()).await? {
        return Ok(StatusCode::FORBIDDEN.into_response());
    }

    let code = generate_setup_code()?;
    let now = state.clock.now();
    let expires_at = service::issue_setup_code(
        &state.store,
        state.household_id,
        &code,
        now,
        fresh.user.username(),
    )
    .await
    .map_err(|error| AppError::new("issuing the setup code failed", error))?;

    let nonce = csrf_token()?;
    store_issued_code(&state, nonce.clone(), code, expires_at, now)?;

    session
        .insert(ISSUED_CODE_NONCE_KEY, nonce)
        .await
        .map_err(|error| AppError::new("storing the issued setup code failed", error))?;
    Ok(Redirect::to("/admin").into_response())
}

/// Revokes a device, records a flash message, and returns to the dashboard.
pub(super) async fn revoke_device_route(
    State(state): State<AppState>,
    fresh: FreshAdminSession,
    session: Session,
    Path(id): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Result<Response, AppError> {
    if !csrf_matches(&session, form.csrf.as_deref()).await? {
        return Ok(StatusCode::FORBIDDEN.into_response());
    }

    let Some(device_id) = parse_device_id(&id) else {
        return Ok(StatusCode::BAD_REQUEST.into_response());
    };

    match service::revoke_device(
        &state.store,
        state.household_id,
        device_id,
        state.clock.now(),
        fresh.user.username(),
    )
    .await
    {
        Ok(_) => {
            session
                .insert(FLASH_KEY, "Device removed.")
                .await
                .map_err(|error| AppError::new("storing the flash message failed", error))?;
            Ok(Redirect::to("/admin").into_response())
        }
        Err(StoreError::DeviceUnknown) => Ok(StatusCode::NOT_FOUND.into_response()),
        Err(error) => Err(AppError::new("revoking the device failed", error)),
    }
}

/// Loads the household's devices and renders the dashboard.
async fn render_dashboard(
    state: &AppState,
    session: &Session,
    issued_code: Option<String>,
) -> Result<Response, AppError> {
    let now = state.clock.now();
    let dashboard = service::dashboard(&state.store, state.household_id, now)
        .await
        .map_err(|error| AppError::new("listing the household devices failed", error))?;

    let household_status = dashboard
        .household_status
        .map(household_phrase)
        .unwrap_or_default()
        .to_owned();

    let mut device_counts = DeviceCounts::default();
    let mut rows = Vec::with_capacity(dashboard.devices.len());
    let mut device_names = HashMap::with_capacity(dashboard.devices.len());
    for overview in &dashboard.devices {
        let device = &overview.device;
        device_names.insert(device.id(), device.name().to_owned());
        let status = overview.status;
        match status {
            Some(DeviceStatus::Protected) => device_counts.protected += 1,
            Some(DeviceStatus::NeedsAttention) => device_counts.needs_attention += 1,
            Some(DeviceStatus::ActionNeeded) => device_counts.action_needed += 1,
            None => {}
        }

        let is_removed = device.is_revoked();
        rows.push(DeviceRow {
            name: device.name().to_owned(),
            status_phrase: status.map_or("Removed", device_phrase).to_owned(),
            last_seen_phrase: last_seen_phrase(device.last_seen_at(), now),
            is_removed,
            revoke_action: (!is_removed)
                .then(|| format!("/devices/{}/revoke", hex::encode(device.id().as_bytes()))),
        });
    }

    let scan_results = dashboard
        .recent_scan_reports
        .iter()
        .map(|report| scan_result_row(report, &device_names, now))
        .collect();

    let csrf_token = session_csrf(session).await?;
    let flash = session
        .remove::<String>(FLASH_KEY)
        .await
        .map_err(|error| AppError::new("reading the flash message failed", error))?;

    let view = DashboardView {
        household_status,
        device_counts,
        devices: rows,
        scan_results,
        issued_code,
        server_address: state.server_address.clone(),
        server_fingerprint: state.server_fingerprint.clone(),
        csrf_token,
        flash,
        error: None,
    };
    Ok(render(&view)?.into_response())
}

/// Builds one rendered scan-result row from a domain scan report.
fn scan_result_row(
    report: &ScanReport,
    device_names: &HashMap<DeviceId, String>,
    now: Timestamp,
) -> ScanResultRow {
    let evidence = report.verdict().evidence();
    let reason_phrase = match evidence {
        Evidence::NotEvaluated(reason) => Some(not_evaluated_phrase(*reason).to_owned()),
        _ => None,
    };
    let known_threat = match evidence {
        Evidence::RuleMatch(matched) => Some(matched.rule_id.as_str().to_owned()),
        _ => None,
    };
    let device_name = device_names
        .get(&report.device_id())
        .map_or_else(|| "This device".to_owned(), Clone::clone);
    ScanResultRow {
        device_name,
        file_name: file_name(report.path().as_str()),
        verdict_phrase: verdict_phrase(report.verdict().classification()).to_owned(),
        reason_phrase,
        scanned_phrase: Some(scanned_phrase(report.scanned_at(), now)),
        fingerprint: report.file_hash().map(|hash| hex::encode(hash.as_bytes())),
        known_threat,
        file_path: report.path().as_str().to_owned(),
    }
}

/// Maps a verdict classification to the household-facing phrase.
fn verdict_phrase(classification: Classification) -> &'static str {
    match classification {
        Classification::KnownMalware => "Dangerous file",
        Classification::Suspicious => "Looks risky",
        Classification::Clean => "No threats found",
        Classification::Unknown => "We couldn't check this file",
    }
}

/// Maps a not-evaluated reason to a plain-language household explanation.
fn not_evaluated_phrase(reason: NotEvaluatedReason) -> &'static str {
    match reason {
        NotEvaluatedReason::SizeCap => "The file is too large to check.",
        NotEvaluatedReason::TimeCap => "Checking the file took too long.",
        NotEvaluatedReason::ConcurrencyCap => "The device was busy checking other files.",
        NotEvaluatedReason::ReadError => "The file could not be read.",
    }
}

/// Returns the final path component, splitting on either path separator.
fn file_name(path: &str) -> String {
    path.rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty())
        .unwrap_or(path)
        .to_owned()
}

/// Describes when a file was scanned, in household language.
fn scanned_phrase(scanned_at: Timestamp, now: Timestamp) -> String {
    let age = now.as_secs().saturating_sub(scanned_at.as_secs());
    match age {
        age if age < 60 => "Scanned just now".to_owned(),
        age if age < 3_600 => {
            let minutes = age / 60;
            if minutes == 1 {
                "Scanned 1 minute ago".to_owned()
            } else {
                format!("Scanned {minutes} minutes ago")
            }
        }
        age if age < 86_400 => {
            let hours = age / 3_600;
            if hours == 1 {
                "Scanned 1 hour ago".to_owned()
            } else {
                format!("Scanned {hours} hours ago")
            }
        }
        age => {
            let days = age / 86_400;
            if days == 1 {
                "Scanned 1 day ago".to_owned()
            } else {
                format!("Scanned {days} days ago")
            }
        }
    }
}

/// Maps a derived device status to the household-facing phrase.
fn device_phrase(status: DeviceStatus) -> &'static str {
    match status {
        DeviceStatus::Protected => "Protected",
        DeviceStatus::NeedsAttention => "Needs attention",
        DeviceStatus::ActionNeeded => "Action needed",
    }
}

/// Maps a derived household status to the household-facing phrase.
fn household_phrase(status: HouseholdStatus) -> &'static str {
    match status {
        HouseholdStatus::Protected => "Protected",
        HouseholdStatus::NeedsAttention => "Needs attention",
        HouseholdStatus::ActionNeeded => "Action needed",
    }
}

/// Describes when a device last reported, in household language.
fn last_seen_phrase(last_seen_at: Option<Timestamp>, now: Timestamp) -> String {
    let Some(last_seen_at) = last_seen_at else {
        return "Not yet".to_owned();
    };
    let age = now.as_secs().saturating_sub(last_seen_at.as_secs());
    match age {
        age if age < 60 => "Last seen just now".to_owned(),
        age if age < 3_600 => {
            let minutes = age / 60;
            if minutes == 1 {
                "Last seen 1 minute ago".to_owned()
            } else {
                format!("Last seen {minutes} minutes ago")
            }
        }
        age if age < 86_400 => {
            let hours = age / 3_600;
            if hours == 1 {
                "Last seen 1 hour ago".to_owned()
            } else {
                format!("Last seen {hours} hours ago")
            }
        }
        age => {
            let days = age / 86_400;
            if days == 1 {
                "Last seen 1 day ago".to_owned()
            } else {
                format!("Last seen {days} days ago")
            }
        }
    }
}

/// Parses a 16-byte hexadecimal device id from a path segment.
fn parse_device_id(encoded: &str) -> Option<DeviceId> {
    let mut bytes = [0u8; 16];
    hex::decode_to_slice(encoded, &mut bytes).ok()?;
    Some(DeviceId::from_bytes(bytes))
}

/// Generates a short setup code from the unambiguous alphabet.
fn generate_setup_code() -> Result<String, AppError> {
    let mut bytes = [0u8; SETUP_CODE_LEN];
    getrandom::fill(&mut bytes)
        .map_err(|error| AppError::new("generating a setup code failed", error))?;
    Ok(bytes
        .iter()
        .map(|byte| char::from(SETUP_CODE_ALPHABET[usize::from(byte & 0x1f)]))
        .collect())
}

/// Removes a one-shot issued code if it is still unexpired at `now`.
fn take_issued_code(
    state: &AppState,
    nonce: &str,
    now: Timestamp,
) -> Result<Option<String>, AppError> {
    let mut issued_codes = state.issued_codes.lock().map_err(|_| {
        AppError::new(
            "reading the issued setup code failed",
            "the issued setup code lock is poisoned",
        )
    })?;
    Ok(match issued_codes.remove(nonce) {
        Some(issued) if issued.expires_at.as_secs() > now.as_secs() => Some(issued.code),
        _ => None,
    })
}

/// Stores a one-shot issued code, pruning expired entries first.
fn store_issued_code(
    state: &AppState,
    nonce: String,
    code: String,
    expires_at: Timestamp,
    now: Timestamp,
) -> Result<(), AppError> {
    let mut issued_codes = state.issued_codes.lock().map_err(|_| {
        AppError::new(
            "storing the issued setup code failed",
            "the issued setup code lock is poisoned",
        )
    })?;
    issued_codes.retain(|_, issued| issued.expires_at.as_secs() > now.as_secs());
    issued_codes.insert(nonce, IssuedCode { code, expires_at });
    Ok(())
}

/// Discards a one-shot issued code on sign-out.
pub(super) fn discard_issued_code(state: &AppState, nonce: &str) -> Result<(), AppError> {
    state
        .issued_codes
        .lock()
        .map_err(|_| {
            AppError::new(
                "discarding the issued setup code failed",
                "the issued setup code lock is poisoned",
            )
        })?
        .remove(nonce);
    Ok(())
}
