//! Fleet (supporting context): knows which devices belong and whether they may
//! authenticate.
//!
//! Internals stay inside this context: use `pub(in crate::fleet)` for items the
//! rest of Fleet needs, and `pub` only for the API that other contexts or
//! shells call.
//! Do not use `pub(crate)` for a context's internals: it is visible to every context
//! in this crate, which is exactly the leak the rule forbids. Inside a context,
//! spell the restriction `pub(in crate::fleet)` rather than `pub(super)` so the
//! boundary is visible at the use site.

use std::error::Error;
use std::fmt;

use crate::shared::{DeviceId, DeviceKey, HouseholdId, Timestamp};

/// A single-use, short-lived setup code that admits one device to a household.
///
/// An enrollment token expires at a strict boundary: at exactly
/// `issued_at + ttl_secs` it is already expired. Consuming it is also strict:
/// the first successful [`EnrollmentToken::consume`] wins and every later
/// attempt fails, so a token admits at most one device.
pub struct EnrollmentToken {
    code: String,
    household_id: HouseholdId,
    issued_at: Timestamp,
    ttl_secs: i64,
    consumed_at: Option<Timestamp>,
}

impl EnrollmentToken {
    /// Issues a token for `household_id` that is valid for `ttl_secs`.
    ///
    /// The expiry instant is saturating, so an extreme lifetime cannot panic;
    /// callers are still expected to pass a short, positive lifetime.
    #[must_use]
    pub fn issue(
        code: impl Into<String>,
        household_id: HouseholdId,
        issued_at: Timestamp,
        ttl_secs: i64,
    ) -> Self {
        Self {
            code: code.into(),
            household_id,
            issued_at,
            ttl_secs,
            consumed_at: None,
        }
    }

    /// Returns the setup code shown to the household admin.
    #[must_use]
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Returns the household the token admits a device to.
    #[must_use]
    pub fn household_id(&self) -> HouseholdId {
        self.household_id
    }

    /// Returns the instant at which the token was issued.
    #[must_use]
    pub fn issued_at(&self) -> Timestamp {
        self.issued_at
    }

    /// Returns the token's configured lifetime in seconds.
    #[must_use]
    pub fn ttl_secs(&self) -> i64 {
        self.ttl_secs
    }

    /// Returns the instant at which the token expires.
    #[must_use]
    pub fn expires_at(&self) -> Timestamp {
        Timestamp::from_secs(self.issued_at.as_secs().saturating_add(self.ttl_secs))
    }

    /// Returns whether the token has expired at `now`.
    ///
    /// The boundary is inclusive: a token is expired when `now` is greater than
    /// or equal to [`EnrollmentToken::expires_at`].
    #[must_use]
    pub fn is_expired(&self, now: Timestamp) -> bool {
        now >= self.expires_at()
    }

    /// Returns whether the token has already been consumed.
    #[must_use]
    pub fn is_consumed(&self) -> bool {
        self.consumed_at.is_some()
    }

    /// Returns the instant at which the token was consumed, if it was.
    #[must_use]
    pub fn consumed_at(&self) -> Option<Timestamp> {
        self.consumed_at
    }

    /// Consumes the token once, at `now`.
    ///
    /// A consumed token fails with [`FleetError::TokenAlreadyConsumed`] before
    /// expiry is considered; an expired token fails with
    /// [`FleetError::TokenExpired`]. On either error the token is left
    /// unconsumed.
    pub fn consume(&mut self, now: Timestamp) -> Result<(), FleetError> {
        if self.is_consumed() {
            return Err(FleetError::TokenAlreadyConsumed);
        }
        if self.is_expired(now) {
            return Err(FleetError::TokenExpired);
        }

        self.consumed_at = Some(now);
        Ok(())
    }
}

/// A periodic liveness signal from an enrolled device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Heartbeat {
    device_id: DeviceId,
    sent_at: Timestamp,
}

impl Heartbeat {
    /// Creates a heartbeat for `device_id`, sent at `sent_at`.
    #[must_use]
    pub const fn new(device_id: DeviceId, sent_at: Timestamp) -> Self {
        Self { device_id, sent_at }
    }

    /// Returns the identity of the device that sent the heartbeat.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Returns the instant the device reports the heartbeat was sent.
    #[must_use]
    pub const fn sent_at(&self) -> Timestamp {
        self.sent_at
    }
}

/// An endpoint enrolled in a household.
///
/// The aggregate guards the authorization invariant: a revoked device is
/// refused, a heartbeat must belong to the device, and heartbeat time only
/// moves forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    id: DeviceId,
    household_id: HouseholdId,
    name: String,
    key: DeviceKey,
    last_seen_at: Option<Timestamp>,
    last_heartbeat_at: Option<Timestamp>,
    revoked: bool,
    revoked_at: Option<Timestamp>,
}

impl Device {
    /// Enrolls a device and seeds its state from the enrollment.
    ///
    /// The device counts as seen at `now`, has no heartbeat yet, and is not
    /// revoked.
    #[must_use]
    pub fn enroll(
        id: DeviceId,
        household_id: HouseholdId,
        name: impl Into<String>,
        key: DeviceKey,
        now: Timestamp,
    ) -> Self {
        Self {
            id,
            household_id,
            name: name.into(),
            key,
            last_seen_at: Some(now),
            last_heartbeat_at: None,
            revoked: false,
            revoked_at: None,
        }
    }

    /// Returns the device's identity.
    #[must_use]
    pub const fn id(&self) -> DeviceId {
        self.id
    }

    /// Returns the household the device belongs to.
    #[must_use]
    pub const fn household_id(&self) -> HouseholdId {
        self.household_id
    }

    /// Returns the device's household-facing nickname.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the device's public key.
    #[must_use]
    pub fn key(&self) -> &DeviceKey {
        &self.key
    }

    /// Returns the last instant the server considered the device present.
    #[must_use]
    pub const fn last_seen_at(&self) -> Option<Timestamp> {
        self.last_seen_at
    }

    /// Returns the send time of the newest accepted heartbeat.
    #[must_use]
    pub const fn last_heartbeat_at(&self) -> Option<Timestamp> {
        self.last_heartbeat_at
    }

    /// Returns whether the device has been revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Returns the instant the device was revoked, if it was.
    #[must_use]
    pub const fn revoked_at(&self) -> Option<Timestamp> {
        self.revoked_at
    }

    /// Records a heartbeat from the device.
    ///
    /// Checks run in this order: the heartbeat must belong to this device, the
    /// device must not be revoked, and the heartbeat must be strictly newer
    /// than the last accepted one. On success the heartbeat time and
    /// last-seen time advance; on error the device is unchanged.
    pub fn record_heartbeat(
        &mut self,
        heartbeat: &Heartbeat,
        now: Timestamp,
    ) -> Result<(), FleetError> {
        if heartbeat.device_id() != self.id {
            return Err(FleetError::HeartbeatDeviceMismatch);
        }
        if self.revoked {
            return Err(FleetError::DeviceRevoked);
        }
        if let Some(last_heartbeat_at) = self.last_heartbeat_at
            && heartbeat.sent_at() <= last_heartbeat_at
        {
            return Err(FleetError::HeartbeatOutOfOrder);
        }

        self.last_heartbeat_at = Some(heartbeat.sent_at());
        self.last_seen_at = Some(now);
        Ok(())
    }

    /// Revokes the device's authorization at `now`.
    ///
    /// Revocation is idempotent: revoking an already-revoked device succeeds
    /// and keeps the original revocation time.
    pub fn revoke(&mut self, now: Timestamp) -> Result<(), FleetError> {
        if self.revoked {
            return Ok(());
        }

        self.revoked = true;
        self.revoked_at = Some(now);
        Ok(())
    }
}

/// A refusal from the Fleet context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FleetError {
    /// The enrollment token was already used once.
    TokenAlreadyConsumed,
    /// The enrollment token's lifetime has elapsed.
    TokenExpired,
    /// The device has been revoked and may not authenticate.
    DeviceRevoked,
    /// The heartbeat is not newer than the last accepted heartbeat.
    HeartbeatOutOfOrder,
    /// The heartbeat was sent by a different device.
    HeartbeatDeviceMismatch,
}

impl fmt::Display for FleetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::TokenAlreadyConsumed => "the enrollment token has already been consumed",
            Self::TokenExpired => "the enrollment token has expired",
            Self::DeviceRevoked => "the device has been revoked",
            Self::HeartbeatOutOfOrder => {
                "the heartbeat is not newer than the last recorded heartbeat"
            }
            Self::HeartbeatDeviceMismatch => "the heartbeat belongs to a different device",
        };
        formatter.write_str(message)
    }
}

impl Error for FleetError {}

/// The persistence port Fleet needs from the server shell.
///
/// The adapter owns atomicity. In particular, [`DeviceRepository::enroll_with_token`]
/// must look up, validate, consume, and persist the token in one atomic step so
/// two concurrent enrollments cannot both consume the same token; holding a
/// [`EnrollmentToken`] in memory is not a substitute for that guarantee.
#[allow(async_fn_in_trait)]
pub trait DeviceRepository {
    /// The adapter's error type.
    type Error: Error + Send + Sync + 'static;

    /// Enrolls a device by consuming `code`.
    ///
    /// The adapter rejects an unknown, already-consumed, or expired code and
    /// stores the new device together with the consumed token.
    async fn enroll_with_token(
        &self,
        code: &str,
        name: &str,
        key: DeviceKey,
        now: Timestamp,
    ) -> Result<Device, Self::Error>;

    /// Finds a device by identity.
    async fn find(&self, id: DeviceId) -> Result<Option<Device>, Self::Error>;

    /// Records a heartbeat and returns the device's updated state.
    async fn record_heartbeat(
        &self,
        heartbeat: &Heartbeat,
        now: Timestamp,
    ) -> Result<Device, Self::Error>;

    /// Revokes a device and returns its updated state.
    async fn revoke(&self, id: DeviceId, now: Timestamp) -> Result<Device, Self::Error>;

    /// Lists every device in a household, including revoked ones.
    async fn list_by_household(
        &self,
        household_id: HouseholdId,
    ) -> Result<Vec<Device>, Self::Error>;
}
