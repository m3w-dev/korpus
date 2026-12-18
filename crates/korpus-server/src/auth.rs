//! Administrative credentials, password verification, and lockout policy.
//!
//! Authentication is a property of the [`AdminBackend`]: it reads the account
//! from the [`Store`], verifies the Argon2 PHC string with `password-auth`, and
//! updates the persisted failure counter. The backend never reveals whether a
//! username exists: an unknown account runs a dummy Argon2 verification, and a
//! locked account still performs a verification against its stored hash.
//!
//! The session itself is supplied by `axum-login`. [`AdminUser`]'s session auth
//! hash is the stored PHC string, so replacing a password invalidates every
//! session created from the old one.

use std::fmt;
use std::sync::Arc;

use axum_login::{AuthUser, AuthnBackend};
use korpus_domain::shared::Clock;
use password_auth::{generate_hash, verify_password};
use serde::Deserialize;

use crate::store::{Store, StoreError, UserRecord};

/// Failed sign-ins tolerated before an account is locked.
pub const MAX_FAILED_SIGN_INS: u32 = 5;

/// How long an account stays locked after reaching [`MAX_FAILED_SIGN_INS`], in
/// seconds.
pub const LOCKOUT_SECS: i64 = 900;

/// The credentials submitted by the sign-in form.
#[derive(Clone, Debug, Deserialize)]
pub struct Credentials {
    /// The account's unique sign-in name.
    pub username: String,
    /// The plaintext password, verified against the stored PHC string.
    pub password: String,
}

/// An authenticated administrator, as loaded from the store.
#[derive(Clone)]
pub struct AdminUser {
    id: i64,
    username: String,
    role: String,
    password_hash: String,
}

impl AdminUser {
    /// Returns the administrator's username.
    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Returns the administrator's authorization role.
    #[must_use]
    pub fn role(&self) -> &str {
        &self.role
    }

    /// Builds the session-facing user from a stored record.
    fn from_record(record: UserRecord) -> Self {
        Self {
            id: record.id,
            username: record.username,
            role: record.role,
            password_hash: record.password_hash,
        }
    }
}

impl fmt::Debug for AdminUser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AdminUser")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("role", &self.role)
            .field("password_hash", &"<redacted>")
            .finish()
    }
}

impl AuthUser for AdminUser {
    type Id = i64;

    fn id(&self) -> Self::Id {
        self.id
    }

    fn session_auth_hash(&self) -> &[u8] {
        self.password_hash.as_bytes()
    }
}

/// The `axum-login` backend for administrative accounts.
///
/// Cloning a backend clones its store handle, clock handle, and the dummy hash
/// generated at startup.
#[derive(Clone)]
pub struct AdminBackend {
    store: Store,
    clock: Arc<dyn Clock>,
    dummy_hash: String,
}

impl AdminBackend {
    /// Creates a backend over `store`, using `clock` for lockout decisions.
    ///
    /// A fresh dummy Argon2 hash is generated once, at construction, so
    /// unknown usernames cost the same verification work as known ones.
    #[must_use]
    pub fn new(store: Store, clock: Arc<dyn Clock>) -> Self {
        let mut seed = [0u8; 32];
        if getrandom::fill(&mut seed).is_err() {
            seed = *b"0123456789abcdef0123456789abcdef";
        }
        Self {
            store,
            clock,
            dummy_hash: generate_hash(seed),
        }
    }

    /// Runs an Argon2 verification on the blocking pool.
    async fn verify(&self, password: String, hash: String) -> Result<bool, StoreError> {
        tokio::task::spawn_blocking(move || verify_password(password, &hash))
            .await
            .map(|result| result.is_ok())
            .map_err(|error| {
                StoreError::Database(format!("password verification task failed: {error}"))
            })
    }
}

impl AuthnBackend for AdminBackend {
    type User = AdminUser;
    type Credentials = Credentials;
    type Error = StoreError;

    async fn authenticate(
        &self,
        credentials: Self::Credentials,
    ) -> Result<Option<Self::User>, Self::Error> {
        let now = self.clock.now();
        let Some(user) = self
            .store
            .find_user_by_username(&credentials.username)
            .await?
        else {
            // Unknown username: pay the same Argon2 cost without revealing
            // that the account does not exist.
            self.verify(credentials.password, self.dummy_hash.clone())
                .await?;
            return Ok(None);
        };

        let locked = user
            .locked_until
            .is_some_and(|locked_until| locked_until > now);
        if locked {
            // A lockout must not become a timing oracle either, so still
            // verify the supplied password and discard the result.
            self.verify(credentials.password, user.password_hash.clone())
                .await?;
            return Ok(None);
        }

        let verified = self
            .verify(credentials.password, user.password_hash.clone())
            .await?;
        if !verified {
            self.store
                .record_failed_sign_in(&user.username, now, MAX_FAILED_SIGN_INS, LOCKOUT_SECS)
                .await?;
            return Ok(None);
        }

        self.store.clear_failed_sign_ins(&user.username).await?;
        Ok(Some(AdminUser::from_record(user)))
    }

    async fn get_user(&self, user_id: &i64) -> Result<Option<Self::User>, Self::Error> {
        Ok(self
            .store
            .find_user_by_id(*user_id)
            .await?
            .map(AdminUser::from_record))
    }
}

/// The session extractor type for administrative authentication.
pub type AdminSession = axum_login::AuthSession<AdminBackend>;
