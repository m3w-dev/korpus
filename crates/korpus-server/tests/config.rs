//! Behavioural tests for server configuration resolution.
//!
//! [`resolve_public_url`] derives the address agents should enroll against
//! from the bind socket and an optional configured public URL. The tests pin
//! how concrete and wildcard binds are handled and how a configured public URL
//! is normalized.

use std::net::SocketAddr;
use std::sync::Arc;

use korpus_domain::shared::{Clock, HouseholdId, Timestamp};
use korpus_server::app::{build_router_with_info, resolve_public_url};
use korpus_server::store::Store;
use tempfile::TempDir;

fn addr(text: &str) -> SocketAddr {
    text.parse()
        .unwrap_or_else(|error| panic!("the test socket address {text:?} must parse: {error}"))
}

// T-037: a concrete bind defaults to its own HTTPS URL, a wildcard bind
// requires an explicit public URL, and a configured public URL is trimmed of
// its trailing slash.
#[test]
fn t_037_resolve_public_url() {
    // A concrete non-wildcard bind with no public URL uses the bind address.
    assert_eq!(
        resolve_public_url(addr("127.0.0.1:8443"), None)
            .expect("a concrete bind must resolve without a public URL"),
        "https://127.0.0.1:8443",
        "a concrete bind must advertise its own HTTPS URL"
    );

    // A wildcard bind without a public URL has no reachable address.
    assert!(
        resolve_public_url(addr("0.0.0.0:8443"), None).is_err(),
        "an IPv4 wildcard bind without a public URL must be refused"
    );
    assert!(
        resolve_public_url(addr("[::]:8443"), None).is_err(),
        "an IPv6 wildcard bind without a public URL must be refused"
    );

    // A wildcard bind with a public URL uses the normalized public URL.
    assert_eq!(
        resolve_public_url(addr("0.0.0.0:8443"), Some("https://nas.local:8443/"))
            .expect("a wildcard bind with a public URL must resolve"),
        "https://nas.local:8443",
        "the configured public URL must be normalized without a trailing slash"
    );

    // A concrete bind with a public URL prefers the configured public URL.
    assert_eq!(
        resolve_public_url(addr("127.0.0.1:8443"), Some("https://korpus.lan:9443/"))
            .expect("a concrete bind with a public URL must resolve"),
        "https://korpus.lan:9443",
        "a configured public URL must override the concrete bind address"
    );

    // A public URL with a non-HTTPS scheme is refused.
    assert!(
        resolve_public_url(addr("0.0.0.0:8443"), Some("http://nas.local:8443")).is_err(),
        "a plain-HTTP public URL must be refused"
    );

    // A public URL without a scheme is refused.
    assert!(
        resolve_public_url(addr("0.0.0.0:8443"), Some("nas.local:8443")).is_err(),
        "a public URL without a scheme must be refused"
    );

    // A public URL with no host is refused.
    assert!(
        resolve_public_url(addr("0.0.0.0:8443"), Some("https://")).is_err(),
        "a public URL without a host must be refused"
    );
}

/// A fixed clock for router construction tests.
struct TestClock {
    now: i64,
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_secs(self.now)
    }
}

// T-048: building the router refuses a negative heartbeat skew bound and
// accepts a valid bound.
#[tokio::test(flavor = "multi_thread")]
async fn t_048_build_router_rejects_negative_heartbeat_skew() {
    let dir = TempDir::new().expect("create a temporary directory");
    let db_path = dir.path().join("korpus.sqlite");
    let store = Store::open(db_path.to_str().expect("the temporary path is valid UTF-8"))
        .await
        .expect("open the store");
    store
        .ensure_household(
            HouseholdId::from_bytes([1u8; 16]),
            Timestamp::from_secs(1_000_000),
        )
        .await
        .expect("ensure the household");
    let clock: Arc<dyn Clock> = Arc::new(TestClock { now: 1_000_000 });

    let rejected = build_router_with_info(
        store.clone(),
        Arc::clone(&clock),
        "https://localhost:8443".to_owned(),
        "fp".to_owned(),
        -1,
    )
    .await;
    assert!(
        rejected.is_err(),
        "a negative heartbeat skew bound must be rejected"
    );

    let accepted = build_router_with_info(
        store,
        clock,
        "https://localhost:8443".to_owned(),
        "fp".to_owned(),
        300,
    )
    .await;
    assert!(
        accepted.is_ok(),
        "a non-negative heartbeat skew bound must be accepted, got {:?}",
        accepted.err().map(|error| error.to_string())
    );
}
