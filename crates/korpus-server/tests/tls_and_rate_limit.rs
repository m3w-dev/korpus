//! Behavioural tests for the C-005b2 transport hardening.
//!
//! [`t_019_certificate_pinning_over_tls`] starts the real router behind a
//! self-signed TLS listener built with `axum-server` and drives it over a real
//! socket with a certificate-pinned `hyper-rustls` client.
//! [`t_029_sign_in_is_rate_limited_per_ip`] runs the router behind a plain HTTP
//! listener so the per-IP sign-in governor can observe
//! `ConnectInfo<SocketAddr>` exactly as production will.
//!
//! Both tests use the real store, clock, wire types, and pinning verifier from
//! the workspace; only the listener and client are test-owned.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::Router;
use axum::http::{Request, StatusCode, header};
use bytes::Bytes;
use http_body_util::Full;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use korpus_crypto::{CertificatePin, DeviceKeyPair, PinnedCertVerifier, encode_public_key};
use korpus_domain::shared::{Clock, HouseholdId, Timestamp};
use korpus_proto::v1::{self, EnrollmentRequest};
use korpus_server::app::build_router;
use korpus_server::store::Store;
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tempfile::TempDir;

/// Fixed instant every test starts from.
const NOW: i64 = 1_000_000;
/// A deterministic Ed25519 seed for the enrolling device.
const SEED: [u8; 32] = [9u8; 32];
/// The seeded administrator's username.
const USERNAME: &str = "admin";
/// The seeded administrator's password.
const PASSWORD: &str = "correct horse battery staple";
/// The request budget that must exceed the sign-in governor's allowance.
const RAPID_SIGN_INS: usize = 6;

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_secs(secs)
}

fn household_id() -> HouseholdId {
    HouseholdId::from_bytes([1u8; 16])
}

/// A clock the test can move forward deterministically.
struct TestClock {
    now: AtomicI64,
}

impl TestClock {
    fn new(secs: i64) -> Self {
        Self {
            now: AtomicI64::new(secs),
        }
    }
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        ts(self.now.load(Ordering::SeqCst))
    }
}

fn db_path(dir: &TempDir) -> String {
    dir.path()
        .join("korpus.sqlite")
        .to_str()
        .expect("the temporary path is valid UTF-8")
        .to_owned()
}

async fn open_store(dir: &TempDir) -> Store {
    Store::open(&db_path(dir)).await.expect("open the store")
}

async fn build_app(store: &Store, clock: &Arc<TestClock>) -> Router {
    let concrete: Arc<TestClock> = Arc::clone(clock);
    let clock: Arc<dyn Clock> = concrete;
    build_router(store.clone(), clock)
        .await
        .expect("build the application router")
}

/// Installs the ring provider once per process.
///
/// `install_default` fails if another test already installed a provider; that
/// is harmless here because every Korpus component uses ring.
#[allow(deprecated)]
fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// The pinned HTTPS client used for both the accepted and rejected handshakes.
type PinnedClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

/// Builds an HTTPS client that trusts only the certificate matching `pin`.
fn pinned_client(pin: CertificatePin) -> PinnedClient {
    let tls = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier::new(pin)))
        .with_no_client_auth();
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_only()
        .enable_http1()
        .build();
    Client::builder(TokioExecutor::new()).build(connector)
}

fn enroll_request(port: u16, body: &str) -> Request<Full<Bytes>> {
    Request::builder()
        .method("POST")
        .uri(format!("https://127.0.0.1:{port}/v1/enroll"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_owned())))
        .expect("build the TLS enrollment request")
}

fn sign_in_request(port: u16) -> Request<Full<Bytes>> {
    Request::builder()
        .method("POST")
        .uri(format!("http://127.0.0.1:{port}/sign-in"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Full::new(Bytes::from_static(
            b"username=admin&password=wrong",
        )))
        .expect("build the sign-in request")
}

// T-019: an agent that pins the household server's self-signed certificate can
// complete enrollment over a real TLS socket, and a client with a different pin
// fails during the handshake rather than after the request is sent.
#[tokio::test(flavor = "multi_thread")]
async fn t_019_certificate_pinning_over_tls() {
    install_crypto_provider();

    let dir = TempDir::new().expect("create a temporary directory");
    let store = open_store(&dir).await;
    store
        .ensure_household(household_id(), ts(NOW))
        .await
        .expect("ensure the household");

    let code = "T019-CODE";
    store
        .issue_enrollment_token(household_id(), code, ts(NOW), 900, "admin")
        .await
        .expect("issue the enrollment token");

    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;

    // Generate the server identity and pin the exact DER bytes the listener
    // will present.
    let issued =
        generate_simple_self_signed(vec!["localhost".to_string()]).expect("generate a self-signed");
    let pin = CertificatePin::from_der(issued.cert.der().as_ref());
    let cert_der = issued.cert.der().clone();
    let key_der =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der()));
    let server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("build the TLS server configuration");

    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind the TLS listener to an ephemeral port");
    let port = listener
        .local_addr()
        .expect("read the bound TLS address")
        .port();

    let handle: axum_server::Handle<SocketAddr> = axum_server::Handle::new();
    let server = axum_server::from_tcp_rustls(
        listener,
        axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(server_config)),
    )
    .expect("build the TLS server")
    .handle(handle.clone());
    let server_task = tokio::spawn(async move {
        server
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await
    });

    let keypair = DeviceKeyPair::from_seed(SEED);
    let body = serde_json::to_string(&EnrollmentRequest {
        version: v1::VERSION,
        setup_code: code.to_owned(),
        device_name: "Pinned Sensor".to_owned(),
        public_key: encode_public_key(&keypair.public_key_bytes()),
    })
    .expect("serialize the enrollment request");

    // The pinned client completes the handshake and enrolls.
    let client = pinned_client(pin);
    let response = client
        .request(enroll_request(port, &body))
        .await
        .expect("the pinned client must complete the TLS handshake");
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "an agent pinning the server certificate must enroll successfully"
    );

    // A different pin must fail before any HTTP response exists.
    let wrong_client = pinned_client(CertificatePin::from_der(b"a different certificate"));
    let result = wrong_client.request(enroll_request(port, &body)).await;
    assert!(
        result.is_err(),
        "a client pinning another certificate must fail the TLS handshake"
    );

    handle.shutdown();
    let _ = server_task.await;
}

// T-029: repeated sign-in attempts from one peer address are throttled by the
// per-IP governor registered on POST /sign-in. Missing CSRF still lets the
// request reach the route, so the governor runs first and eventually answers
// 429.
#[tokio::test(flavor = "multi_thread")]
async fn t_029_sign_in_is_rate_limited_per_ip() {
    let dir = TempDir::new().expect("create a temporary directory");
    let store = open_store(&dir).await;
    store
        .ensure_household(household_id(), ts(NOW))
        .await
        .expect("ensure the household");
    store
        .set_admin_password(
            household_id(),
            USERNAME,
            &password_auth::generate_hash(PASSWORD),
            ts(NOW),
        )
        .await
        .expect("seed the administrator");

    let clock = Arc::new(TestClock::new(NOW));
    let app = build_app(&store, &clock).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the HTTP listener to an ephemeral port");
    let port = listener
        .local_addr()
        .expect("read the bound HTTP address")
        .port();

    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    );
    let server_task = tokio::spawn(async move {
        let _ = server.await;
    });

    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    let mut statuses = Vec::with_capacity(RAPID_SIGN_INS);
    for _ in 0..RAPID_SIGN_INS {
        let response = client
            .request(sign_in_request(port))
            .await
            .expect("send the sign-in request");
        statuses.push(response.status());
    }

    assert!(
        statuses.contains(&StatusCode::TOO_MANY_REQUESTS),
        "one of {RAPID_SIGN_INS} rapid sign-ins from one IP must be 429, got: {statuses:?}"
    );

    server_task.abort();
    let _ = server_task.await;
}
