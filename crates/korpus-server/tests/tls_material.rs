//! Behavioural tests for the server's persisted self-signed TLS identity.
//!
//! [`ensure_self_signed`] generates the certificate and key on first use and
//! reloads the same material on later runs. The tests verify persistence,
//! owner-only key permissions, compatibility with `axum_server`'s rustls
//! loader, and rejection of corrupted persisted files.

use std::path::Path;

use axum_server::tls_rustls::RustlsConfig;
use korpus_server::tls::ensure_self_signed;
use tempfile::TempDir;

/// Reports whether the persisted identity fails somewhere in the server's
/// startup loading flow: either `ensure_self_signed` refuses the files or
/// `RustlsConfig::from_pem` refuses the material it returned.
async fn persisted_identity_cannot_load(dir: &Path) -> bool {
    let Ok(tls) = ensure_self_signed(dir) else {
        return true;
    };
    RustlsConfig::from_pem(tls.cert_pem, tls.key_pem)
        .await
        .is_err()
}

// T-042: the self-signed identity is persisted and reloaded with the same
// fingerprint, the private key is owner-only on Unix, the material builds a
// RustlsConfig, and corrupted persisted files are rejected.
#[tokio::test(flavor = "multi_thread")]
async fn t_042_tls_material_is_persistent_private_and_valid() {
    let dir = TempDir::new().expect("create a temporary directory");

    let first = ensure_self_signed(dir.path()).expect("generate the self-signed identity");
    let second = ensure_self_signed(dir.path()).expect("reload the persisted identity");

    assert_eq!(
        first.fingerprint, second.fingerprint,
        "reloading persisted TLS material must return the same fingerprint"
    );
    assert_eq!(
        first.cert_pem, second.cert_pem,
        "reloading must return the persisted certificate"
    );
    assert_eq!(
        first.key_pem, second.key_pem,
        "reloading must return the persisted private key"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let metadata = std::fs::metadata(dir.path().join("key.pem"))
            .expect("key.pem must exist in the data directory");
        assert_eq!(
            metadata.permissions().mode() & 0o777,
            0o600,
            "key.pem must be readable and writable only by its owner"
        );
    }

    RustlsConfig::from_pem(first.cert_pem.clone(), first.key_pem.clone())
        .await
        .expect("the persisted PEM material must be accepted by RustlsConfig::from_pem");

    std::fs::write(dir.path().join("cert.pem"), b"not a PEM certificate")
        .expect("corrupt the persisted certificate");
    assert!(
        persisted_identity_cannot_load(dir.path()).await,
        "a corrupt cert.pem must yield an error when loading the TLS identity"
    );

    std::fs::write(dir.path().join("cert.pem"), &first.cert_pem)
        .expect("restore the persisted certificate");
    std::fs::write(dir.path().join("key.pem"), b"not a PEM private key")
        .expect("corrupt the persisted private key");
    assert!(
        persisted_identity_cannot_load(dir.path()).await,
        "a corrupt key.pem must yield an error when loading the TLS identity"
    );

    std::fs::write(dir.path().join("cert.pem"), &first.cert_pem)
        .expect("restore the persisted certificate");
    std::fs::write(dir.path().join("key.pem"), &first.key_pem)
        .expect("restore the persisted private key");
    std::fs::write(
        dir.path().join("key.pem"),
        b"-----BEGIN PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-----END PRIVATE KEY-----\n",
    )
    .expect("write a base64-decodable key.pem that is not a PKCS#8 private key");
    assert!(
        ensure_self_signed(dir.path()).is_err(),
        "ensure_self_signed must reject a key.pem whose PEM body decodes but is not a real PKCS#8 key"
    );
}
