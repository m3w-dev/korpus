//! Command-line entry point for the Korpus household server.
//!
//! `serve` opens the store, resolves the household, and serves the HTTP router
//! over HTTPS with the self-signed identity kept in the data directory.
//! `set-admin-password` installs or replaces an administrator credential
//! without ever printing the password.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum_server::tls_rustls::RustlsConfig;
use clap::{Parser, Subcommand};
use korpus_domain::shared::Clock;
use korpus_server::app::{
    HEARTBEAT_SKEW_SECS, SystemClock, build_router_with_info, resolve_public_url,
};
use korpus_server::store::Store;
use korpus_server::tls::ensure_self_signed;

/// The household server executable.
#[derive(Debug, Parser)]
#[command(name = "korpus-server", version, about = "Korpus household server")]
struct Cli {
    /// The operation to perform.
    #[command(subcommand)]
    command: Command,
}

/// The operations the executable offers.
#[derive(Debug, Subcommand)]
enum Command {
    /// Serves the household API and dashboard over HTTPS.
    Serve {
        /// Directory holding the database and the TLS identity.
        #[arg(long, default_value = "./korpus-data")]
        data_dir: PathBuf,
        /// Address the HTTPS listener binds to.
        #[arg(long, default_value = "127.0.0.1:8443")]
        bind: SocketAddr,
        /// Public base URL agents use to reach this server. Required when the
        /// bind address is unspecified.
        #[arg(long)]
        public_url: Option<String>,
        /// Maximum accepted difference, in seconds, between the server clock
        /// and a signed device timestamp.
        #[arg(
            long,
            default_value_t = HEARTBEAT_SKEW_SECS,
            value_parser = clap::value_parser!(i64).range(0..)
        )]
        heartbeat_skew: i64,
    },
    /// Creates or updates an administrator account.
    SetAdminPassword {
        /// Directory holding the database.
        #[arg(long, default_value = "./korpus-data")]
        data_dir: PathBuf,
        /// Username of the administrator to create or update.
        #[arg(long, default_value = "admin")]
        username: String,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    match Cli::parse().command {
        Command::Serve {
            data_dir,
            bind,
            public_url,
            heartbeat_skew,
        } => serve(data_dir, bind, public_url, heartbeat_skew).await,
        Command::SetAdminPassword { data_dir, username } => {
            set_admin_password(data_dir, username).await
        }
    }
}

/// Serves the application over HTTPS until the process is interrupted.
async fn serve(
    data_dir: PathBuf,
    bind: SocketAddr,
    public_url: Option<String>,
    heartbeat_skew: i64,
) -> Result<(), Box<dyn std::error::Error>> {
    let store = open_store(&data_dir).await?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let household = store.default_household(clock.now()).await?;

    let server_address = resolve_public_url(bind, public_url.as_deref())?;
    let tls = ensure_self_signed(&data_dir)?;
    let router = build_router_with_info(
        store,
        Arc::clone(&clock),
        server_address,
        tls.fingerprint.clone(),
        heartbeat_skew,
    )
    .await?;

    install_crypto_provider();
    let config = RustlsConfig::from_pem(tls.cert_pem, tls.key_pem).await?;

    println!("household: {}", hex::encode(household.as_bytes()));
    println!("certificate fingerprint: {}", tls.fingerprint);

    let handle = axum_server::Handle::new();
    let shutdown = handle.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        shutdown.graceful_shutdown(Some(Duration::from_secs(10)));
    });

    axum_server::bind_rustls(bind, config)
        .handle(handle)
        .serve(router.into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    Ok(())
}

/// Reads a password from standard input and stores its Argon2 hash.
async fn set_admin_password(
    data_dir: PathBuf,
    username: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let password = read_password()?;

    let store = open_store(&data_dir).await?;
    let now = SystemClock.now();
    let household = store.default_household(now).await?;
    let password_hash = password_auth::generate_hash(password);
    store
        .set_admin_password(household, &username, &password_hash, now)
        .await?;

    println!("stored the password for {username}");
    Ok(())
}

/// Creates the data directory and opens (or creates) the SQLite database.
async fn open_store(data_dir: &Path) -> Result<Store, Box<dyn std::error::Error>> {
    std::fs::create_dir_all(data_dir)?;
    let path = data_dir.join("korpus.sqlite");
    let path = path
        .to_str()
        .ok_or("the data directory path is not valid UTF-8")?;
    Ok(Store::open(path).await?)
}

/// Reads one line from standard input, dropping its line terminator.
fn read_password() -> Result<String, Box<dyn std::error::Error>> {
    eprintln!("Enter the administrator password:");
    let mut password = String::new();
    std::io::stdin().read_line(&mut password)?;
    let password = password.trim_end_matches(['\r', '\n']);
    if password.is_empty() {
        return Err("the password must not be empty".into());
    }
    Ok(password.to_owned())
}

/// Installs the ring cryptography provider once per process.
///
/// A second installation fails harmlessly; every Korpus component uses ring.
/// The provider is deprecated upstream only because ring lacks post-quantum
/// algorithms, which this local-network deployment does not offer.
#[allow(deprecated)]
fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
