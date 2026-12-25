//! Command-line parsing and command execution for the device agent.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use korpus_domain::detection::{Classification, Evidence, NotEvaluatedReason, ScanLimits};

use crate::transport::HyperTransport;
use crate::{
    AgentError, AgentPaths, ScanEngine, baseline_rule_set, enroll, heartbeat_once, load_config,
    report_scan,
};

/// How long the agent waits between heartbeats.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);

/// The device agent executable.
#[derive(Debug, Parser)]
#[command(name = "korpus-agent", version, about = "Korpus device agent")]
struct Cli {
    /// The operation to perform.
    #[command(subcommand)]
    command: Command,
}

/// The operations the executable offers.
#[derive(Debug, Subcommand)]
enum Command {
    /// Enrolls this device with a household server.
    Enroll {
        /// Base URL of the household server, for example `https://host:8443`.
        #[arg(long)]
        server: String,
        /// One-time setup code issued by the household administrator.
        #[arg(long)]
        code: String,
        /// SHA-256 certificate fingerprint as 64 hexadecimal characters.
        #[arg(long)]
        pin: String,
        /// Human-readable device name; defaults to the machine hostname.
        #[arg(long)]
        name: Option<String>,
        /// Directory that will hold the device key and configuration.
        #[arg(long, default_value = "./korpus-agent")]
        data_dir: PathBuf,
    },
    /// Sends signed heartbeats using a previously enrolled configuration.
    Run {
        /// Directory holding the device key and configuration.
        #[arg(long, default_value = "./korpus-agent")]
        data_dir: PathBuf,
    },
    /// Checks one file and reports the result to the household server.
    Scan {
        /// Path of the file to check.
        path: PathBuf,
        /// Directory holding the device key and configuration.
        #[arg(long, default_value = "./korpus-agent")]
        data_dir: PathBuf,
    },
}

/// Parses the command line, runs the selected command, and returns the process
/// exit code.
///
/// A command failure is printed to standard error and yields exit code `1`.
pub async fn run() -> i32 {
    let result = match Cli::parse().command {
        Command::Enroll {
            server,
            code,
            pin,
            name,
            data_dir,
        } => {
            let name = name.unwrap_or_else(default_device_name);
            enroll_command(data_dir, server, code, pin, name).await
        }
        Command::Run { data_dir } => run_command(data_dir).await,
        Command::Scan { path, data_dir } => scan_command(path, data_dir).await,
    };

    if let Err(message) = result {
        eprintln!("{message}");
        return 1;
    }
    0
}

/// Enrolls the device and prints the assigned identity.
async fn enroll_command(
    data_dir: PathBuf,
    server: String,
    code: String,
    pin: String,
    name: String,
) -> Result<(), String> {
    let paths = AgentPaths::new(data_dir);
    let transport = HyperTransport::new(&pin).map_err(|error| error.to_string())?;

    let config = enroll(&paths, &server, &code, &pin, &name, &transport)
        .await
        .map_err(|error| error.user_message().to_owned())?;

    println!(
        "Enrolled \"{}\" as {} on {}.",
        config.name, config.device_id, config.server
    );
    Ok(())
}

/// Loads the saved configuration and sends heartbeats forever.
async fn run_command(data_dir: PathBuf) -> Result<(), String> {
    let paths = AgentPaths::new(data_dir);
    let config = load_config(&paths).map_err(|error| error.user_message().to_owned())?;
    let transport = HyperTransport::new(&config.pin).map_err(|error| error.to_string())?;

    println!(
        "Sending heartbeats for \"{}\" to {}.",
        config.name, config.server
    );

    loop {
        let now = unix_time();
        if let Err(error) = heartbeat_once(&paths, &config, &transport, now).await {
            eprintln!("{}", error.user_message());
            if matches!(
                &error,
                AgentError::DeviceRevoked | AgentError::UnknownDevice
            ) {
                return Ok(());
            }
        }
        tokio::time::sleep(HEARTBEAT_INTERVAL).await;
    }
}

/// Checks one file and reports the outcome to the household server.
async fn scan_command(path: PathBuf, data_dir: PathBuf) -> Result<(), String> {
    let start = Instant::now();
    let paths = AgentPaths::new(data_dir);
    let config = load_config(&paths).map_err(|error| error.user_message().to_owned())?;

    let engine = ScanEngine::new(
        baseline_rule_set(),
        ScanLimits::default(),
        Arc::new(move || start.elapsed()),
    )
    .map_err(|error| error.user_message().to_owned())?;

    let outcome = engine
        .scan_file(&path)
        .map_err(|error| error.user_message().to_owned())?;

    println!("{}", household_verdict(outcome.verdict.classification()));
    if let Evidence::NotEvaluated(reason) = outcome.verdict.evidence() {
        println!("{}", household_reason(*reason));
    }

    let transport = HyperTransport::new(&config.pin).map_err(|error| error.to_string())?;
    if let Err(error) = report_scan(&paths, &config, &transport, &outcome, unix_time()).await {
        let message = match &error {
            AgentError::InvalidResponse => "The server did not respond as expected. Try again.",
            AgentError::ScanRejected(_) => {
                "The server refused to save this file's result. Try again."
            }
            _ => error.user_message(),
        };
        return Err(format!("The scan result could not be sent. {message}"));
    }
    Ok(())
}

/// Returns the household-facing phrase for a scan classification.
fn household_verdict(classification: Classification) -> &'static str {
    match classification {
        Classification::KnownMalware => "Dangerous file",
        Classification::Suspicious => "Looks risky",
        Classification::Clean => "No threats found",
        Classification::Unknown => "We couldn't check this file",
    }
}

/// Returns a plain-language explanation for a file that was not checked.
fn household_reason(reason: NotEvaluatedReason) -> &'static str {
    match reason {
        NotEvaluatedReason::SizeCap => "The file is too large to check.",
        NotEvaluatedReason::TimeCap => "Checking the file took too long.",
        NotEvaluatedReason::ConcurrencyCap => "The device was busy checking other files.",
        NotEvaluatedReason::ReadError => "The file could not be read.",
    }
}

/// Returns the current Unix time in seconds, or zero if the clock is before
/// the epoch.
fn unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

/// Returns a human-readable device name from the environment.
fn default_device_name() -> String {
    for key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(value) = std::env::var(key) {
            let value = value.trim();
            if !value.is_empty() {
                return value.to_owned();
            }
        }
    }
    "This device".to_owned()
}
