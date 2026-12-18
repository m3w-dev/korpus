//! Command-line entry point for the Korpus device agent.
//!
//! `enroll` claims a household with a one-time setup code, persisting the
//! device key and agent configuration. `run` loads that configuration and sends
//! a signed heartbeat every sixty seconds over pinned HTTPS.
//!
//! Parsing and command execution live in [`korpus_agent::cli`]; this binary
//! root only drives them and exits with the resulting status code.

#[tokio::main]
async fn main() {
    let exit_code = korpus_agent::cli::run().await;
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
