# Korpus

Korpus is self-hosted anti-virus for a household. A small server runs on a home
machine or NAS and coordinates detection data, enrollment, and signed content
bundles; an agent runs on each family device; and a dashboard reports the state
of the household in plain language.

## Status

Enrollment and heartbeats work end to end. `korpus-domain` provides the fleet,
telemetry, and detection models and status derivation, `korpus-proto` the
version 1 wire types, and `korpus-crypto` Ed25519 keys, request signing, and
certificate pinning. `korpus-server` keeps state in SQLite, issues single-use
setup codes, signs a single administrator in over HTTPS, accepts device
enrollment, signed heartbeats, and signed scan reports, and serves a
server-rendered dashboard with self-hosted Tabler/Bootstrap 5, Tabler Icons,
Inter, and HTMX assets. `korpus-agent` provides the `korpus-agent` binary with
`enroll`, `run`, and `scan`: it sends signed heartbeats every 60 seconds, and
`scan <path>` hashes one file with SHA-256, runs YARA-X rules, applies the
built-in baseline rule and hash set, enforces 100 MiB size, 30 second time, and
two-scan concurrency caps, prints a plain-language verdict, and submits a signed
scan report to the server.

Not yet delivered: real-time protection, signed content bundles, `korpus-cli`
commands, and named users, roles, or MFA. The built-in baseline rules and hash
set (currently only the EICAR test file) are provisional until signed bundles
arrive. Scan reports are not queued when the server is unreachable: the verdict
still prints, the report is not sent, and the command exits with code `1`.

Feature work is tracked in the project's issue tracker rather than planned in
this file.

## Layout

The workspace is a virtual manifest at the repository root:

| Crate | Path | License | Role |
| --- | --- | --- | --- |
| `korpus-domain` | `crates/korpus-domain` | Apache-2.0 | Bounded-context models: modules `detection`, `response`, `fleet`, `distribution`, `telemetry`, `shared` |
| `korpus-proto` | `crates/korpus-proto` | Apache-2.0 | Versioned wire types at the agent/server boundary |
| `korpus-crypto` | `crates/korpus-crypto` | Apache-2.0 | Ed25519 keys, request signing, certificate pinning |
| `korpus-agent` | `crates/korpus-agent` | Apache-2.0 | Device agent |
| `korpus-server` | `crates/korpus-server` | AGPL-3.0-only | Household server: enrollment, scan reporting, bundle hosting, dashboard |
| `korpus-cli` | `crates/korpus-cli` | AGPL-3.0-only | Offline administration and bundle signing |

The manifest uses edition 2024, resolver 3, version `0.1.0`, and `rust-version`
`1.97`. The bare `korpus` name is already reserved on crates.io as a published
placeholder; it is not a workspace member, and its eventual role is deferred.

## Build and test

Rust comes from `rust-toolchain.toml`, which pins 1.97.0 with the `rustfmt` and
`clippy` components; rustup installs that toolchain automatically on first use.
Building `korpus-agent` also requires a C compiler for YARA-X's wasmtime build
helpers (YARA-X is BSD-3-Clause, wasmtime Apache-2.0 WITH LLVM-exception, both
accepted in `deny.toml`). With that in place, `cargo build`, `cargo fmt`,
`cargo clippy`, and `cargo test` need nothing further.

`cargo deny check` needs the cargo-deny tool, installed once at the version CI
uses with:

```
cargo install --locked cargo-deny --version 0.22.3
```

License, advisory, ban, and source policy lives in `deny.toml`. The commands to
run locally are:

```
cargo build --workspace --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
```

CI runs the formatting, clippy, and test commands on Linux, Windows, and macOS,
and runs `cargo deny check` in a separate job.

`cargo test --workspace --locked` runs the workspace test suite; 120 tests
currently pass, covering the domain models, detection and scan modeling, wire
types, cryptography, store, server routes, scan-report endpoint and storage,
dashboard with scan results and self-hosted assets, and agent enrollment,
heartbeats, and scanning with its resource caps.

## Running the server and agent

Create an administrator credential, reading the password from standard input
(`--username` defaults to `admin`):

```
cargo run -p korpus-server -- set-admin-password --data-dir ./korpus-data --username admin
```

Start the server over HTTPS:

```
cargo run -p korpus-server -- serve --data-dir ./korpus-data --bind 127.0.0.1:8443
```

On first run, `serve` generates `cert.pem` and `key.pem` in the data directory
and prints the household id and certificate fingerprint. It serves the
server-rendered dashboard at `/admin`, with sign-in at `/sign-in`, and serves
its self-hosted browser assets under `/assets/...`. The dashboard shows scan
results newest first (at most 20), with plain-language verdicts and a Details
disclosure for the file fingerprint, known-threat id when a rule matched, and
file path. `--public-url` sets the URL agents use; it is required when `--bind`
is unspecified (`0.0.0.0` or `::`) and otherwise defaults to `https://<bind>`.
`--heartbeat-skew` sets the accepted clock skew in seconds and defaults to 300.
The certificate is self-signed, so browsers show a warning; agents pin the
fingerprint instead.

The administrator is a single household account with an Argon2id password hash.
Sessions expire after 30 minutes idle or 12 hours absolute, five failed sign-ins
lock the account for 15 minutes, sign-in is rate-limited per IP, and
administrator POSTs require a CSRF token. Issuing a setup code and revoking a
device are recorded in an append-only audit log.

Sign in, issue a setup code, and enroll a device. Setup codes are 10 characters,
single-use, expire in 15 minutes, and are shown once. Device requests are
Ed25519-signed over method, path, body hash, timestamp, and device id; the
timestamp is bounded by the configured skew, heartbeat timestamps must strictly
advance, and revoked devices are refused at write time. Signed scan reports go
to `/v1/scan-reports`; the server checks the signature, both the header and scan
timestamps against the configured skew, and that the device exists and is not
revoked, then stores each report append-only under its household.

```
cargo run -p korpus-agent -- enroll --server https://<host>:8443 --code <setup code> --pin <fingerprint> --name "Kitchen laptop" --data-dir ./korpus-agent
cargo run -p korpus-agent -- run --data-dir ./korpus-agent
cargo run -p korpus-agent -- scan /path/to/file.pdf --data-dir ./korpus-agent
```

`enroll` defaults `--name` to the machine hostname and `--data-dir` to
`./korpus-agent`. It writes `device.key` (mode `0600` on Unix) and `agent.json`
to the data directory. `run` sends a signed heartbeat every 60 seconds. Revoking
a device in the dashboard makes its next request receive `401` and shows it as
"Removed". `scan` requires an enrolled data directory, checks one regular file,
prints the verdict in plain language, and posts a signed report; it exits `0` on
success, and if the report cannot be sent it warns and exits `1`.

Known limits: the browser warning for the self-signed certificate; a crash
between the enrollment commit and its response consumes the setup code without
delivering the device id (revoke the orphaned device and issue another code);
scanning is single-file and on demand only, with no directory scans or
system-path skipping; the built-in baseline rules and hash set are provisional
until signed bundles arrive; and scan reports are not queued when the server is
unreachable (the verdict prints, the report is not sent, and the command exits
`1`).

## License

The canonical texts are `LICENSE-AGPL-3.0` and `LICENSE-APACHE-2.0`.

`korpus-server` and `korpus-cli` are licensed AGPL-3.0-only. `korpus-domain`,
`korpus-proto`, `korpus-crypto`, and `korpus-agent` are licensed Apache-2.0.
The reserved `korpus` placeholder is also AGPL-3.0-only; it has no license file
in this repository because it is not a workspace member. No Apache-2.0 crate
may depend on an AGPL-3.0-only crate.
