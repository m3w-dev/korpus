# Korpus

Korpus is self-hosted anti-virus for a household. A small server runs on a home
machine or NAS and coordinates detection data, enrollment, and signed content
bundles; an agent runs on each family device; and a dashboard reports the state
of the household in plain language.

## Status

Only the scaffold exists. The workspace, the crates, and the domain context
modules are in place with documentation, but there is no feature code yet and
the workspace declares no dependencies. Nothing here detects malware, enrolls a
device, or serves a dashboard.

Feature work is tracked in the project's issue tracker rather than planned in
this file.

## Layout

The workspace is a virtual manifest at the repository root:

| Crate | Path | License | Role |
| --- | --- | --- | --- |
| `korpus-domain` | `crates/korpus-domain` | Apache-2.0 | Bounded-context models: modules `detection`, `response`, `fleet`, `distribution`, `telemetry`, `shared` |
| `korpus-proto` | `crates/korpus-proto` | Apache-2.0 | Versioned wire types at the agent/server boundary |
| `korpus-crypto` | `crates/korpus-crypto` | Apache-2.0 | Ed25519 keys, request signing, bundle verification |
| `korpus-agent` | `crates/korpus-agent` | Apache-2.0 | Device agent |
| `korpus-server` | `crates/korpus-server` | AGPL-3.0-only | Household server: enrollment, scan reporting, bundle hosting, dashboard |
| `korpus-cli` | `crates/korpus-cli` | AGPL-3.0-only | Offline administration and bundle signing |

The manifest uses edition 2024, resolver 3, version `0.1.0`, and `rust-version`
`1.97`. The bare `korpus` name is already reserved on crates.io as a published
placeholder; it is not a workspace member, and its eventual role is deferred
until there is a server binary for it to wrap.

## Build and test

Rust comes from `rust-toolchain.toml`, which pins 1.97.0 with the `rustfmt` and
`clippy` components; rustup installs that toolchain automatically on first use.
`cargo build`, `cargo fmt`, `cargo clippy`, and `cargo test` need nothing
further.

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

`cargo test --workspace --locked` currently reports zero tests. That is expected:
the scaffold has no behaviour to assert yet, and tests are added alongside the
features that need them.

## License

The canonical texts are `LICENSE-AGPL-3.0` and `LICENSE-APACHE-2.0`.

`korpus-server` and `korpus-cli` are licensed AGPL-3.0-only. `korpus-domain`,
`korpus-proto`, `korpus-crypto`, and `korpus-agent` are licensed Apache-2.0.
The reserved `korpus` placeholder is also AGPL-3.0-only; it has no license file
in this repository because it is not a workspace member. No Apache-2.0 crate
may depend on an AGPL-3.0-only crate.
