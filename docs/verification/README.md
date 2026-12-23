# hmmly-verification

> **Review status:** written and reviewed only by AI agents. There has been **no independent human review**.

Live-presence check for browser sign-ups: a sealed frame channel (hmmly-keys sealed box), a pose detector that runs on
in-memory frames with a pure-Rust ONNX runtime (tract), short-lived sessions, and attestation payloads (hmmly-auth `Attested` tokens).
Part of the [hmmly-security](../../README.md) workspace, version 0.7.0 (shared by all crates). Public repository. **Pre-1.0; the crates carry no license.**

See [`API.md`](API.md) for the consumer contract, [`CHANGELOG.md`](CHANGELOG.md), the root [README](../../README.md) and [CLAUDE.md](../../CLAUDE.md) for CI.

## Build and test
    cargo fmt --all --check
    # one crate only: add `-p hmmly-verification-core` to the cargo commands below
    cargo build --workspace --locked
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    cargo test --workspace --all-features --locked
    cargo deny check

## Required tests
Each property the library promises has one test under this exact name (every one was checked to fail when the
property is broken):

| Property | Test |
|---|---|
| the headshot is only ever stored sealed | `store::tests::headshot_only_sealed` |
| frames are never stored or logged | `service::tests::frames_never_stored` |
| a pass is short-lived and single-use | `attest::tests::single_use_short_lived_pass` |
| the key proof comes before the channel opens | `service::tests::key_proof_before_channel_opens` |
| no key (or a wrong one) means no service | `attest::tests::fail_closed_without_a_key` |

