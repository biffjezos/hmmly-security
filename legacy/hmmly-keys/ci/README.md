# CI workflows

`ci/workflows/*.yml` are the reference copies of the GitHub Actions workflows (adapted from hmmly-auth). The copies
GitHub runs live in `.github/workflows/`; the build bot cannot push there (and cannot create tags), so the repository
owner copies them and creates tags and releases in the web UI:

    mkdir -p .github/workflows && cp ci/workflows/*.yml .github/workflows/

Status: neither workflow is enabled yet.
- `ci.yml`: fmt, plain build, clippy, tests, docs, MSRV (1.87), `cargo deny`, size-budgeted pinned wasm build + Node smoke test.
- `release.yml`: on a published release, rebuild with the pinned tools, attach the files plus `SHA256SUMS`, `SRI`,
  `BUILD-INFO`, and publish a Sigstore build-provenance attestation. Run it once with "Run workflow" first; only a
  tag made after the workflow file exists is built and attested.

The pinned binaryen checksum is in `scripts/toolchain.env`. Actions are pinned by commit hash.
Verify a download: `gh attestation verify <file> --repo biffjezos/hmmly-keys --signer-workflow biffjezos/hmmly-keys/.github/workflows/release.yml`.
