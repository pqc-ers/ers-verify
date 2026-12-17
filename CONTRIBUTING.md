# Contributing

Thank you for helping. Please read this file before you open a pull request. Security issues go
through [SECURITY.md](SECURITY.md), not through issues or pull requests.

## Prerequisites

- **Rust** via [rustup](https://rustup.rs). The toolchain version and the components `rustfmt`
  and `clippy` are pinned in [`rust-toolchain.toml`](rust-toolchain.toml). Install them with
  `rustup toolchain install` in the repository root.
- **Git.** Line endings are normalized to LF through [`.gitattributes`](.gitattributes).
- **PowerShell 7.5** and the pinned **OpenSSL 3.5.10** (optional): only needed to regenerate test
  vectors and for `cargo xtask repro`, not to build or test. See
  [`crates/ers-verify/testvectors/README.md`](crates/ers-verify/testvectors/README.md) and the
  [`README.md`](README.md), section *Developer tasks* (`cargo xtask tools` shows what is found).

## Checks

Every change must pass all three checks:

```bash
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

A change to test vectors, their generator or `xtask` must also pass `cargo xtask repro` (CI runs
it on Linux and Windows). Every new function gets at least one positive and one negative test.

## Rules

- **Language.** Code, identifiers, comments, error messages, documentation, test names and commit
  messages are in English. Prefer the terms of the RFCs and standards.
- **Boundaries.** `ers-verify` uses no network, no system clock (`SystemTime::now()`), no file
  system, no randomness and no `println!`. Times, data and revocation information are passed in
  as parameters or as `impl Read`. `xtask` uses the standard library only and never depends on
  `ers-verify`, so the cross-checks stay independent.
- **No custom cryptography.** Cryptography, ASN.1, CMS and TSP come from Bouncy Castle Rust,
  pinned to one commit. Changing that commit or adding a dependency needs a discussion in an
  issue first.
- **No panics in library code.** `unwrap`, `expect`, `panic!` and indexing with `[]` are denied by
  the workspace lints; test code is exempt (`clippy.toml`, and `#![allow(...)]` at the top of files
  under `tests/`). Do not disable the lints with `#[allow]` in library code.
- **Fail closed.** Decode every structure that influences a decision completely before deciding.
  A decoding error at any level must never lead to a positive result.
- **Strict DER.** Stored Evidence Records and their verification are strictly DER-conformant.
- **Verdicts.** `verify_evidence_record` returns `Ok` only for `ValidComplete`. No wildcard arms
  (`_`) in matches on `Verdict`, `Rejection` or `VerifyError`.
- **Algorithms** are selected through their identifier, never hard-wired.
- **Test vectors.** Cryptographic and ASN.1 reference cases come only from the vectors under
  `crates/ers-verify/testvectors/`, generated independently of `ers-verify` and Bouncy Castle.
  Unit tests inside the crate cover only technical behaviour such as I/O errors and profile
  tables. Regenerated output must reproduce byte for byte.
- **Binary files.** DER-encoded certificates and CRLs use the `.der` extension, so that
  `.gitattributes` protects them from line-ending conversion.
- Keep changes small, focused and reviewable; do not change unrelated code.

## Licence of contributions

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
the work by you, as defined in the Apache-2.0 licence, shall be dual licensed under the Apache
License 2.0 and the MIT licence, without any additional terms or conditions.
