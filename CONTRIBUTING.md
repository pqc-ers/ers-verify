# Contributing to ers-verify

Thank you for your interest in contributing to ers-verify!

Contributions of all kinds are welcome, including bug reports, documentation improvements, interoperability reports, additional test vectors and code contributions.

This guide explains how to contribute to the project and introduces the engineering principles behind its development.

For an overview of the project, see [README.md](README.md).

## Getting involved

You do not need to be an expert in cryptography or Rust to contribute. Improvements to documentation, usability and testing are just as valuable as new functionality.

If you are unsure where to start or how to approach a particular problem, feel free to open an issue.

## Reporting issues

Before opening a new issue, please check whether a related issue already exists.

When reporting a problem, it is helpful to include:

- A description of the problem.
- Steps to reproduce it.
- Expected and actual behaviour.
- Relevant environment and toolchain information.
- A minimal example or test vector, where possible.

For interoperability issues, information about the software that generated the Evidence Record is particularly useful.

> [!IMPORTANT]
> Potential security vulnerabilities must be reported privately. Please follow the instructions in [SECURITY.md](SECURITY.md) rather than opening a public issue or pull request.

## Development philosophy

Cryptographic verification software has a particular responsibility: an incorrect positive verification result can be more harmful than a rejected record.

The project therefore prioritises correctness, transparency and maintainability over development speed and feature count.

The following principles guide its development:

- **Correctness before performance.** Optimisations should never compromise verification guarantees.
- **Security by design.** Public APIs should make incorrect or insecure usage difficult.
- **Explicit behaviour.** Trust decisions, assumptions and verification outcomes should be understandable and reproducible.
- **Independent verification.** Verification must not depend on the software that originally created the evidence.
- **Simplicity.** Prefer clear, maintainable solutions over unnecessary complexity.
- **Standards first.** Implementation decisions should be grounded in the relevant RFCs and standards. Any intentional deviations should be documented.
- **Fail closed.** Missing information, unsupported functionality or malformed evidence must never result in successful verification.

Taking the time to understand a problem is encouraged. A well-tested and carefully considered solution is more valuable than a quickly implemented one.

## Development setup

### Prerequisites

To build and test the project, you need:

- Rust, installed through rustup.
- Git.
- A platform-compatible linker.

The Rust toolchain and required components, including `rustfmt` and `clippy`, are specified in [rust-toolchain.toml](rust-toolchain.toml).

Install the required toolchain from the repository root:

```bash
rustup toolchain install
```

Line endings are normalised to LF through [.gitattributes](.gitattributes).

### Optional development tools

PowerShell 7.5 and the pinned OpenSSL 3.5.10 version are required only for test vector regeneration and reproduction checks, not for ordinary builds or tests.

To check the availability of development tools, run:

```bash
cargo xtask tools
```

Further information is available in the [test vector documentation](crates/ers-verify/testvectors/README.md).

## Contributing code

### Before starting

For substantial changes, new functionality, changes to verification behaviour or architectural decisions, please open an issue first.

This helps establish a shared understanding of the proposed change and avoids unnecessary implementation work.

Small bug fixes, documentation improvements and additional tests can generally be submitted directly as pull requests.

Changes to cryptographic dependencies or the pinned Bouncy Castle Rust revision must be discussed before implementation.

### Creating a pull request

When preparing a pull request:

- Keep changes small, focused and reviewable.
- Explain what the change does and why it is needed.
- Include relevant tests.
- Update documentation where necessary.
- Reference applicable RFC sections when changing verification behaviour.
- Avoid unrelated formatting changes or refactoring.
- Review your own changes before requesting a review.

Larger contributions are preferably divided into smaller, independently reviewable pull requests.

If you need help writing tests or understanding the verification logic, feel free to ask.

## Engineering guidelines

### Language and terminology

Code, identifiers, comments, error messages, documentation, test names and commit messages are written in English.

Where possible, use terminology consistent with the relevant RFCs and standards.

Comments should explain the reasoning behind an implementation, particularly when a decision affects security, interoperability or standards compliance.

### Offline and deterministic verification

The verification library must remain independent of its execution environment.

Library code must not access:

- Network services.
- The system clock.
- The file system directly.
- Randomness.
- Standard output through `println!`.

Required data, verification times and revocation information are supplied explicitly by the caller, either as parameters or through interfaces such as `impl Read`.

The `xtask` tooling uses only the Rust standard library and must remain independent of `ers-verify` to preserve the independence of cross-checks.

### Cryptographic dependencies

Cryptographic primitives and the underlying ASN.1, CMS and TSP functionality are provided by Bouncy Castle Rust.

Do not introduce custom cryptographic primitives.

Cryptographic dependencies are pinned to specific revisions. Updating these revisions or introducing new dependencies requires prior discussion.

Algorithms must be selected through their identifiers rather than being hard-coded into verification logic.

### Error handling

Malformed or untrusted input is an expected part of cryptographic verification.

Library code must handle such input through explicit error handling rather than panicking.

The workspace lints prohibit:

- `unwrap`
- `expect`
- `panic!`
- Indexing through `[]`

Test code is exempt where explicitly configured.

Do not bypass these restrictions with `#[allow]` in library code.

### Verification guarantees

Changes affecting verification behaviour must preserve the following guarantees:

- Structures that influence a verification decision must be decoded completely before that decision is made.
- A decoding error at any level must never result in successful verification.
- Stored Evidence Records and their verification must remain strictly DER-conformant.
- `verify_evidence_record` returns `Ok` only for `ValidComplete`.
- Matches on `Verdict`, `Rejection` and `VerifyError` must be exhaustive, without wildcard arms.

When a verification requirement cannot be satisfied, the verifier must reject the evidence rather than make an unsupported assumption.

## Testing and quality standards

Tests are an essential part of every contribution.

Each new function must have at least one positive and one negative test. Changes to verification behaviour should also include regression tests covering relevant failure conditions.

### Independent test vectors

Cryptographic and ASN.1 reference cases must use the test vectors maintained under `crates/ers-verify/testvectors/`.

These vectors are generated independently of the verifier and Bouncy Castle to avoid circular validation.

Unit tests within the library are intended for technical behaviour, such as I/O error handling and profile tables.

When adding or modifying test vectors:

- Document their origin and purpose.
- Preserve reproducibility.
- Ensure regenerated output matches byte for byte.
- Use the `.der` extension for DER-encoded certificates and CRLs to protect them from line-ending conversion.

See the [test vector documentation](crates/ers-verify/testvectors/README.md) for further information.

### Required checks

Before submitting a pull request, run:

```bash
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

Changes affecting test vectors, their generators or `xtask` must additionally pass:

```bash
cargo xtask repro
```

Reproduction checks are also performed by continuous integration on Linux and Windows.

All required checks must pass before a contribution can be merged.

## AI-assisted contributions

AI-assisted development is welcome. Coding assistants can be useful for exploring solutions, improving documentation, writing tests and identifying potential problems.

However, cryptographic verification software requires careful human judgement. Contributors remain responsible for the correctness, security and quality of their submissions, regardless of how the content was produced.

If an AI tool has generated a substantial part of a contribution, please disclose its use in the pull request description.

For example:

```text
Assisted-by: Claude:<model>
Assisted-by: ChatGPT:<model>
Assisted-by: GitHub Copilot:<model>
```

Routine assistance such as spell-checking, formatting or minor autocompletion does not require disclosure.

Contributors are expected to:

- Review and understand all submitted code.
- Independently verify security-sensitive implementation decisions.
- Check references to RFCs and standards against their original sources.
- Ensure that generated tests meaningfully validate the intended behaviour.
- Respect third-party intellectual property rights.
- Avoid submitting confidential information, credentials or private keys to AI tools.

Unreviewed AI-generated contributions are not acceptable.

The purpose of this policy is not to discourage the use of AI, but to ensure that all contributions meet the same engineering and security standards.

## Code review

Pull requests are reviewed with particular attention to:

- Correctness and security.
- Standards compliance.
- Verification guarantees.
- Test coverage.
- API design.
- Maintainability.
- Interoperability.

Feedback and requests for changes are a normal part of the development process.

For security-sensitive changes, additional review or independent test vectors may be required before merging.

## Licence of contributions

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 licence, shall be dual licensed under the Apache License, Version 2.0, and the MIT licence, without any additional terms or conditions.

See [LICENSE-APACHE](LICENSE-APACHE) and [LICENSE-MIT](LICENSE-MIT).

Please ensure that you have the necessary rights to submit your contribution and that any included third-party material is appropriately licensed and attributed.

---

Thank you for helping make cryptographic evidence verification more reliable, transparent and accessible.
