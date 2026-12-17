# ers-verify

## Project status

> [!WARNING]
> Version 0.1.0 is experimental and not ready for production use.
> The API may change before version 1.0. The current implementation does not claim full RFC 4998 compliance, TR-ESOR compliance or post-quantum security.

The current implementation focuses on a single, unencrypted archive time-stamp. The supported verification profile is referred to as **ERS-1B** within this project.

**Independent, offline verification of cryptographic evidence records in Rust.**

`ers-verify` is an open-source Rust library for verifying Evidence Records (RFC 4998) and their associated cryptographic time-stamps (RFC 3161).

It is designed for long-term digital evidence preservation, where the existence and integrity of documents must remain independently verifiable over time — without relying on the original evidence provider or external verification services.

## Why ers-verify?

Digital evidence may need to remain verifiable for decades. During that time, software providers may disappear, certificates may expire, and cryptographic algorithms may become insecure.

`ers-verify` aims to provide an independent, transparent and portable foundation for cryptographic evidence verification, with a long-term focus on post-quantum cryptography.

### Key principles

- **Independent** — No dependency on the software that created the Evidence Record.
- **Offline** — No network requests or external verification services.
- **Open source** — Transparent and independently inspectable verification logic.
- **Fail closed** — Missing, unsupported or inconclusive evidence cannot produce a successful verification result.
- **Explicit trust** — Trust anchors, verification time and revocation information are supplied by the caller.
- **Minimal dependencies** — Written in Rust, using Bouncy Castle Rust for cryptographic operations rather than implementing cryptographic primitives from scratch.

## Features

| Feature | Status |
|---|---|
| RFC 4998 Evidence Record parsing | Supported |
| RFC 3161 time-stamp verification | Supported |
| Document integrity verification | Supported |
| Single-document and multi-document hash trees | Supported |
| SHA-2 and SHA-3 hash trees | Supported |
| RSA and ECDSA signature verification | Supported |
| Certificate path validation | Supported |
| Caller-defined trust anchors and TSA policies | Supported |
| CRL-based certificate revocation checking | Supported with limitations |
| Structured verification reports | Supported |
| Selected BSI TR-ESOR profile diagnostics | Supported |
| Archive time-stamp renewal | Planned |
| Hash-tree renewal and algorithm migration | Planned |
| Extended historical certificate validation | Planned |
| Post-quantum signatures | Planned |

## How it works

The verifier takes an original document, its Evidence Record and the required trust information.

It then checks:

1. Whether the document matches the cryptographic evidence.
2. Whether the hash tree matches the time-stamped root.
3. Whether the time-stamp signature is valid.
4. Whether the time-stamping authority can be trusted.
5. Whether the required certificate and revocation checks succeed.

The result includes a structured verification report explaining the outcome and the available supporting information.

### Verification results

| Verdict | Meaning |
|---|---|
| `ValidComplete` | All required checks within the supported verification profile passed. |
| `Indeterminate` | Available information or supported functionality is insufficient for a definitive result. |
| `Revoked` | A relevant certificate revocation has been established. |
| `Invalid` | A verification check has definitively failed. |

Only `ValidComplete` is returned as a successful Rust `Result`. All other verdicts are returned as rejections.

## Getting started

### Requirements

- Rust, installed through rustup
- Git
- A platform-compatible linker

The Rust toolchain is pinned in `rust-toolchain.toml`.

Ordinary builds and tests do not require OpenSSL, Java or PowerShell.

### Build from source

```bash
git clone https://github.com/pqc-ers/ers-verify.git
cd ers-verify

cargo build --workspace
cargo test --workspace
```

### Use as a Rust library

The library is not currently published on crates.io. It can be added as a Git dependency:

```toml
[dependencies]
ers-verify = { git = "https://github.com/pqc-ers/ers-verify", rev = "<commit>" }
```

Replace `<commit>` with the desired Git commit hash.

The primary verification entry point is `verify_evidence_record`.

The caller supplies:

- The Evidence Record and original document.
- Trusted certificates and accepted TSA policies.
- The verification time.
- Additional certificates, if required.
- Current and optionally archived revocation information.

A working usage example is maintained in [`crates/readme-doctest`](crates/readme-doctest).

### API documentation

Generate the Rust API documentation locally:

```bash
cargo doc --no-deps -p ers-verify --open
```

## Standards

The implementation is based on selected requirements of the following standards:

| Standard | Purpose |
|---|---|
| RFC 4998 | Evidence Record Syntax (ERS) |
| RFC 3161 | Time-Stamp Protocol (TSP) |
| RFC 5652 | Cryptographic Message Syntax (CMS) |
| RFC 5816 | ESSCertIDv2 support for time-stamps |
| RFC 6283 | Reference for hash-tree interoperability |
| BSI TR-03125 / TR-ESOR-ERS 1.3 | Selected profile diagnostics |

The verifier does not certify regulatory compliance, qualified trust service status or the long-term suitability of cryptographic algorithms.

## Supported cryptography

### Hash algorithms

- SHA-256, SHA-384, SHA-512
- SHA3-256, SHA3-384, SHA3-512

SHA-3 is supported for hash trees and time-stamp message imprints. Supported signature digests use SHA-2.

### Signature algorithms

- RSA PKCS#1 v1.5
- RSA-PSS
- ECDSA

Supported RSA key sizes are 2048, 3072 and 4096 bits. Supported elliptic curves are P-256 and P-384.

Cryptographic operations are provided by Bouncy Castle Rust, pinned to a specific Git commit.

## Testing and interoperability

Cryptographic verification requires more than testing against self-generated records.

The project includes:

- Positive and negative verification tests.
- Malformed ASN.1 and DER test cases.
- Certificate path and revocation test cases.
- Single-document and multi-document Evidence Records.
- Reproducible test vectors generated independently of the verifier.
- Evidence Records generated using Bouncy Castle Java.
- A reference sample from the BSI ERVerifyTool.
- Optional cross-checks using OpenSSL, Bouncy Castle Java and the BSI ERVerifyTool.

Continuous integration covers Linux, Windows and macOS.

### Run development checks

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Reproduce test vectors

```bash
cargo xtask repro
```

Test vector regeneration requires additional tools and is currently supported on Linux and Windows.

Detailed instructions, fixture provenance and tool requirements are available in the [test vector documentation](crates/ers-verify/testvectors/README.md).

Interoperability tests demonstrate compatibility for the tested cases. They do not establish full standards compliance or replace an independent security audit.

## Trust and security model

The verifier does not contain a built-in trust store and does not automatically trust certificates embedded in Evidence Records.

All trust anchors and accepted TSA policies must be explicitly configured by the caller.

Verification is performed without access to the network, system clock, file system or randomness within the library itself. This allows verification to be performed in controlled and isolated environments.

Missing revocation information, unsupported algorithms or unresolved trust conditions cannot result in `ValidComplete`.

## Current limitations

The current version intentionally supports a restricted verification profile.

- Only one unencrypted archive time-stamp is supported.
- Archive time-stamp renewal and hash-tree renewal are not yet supported.
- Full historical certificate validation is not implemented. A certificate path valid at issuance may no longer be valid at the supplied verification time.
- OCSP, delta CRLs and indirect CRLs are not supported for establishing certificate status.
- Brainpool and other unsupported elliptic curves cannot be verified.
- Post-quantum signatures are not yet supported.
- ESS policy restrictions and certificate name matching have limitations.
- Test vector regeneration is unavailable on macOS.

### Hash-tree interoperability

The verifier applies the single-value exception described in RFC 6283 to ASN.1 Evidence Records as well. This behavior matches the tested Bouncy Castle Java records.

Records produced using a different interpretation of RFC 4998 may therefore fail verification. The verifier does not silently retry with an alternative hash-tree interpretation.

## Roadmap

The long-term goal is to support independent verification of cryptographic evidence throughout its lifecycle, including the transition to post-quantum cryptography.

Planned areas of development include:

- Archive time-stamp renewal.
- Hash-tree renewal and cryptographic algorithm migration.
- Extended historical certificate validation.
- ML-DSA and SLH-DSA signature verification.
- Broader standards coverage and interoperability testing.
- Continued security hardening.

The current version supports classical signature algorithms only and does not claim post-quantum security.

## Project structure

| Directory | Purpose |
|---|---|
| `crates/ers-verify/` | Core verification library and tests |
| `crates/ers-verify/testvectors/` | Test vectors, fixtures and generators |
| `crates/readme-doctest/` | Tested usage example |
| `xtask/` | Reproduction and interoperability tools |
| `.github/workflows/` | Continuous integration |

## Security

Security-related findings should be reported privately through GitHub Private Vulnerability Reporting.

Please do not disclose potential vulnerabilities through public issues.

See [SECURITY.md](SECURITY.md) for reporting guidelines.

The cryptographic keys included in the test fixtures are public test keys and must never be used for production data.

## Contributing

Contributions, interoperability reports, additional test vectors and feedback are welcome.

Please read [CONTRIBUTING.md](CONTRIBUTING.md) before submitting changes.

For general questions, bug reports and feature requests, use GitHub Issues.

## License

Licensed under either of:

- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

at your option.

Unless explicitly stated otherwise, contributions intentionally submitted for inclusion in this project are dual-licensed under the same terms, without additional conditions.

Third-party fixtures and dependencies retain their respective licenses. Fixture provenance and licensing information are documented in the test vector directories.

## Acknowledgements

This project builds on the work of the cryptographic and digital preservation communities, including:

- Bouncy Castle Rust and Bouncy Castle Java.
- The German Federal Office for Information Security (BSI) and its ERVerifyTool.
- The authors and contributors of the relevant IETF standards.

Their inclusion does not imply affiliation, endorsement or certification.

## Contact

For questions, bug reports and feedback, use [GitHub Issues](https://github.com/pqc-ers/ers-verify/issues).
