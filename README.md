# ers-verify

`ers-verify` is an independent, offline Rust verifier for [RFC 4998 Evidence Records](https://www.rfc-editor.org/rfc/rfc4998) with [RFC 3161 time-stamps](https://www.rfc-editor.org/rfc/rfc3161). It checks the document against the time-stamped hash tree root, verifies the token signature and the identity of the time-stamping authority (TSA), validates a certification path to a caller-supplied trust anchor and evaluates certificate revocation lists (CRLs). The four possible verdicts are `ValidComplete`, `Indeterminate`, `Revoked` or `Invalid`.

## Release status

> [!WARNING]
> Version 0.1.0 is experimental and **not ready for production**. The API may change before 1.0.
> There is no release on crates.io. Please send non-sensitive feedback through
> [GitHub Issues](https://github.com/pqc-ers/ers-verify/issues).

## Licence

`Apache-2.0 OR MIT`. Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT licence ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
the work by you, as defined in the Apache-2.0 licence, shall be dual licensed as above, without
any additional terms or conditions.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the contribution guidelines.

### Fixtures and dependencies

- The [BSI ERVerifyTool sample](crates/ers-verify/testvectors/third-party/bsi-ervt/PROVENANCE.txt)
  is distributed under [Apache-2.0](crates/ers-verify/testvectors/third-party/bsi-ervt/LICENSE).
  Its source identifies the test TSA but does not identify the software that produced the record.
- The [BC Java fixture](crates/ers-verify/testvectors/third-party/bc-java/PROVENANCE.txt)
  contains project test documents, a Java driver and output generated from the project's test PKI.
  The project licence covers the driver and generated fixture. Bouncy Castle Java itself is a separate tool
  under the [Bouncy Castle licence](https://www.bouncycastle.org/about/license/) and its jars are not bundled.

| Dependency | Licence |
|---|---|
| Bouncy Castle Rust (`bouncycastle-core`, `-digest`, `-ec`, `-modexp`, `-pkix`, `-pkix-derive`, `-utils`, Git, pinned commit) | Bouncy Castle licence (MIT style) |
| `thiserror`, `thiserror-impl`, `proc-macro2`, `quote`, `syn` | MIT OR Apache-2.0 |
| `unicode-ident` | (MIT OR Apache-2.0) AND Unicode-3.0 |

## Design principles

- **Offline verification.** The library uses no network, system clock, file system or randomness.
  The caller supplies the record, document reader, verification time, trust anchors and revocation data.
- **Independent verification.** This library comes from a larger project that also creates Evidence
  Records. The verifier has no dependency on that creation code.
- **Few dependencies.** [Bouncy Castle Rust](https://github.com/bcgit/bc-rust) supplies cryptography,
  ASN.1, CMS and TSP. The other direct dependency is `thiserror`. The verifier implements no
  cryptographic primitives of its own.
- **Strict DER.** Structures and nested values used in a decision must decode completely.
  Unusable candidates are discarded and reported. Unsorted CMS certificate or revocation sets
  can be inspected for diagnostics but prevent `ValidComplete`.
- **Fail closed.** Missing evidence or an unsupported check cannot establish a valid result.
  The verdict module constructs a `ValidReport` only after every required check succeeds.

## Prerequisites by operating system

Install [Rust through rustup](https://rustup.rs) and Git. The repository pins Rust 1.100.1
in `rust-toolchain.toml`. After Cargo fetches dependencies, ordinary builds and tests require
only the Rust toolchain and its platform linker. The following additional tools are for
regeneration and independent checks.

- **Linux** (tested on Ubuntu 24.04). Install [PowerShell 7.5 or later](https://learn.microsoft.com/powershell/scripting/install/install-ubuntu).
  Its .NET runtime uses the system OpenSSL 1.1.1 or later for SHA-3. Build OpenSSL 3.5.10
  separately as described in [Regenerating](crates/ers-verify/testvectors/README.md#regenerating).
- **Windows x86_64**. Use Git for Windows and install PowerShell 7.5 or later with
  `winget install Microsoft.PowerShell`. SHA-3 needs a [supported Windows 11 build](https://learn.microsoft.com/en-us/dotnet/standard/security/cross-platform-cryptography)
  or Windows Server 2025. Build OpenSSL 3.5.10 with Visual Studio Build Tools and Strawberry
  Perl following the same instructions.
- **macOS**. Install PowerShell 7.5 or later with `brew install powershell` to probe SHA-3
  with `cargo xtask tools`. Reproduction is unavailable (KI-004). Cross-checks and `bc-record`
  can use OpenSSL 3.5.10 built as on Linux with `./Configure darwin64-arm64` or `darwin64-x86_64`.

## Project structure

| Top-level directory | Contents |
|---|---|
| `.cargo/` | Cargo configuration and the `cargo xtask` alias |
| `.github/` | CI workflow for Linux, Windows and macOS |
| `crates/` | The verifier, tests, vectors, generators and the README doctest harness |
| `xtask/` | Standard-library-only developer tools, independent of `ers-verify` |

## Build and tests

Run these commands from the repository root.

```bash
rustup toolchain install
cargo build --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`ers-verify` is not on crates.io. Depend on it through Git and pin a commit (or a tag, once there
is one):

```toml
[dependencies]
ers-verify = { git = "https://github.com/pqc-ers/ers-verify", rev = "<commit>" }
```

Bouncy Castle Rust is a Git dependency as well. `crates/ers-verify/Cargo.toml` pins its commit with
`rev`, so a dependent project builds against the same commit as this repository.

## Minimal Rust example

This example runs as a doctest in `crates/readme-doctest`. The paths are relative to that
package. It verifies a five-document record against its original document at the fixed test
time 2027-01-15 00:00:00 UTC. In an application, choose the trust anchor and policy independently
and supply CRLs current at the chosen verification time. Never use these test keys for real data.

```rust
use ers_verify::{verify_evidence_record, verdict, TrustAnchorStore, TsaPolicyRule, Verdict, VerifyInput};
use std::{fs, path::Path, time::{Duration, UNIX_EPOCH}};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let vectors = Path::new("../ers-verify/testvectors");
    let pki = vectors.join("tsp");
    let data = vectors.join("third-party/bc-java");
    let mut anchors = TrustAnchorStore::new();
    anchors.add(
        &fs::read(pki.join("cert-root-ca.der"))?,
        TsaPolicyRule::OneOf(vec!["2.999.10.1".into()]),
    )?;
    let input = VerifyInput {
        evidence_record: &fs::read(data.join("five-record-1.der"))?,
        trust_anchors: &anchors,
        verification_time: UNIX_EPOCH + Duration::from_secs(1_799_971_200),
        extra_certificates: &[],
        archived_crls: &[],
        current_crls: &[
            fs::read(pki.join("crl-ca-current.der"))?,
            fs::read(pki.join("crl-root-current.der"))?,
        ],
    };
    let document = fs::File::open(data.join("document-1.txt"))?;
    let result = verify_evidence_record(&input, document);
    assert_eq!(verdict(&result), Verdict::ValidComplete);
    assert!(result?.report().hashtree.as_ref().is_some_and(|t| t.first_list_carried));
    Ok(())
}
```

### Verdicts

`verify_evidence_record` returns `Result<ValidReport, Rejection>`. Every result carries a
`VerificationReport` with the available evidence, including the hash tree, `genTime`, the reference
time, the certification path, per-certificate revocation results and profile hints. A check that stops early may leave fields absent.

| Verdict | Result | Meaning |
|---|---|---|
| `ValidComplete` | `Ok(ValidReport)` | Every check passed. This is the only verdict returned as `Ok`. A `ValidReport` can only be built from a proof of every check. |
| `Indeterminate` | `Err(Rejection::Indeterminate)` | The available information is not enough for a final result, for example a missing current CRL, an unsupported algorithm, or a `genTime` after the reference time. Carries at least one `IndeterminateReason`. |
| `Revoked` | `Err(Rejection::Revoked)` | A certificate of the TSA's certification path is revoked. Returned only if the identity of the TSA certificate is established. |
| `Invalid` | `Err(Rejection::Invalid)` | A check failed definitively, for example the document hash is not in the hash tree, the root does not match the time-stamp, or the TSA signature is invalid. Carries the cause as a `VerifyError`. |

`ers_verify::verdict(&result)` maps a result to the `Verdict` enum.

## Reproduction and cross-checks

Cryptographic and ASN.1 reference cases come only from the vectors under
`crates/ers-verify/testvectors/`. The primary generator is independent of the verifier and Bouncy Castle. It assembles the vectors with .NET and the pinned OpenSSL 3.5.10, byte by byte
from TLVs where needed, with a test PKI whose keys are checked in (test only, never secret). The
format, the test PKI and every fixture are described in
[`crates/ers-verify/testvectors/README.md`](crates/ers-verify/testvectors/README.md).

Two third-party fixtures check the verifier against other implementations:
`third-party/bc-java/` (records built by Bouncy Castle Java 1.87 from the test PKI) and
`third-party/bsi-ervt/` (the sample record of the BSI ERVerifyTool, Apache License 2.0, licence
file in the directory). Each has a `PROVENANCE.txt` with the SHA-256 of every file, which a test
checks.

### Check that the vectors reproduce

```bash
cargo xtask repro              # the working tree, as `git add -A` would commit it
cargo xtask repro --rev HEAD   # a commit
```

`cargo xtask repro` runs the generator in a throwaway checkout and compares every output byte for
byte with the checked-in file. A missing, differing or additional file fails the check. It needs
Git, PowerShell 7.5 or later with SHA-3 support, and the pinned OpenSSL 3.5.10 (built as in
`crates/ers-verify/testvectors/README.md`, section *Regenerating*, set `ERS_OPENSSL` to it).
CI runs it on Linux and Windows.

The OpenSSL 3.5.10 source archive must have SHA-256
`809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`.
The [build instructions](crates/ers-verify/testvectors/README.md#regenerating) cover release
signature verification, static builds, `ERS_OPENSSL` and the RFC 6979 self-test.
`repro` covers the PowerShell generator. Use `bc-record --check` separately for the Java fixture.
The BSI sample is preserved as supplied after Base64 decoding.

### Developer tasks

`cargo xtask <task>` (crate `xtask`, alias in `.cargo/config.toml`) is the one entry point for the
checks outside `cargo test`. It uses the standard library only and does not depend on
`ers-verify`. Exit status: 0 success, 1 a check failed, 2 usage error, 3 a required tool is
missing (named in the message, with the variable that points to it).

| Task | What it does | Needs |
|---|---|---|
| `cargo xtask tools` | shows every tool below, where it is looked up, its version and whether it fits | Git |
| `cargo xtask repro [--rev <rev>]` | regenerates the test vectors in a throwaway checkout and compares them byte for byte | Git, PowerShell 7.5 or later with SHA-3, the pinned OpenSSL 3.5.10 |
| `cargo xtask cross-check <tool> bc-java` | cross-checks the Bouncy Castle Java records with an independent implementation. Choose `openssl`, `bc-java`, `ervt` or `all` | OpenSSL 3. For `bc-java` also a JDK 11 or later and the Bouncy Castle Java 1.87 jars. For `ervt` Java 11 and the ERVerifyTool distribution |
| `cargo xtask bc-record [--check]` | writes (or, with `--check`, regenerates and compares) the fixture `third-party/bc-java/` | JDK 11 or later, Bouncy Castle Java 1.87 jars, OpenSSL 3 (SHA-256 of the jars) |

Environment variables: `ERS_OPENSSL` (the OpenSSL binary, default `openssl` on the `PATH`),
`JAVA_HOME` (default `java` on the `PATH`), `ERS_BC_JAVA` (the directory with the Bouncy Castle
Java jars, default `~/tools/bc-java-1.87`), `ERS_ERVT` (the unpacked ERVerifyTool distribution,
default `~/tools/ervt-dist`). The cross-checks and `bc-record` are optional and run locally only.
CI runs `tools` and, on Linux and Windows, `repro` (`.github/workflows/ci.yml`).

### Cross-checks

```bash
cargo xtask bc-record --check
cargo xtask cross-check openssl bc-java
cargo xtask cross-check bc-java bc-java
cargo xtask cross-check ervt bc-java
cargo xtask cross-check all all
```

The cross-checks verify the Bouncy Castle Java records with tools that share no code with
`ers-verify`. `xtask` recomputes the hash tree root with OpenSSL. They are not part of CI.

- **OpenSSL**: `openssl ts -verify` on every token, against the test PKI's root, with the
  recomputed root and with changed inputs that must fail.
- **Bouncy Castle Java 1.87**: `third-party/CrossCheckBc.java` checks each record with the ERS API
  of `bcpkix`. The jars come from Maven Central (`org.bouncycastle`) and are checked by SHA-256:

  | Jar | SHA-256 |
  |---|---|
  | `bcprov-jdk18on-1.87.jar` | `12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa` |
  | `bcpkix-jdk18on-1.87.jar` | `a44be2660d72ed88673372b8cc2d53a25a5aaf27122fb803ed93f07147536aa1` |
  | `bcutil-jdk18on-1.87.jar` | `af46dd381553fdc466cd0c18f8bf2144c7dbcb7337eee3e16cab15e96613ddf0` |

- **BSI ERVerifyTool**, offline: it checks the RFC 4998 structure, the hash tree and the token
  signature, but no certification path and no revocation, so its overall result is
  `InsufficientInformation` and the path status is `indetermined`. It needs Java 11. Build and configuration:

  ```bash
  git clone https://github.com/de-bund-bsi-tr-esor/ERVerifyTool.git ~/tools/ERVerifyTool
  cd ~/tools/ERVerifyTool
  git checkout --detach c341b4ee7030f28dcb0af57d023954e361d9e5a3
  JAVA_HOME=/usr/lib/jvm/java-11-openjdk-amd64 ./gradlew clean build -Prelease -DskipIntegrationTests
  mkdir -p ~/tools/ervt-dist/config
  tar -C ~/tools/ervt-dist -xf cli/build/distributions/ErVerifyTool-cli-1.3.6-SNAPSHOT.tar
  cp commons/src/test/resources/release/config.xml ~/tools/ervt-dist/config/config.xml
  ```

  The configuration is the one shipped with the release, unchanged (SHA-256
  `b4c7d7f32b239f863b9bf53b01891e7a15561fff26c9e6248dbbfef680738619`, checked by `xtask`): profile
  `https://tools.ietf.org/html/rfc4998`, no validation service.

The positive cases cover one record without a tree and five records with a shared token.
OpenSSL verifies token signatures and imprints. BC Java also recovers the root from each
record. The checks include deliberate changes to documents, sibling hashes or digests as
appropriate for each tool. ERVerifyTool reports failures in XML even when its exit code is zero.
Agreement on these cases demonstrates interoperability for the tested encodings. It cannot
establish full standards compliance or the trustworthiness of a TSA. BC Java also generated
these records, so its check is a round trip through that implementation.

## Standards and conformance

### Profile ERS-1B

ERS-1B is the verification profile implemented here. It covers one unencrypted archive
time-stamp. The following references describe the supported parts of each standard.

- [RFC 4998](https://www.rfc-editor.org/rfc/rfc4998) defines the Evidence Record structure,
  reduced hash tree and document binding. The first-list rule below is an interoperability choice.
- [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161) defines the time-stamp token, its message
  imprint and the TSA certificate requirements. Offline verification has no original request
  against which to check a nonce.
- [RFC 5652](https://www.rfc-editor.org/rfc/rfc5652) defines CMS `SignedData`. The verifier
  checks the encapsulated `TSTInfo`, signed attributes, signer and signature.
- [RFC 5816](https://www.rfc-editor.org/rfc/rfc5816) updates RFC 3161 to allow `ESSCertIDv2`.
  The verifier checks `SigningCertificate` and `SigningCertificateV2`. When both are present,
  both apply. The first identifier binds the signer. Further identifiers restrict path selection.
- **BSI TR-03125, Annex TR-ESOR-ERS 1.3.** The report identifies selected differences from
  sections A3.3 and A3.4. `ValidComplete` does not certify TR-ESOR compliance, the TSA's
  qualified status or long-term algorithm suitability.

Algorithms are selected by identifier and use. The tree and time-stamp message imprint support
SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384 and SHA3-512. The CMS signer digest and supported
signatures use SHA-256, SHA-384 or SHA-512. The verifier accepts RSASSA-PKCS1-v1_5, RSASSA-PSS
and ECDSA on the named curves P-256 and P-384. Supported RSA sizes are 2048, 3072 and 4096 bits.
PSS requires MGF1 with the same hash, a salt as long as the hash output and no explicit trailer
field or encoded default. SHA-1 and SHA-224 signatures are unsupported. The original ESS
certificate identifier uses SHA-1.

### RFC 4998 hash tree and CC-20

The verifier sorts each group in ascending binary order before concatenation and hashing.
Stored order does not matter. The first list must contain the document hash `h`. Subsequent
lists contain siblings to which the previous result is added. An absent tree gives root `h`.

**CC-20** follows the single-value exception of [RFC 6283 §3.1.1](https://www.rfc-editor.org/rfc/rfc6283#section-3.1.1)
for ASN.1 records too. A first list `[h]` passes `h` unchanged to the next list. Alone it
gives root `h`. Both `[h,h]` and `[h],[h]` give `H(h || h)`. Empty lists and wrong hash lengths
are rejected. This matches the BC Java records. A producer following a literal reading of
[RFC 4998 §4.3](https://www.rfc-editor.org/rfc/rfc4998#section-4.3) may hash `[h]` as `H(h)`.
A different root gives `Invalid` with `MessageImprintMismatch`. There is no second attempt.

### Rule labels

The labels in source comments and test vectors identify checks in this implementation.
They are local names. Some generated data still cites sections of the parent project's
trust model, issuance, DER and cross-check documents. These internal documents are outside
this repository. The public API documentation and vectors provide the details of each check.

| Rules | What the verifier checks |
|---|---|
| S1–S3 | Record version 1, one chain containing one archive time-stamp, and absence of `encryptionInfo` for full verification. |
| B1–B3 | Hash lengths and document binding, agreement of any archive digest identifier with the imprint, and membership in the record's digest algorithm list. |
| K1–K3 | CMS and token structure with one signer, signed content type and message digest, signature and ESS certificate binding. |
| K4–K7 | Critical extended key usage solely for time-stamping, compatible key usage if present, confirmation of any TSA name and a policy accepted by an anchor. |
| L5, X1, X2 | L5 selects the TSA certificate (`x0`) using the signer identifier and ESS. X1 requires established identity for definitive failures concerning `x0`. X2 requires a binding certificate hash for a definitive signature failure. Otherwise the finding is indeterminate. |
| P1, P2 | Unsupported algorithms are indeterminate. A supported but prohibited use can give `Invalid` with `AlgorithmNotAllowed`, for example SHA-1 or SHA-224 in `ESSCertIDv2`. |
| Z1–Z3 | Build and validate the path, trust only configured anchors, and try eligible anchors in store order until a valid path is found. |
| G1–G3 | Compare `genTime` to the reference time, check `x0` at issuance and validate every path certificate at the reference time. |
| G4–G5, W1–W5 | Apply the revocation and conflict rules below. |

### Trust and time

The caller selects each anchor in `TrustAnchorStore` and its accepted TSA policies with
`TsaPolicyRule`. There is no system or built-in trust store. Embedded and extra certificates
are candidates only. An embedded root cannot confer trust. The path starts at `x0` and excludes
the anchor.

The caller supplies the verification time. The verifier rounds down to the whole second
(`T_ref`) for path and revocation checks. `genTime` retains up to nine fractional digits.
A later `genTime` gives `Indeterminate`. A caller using the current time should read the clock,
wait for the next whole second and read it again before passing that value. Even a clock reading
just after a fractional `genTime` in the same second can round down to a time before issuance.
Certificate validity includes both endpoints.

### Revocation

The verifier checks certificates from the anchor side of the path down to `x0`. Only usable,
complete, direct CRLs signed by the corresponding issuer can establish status. It proceeds
to the next certificate only after a conflict-free `Good` or `RevokedAfterIssuance` result.
Certificates below the stopping point are marked `NotEvaluated`.

- **W1.** Only `current_crls` determine current status. Select the newest usable CRL by
  `thisUpdate`, breaking ties by the highest CRL number when all tied CRLs have one.
  Check `thisUpdate ≤ T_ref < nextUpdate` after selection. A missing entry establishes
  `Good` only with full reason coverage. Missing, stale or inconclusive evidence prevents
  `ValidComplete`.
- **W2.** `certificateHold` gives `Indeterminate`.
- **W3, G4 and G5.** Under [RFC 3161 §4](https://www.rfc-editor.org/rfc/rfc3161#section-4),
  G4 applies only to `x0` when `genTime < revocationDate ≤ T_ref` and the entry explicitly gives
  `unspecified` (0), `affiliationChanged` (3), `superseded` (4) or `cessationOfOperation` (5).
  The status `RevokedAfterIssuance` permits verification to succeed. A missing `reasonCode`
  does not qualify. Other established revocations by `T_ref`, including CA revocation and key
  compromise, fall under G5. The verdict `Revoked` requires established TSA identity.
- **W4.** Check all usable CRLs issued by `T_ref`, including older, embedded and archived
  ones. Conflicts include equally ranked CRLs with different entries, or a later CRL issued
  within certificate validity that omits or changes an earlier definitive revocation.
  A conflict prevents a positive result. An established revocation stands.
- **W5.** The report identifies an embedded or separately archived CRL current at `genTime`
  if available. This cannot replace W1. To use such a CRL as current evidence, the caller
  must explicitly include it in `current_crls`.

### TR-ESOR reporting

`VerificationReport.tr_esor_deviations` can flag record metadata, signer identifier and digest
choices, signed or unsigned attributes, a missing `SigningCertificateV2`, an unembedded selected
anchor, and missing or incomplete embedded CRL coverage for path certificates. Embedded coverage
is assessed separately from freshness. An externally supplied current CRL can satisfy W1 while
the report still flags missing embedded data. The embedded check excludes the anchor and
examines CRLs in `SignedData.crls` regardless of their currency. A CRL archived separately
does not count as embedded. The report distinguishes absence of a usable CRL from the case
where none of the usable CRLs covers all revocation reasons.

The same list includes `FirstPartialHashtreeSingleValue` after successful document binding
under CC-20. This is an interoperability hint. It does not assert a violation of the BSI profile.
These hints never change the verdict.

## Known Issues

| ID | Limitation |
|---|---|
| KI-001 | Brainpool ECDSA and named curves other than P-256 and P-384 are unsupported. An otherwise sound case gives `Indeterminate` with the curve identifier. |
| KI-002 | OCSP responses are not evaluated. OCSP in CMS revocation choices is reported as unsupported. Delta and indirect CRLs cannot establish status. |
| KI-003 | Chained archive time-stamps, time-stamp renewal and hash-tree renewal give `Indeterminate` (`RenewalNotSupported`) for otherwise well-formed records. |
| KI-004 | `cargo xtask repro` cannot run on macOS because .NET lacks SHA-3 there. Builds, tests and optional cross-checks remain available. |
| KI-005 | `encryptionInfo` prevents full verification (`Indeterminate`). |
| KI-006 | The profile supports RSA and ECDSA signatures only. ML-DSA and SLH-DSA time-stamps are planned. |
| KI-007 | ESS policy restrictions are unsupported. An unresolved ESS path restriction prevents path construction. |
| KI-008 | Path name matching has limited string conversion and ASCII case folding. Equivalent names under full RFC 5280 name preparation may fail to match. |
| KI-009 | A path valid at issuance may have expired by `T_ref`. The verifier cannot reconstruct historical validity from archived CRLs alone. |
| KI-010 | A first list hashed as `H(h)` can fail the CC-20 rule described above. |

## Security

Report vulnerabilities through [GitHub Private Vulnerability Reporting](https://github.com/pqc-ers/ers-verify/security/advisories/new).
See [SECURITY.md](SECURITY.md) for what to include. Keep security reports out of public issues.

## Contact

For questions, bug reports and feedback, use [GitHub Issues](https://github.com/pqc-ers/ers-verify/issues).
