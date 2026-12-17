# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

## [0.1.0] - unreleased

First public version.

### Added

- Offline verification of RFC 4998 Evidence Records with one RFC 3161 archive time-stamp:
  reduced hash tree (SHA-2 and SHA-3), time-stamp token signature and binding, TSA certificate
  selection, certification path to a caller-chosen trust anchor with a TSA policy rule, and
  revocation checking with complete, direct CRLs (profile ERS-1B: RSASSA-PKCS1-v1_5,
  RSASSA-PSS in one form, ECDSA on P-256 and P-384).
- Four verdicts (`ValidComplete`, `Indeterminate`, `Revoked`, `Invalid`) with a report of every
  value the rules used; `genTime` and the reference time exact to the nanosecond on every
  platform (`Instant`).
- Strict DER checking of the Evidence Record and the time-stamp token.
- Independently generated test vectors with a reproduction check (`cargo xtask repro`), and
  fixtures from Bouncy Castle Java and the BSI ERVerifyTool with optional cross-checks
  (`cargo xtask cross-check`).
