# Security policy

## Reporting a vulnerability

Report vulnerabilities only through GitHub's private vulnerability reporting: on the repository
page, open the **Security** tab and choose **Report a vulnerability**. The report stays private
between you and the maintainers until a fix is published.

Do not open a public issue or pull request for a vulnerability, and do not send reports by e-mail.

Please include the affected commit, the input that shows the problem (an Evidence Record, a
document, trust anchors, CRLs and the verification time, or a test vector), the result you got and
the result you expected.

## What counts as a vulnerability

`ers-verify` decides whether evidence holds. A result that is more positive than the evidence
allows is a vulnerability, in particular:

- `ValidComplete` for a record that is invalid, revoked or indeterminate;
- `Indeterminate` where a definite defect (`Invalid`) or a revocation (`Revoked`) is established;
- a panic, a hang or unbounded memory use on any input;
- acceptance of an encoding that is not strict DER where the profile requires it.

A result that is more negative than necessary (for example `Indeterminate` for an algorithm the
profile does not support) is a limitation, not a vulnerability; please open a normal issue.

## Supported versions

Only the latest commit of the default branch is supported. There are no releases on crates.io.
