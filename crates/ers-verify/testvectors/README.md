# Test vectors for `ers-verify`

Cryptographic and ASN.1 reference cases of `ers-verify` come only from the vectors in this
directory; the crate's own unit tests cover only technical behaviour such as I/O and profile
tables. Each `.txt` file
holds one vector: the inputs and the expected result (`ok` or the expected `VerifyError`
variant with its fields). The file format is documented in the header of `generate.ps1`.

- `*.txt`: reduced hash trees (RFC 4998, Section 4.3).
- `records/*.txt`: complete DER-encoded Evidence Records, including strict DER and CMS
  ordering cases.
- `tsp/*.der`: test PKI, CRLs and signed RFC 3161 tokens (see below).
- `third-party/bsi-ervt/`: a record of another implementation, from the test resources of the BSI
  ERVerifyTool (see below).
- `third-party/bc-java/`: records that Bouncy Castle Java generated from the test PKI, with their
  generator (see below).
- `cargo xtask cross-check <openssl|bc-java|ervt> bc-java` cross-checks the records of Bouncy
  Castle Java with OpenSSL, Bouncy Castle Java (through `third-party/CrossCheckBc.java`) and the
  BSI ERVerifyTool (not in CI; root `README.md`, section *Developer tasks*).
- `tsp/vectors/*.txt`: executable verification vectors. Each
  names its test case, the document, the Evidence Record, the verification time, the
  trust anchors with their TSA policy rule, the CRL inputs and the expected result. The
  `.der` files they name are read from `tsp/` (test `tests/tsp_vectors.rs`).

## Why the vectors are generated independently

The vectors are produced with .NET, not with `ers-verify` and not with Bouncy Castle. Hash trees
are computed with .NET SHA-256 (and SHA-384, SHA-512, SHA3-256, SHA3-384 and SHA3-512 for the
vectors of these algorithms), and Evidence Records are assembled byte by byte from TLVs.
Independent generation reduces the risk of shared implementation errors. It cannot exclude
common misunderstandings of the specification. The time-stamp tokens embedded in `records/`
are unsigned (`id-alg-noSignature`) and serve structure and encoding tests only. The one
exception is `records/ok-digest-algorithm-absent-vs-null.txt`, which embeds the signed
`tsp/token-main.der` (see below).

## Test PKI and signed tokens (`tsp/`)

`generate.ps1` also builds a test PKI with .NET (`CertificateRequest`,
`CertificateRevocationListBuilder`, `Rfc3161TimestampTokenInfo`, `SignedCms`):

- a root CA as trust anchor, a TSA CA (`x1`) and a TSA certificate (`x0`) with critical EKU
  `id-kp-timeStamping` only;
- CRLs of both CAs: current, archived, expired, from the future, and with the TSA (or the TSA
  CA) revoked, with each relevant `reasonCode` and without `reasonCode`;
- RFC 3161 tokens signed by the TSA over known tree roots, with fixed `genTime` values.

`tsp/PROVENANCE.txt` is generated with the artefacts. For every file it lists the SHA-256,
how the file was made, and the rules and vectors it serves. The test keys (five RSA-2048, one RSA-1024 and, from step 7b, EC keys on P-256, P-384 (two),
P-521 and brainpoolP256r1) are stored in `test-keys.json`, because key generation is random; `generate.ps1` reads them from there. The file is marked
"TEST ONLY - NOT SECRET - DO NOT USE IN PRODUCTION". Never trust these certificates outside the tests. For the same reason `cert-tsa-pss.der`
(RSASSA-PSS uses a random salt) was made once and is embedded; each run checks its signature
with the TSA CA key and its subject, issuer, serial number and key.

Signatures that .NET cannot make come from the pinned OpenSSL (see *Regenerating*): RSASSA-PSS
outside SHA-256/384/512 with the salt of the hash length, every RSASSA-PSS signature of the step
7a artefacts (certificates, CRLs and tokens), and RSASSA-PKCS1-v1_5 with SHA-224. The PSS
signatures are random, so each was made once and is embedded in `$PSS_SIGNATURES`; every run
verifies each one with OpenSSL against its public key and signed data (and, in the profile's form,
also with .NET). A missing or failing value is replaced by a new signature and the run fails,
listing the values to embed. PKCS1-v1_5 signatures are deterministic and made on every run.

Every ECDSA signature of the step 7b artefacts (tokens, certificates of the EC branch and its
CRLs) also comes from the pinned OpenSSL, with `nonce-type:1` (deterministic, RFC 6979, checked
by the self-test), so it is made on every run and not embedded. Each one is verified with OpenSSL
and, except under SHA-224, with .NET. .NET builds the EC certificates and CRLs; under an EC issuer
their TBS is signed again with ECDSA. Variants of the key encoding (compressed, hybrid, off the
curve, without or with implicit or explicit curve parameters) replace the
`subjectPublicKeyInfo` in the TBS, which the TSA CA or root key signs again. Variants of the
signature value are derived from a valid signature: (r, n - s) with the necessary leading 00,
that 00 removed, a superfluous 00, trailing data, IEEE P1363 form, r or s equal to n, s = 0;
on P-521 and brainpoolP256r1 an empty SEQUENCE, an empty value and r = 0. Tokens whose signature
algorithm belongs to the other family than the key of x0 carry a valid signature of the other
key (or, for RSASSA-PSS, the signature value of `token-pss-sha256.der`). For the RSA key of x0
outside the profile (under `id-RSASSA-PSS`, without and with parameters, and under `rsaEncryption`
without NULL, `cert-tsa-rsa-key-without-null.der`) tokens carry a value of 255 octets, s = n, or
an ECDSA signature; with a key BIT STRING of 1 unused bit (`cert-tsa-*-unused-bits.der`, exponent
65538 so that the unused bit is zero, as DER requires) s = n.

The artefacts cover every section-8 case, including the negative variants
(EKU, `keyUsage`, signature, signing certificate, two signers, RSA-1024, SHA-1, the second
path via an expired cross certificate, and unknown algorithms for P1), the K1 structure
variants, the signing-certificate variants (version 1, both versions, SHA-384, SHA-512, wrong
`issuerSerial`, invalid parameters), a signer without `signedAttrs` and a TSA certificate
supplied only as extra certificate. For path and selection rules (part B) they add a token
with the root certificate embedded, a second valid cross certificate for two valid paths, a
decoy with the issuer and serial number of `cert-tsa.der` (alone among the extra certificates,
and before `cert-tsa.der` in the token's `certificates`), and tokens assembled from TLVs with
chosen signed attributes (`contentType` mismatch, two `messageDigest` values, a repeated
`signingCertificateV2`, a signature value of 255 octets, a signature value not below the
modulus, an x0 whose RSA modulus is even), an x0 signed with RSASSA-PSS and an x1 with an
unknown signature algorithm. The review of part B added tokens whose `signingCertificateV2`
restricts the path (a second certificate identifier; a `policies` field), tokens whose
`genTime` is notBefore or notAfter of `cert-tsa.der`, CRLs that are current at those times, and
a current CRL of the cross root for the second valid path. These tokens follow all earlier
variant tokens, so the serial numbers of the earlier tokens are unchanged.

A vector may name the expected certification path with `trust_anchor:` (the anchor file) and
`path:` (the path files, x0 first). Both two-path pairs use it to show that the order of the
certificates does not change the chosen path. A vector with neither `trust_anchor:` nor
`revocation:` expects no path in the report. Bit flips and OID replacements keep every length, so the
artefacts stay valid DER. Structural variants are rebuilt from TLVs and re-sorted where they
change a `SET OF`.

`SignedCms` writes the `signatureAlgorithm` `rsaEncryption` of a `SignerInfo` without
parameters. RFC 3370, Section 3.2, requires NULL parameters, and Bouncy Castle rejects the
identifier without them. `generate.ps1` therefore adds NULL to every token's `SignerInfo` and
re-sorts `signerInfos`. The field is not signed, so the signatures stay valid. Only
`token-rsa-encryption-without-null.der` keeps the .NET encoding (vector
`ind-rsa-encryption-without-null`, Indeterminate `NullParametersAbsent`).

`tsp/vectors/` holds 434 vectors for 421 cases (`case:`). Ten cases have a second variant:
`ok-vollstaendig` (single document), `ind-crl-abgelaufen` (`nextUpdate = T_ref`),
`ind-additional-unknown-digest-algorithm` (the unknown OID first), and in two orders (`-first`,
`-last`) `ok-malformed-unrelated-extra-certificate`, `ok-ski-malformed-extra-certificate`,
`ind-unsupported-ess-malformed-key-usage` and the four `ind-unsupported-ess-decoy-*` cases.
`ind-ess-contradiction` has four (`ESSCertID` or `ESSCertIDv2` matching, each with and without a
decoy among the extra certificates).

**Certification path failures are indeterminate.** Following ETSI EN 319 102-1 V1.3.1, Section
5.2.6.4, a refused path does not prove that no valid path exists, so every path failure (rules
Z1 to Z3 and G3) expects `Indeterminate` with `CertificatePathRejected <failure> index=<i>`,
`NoTrustedPath`, `PathAlgorithmRejected` or `PathNotVerifiable`. The former `err-` path vectors
are now `ind-intermediate-signature`, `ind-issuer-not-ca`, `ind-unknown-critical-extension`,
`ind-tsa-expired` and `ind-ca-not-yet-valid`; their artefacts are unchanged.
`ind-path-many-candidates` only shows that more candidates do not change the verdict. It is not
evidence that the path search stopped at its limits: Bouncy Castle does not report whether it
did, so no vector claims it. `ind-gentime-after-tref-without-path` names both the path reason
and G1; `err-tst-extension-critical-signature` and `err-tsa-name-foreign-policy-not-accepted` check
that an indeterminate finding never hides an invalid finding of a later rule.

**Candidate rules X1/X2.** A violation that depends on x0 is invalid only if x0 is bound to the
token. X1: K4, K5, G2 and the key profile need the identity of x0 (an evaluable `ESSCertID(v2)`
binds x0 and the token signature is verified). X2: an invalid signature (K3, including the RSA
signature length) needs a matching `certHash` with a supported hash algorithm. Otherwise the
violation is `Indeterminate` (`X0NotBound`). `ind-eku-missing-ess-not-evaluable` signs with
`cert-tsa-eku-missing.der`, but its only `ESSCertIDv2` uses an unsupported hash algorithm;
`ind-eku-missing-signature-not-verifiable` has an evaluable `ESSCertIDv2`, but the token
signature cannot be verified under the key of x0 (even RSA modulus; the signature of the TSA CA on
the certificate itself is valid). `ind-rsa-1024`: the profile does not allow the key of x0, so the
signature is not verified with it. The decoys `cert-tsa-decoy-*.der` carry the issuer and serial
number of `cert-tsa.der`; `token-ess-unsupported-hash-certificates-ca-only.der` selects x0 by
`issuerSerial` only, so the decoy that comes first among the extra certificates is x0
(`ind-unsupported-ess-decoy-*-first`), and `cert-tsa.der` first is the control
(`-last`); with an evaluable `certHash` (`token-certificates-ca-only.der`) the decoy is never
selected (`ok-ess-hash-decoy-*`). `ind-signature-length-ess-unsupported-hash` is
`err-signature-length` with an unsupported ESS hash. A decoding error in a property of x0 is
classified like a violation: `cert-tsa-decoy-malformed-key.der` has an RSA key
`SEQUENCE { INTEGER 0 }` (`ind-unsupported-ess-decoy-malformed-key-*`).

**RSA signature length (K3).** The length check needs a known RSA signature algorithm and the
key of x0, not the signer's digest algorithm.
`token-signature-truncated-unknown-signer-digest*.der` truncate the signature to 255 octets and
then replace `SignerInfo.digestAlgorithm` with 2.999.20.1.2.3.4.5.6:
`err-signature-length-unknown-signer-digest` binds x0 by a SHA-256 `certHash`;
`ind-signature-length-unknown-signer-digest-unsupported-ess` does not (X2).

**Candidate check (L5, Z1).** Every embedded and extra certificate is decoded completely
before any use, including every extension that selection, K4 to K6 and path building read; one
that fails is discarded and reported. `cert-tsa-bad-ski.der` has a `subjectKeyIdentifier` that is
NULL in place of an OCTET STRING; `token-sid-ski-certificates-ca-only.der` names its signer by
`subjectKeyIdentifier`, so matching would read it. The `ok-ski-malformed-extra-certificate-*`
vectors report it in both orders. The extra intermediates of `ind-path-bad-*` and
`ok-path-bad-policy-alternative` are discarded the same way. `cert-tsa-decoy-malformed-key-usage.der`
has a `keyUsage` that is NULL (`ind-unsupported-ess-malformed-key-usage-*`). Embedded:
`token-sid-ski-certificates-bad-ski.der` and `token-certificates-bad-ski.der` embed
`cert-tsa-bad-ski.der` next to the path (`subjectKeyIdentifier` and `issuerAndSerialNumber`
signer); `ok-ski-malformed-extra-unrelated-certificate` supplies it externally instead
(`token-sid-ski.der`). `token-certificates-not-a-certificate.der` embeds `SEQUENCE { INTEGER 0 }`.
In `ind-tsa-bad-aki` the embedded x0 itself is discarded.

**Revocation results (part C1).** Every vector whose certification path is chosen names the
revocation result of each path certificate with `revocation:` (x0 first, separated by `; `):
`Good`, `RevokedAfterIssuance <reason> date=<time>`, `Revoked <reason|no-reason> date=<time>`,
`OnHold date=<time>`, `Unknown <reason>` or `NotEvaluated`, followed by the CRL selected under W1
(`crl=`, also when it is not current), a conflict (`conflict=NotListed(<listing>,<not-listing>)`
or `conflict=DifferentStatements(<first>,<second>)`), the CRL current at `genTime` (`gen=`, rule
W5) and the CRLs of the issuer not used, with their cause (`rejected=<file>:<cause>,…`). Vectors
without a chosen path have no `revocation:` line. CRLs that do not decode are listed with
`discarded:` as `<file>:Undecodable(<error>)`, per source in the order of their encoding; they
never make a vector invalid. Error offsets count from the start of the CRL, or of the certificate
for its extensions. The test checks `revocation:` and `discarded:` against the report of the
revocation step; a vector whose result has no such report must not have these lines. CRLs embedded in
the token are named with `embedded_crl:` in their encoded order. The .NET
`CertificateRevocationListBuilder` cannot build a CRL without `nextUpdate`, a delta CRL, an
`issuingDistributionPoint`, unknown critical (entry) extensions, `removeFromCRL`, two CRLs with the
same `cRLNumber` or a SHA-1 signature, so `generate.ps1` encodes these CRLs byte by byte
(`New-RawCrl`) and signs them with the TSA CA or root key; OpenSSL (`openssl crl -verify`) accepts
all their signatures. `token-crls-at-gentime.der` and `token-crls-undecodable.der` are
`token-main.der` with CRLs in the unsigned `crls` field of `SignedData`; the second holds
`crl-undecodable.der`, a valid DER SEQUENCE that is not a CRL. The x1 variants
`cert-tsa-ca-no-crl-sign.der` (keyUsage without `cRLSign`) and `cert-tsa-ca-cdp-reasons.der` (a
distribution point with `reasons`) are reached through `token-certificates-tsa-only.der` and
`extra_certificates`, so no further tokens are signed.

**Complete decoding before a decision.** Bouncy Castle decodes `SEQUENCE OF` and `SET OF`
lazily, so a broken element deep inside a value surfaces only if something iterates it. Several
artefacts hide such an element behind valid ones, where a lookup or comparison would stop first:
`cert-tsa-ca-cdp-directory-undecodable.der` and `crl-ca-idp-directory-undecodable.der` carry a
distribution point whose `fullName` holds the URI of the TSA CA's CRL, then a `directoryName`
whose second RDN contains a UTF8String with octet `ff`; the `-relative-` variants carry a
`nameRelativeToCRLIssuer` with the same invalid second attribute. For the IDP variant the URI
matches the distribution point of x0, so without complete decoding the CRL would cover x0 and
give `Good`. `cert-tsa-ca-bad-policy.der` has a policy qualifier whose second notice number does
not decode; `token-ess-v2-bad-policy.der` has the same inside the signed `signingCertificateV2`
attribute, and `token-ess-v2-bad-second-id.der` has a NULL instead of a second `ESSCertIDv2` after
the valid first one (`token-ess-v1-bad-second-id.der`: the same for `ESSCertID` in a
`signingCertificate` attribute). `token-tsa-name-undecodable.der` names the TSA in `TSTInfo.tsa`
with the subject of x0 whose CN value is replaced by a UTF8String of the same length ending in
`ff`; the first RDN matches, so a name comparison alone would only report `TsaNameNotConfirmed`.
`cert-tsa-bad-aki.der` (signed into `token-tsa-bad-aki.der`) is x0 with an `authorityKeyIdentifier`
whose `authorityCertIssuer` holds the invalid `directoryName`; Bouncy Castle's path builder
discards errors in this extension. The x1 variants `cert-tsa-ca-bad-san.der`,
`-bad-name-constraints.der`, `-bad-eku.der` and `-bad-policy-mappings.der` each carry one
undecodable extension; they are reached through `token-certificates-tsa-only.der` and
`extra_certificates`. Without complete decoding the first three paths would be valid (Bouncy Castle
never reaches the invalid element), and the fourth would be refused at index 1 instead of the
candidate being excluded. `cert-root-ca-bad-issuer.der` has the
subject and key of the root, but the invalid name as issuer; .NET refuses to issue it, so
`generate.ps1` issues it with the valid value `crlx` and replaces the last octet in
`tbsCertificate` before signing it again. A vector whose anchor the store refuses expects
`TrustAnchor<variant>` (here `TrustAnchorDecode`). `token-digest-algorithms-bad-second.der` is
`token-main.der` with a second, unsigned `SignedData.digestAlgorithms` element that is not an
`AlgorithmIdentifier`; `err-record-digest-algorithms-bad-second` has the same element in
`EvidenceRecord.digestAlgorithms`, behind the unsupported hash algorithm of
`token-unknown-hash.der`.

**TSTInfo extensions and repeated attributes.** `token-tst-extension-critical.der` and
`token-tst-extension-non-critical.der` carry one `TSTInfo` extension each (2.999.30.1 critical,
2.999.30.2 not critical; value NULL). The non-critical one is listed with
`ignored_tst_info_extensions:` (dotted OIDs, `, `-separated, encoded order), which the test checks
against the report; without the line the report must list none. `token-content-type-repeated.der`
and `token-message-digest-repeated.der` carry two identical instances of the attribute.

**SignedData rules (Phase 1c step 6c).** The tokens of this step are `token-main.der` (or
`token-sid-ski.der`) with unsigned fields of `SignedData` or `SignerInfo` rewritten, so the
signature value stays valid: `certificates` or `crls` in reverse DER order, another
`SignedData.version`, `other` alternatives (`[3]` in `certificates` with OID 2.999.30, `[1]` in
`crls` with `id-ri-ocsp-response` and either an OCTET STRING or an `OCSPResponse` with status
`successful` but deliberately without `responseBytes`, which RFC 5940, Section 3 requires; the
content is not decoded), elements with tags that are no alternative, `other` without its second
field, a version 2 attribute certificate (RFC 5755, holder `cert-tsa.der`, issued by the separate
AC issuer `cert-ac-issuer.der` with its own key) alone and with an
`other` alternative, `[2]` with an INTEGER instead of one, a `SignerInfo.version`
that does not fit the `sid`, a `sid` tagged `[1]`, and `digestAlgorithms` without the signer's
algorithm.

**TR-ESOR hints (Phase 1c steps 6c and 6d).** `tr_esor:` lists the deviations from the TR-ESOR
profile that the report names (`; `-separated, in report order); without the line the report
must name none. Those of the record and the token are given per vector. `generate.ps1` derives
the hints of G-09 and G-22 for every vector with a `revocation:` line, whose number of results
must equal the length of the path: `EmbeddedRevocationDataMissing index=<i>` for each index of
the path without a usable embedded CRL, `EmbeddedRevocationReasonsNotCovered index=<i>` where
the usable ones do not cover every reason. Each vector maps its embedded CRLs explicitly to an
index of its path (`-EmbeddedFor`: `<index>`, `<index> some` for incomplete reasons, `none`
for an undecodable CRL). The generator checks that the CRL's issuer is the subject of the
issuer of that certificate (the next one in the path, or the anchor) and stops on a mismatch.
Before them, it derives the hint of G-08 (step 8a) for every vector with a chosen path (a
`trust_anchor:` or a `revocation:` line), whatever follows: `TrustAnchorNotEmbedded` when no
element of the token's `SignedData.certificates` is byte-identical to the anchor of the path
(`ok-anchor-in-token` carries it and names none).
`token-signing-time.der` is signed again
with a signingTime attribute; `token-unsigned-attributes.der` is `token-main.der` with unsigned
attributes appended to its `SignerInfo`.

**Verdict assembly (part C2).** Every verdict carries the report. The test compares `reasons:`
with the collected indeterminate reasons for every vector, whatever its verdict (none without the
line), so an `Invalid` vector also names the reasons collected before the cause (e.g.
`err-tst-extension-critical-signature`: `TstInfoCriticalExtensionNotSupported`). `CertificateRevoked` vectors name the
revoked position with `detail: index=<n>`. `gen_time:` gives the exact `genTime` of the
time-stamp report (`YYYY-MM-DDTHH:MM:SS[.fraction]Z`, without trailing zeros) and `accuracy:` its
accuracy (a Rust `Duration` in `Debug` form such as `1s`, or `unknown` without the field); the
test also checks that the reported reference time is the verification time truncated to the
second. The `token-gentime-fraction-*.der` tokens carry a `genTime` with a fraction of a second.
.NET encodes at most seven fraction digits, so `token-gentime-nine-fraction-digits.der` and
`token-gentime-ten-fraction-digits.der` replace the `GeneralizedTime` in the TSTInfo and are
assembled and signed from TLVs. `crl-ca-current-revoked-tsa-even-modulus-key-compromise.der`
revokes `cert-tsa-even-modulus.der`. The TSA CA validly signed that certificate.
Its public key has an even RSA modulus, so the verifier cannot verify the token signature.
The report records the revocation. Without an established identity for x0, the verdict is `Indeterminate`.

**Review of part C2.** Rules R1 and R2: a check that
decoding and comparison decide alone runs on every affected structure before an indeterminate
condition ends the verification, and a check that does not need an unsupported algorithm runs
regardless. Each masking vector combines one indeterminate trigger (renewal, `encryptionInfo`, an
unknown imprint, signature or signer digest algorithm, an x0 key that cannot be decoded, a
critical `TSTInfo` extension, an unconfirmed `tsa` name, an unknown `digestAlgorithms` element)
with one independent defect; the expected result is the defect. The new tokens follow all earlier
artefacts, so earlier bytes and serial numbers are unchanged. `token-unknown-signature-algorithm-*`
and `token-unknown-signer-digest-message-digest-missing.der` are assembled from TLVs, then an
unsigned `SignerInfo` field is replaced by the unknown OID 2.999.20.1.2.3.4.5.6 of the same length.
`token-imprint-length-31.der` carries a SHA-256 `hashedMessage` of 31 octets.

`token-ess-contradiction-v1-matches.der` and `token-ess-contradiction-v2-matches.der` carry both
signing-certificate attributes, which contradict each other: both name the issuer and serial number
of `cert-tsa.der`, but the `certHash` of one is that of `cert-tsa.der` and the `certHash` of the other
that of the decoy `cert-tsa-duplicate-serial.der` (in the file name: the version that matches x0).
Every identifier must select x0 (K3, L5), so no candidate is selected: `ind-ess-contradiction-*`
expect Indeterminate with exactly `TsaCertificateNotMatched`, without and with the decoy among the
extra certificates (`-decoy-extra`). They are generated last, so that no earlier token serial
number shifts; every earlier artefact and vector stayed byte-identical.

Caller-input causes are indeterminate since this review, so six vectors were renamed from `err-` to
`ind-` (`ind-signing-certificate-swapped`, `ind-tsa-certificate-not-found`,
`ind-tsa-certificate-decoy-only`, `ind-gentime-after-tref`, `ind-gentime-after-tref-without-path`,
`ind-gentime-fraction-after-tref`); their artefacts are unchanged. `DigestAlgorithmNotListed`
names the dotted OID (`detail: oid=<oid>`), also for an unknown algorithm.

`discarded_certificates:` lists the candidate certificates that do not decode, separated by `; `:
first the embedded ones as `embedded <index>:<error>[ <details>] sha256=<hex>` (index in
`SignedData.certificates`, encoded order), then the extra ones as
`extra <file>:<error>[ <details>] sha256=<hex>` (input order), each with the SHA-256 fingerprint of
the element's encoding (.NET); without the line the report must list none. `cert-not-a-certificate.der` is `SEQUENCE { INTEGER 0 }`, which does not decode as a
certificate (offset 2: `tbsCertificate` must be a SEQUENCE). `ind-empty-trust-store` has no
`anchor:` line.

`tsa_certificate:` names the TSA certificate `x0` and the status of its identity:
`Established <file>`, `Candidate <file>` (selected by L5, identity not established), `NoneSelected`
(no `x0` selected, or the verification ended before L5), or `NoTimestampReport` (the report has no
time-stamp: a structural error in K1 before the time-stamp report is created, or S2/S3). Where a path is chosen, `x0` is its first certificate. Every vector
has the line except `err-anchor-undecodable`, which ends when the store refuses its anchor.
`generate.ps1` lists every value other than `Established cert-tsa.der` in `$TSA_CERTIFICATE`.

**Hash tree algorithms (Phase 1c step 6a, G-34, G-26).** `ok-5-documents-<alg>.txt`,
`err-wrong-root-sha3-512.txt` and `records/ok-sha512.txt` hash the five-document tree with the
other algorithms of TR-ESOR-ERS 1.3, Table 22 (.NET `CryptographicOperations.HashData`).
`tsp/token-hashtree-<alg>.der` are signed over the root of that tree. .NET writes NULL parameters
in the `messageImprint` for every hash algorithm; `New-TstInfo -ImprintParametersAbsent` removes
them before signing for SHA-3 (RFC 9688, Section 2), and `token-hashtree-sha3-256-null-parameters.der`
keeps them. .NET has no SHA-224: the values of `ind-hashtree-sha224` are the first 28 octets of
those of the SHA-256 tree; `ers-verify` does not compute SHA-224, so only their length matters.
`hashtree_algorithm:` names the algorithm of the evaluated hash tree (`HashAlgorithm::name`).
`records/err-unknown-algorithm.txt` uses the unknown OID 2.999.20.3, since SHA-384 is now known.

**Certificate names (Phase 1c step 4b).** `tsp/names/*.txt` give the expected display names of one
certificate artefact, checked by `tests/names.rs`:
`certificate: <file>`, then `subject:`, `issuer:` and `serial:` in double quotes (the test removes
exactly one pair and keeps the inside as written), or `names: unavailable` when the certificate does
not decode completely. Vectors with `limit: <n>` also give `subject_limited:` (quoted),
`subject_truncated:` and `subject_chars:` of `display_limited(n)`. The `cert-name-*.der`
certificates take the `tbsCertificate` of `cert-tsa.der` with a name built as DER from TLVs (a
chosen string type per attribute, attributes of a multi-valued RDN in DER order) and are signed
again by the TSA CA key; their expected strings are written by hand in `generate.ps1`. The
`*-name-*` vectors in `tsp/vectors/` cover the name comparisons, each negative case with an
otherwise identical positive control: it differs only in the intended change and its necessary
cryptographic consequences (signatures, hashes), with the same certificate serial number, `TSTInfo`
serial number and nonce (`Write-VariantToken -SameSerial`): `ind-name-issuer-bmp`/`ok-name-issuer-utf8` (x0 issuer
BMPString against the UTF8String subject of `cert-tsa-ca-utf8.der`), `ok-name-issuer-case` (ASCII
case only; its CRL issuer is copied from x0), `ind-name-tsa-utf8`/`ok-name-tsa-exact` (K6),
`ind-name-sid-issuer-utf8`/`ok-name-sid-exact` (only the unsigned signer identifier changed),
`err-name-ess-issuer-utf8`/`ok-name-ess-issuer-exact` and
`ind-name-ess-unsupported-hash-issuer-utf8`/`-exact` (ESS `issuerSerial`), and
`ind-name-crl-issuer-utf8`/`ok-name-crl-issuer-exact` (CRL issuer; both CRLs have crlNumber 82).
`ok-name-extra-truncated` and `ok-name-extra-invalid-utf8` discard an extra certificate (N9a/N9b);
`ok-name-x0-display` has an x0 with control characters and a long subject for the CLI. These
artefacts were generated last, so that no earlier artefact or token serial number shifted.

Two full-decode guards have no vector: the per-attribute `fully_decode` calls in
`check_signed_data_der` and `check_attributes` (`record.rs`). Attribute values are `SET OF ANY`;
Bouncy Castle checks the TLV structure and order of every `SET OF` element when it decodes the
set, and decoding `ANY` reads only the TLV, so no input can fail there after the set decoded.

**OpenSSL is not authoritative where it contradicts the RFCs (note for Phase 1c).** OpenSSL 3
(`openssl cms -verify`, `openssl ts -verify`) accepts `token-content-type-attribute-mismatch.der`,
whose signed `contentType` attribute is `id-data` while `eContentType` is `id-ct-TSTInfo`.
RFC 5652, Section 5.6 requires the attribute to match `eContentType`, so the expected result
`ContentTypeAttributeMismatch` stands; Bouncy Castle agrees. When Phase 1c compares
`ers-verify` with OpenSSL, such divergences are recorded against the RFC, not taken as the
reference. OpenSSL also accepts the token of `err-ess-v2-invalid-parameters`; that result
follows the project's algorithm rule (root README, “Profile ERS-1B”), which is
stricter than OpenSSL, and is recorded as such.

`records/ok-digest-algorithm-absent-vs-null.txt` embeds the signed `tsp/token-main.der`: the
ATS `digestAlgorithm` has no parameters, the `messageImprint` has NULL parameters, and the
record must be accepted (rule B2).

## Third-party fixture (`third-party/bsi-ervt/`)

A record that neither this project nor its scripts created: `example.ers.b64` and its data
`example.tif.b64` from `commons/src/test/resources/bin/` of
`github.com/de-bund-bsi-tr-esor/ERVerifyTool`, commit `c341b4ee7030f28dcb0af57d023954e361d9e5a3`,
decoded with `base64 -d` and otherwise unchanged; Apache License 2.0, copied as `LICENSE`. The
source does not name the software that created the record; its token comes from a Governikus test
TSA. The test anchor `governikus-root-ca-3-pn.der` is cut out of the token (test material only).
Hashes and facts in `PROVENANCE.txt`; the tests and their expected results are in
`tests/third_party.rs`.

## Third-party fixture (`third-party/bc-java/`)

Records whose hash tree, time-stamp token and encoding Bouncy Castle Java 1.87 built
(`ERSArchiveTimeStampGenerator`, `TimeStampTokenGenerator`, `TimeStampResponseGenerator`,
`ERSEvidenceRecordGenerator`), from the test PKI in `tsp/` (key `tsa` of `test-keys.json`), the five
documents `document-1.txt` to `document-5.txt` and fixed times, serial numbers and nonces. The
driver `GenerateBcRecord.java` and the test PKI belong to this project. `cargo xtask bc-record`
writes the outputs (`single-*`, `five-*`, `PROVENANCE.txt`); `cargo xtask bc-record --check`
regenerates them into a temporary directory and compares them byte for byte. It needs a JDK 11 and
the Bouncy Castle Java 1.87 jars (`ERS_BC_JAVA`, default `~/tools/bc-java-1.87`, checked by SHA-256)
and is not part of the reproduction check below. The five-document records put only H(document)
into the first list (finding CC-20); the verifier carries such a list forward unchanged and they
are valid (root `README.md`, section *RFC 4998 hash tree and CC-20*). The tests and their expected results are in
`tests/third_party.rs`.

## Generators

| Script | Inputs (never deleted) | Outputs |
|---|---|---|
| `crates/ers-verify/testvectors/generate.ps1` | `test-keys.json` | all `.txt` files in this directory and in `records/`; all files in `tsp/` |

`cargo xtask repro` runs it.

Every other file in these directories is an input or documentation and is not generated: the
script itself, `README.md`, `test-keys.json`, `third-party/CrossCheckBc.java`, all of
`third-party/bsi-ervt/`, and all of `third-party/bc-java/`, whose outputs only its own generator
writes (see above). The script is deterministic and reads only the inputs listed.

Last verified byte-identical reproduction: **PowerShell 7.7.1, .NET 11.0.1, OpenSSL 3.5.10
(pinned, see below), linux-x64**.

## Regenerating

Requires PowerShell 7. `crates/ers-verify/testvectors/generate.ps1` needs .NET 9 or later
(PowerShell 7.5 or later; `CryptographicOperations.HashData` with a `HashAlgorithmName`) and SHA-3
support of the platform (`SHA3_256`, `SHA3_384`, `SHA3_512`; on Linux OpenSSL 1.1.1 or later, on
Windows 11 or Windows Server 2025; not on macOS).
The script checks both at its start and stops with an error otherwise.

It also needs the pinned **OpenSSL 3.5.10** (LTS), named by the environment variable
`ERS_OPENSSL` (default: `openssl` on the `PATH`). The script checks the exact output of
`openssl version` and an RFC 6979 self-test: ECDSA with `nonce-type:1` must give exactly the
(r, s) of RFC 6979 Appendix A.2.5 (P-256) and A.2.6 (P-384) for "sample" and "test" under SHA-1
to SHA-512, and, as a negative control, a random nonce must give another r. Build it once,
statically, outside the repository:

1. Download `openssl-3.5.10.tar.gz` and `openssl-3.5.10.tar.gz.asc` from
   <https://github.com/openssl/openssl/releases/tag/openssl-3.5.10>.
2. Check the SHA-256 of the archive (also pinned as `$OPENSSL_SOURCE_SHA256` in `generate.ps1`):
   `809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`.
3. Check the signature with `gpg --verify openssl-3.5.10.tar.gz.asc openssl-3.5.10.tar.gz`
   against the OpenSSL release key, primary key fingerprint
   `B146 647E 45A7 B339 47AB 226B 2A2C 87D1 6169 2D40` (listed in `fingerprints.txt` of the
   source).
4. Build and install. Linux:

   ```bash
   ./Configure linux-x86_64 no-shared no-module --prefix="$HOME/tools/openssl-3.5.10" \
     --openssldir="$HOME/tools/openssl-3.5.10/ssl" --libdir=lib
   make -j"$(nproc)" && make install_sw
   export ERS_OPENSSL="$HOME/tools/openssl-3.5.10/bin/openssl"
   ```

   macOS: the same with `darwin64-arm64` (or `darwin64-x86_64`) and `make -j"$(sysctl -n hw.ncpu)"`.
   Windows, in a *x64 Native Tools Command Prompt* of Visual Studio with Strawberry Perl
   (`no-asm`, so no NASM is needed):

   ```bat
   perl Configure VC-WIN64A no-shared no-module no-asm --prefix=%USERPROFILE%\tools\openssl-3.5.10 --openssldir=%USERPROFILE%\tools\openssl-3.5.10\ssl
   nmake && nmake install_sw
   set ERS_OPENSSL=%USERPROFILE%\tools\openssl-3.5.10\bin\openssl.exe
   ```

The binary links only the C library. Its hash depends on the compiler and is not pinned. CI
builds it the same way (`.github/workflows/ci.yml`).

To regenerate in place, run the script from the repository root
(`pwsh -NoProfile -File crates/ers-verify/testvectors/generate.ps1`), then
`cargo test --workspace`. Regenerated output changes
test data: review every diff before committing it.

## Checking byte-identical reproduction

```bash
cargo xtask repro              # the working tree, as `git add -A` would commit it
cargo xtask repro --rev HEAD   # a commit
```

The check runs the script of the table in a throwaway checkout below the system's
temporary directory (a new Git repository that borrows the objects of this one), so the working
copy and its index stay untouched; `git add -A` on a temporary copy of the index may leave
unreferenced blobs in the object store. It first checks Git, PowerShell (7.5 or later, .NET 9
or later, SHA-3) and the exact OpenSSL version pinned in `generate.ps1`, and stops with exit status
3 if one is missing. It then deletes exactly the outputs of the table (taken from `git ls-files`
with the pathspecs in `xtask/src/repro.rs`) and verifies that none is left, so
every output must be created anew; inputs are never deleted. After the scripts it checks that every
expected output exists again, compares its raw bytes with the checked-in blob, and reports
additional files in the output directories. A failing script or any difference ends the check with
exit status 1. CI runs it on Linux and Windows.
