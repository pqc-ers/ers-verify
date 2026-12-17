//! Offline verification of an Evidence Record with one archive time-stamp.
//!
//! The verifier checks the record and token structures before deciding
//! whether renewal or encryption prevents further evaluation. For a single
//! supported time-stamp it checks document binding, the token, the TSA
//! certificate, the path, time constraints and revocation, in that order.
//! A definitive failure ends verification. A missing input leaves independent
//! checks enabled. The verdict module checks the accumulated reasons before
//! returning a successful report.

use std::io::Read;
use std::time::{Duration, SystemTime};

use bouncycastle_pkix::tsp::TimeStampToken;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, CertificateList};

use crate::binding;
use crate::der::fully_decode;
use crate::path::{self, PathOutcome};
use crate::profile::{self, Algorithm, Class, PROFILE, Usage};
use crate::record::{CheckedStamp, SingleStamp, Structure, check_structure};
use crate::revocation::{
    self, CertificateRevocation, Crl, CrlReference, CrlRejection, CrlSource, RejectedCrl, Status,
};
use crate::time::{self, Instant};
use crate::timestamp::{self, CheckedToken, EssBound, X0Identity};
use crate::verdict::{self, Classified, Evidence, Missing, Reasons, Rejection, ValidReport};
use crate::{HashtreeReport, SignedDataField, TrustAnchorStore, VerifyError};

/// Inputs of a verification. Holds values only: the verifier uses no clock,
/// no network and no file system.
#[derive(Debug, Clone, Copy)]
pub struct VerifyInput<'a> {
    /// DER-encoded Evidence Record.
    pub evidence_record: &'a [u8],
    /// Configured trust anchors with their TSA policy rules.
    pub trust_anchors: &'a TrustAnchorStore,
    /// The caller-supplied verification time, preserved in the report.
    /// The supported range is 1970-01-01T00:00:00Z through
    /// 9999-12-31T23:59:59Z inclusive, checked before rounding down.
    /// The verifier uses the whole-second floor as the reference time for
    /// G1, path validation and revocation checking. When available, this
    /// value appears in [`TimestampReport::reference_time`].
    ///
    /// A caller that passes the current time must first wait for the start
    /// of the next whole second after reading the clock and then read it
    /// again: `genTime` keeps its fraction, so a verification time in the
    /// same second as `genTime` (12:00:00.9 after 12:00:00.578) gives a
    /// reference time before it and G1 makes the result indeterminate.
    /// An out-of-range input adds `TimeOutOfRange` and skips checks that
    /// require the reference time. Independent failures can still be invalid.
    pub verification_time: SystemTime,
    /// Additional DER-encoded certificates for selecting the TSA certificate
    /// and for path building. The candidate check lists rejected entries in
    /// [`VerificationReport::discarded_certificates`].
    pub extra_certificates: &'a [Vec<u8>],
    /// Separately archived DER-encoded CRLs for earlier points in time.
    pub archived_crls: &'a [Vec<u8>],
    /// Current DER-encoded CRLs for the status at the reference time.
    pub current_crls: &'a [Vec<u8>],
}

/// Reason why a verification is indeterminate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndeterminateReason {
    /// P1: an algorithm is not supported. Holds its dotted OID.
    Unsupported { oid: String },
    /// `rsaEncryption` without the NULL parameters that RFC 3370, Section 3.2,
    /// and RFC 3279, Section 2.3.1, require. Bouncy Castle cannot verify it.
    NullParametersAbsent { oid: String },
    /// The signature verifier failed in a way that does not prove the
    /// signature invalid. Holds the original Bouncy Castle error.
    SignatureNotVerifiable { error: String },
    /// K6: `TSTInfo.tsa` does not exactly match a name of the TSA certificate.
    /// RFC 5280 name matching is not available, so the name is not confirmed.
    TsaNameNotConfirmed,
    /// K3: a signing-certificate attribute has `policies`, which restrict
    /// the policies of the certification path (RFC 5035, Section 3 for v2 and
    /// Section 5 for v1). This restriction is not supported, so no path is
    /// built. Further certificate identifiers restrict the path and are
    /// evaluated.
    EssPathRestrictionsNotSupported,
    /// K1: `TSTInfo` has a critical extension, which `ers-verify` does not
    /// process (RFC 3161, Section 2.4.2; RFC 5280, Section 4.2). Holds its
    /// dotted OID.
    TstInfoCriticalExtensionNotSupported { oid: String },
    /// K1: the elements of `field` are not in DER order (X.690, Section
    /// 11.6). The field is not signed and was decoded completely, but the
    /// token is not strictly DER.
    UnsortedSignedDataSet { field: SignedDataField },
    /// K1: element `index` of `field` is an alternative that RFC 5652 defines
    /// but `ers-verify` does not decode (`extendedCertificate`, `v1AttrCert`,
    /// `v2AttrCert`). It can determine `SignedData.version`, so the version
    /// is not established.
    SignedDataChoiceNotSupported {
        field: SignedDataField,
        index: usize,
    },
    /// K1: element `index` of `field` has a tag that is no alternative of
    /// `field`, or an `other` alternative that does not decode as
    /// `OtherCertificateFormat` or `OtherRevocationInfoFormat`. It is no
    /// evidence for `SignedData.version`, so the version is not established.
    SignedDataChoiceMalformed {
        field: SignedDataField,
        index: usize,
    },
    /// Z1 to Z3: no path from the TSA certificate to a configured trust anchor
    /// whose policy rule accepts the policy (ETSI EN 319 102-1 V1.3.1, Table 6:
    /// INDETERMINATE/NO_CERTIFICATE_CHAIN_FOUND).
    NoTrustedPath,
    /// Z1: the profile's verifier policy refused an algorithm of the path.
    /// `hint` is the first algorithm that a diagnostic run under everything
    /// Bouncy Castle serves finds outside the profile; `None` if that run found
    /// no path. Only a hint: the diagnostic run proves nothing.
    PathAlgorithmRejected { hint: Option<AlgorithmHint> },
    /// X1, X2: `x0` violates a rule, but it is not bound to the token, so it
    /// may not be the TSA certificate. X1 (K4, K5, G2, key profile): the
    /// identity of `x0` is not established (no evaluable ESS identifier binds
    /// it, or the token signature is not verified). X2 (K3 signature): no
    /// ESS `certHash` with a supported hash algorithm binds `x0`. Holds the
    /// violation.
    X0NotBound { violation: Box<VerifyError> },
    /// Z1 to Z3, G3: the validator refused the path to a trust anchor. `index`
    /// counts the certificates of the path from the TSA certificate x0 (0)
    /// towards the trust anchor, which is not part of the path. A refused path
    /// does not prove that no valid path exists (ETSI EN 319 102-1,
    /// Section 5.2.6.4).
    CertificatePathRejected { index: usize, failure: PathFailure },
    /// Z1: the path builder refused for a reason that does not prove the path
    /// invalid. Holds the original Bouncy Castle error.
    PathNotVerifiable { error: String },
    /// W1: no CRL in `current_crls` is issued by the issuer of the
    /// certificate at `index` and in scope for it.
    CurrentRevocationDataMissing { index: usize },
    /// W1: the CRL selected for the certificate at `index` is not current at
    /// `T_ref` (`thisUpdate ≤ T_ref < nextUpdate`), or has no `nextUpdate`.
    RevocationDataNotCurrent { index: usize },
    /// W1: the current CRLs for the certificate at `index` cannot be used
    /// (signature not verified, delta CRL, unsupported scope or critical
    /// extension, `removeFromCRL`, not decodable), or the selected one dates
    /// the revocation after `T_ref` (unclear revocation data).
    RevocationDataUnverifiable { index: usize },
    /// W1: the selected CRL does not list the certificate at `index`, but
    /// does not cover every revocation reason for it (RFC 5280,
    /// Section 6.3.3 (d), (l)).
    RevocationReasonsNotCovered { index: usize },
    /// W2: the certificate at `index` is on hold (`certificateHold`).
    CertificateOnHold { index: usize },
    /// W1/W4: the CRLs contradict each other for the certificate at `index`
    /// and no revocation is established.
    ConflictingRevocationData { index: usize },
    /// S2: the record contains multiple chains or archive time-stamps.
    /// Verification stops after structural checks on all time-stamps and tokens.
    RenewalNotSupported { chains: usize, timestamps: usize },
    /// S3: the record contains `encryptionInfo`. Verification stops after
    /// the same structural checks as for renewal.
    EncryptionInfoNotSupported,
    /// B1: reading the document failed with this error kind. The document
    /// binding is not evaluated; the other checks are.
    DocumentNotReadable { kind: std::io::ErrorKind },
    /// L5: no usable certificate named by the signer identifier remains
    /// after candidate validation. The checks that need
    /// the TSA certificate are not evaluated (ETSI EN 319 102-1 V1.3.1,
    /// Section 5.2.3: INDETERMINATE/NO_SIGNING_CERTIFICATE_FOUND).
    TsaCertificateNotFound,
    /// L5: certificates that the signer identifier names exist, but none
    /// matches every signed certificate identifier. The signer identifier
    /// is not signed, so the right certificate may only be missing. The
    /// checks that need the TSA certificate are not evaluated.
    TsaCertificateNotMatched,
    /// K3: the selected TSA certificate matches the `certHash` of a signed
    /// certificate identifier, but its `issuerSerial` names another
    /// certificate. The token signature is not verified, so the attribute is
    /// not established and the contradiction is not invalid.
    SigningCertificateMismatchNotVerified,
    /// G1: the token claims a time later than the caller's reference time.
    /// This comparison alone cannot establish a defect in the evidence.
    GenTimeAfterReferenceTime {
        gen_time: Instant,
        reference_time: Instant,
    },
    /// The verification time is outside the supported range (1970-01-01T00:00:00Z
    /// to 9999-12-31T23:59:59Z), or a time cannot be represented. The rules
    /// that need `T_ref` (G1, G3 in the path, W1 to W5) are not evaluated.
    TimeOutOfRange,
    /// W1: the revocation status of the certificate at `index` is not
    /// established although no other reason names it. A safeguard: every
    /// result is checked again before a status counts as established.
    RevocationNotEvaluated { index: usize },
    /// A safeguard: every proof of `ValidComplete` exists, but the report has
    /// no time-stamp report to show the path in. The run writes that report
    /// before it creates any proof, so this does not occur.
    TimestampReportMissing,
}

/// A candidate certificate rejected by the candidate check before any use
/// (L5, Z1): its structure, or an extension value that the verifier
/// reads, does not decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscardedCertificate {
    /// Where the certificate comes from.
    pub source: CertificateSource,
    /// Position in its source: among the elements of
    /// `SignedData.certificates` in encoded order, or in
    /// [`VerifyInput::extra_certificates`].
    pub index: usize,
    /// The decoding error.
    pub error: VerifyError,
    /// SHA-256 fingerprint of the raw encoding of the element, as given.
    /// The report keeps no other bytes and no names of it.
    pub sha256: [u8; 32],
}

/// The source of a candidate certificate. Neither is signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateSource {
    /// The `certificates` field of the token's `SignedData`.
    Embedded,
    /// [`VerifyInput::extra_certificates`].
    Extra,
}

/// Why the validator refused a certification path (RFC 5280, Section 6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathFailure {
    /// The signature of the certificate does not verify under its issuer's key.
    SignatureInvalid,
    /// G3: the certificate is not yet valid at the reference time.
    NotYetValid,
    /// G3: the certificate has expired at the reference time.
    Expired,
    /// The issuer of the certificate is not the subject of the next one.
    NameChaining,
    /// A name of the certificate violates a name constraint.
    NameConstraintViolation,
    /// No certificate policy is valid for the path at this certificate.
    PolicyInvalid,
    /// The issuing certificate is not a CA certificate.
    NotACaCertificate,
    /// A path length constraint is exceeded at the certificate.
    PathLengthExceeded,
    /// The key usage of the issuing certificate lacks `keyCertSign`.
    CaKeyUsageInvalid,
    /// The certificate has a critical extension that is not processed.
    UnsupportedCriticalExtension,
    /// The certificate does not decode.
    Malformed,
}

/// Classification of an algorithm by profile `ERS-1B`, as a hint of the
/// diagnostic path run (rule Z1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlgorithmHint {
    /// P1: not supported. Holds the dotted OID.
    Unsupported { oid: String },
    /// P2: supported but not allowed. Holds the dotted OID.
    NotAllowed { oid: String },
}

/// The certification path chosen in step 5 (rule Z3), with the revocation
/// result of each certificate (step 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathReport {
    /// DER encoding of the trust anchor certificate at which the path ends.
    /// The anchor is not part of the path.
    pub trust_anchor: Vec<u8>,
    /// The certificates of the path, the TSA certificate x0 first.
    pub certificates: Vec<CertificateReport>,
    /// CRLs that do not decode, with their source, input position and the
    /// error ([`CrlRejection::Undecodable`]): embedded, archived, current,
    /// each ordered by encoding. They are left out of step 7; empty if step 7
    /// was not reached.
    pub discarded_crls: Vec<RejectedCrl>,
}

/// A certificate of the chosen path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateReport {
    /// DER encoding of the certificate.
    pub certificate: Vec<u8>,
    /// Revocation result (W1 to W5, G4, G5); `None` if step 7 was not
    /// reached.
    pub revocation: Option<CertificateRevocation>,
}

/// Accuracy of `genTime` (`TSTInfo.accuracy`, RFC 3161, Section 2.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accuracy {
    /// The field is present; absent `seconds`, `millis` or `micros` count as
    /// zero (RFC 3161).
    Known(Duration),
    /// The field is absent: the accuracy is unknown, not zero. Profile
    /// `ERS-1B` evaluates the nominal `genTime` either way.
    Unknown,
}

/// The time-stamp: the values that the rules used, and the chosen path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampReport {
    /// `TSTInfo.genTime`, exact: with its fraction of a second (at most
    /// nine digits), on every platform. G1, G2, G4 and W5 compare this value
    /// at full precision.
    pub gen_time: Instant,
    /// `TSTInfo.accuracy`. Reported only; the rules use the nominal
    /// `genTime`.
    pub accuracy: Accuracy,
    /// `T_ref`: [`VerificationReport::verification_time`] truncated to the
    /// second. Every rule that needs it is evaluated at exactly this instant
    /// (G1, G3 in the path, W1, W4). `None` if the verification time is
    /// outside the supported range (`TimeOutOfRange`).
    pub reference_time: Option<Instant>,
    /// `messageImprint.hashAlgorithm` as a dotted OID.
    pub message_imprint_algorithm: String,
    /// `TSTInfo.policy` as a dotted OID.
    pub policy: String,
    /// Content octets of `TSTInfo.serialNumber` (two's complement).
    pub serial_number: Vec<u8>,
    /// The chosen path; `None` if no path was validated.
    pub path: Option<PathReport>,
    /// The TSA certificate `x0` that L5 selected, with the status of its
    /// identity. For display only: no verdict depends on it.
    pub tsa_certificate: TsaCertificate,
}

/// The status of the identity of the TSA certificate `x0` (X1). It comes only
/// from the identity proof, never from the path: an established identity does
/// not make the path trusted, and a validated path does not establish the
/// identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityStatus {
    /// L5 selected no `x0`.
    NoneSelected,
    /// L5 selected `x0`, but its identity is not established.
    Candidate,
    /// The identity of `x0` is established: the token signature verifies
    /// under its key, and an evaluable signed certificate identifier binds
    /// it.
    Established,
}

/// The TSA certificate `x0` and the status of its identity.
///
/// Its representation is private: only the verifier selects `x0`, and it
/// upgrades the status of exactly that certificate to
/// [`IdentityStatus::Established`] with the identity proof. The negative
/// example below targets the private field (Rust error E0423).
///
/// ```compile_fail
/// let _ = ers_verify::TsaCertificate(todo!());
/// ```
///
/// The status and the certificate are read through the accessors:
///
/// ```
/// fn x0(report: &ers_verify::TimestampReport) -> (ers_verify::IdentityStatus, Option<&[u8]>) {
///     let x0 = &report.tsa_certificate;
///     (x0.status(), x0.certificate())
/// }
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TsaCertificate(Selection);

/// The representation of [`TsaCertificate`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Selection {
    #[default]
    NoneSelected,
    /// The encoding of `x0`, as given.
    Candidate(Vec<u8>),
    /// The encoding of `x0`, as given.
    Established(Vec<u8>),
}

impl TsaCertificate {
    /// The status of the identity of `x0`.
    pub fn status(&self) -> IdentityStatus {
        match self.0 {
            Selection::NoneSelected => IdentityStatus::NoneSelected,
            Selection::Candidate(_) => IdentityStatus::Candidate,
            Selection::Established(_) => IdentityStatus::Established,
        }
    }

    /// The DER encoding of `x0`, as given; `None` if L5 selected none.
    pub fn certificate(&self) -> Option<&[u8]> {
        match &self.0 {
            Selection::NoneSelected => None,
            Selection::Candidate(der) | Selection::Established(der) => Some(der),
        }
    }

    /// `x0` as selected by L5, its identity not established.
    fn candidate(der: &[u8]) -> Self {
        Self(Selection::Candidate(der.to_vec()))
    }

    /// Upgrade the selected `x0` to an established identity. The proof is
    /// not bound to a certificate, so it only upgrades the certificate that
    /// is already selected; without one, nothing changes.
    fn establish(&mut self, _identity: &X0Identity) {
        if let Selection::Candidate(der) = &mut self.0 {
            let der = std::mem::take(der);
            self.0 = Selection::Established(der);
        }
    }
}

/// Report of a verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReport {
    /// The verification time as given in [`VerifyInput`], unchanged; `T_ref`,
    /// its whole-second floor, is [`TimestampReport::reference_time`].
    pub verification_time: SystemTime,
    /// Verification profile ([`PROFILE`]).
    pub profile: &'static str,
    /// The computed hash tree, present only after successful document binding.
    pub hashtree: Option<HashtreeReport>,
    /// Report for a single time-stamp. Absent for renewal, encryption or
    /// failure before the time-stamp report could be built.
    pub timestamp: Option<TimestampReport>,
    /// Collected reasons that prevent a complete verification.
    pub indeterminate: Vec<IndeterminateReason>,
    /// Dotted OIDs of the non-critical `TSTInfo` extensions, in encoded
    /// order. `ers-verify` processes none of them and ignores them (K1).
    pub ignored_tst_info_extensions: Vec<String>,
    /// Deviations of the record or its token from the TR-ESOR profile (BSI
    /// TR-03125 TR-ESOR-ERS) that the RFCs allow, and the interoperability
    /// hint [`TrEsorDeviation::FirstPartialHashtreeSingleValue`], which is
    /// not a deviation from the profile (rule CC-20). They never change the
    /// verdict.
    pub tr_esor_deviations: Vec<TrEsorDeviation>,
    /// Candidate certificates that do not decode completely (L5, Z1):
    /// embedded ones in encoded order, then extra ones in input order. They
    /// are left out, as if they were not given.
    pub discarded_certificates: Vec<DiscardedCertificate>,
}

/// A deviation of the record or its token from the TR-ESOR profile that RFC
/// 4998, RFC 3161 and RFC 5652 allow (BSI TR-03125 TR-ESOR-ERS, Sections A3.3
/// and A3.4), and one interoperability hint
/// ([`TrEsorDeviation::FirstPartialHashtreeSingleValue`]). Only a hint: the
/// verdict follows the RFCs and rule CC-20. The report lists them in the order
/// of the variants. Those of the record and its archive time-stamps are also
/// reported under S2 and S3, the others for one archive time-stamp only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrEsorDeviation {
    /// `EvidenceRecord.cryptoInfos` is present (A3.3-1 b).
    CryptoInfosPresent,
    /// `ArchiveTimeStamp.attributes` is present (A3.3-4 b).
    ArchiveTimeStampAttributesPresent,
    /// The signer identifier is a `subjectKeyIdentifier` (`SignerInfo`
    /// version 3), not `issuerAndSerialNumber` with version 1 (A3.4-8 a, b).
    SignerIdentifierNotIssuerSerial,
    /// `SignerInfo.digestAlgorithm` is not listed in
    /// `SignedData.digestAlgorithms` (A3.4-8 c). Holds its dotted OID.
    SignerDigestAlgorithmNotListed { oid: String },
    /// A signed attribute other than content-type, message-digest and
    /// signingCertificateV2 (Note 8 of A3.4; for signingCertificate also
    /// A3.4-9 c). Holds its dotted OID, once per type, in encoded order.
    SignedAttributeNotInProfile { oid: String },
    /// No signingCertificateV2 attribute (A3.4-8 d).
    SigningCertificateV2Missing,
    /// The signer has unsigned attributes (A3.4-8 f).
    UnsignedAttributesPresent,
    /// The first list of `reducedHashtree` contains exactly one value, the
    /// document hash, which was carried forward unchanged instead of hashed
    /// (rule CC-20; RFC 6283, Section 3.1.1). An interoperability rule, not a
    /// deviation from the TR-ESOR profile. Named only when the document binding
    /// succeeds, so never under S2 and S3.
    FirstPartialHashtreeSingleValue,
    /// The trust anchor of the chosen path is not in `SignedData.certificates`
    /// (A3.4-2 b): no element is byte-identical to it. Named whenever a
    /// path is chosen, whatever follows. The anchor still comes only from the
    /// trust anchor store (Z2).
    TrustAnchorNotEmbedded,
    /// No usable CRL in `SignedData.crls` for the certificate at `index` of
    /// the chosen path (A3.4-2 d, f; A3.4-6 a; Section 3.5.1).
    /// Usable as in revocation checking, including `thisUpdate` within the
    /// issuer's validity, but whatever the CRL's currency. The trust anchor
    /// is not part of the path. OCSP is not supported.
    EmbeddedRevocationDataMissing { index: usize },
    /// Usable CRLs in `SignedData.crls` for the certificate at `index`, but
    /// none covers every reason (RFC 5280, Section 6.3.3 (d)).
    EmbeddedRevocationReasonsNotCovered { index: usize },
}

/// The report of the token without a path, read once after K1.
fn timestamp_report(
    token: &TimeStampToken<'_>,
    gen_time: Instant,
    reference_time: Option<Instant>,
) -> TimestampReport {
    let tst_info = token.tst_info();
    let accuracy = match &tst_info.accuracy {
        Some(accuracy) => Accuracy::Known(
            Duration::from_secs(u64::from(accuracy.seconds.unwrap_or(0)))
                + Duration::from_millis(u64::from(accuracy.millis.unwrap_or(0)))
                + Duration::from_micros(u64::from(accuracy.micros.unwrap_or(0))),
        ),
        None => Accuracy::Unknown,
    };
    TimestampReport {
        gen_time,
        accuracy,
        reference_time,
        message_imprint_algorithm: tst_info
            .message_imprint
            .hash_algorithm
            .algorithm
            .to_string(),
        policy: tst_info.policy.to_string(),
        serial_number: tst_info.serial_number.as_bytes().to_vec(),
        path: None,
        tsa_certificate: TsaCertificate::default(),
    }
}

/// Verify an Evidence Record for `document` offline.
///
/// `is_ok()` means completely confirmed (`ValidComplete`). The verifier
/// requires the proofs for a [`ValidReport`] and checks that no indeterminate
/// reasons remain. Each [`Rejection`] includes the report up to that point.
pub fn verify_evidence_record(
    input: &VerifyInput<'_>,
    document: impl Read,
) -> Result<ValidReport, Rejection> {
    let mut report = VerificationReport {
        verification_time: input.verification_time,
        profile: PROFILE,
        hashtree: None,
        timestamp: None,
        indeterminate: Vec::new(),
        ignored_tst_info_extensions: Vec::new(),
        tr_esor_deviations: Vec::new(),
        discarded_certificates: Vec::new(),
    };
    let mut reasons = Reasons::default();
    match run(input, document, &mut report, &mut reasons) {
        Ok(Ending::Complete(evidence)) => verdict::valid_complete(report, reasons, *evidence),
        Ok(Ending::Revoked(finding, identity)) => {
            Err(verdict::revoked(report, reasons, finding, identity))
        }
        Ok(Ending::Indeterminate(missing)) => Err(verdict::indeterminate(report, reasons, missing)),
        Err(cause) => Err(verdict::reject(cause, report, reasons)),
    }
}

/// How the steps end, if no check failed definitively.
enum Ending<'a> {
    /// All required proofs are available. Collected reasons can still
    /// prevent success.
    Complete(Box<Evidence<'a>>),
    /// G5; `Revoked` only with the identity of x0.
    Revoked(revocation::RevocationFinding, Result<X0Identity, Missing>),
    /// A proof is missing because of a registered reason.
    Indeterminate(Missing),
}

/// The result of a check whose failure the central classification may rate
/// indeterminate (`verdict::classify`): an indeterminate cause is registered
/// and returned as the cause of the missing proof, so that the following
/// checks still run; an invalid cause ends the verification.
fn continue_after<P>(
    reasons: &mut Reasons,
    result: Result<P, VerifyError>,
) -> Result<Result<P, Missing>, VerifyError> {
    match result {
        Ok(proof) => Ok(Ok(proof)),
        Err(cause) => match verdict::classify(cause) {
            Classified::Invalid(cause) => Err(cause),
            Classified::Indeterminate(reason) => Ok(Err(reasons.add(reason))),
        },
    }
}

/// Steps 1 to 7. A definitive failure is the error; every indeterminate
/// reason is registered in `reasons` where it arises. A check runs whenever
/// its inputs exist; a check whose input is missing yields the cause of that
/// input.
fn run<'a>(
    input: &VerifyInput<'a>,
    document: impl Read,
    report: &mut VerificationReport,
    reasons: &mut Reasons,
) -> Result<Ending<'a>, VerifyError> {
    // T_ref; out of range, the rules that need it are not evaluated.
    let reference = continue_after(reasons, time::reference_time(input.verification_time))?;

    // 1. Structure: every decode-and-compare check on every archive
    // time-stamp and its token, then S2 and S3.
    let SingleStamp {
        stamp:
            CheckedStamp {
                token: checked,
                reduced_hashtree,
                imprint_algorithm,
            },
        checked: structure,
        digest_algorithms,
    } = match check_structure(input.evidence_record, reasons)? {
        (Structure::Single(single), record_deviations) => {
            report.tr_esor_deviations = record_deviations;
            *single
        }
        (Structure::Unsupported(missing), record_deviations) => {
            report.tr_esor_deviations = record_deviations;
            return Ok(Ending::Indeterminate(missing));
        }
    };
    let CheckedToken {
        token,
        gen_time,
        attributes,
        ess: ess_identifiers,
        digest_algorithm: signer_digest,
        signature_algorithm: signer_signature,
        embedded_certificates,
        embedded_crls,
        signed_data_reasons: _,
        tr_esor_deviations,
    } = checked;
    report.tr_esor_deviations.extend(tr_esor_deviations);
    let reference_instant = reference.as_ref().ok().map(|(instant, _)| *instant);
    // The report of the token is the only one: every later finding about
    // it, such as the status of x0 and the path, is written here.
    let timestamp = report
        .timestamp
        .insert(timestamp_report(&token, gen_time, reference_instant));
    let (critical, ignored) = timestamp::tst_info_extensions(&token)?;
    for reason in critical {
        reasons.add(reason);
    }
    report.ignored_tst_info_extensions = ignored;
    // The candidate check (L5, Z1): every embedded and extra certificate is
    // decoded before selection; one that fails is discarded and reported.
    // Step 1 extracted the embedded certificates at the TLV level.
    let (candidates, discarded) =
        timestamp::check_candidates(&embedded_certificates, input.extra_certificates);
    report.discarded_certificates = discarded;

    // 2. Document binding (P1/P2, B1); B2 and B3 are part of step 1.
    let binding = match continue_after(
        reasons,
        binding::check_binding(&reduced_hashtree, imprint_algorithm, &token, document),
    )? {
        Ok(Ok(bound)) => {
            if bound.hashtree().first_list_carried {
                report
                    .tr_esor_deviations
                    .push(TrEsorDeviation::FirstPartialHashtreeSingleValue);
            }
            report.hashtree = Some(bound.hashtree().clone());
            Ok(bound)
        }
        Ok(Err(reason)) => Err(reasons.add(reason)),
        Err(missing) => Err(missing),
    };

    // 3. Token (K2, K3) with the algorithm rule (P1/P2) before each use.
    let signer = token.signer_info();
    let digest_class =
        profile::classify_identified(signer_digest, &signer.digest_algorithm, Usage::SignerDigest)?;
    let digest = match evaluable(reasons, digest_class, &signer.digest_algorithm) {
        Ok(algorithm) => match algorithm.digest() {
            Some(digest) => Ok(digest),
            None => Err(unsupported(reasons, &signer.digest_algorithm)),
        },
        Err(missing) => Err(missing),
    };
    if let Ok(digest) = &digest {
        timestamp::check_message_digest(&token, &attributes, *digest)?;
    }
    let (ess, ess_binding) = timestamp::signing_certificates(&ess_identifiers)?;
    let ess_bound = match ess_binding {
        Ok((bound, unsupported)) => {
            if let Some(reason) = unsupported {
                reasons.add(reason);
            }
            Ok(bound)
        }
        Err(reason) => Err(reasons.add(reason)),
    };
    // The path restriction of the further identifiers. If it cannot be
    // determined (unsupported hash algorithm, `policies`), no path is built:
    // a path outside the restriction must not decide the verdict (no
    // `Revoked` from it).
    let restriction = match &ess.path {
        Ok(restriction) => Ok(restriction),
        Err((first, further)) => {
            let missing = reasons.add(first.clone());
            for reason in further {
                reasons.add(reason.clone());
            }
            Err(missing)
        }
    };
    let selected = continue_after(
        reasons,
        timestamp::find_tsa_certificate(&token, &candidates, &ess),
    )?;
    if let Ok(candidate) = &selected {
        timestamp.tsa_certificate = TsaCertificate::candidate(candidate.der);
    }
    let x0_der = selected
        .as_ref()
        .map(|candidate| candidate.der)
        .map_err(Clone::clone);
    let x0 = selected.map(|candidate| candidate.certificate.clone());
    let signature_class = profile::classify_identified(
        signer_signature,
        &signer.signature_algorithm,
        Usage::Signature,
    )?;
    let signature_algorithm = evaluable(reasons, signature_class, &signer.signature_algorithm);
    // The key check: the key profile is a property of x0 (X1). A key that
    // violates it (P2, parameters against the rule of its algorithm) or does
    // not decode is not used to verify the signature, so the identity of x0 is
    // never established for it: the violation is `X0NotBound`. The result is
    // the key's class (P1 is registered) and what the form check of the
    // signature value needs, whether or not the profile admits the key: the
    // modulus of an RSA key (RFC 8017, Sections 5.2.2 and 8.2.2) or the curve
    // of an EC key.
    let key = match &x0 {
        Ok(x0) => {
            let spki = &x0.tbs().subject_public_key_info;
            let checked = profile::public_key(spki)
                .and_then(|class| Ok((class, profile::signature_key(spki)?)));
            match checked {
                Ok((class, signature_key)) => Ok((
                    evaluable(reasons, class, &spki.algorithm).map(|_| ()),
                    signature_key,
                )),
                Err(violation) => Err(not_bound(reasons, violation)),
            }
        }
        Err(missing) => Err(missing.clone()),
    };
    // K3, form of the signature value: for RSA length, range below the modulus
    // and PSS salt; for ECDSA the DER Ecdsa-Sig-Value and the range of r and s;
    // a key of the other family never fits. It needs an identified RSA or ECDSA
    // signature algorithm and a decoded RSA or EC key of x0, whether or not the
    // profile admits them (P1 too), not the signer's digest; classified by X2.
    let signature_form = match &key {
        Ok((class, signature_key)) => {
            let form = match (signer_signature.signature(), signature_key) {
                (Some(algorithm), Some(signature_key)) => {
                    match timestamp::check_signature_form(&token, algorithm, signature_key) {
                        Ok(()) => Ok(()),
                        Err(cause) => Err(signature_failed(reasons, &ess_bound, cause)?),
                    }
                }
                (_, _) => Ok(()),
            };
            form.and(class.clone())
        }
        Err(missing) => Err(missing.clone()),
    };
    let signature = match (
        &x0,
        signature_algorithm.as_ref().err(),
        digest.as_ref().err(),
        signature_form.as_ref().err(),
    ) {
        (Ok(x0), None, None, None) => match timestamp::check_signature(&token, x0) {
            Ok(Ok(verified)) => Ok(verified),
            Ok(Err(reason)) => Err(reasons.add(reason)),
            Err(cause) => Err(signature_failed(reasons, &ess_bound, cause)?),
        },
        (Err(missing), _, _, _)
        | (_, Some(missing), _, _)
        | (_, _, Some(missing), _)
        | (_, _, _, Some(missing)) => Err(missing.clone()),
    };
    // A contradiction within the signed identifier is invalid only if the
    // token signature authenticates the identifier.
    let matched = match (&x0_der, &x0) {
        (Ok(der), Ok(x0)) => match timestamp::check_signing_certificate(&ess, der, x0) {
            Ok(matched) => Ok(matched),
            Err(violation) if signature.is_ok() => return Err(violation),
            Err(_) => Err(reasons.add(IndeterminateReason::SigningCertificateMismatchNotVerified)),
        },
        (Err(missing), _) | (_, Err(missing)) => Err(missing.clone()),
    };
    let identity = match (signature, ess_bound, matched) {
        (Ok(signature), Ok(bound), Ok(matched)) => {
            Ok(X0Identity::establish(signature, bound, matched))
        }
        (Err(missing), _, _) | (_, Err(missing), _) | (_, _, Err(missing)) => Err(missing),
    };
    if let Ok(identity) = &identity {
        timestamp.tsa_certificate.establish(identity);
    }

    // 4. TSA certificate (K4 to K6). A K4 or K5 violation, and a decoding
    // error of K4 to K6, is invalid only if the identity of x0 is
    // established (X1); otherwise x0 may not be the TSA certificate, and it
    // is indeterminate.
    let (extended_key_usage, key_usage, name) = match &x0 {
        Ok(x0) => (
            x0_bound(reasons, timestamp::check_extended_key_usage(x0), &identity)?,
            x0_bound(reasons, timestamp::check_key_usage(x0), &identity)?,
            match timestamp::tsa_name_confirmed(token.tst_info().tsa.as_ref(), x0) {
                Ok(Some(confirmed)) => Ok(confirmed),
                Ok(None) => Err(reasons.add(IndeterminateReason::TsaNameNotConfirmed)),
                Err(error) => x0_bound(reasons, Err(error), &identity)?,
            },
        ),
        Err(missing) => (
            Err(missing.clone()),
            Err(missing.clone()),
            Err(missing.clone()),
        ),
    };

    // 5. K7 as a filter of the trust anchors (needs neither x0 nor T_ref),
    // then the path (Z1 to Z3, with G3 at T_ref) towards each remaining
    // anchor in store order. The ESS path restriction (K3) filters the
    // candidates and the anchors.
    let anchors =
        path::accepting_anchors(input.trust_anchors, &token.tst_info().policy.to_string())?;
    let path = match (&x0, &x0_der, &reference, &restriction) {
        (Ok(x0), Ok(x0_der), Ok((reference_time, reference_x509)), Ok(restriction)) => {
            let candidates = timestamp::path_candidates(&candidates, x0_der, restriction);
            let anchors = path::restrict_anchors(anchors, input.trust_anchors, restriction)?;
            match path::validate_path(x0, candidates, &anchors, reference_x509) {
                PathOutcome::Valid(path) => {
                    let mut certificates = Vec::new();
                    for certificate in path.certificates() {
                        certificates.push(CertificateReport {
                            certificate: timestamp::encode_certificate(certificate)?,
                            revocation: None,
                        });
                    }
                    let trust_anchor = path.anchor_der();
                    if !embedded_certificates.contains(&trust_anchor.as_slice()) {
                        report
                            .tr_esor_deviations
                            .push(TrEsorDeviation::TrustAnchorNotEmbedded);
                    }
                    timestamp.path = Some(PathReport {
                        trust_anchor,
                        certificates,
                        discarded_crls: Vec::new(),
                    });
                    Ok((path, *reference_time))
                }
                PathOutcome::Indeterminate(reason) => Err(reasons.add(reason)),
            }
        }
        (Err(missing), _, _, _)
        | (_, Err(missing), _, _)
        | (_, _, Err(missing), _)
        | (_, _, _, Err(missing)) => Err(missing.clone()),
    };

    // 6. Time rules with the nominal genTime at full precision (G3 is part
    // of step 5): G1 needs T_ref only, G2 needs x0 only and is invalid only
    // with the identity of x0 (X1).
    let not_after_reference = match &reference {
        Ok((reference_time, _)) => continue_after(
            reasons,
            time::check_gen_time_not_after_reference(gen_time, *reference_time),
        )?,
        Err(missing) => Err(missing.clone()),
    };
    let within_tsa_validity = match &x0 {
        Ok(x0) => x0_bound(
            reasons,
            time::check_gen_time_within_tsa_validity(gen_time, x0),
            &identity,
        )?,
        Err(missing) => Err(missing.clone()),
    };

    // 7. Revocation (W1 to W5, G4, G5) of the chosen path.
    let (path, reference_time) = match path {
        Ok(path) => path,
        Err(missing) => return Ok(Ending::Indeterminate(missing)),
    };
    let (crls, discarded) = collect_crls(embedded_crls, input);
    let outcome = revocation::check(&path, &crls, discarded, gen_time, reference_time, reasons)?;
    report
        .tr_esor_deviations
        .extend(revocation::embedded_deviations(&path, &crls));
    timestamp.path = Some(PathReport {
        trust_anchor: path.anchor_der(),
        certificates: outcome.certificates,
        discarded_crls: outcome.discarded,
    });
    let revocation = match outcome.status {
        Status::Revoked(finding) => return Ok(Ending::Revoked(finding, identity)),
        Status::Undetermined(missing) => Err(missing),
        Status::Established(established) => Ok(established),
    };

    let evidence = (|| {
        Ok::<_, Missing>(Evidence {
            structure,
            digest_algorithms: digest_algorithms?,
            binding: binding?,
            identity: identity?,
            extended_key_usage: extended_key_usage?,
            key_usage: key_usage?,
            name: name?,
            path: *path,
            gen_time_not_after_reference: not_after_reference?,
            gen_time_within_tsa_validity: within_tsa_validity?,
            revocation: revocation?,
        })
    })();
    Ok(match evidence {
        Ok(evidence) => Ending::Complete(Box::new(evidence)),
        Err(missing) => Ending::Indeterminate(missing),
    })
}

/// X1: the result of a rule on a property of x0 (K4, K5, G2). A violation
/// is invalid only if the identity of x0 is established; otherwise it is
/// registered as `X0NotBound`.
fn x0_bound<P>(
    reasons: &mut Reasons,
    result: Result<P, VerifyError>,
    identity: &Result<X0Identity, Missing>,
) -> Result<Result<P, Missing>, VerifyError> {
    match (result, identity) {
        (Ok(accepted), _) => Ok(Ok(accepted)),
        (Err(violation), Ok(_)) => Err(violation),
        (Err(violation), Err(_)) => Ok(Err(not_bound(reasons, violation))),
    }
}

/// X2: a failed signature check of x0 (K3). `TsaSignatureInvalid` is
/// invalid only if an ESS `certHash` with a supported hash algorithm binds
/// x0; a candidate selected by `sid` or `issuerSerial` alone may not be the
/// TSA certificate, so it is registered as `X0NotBound`. Every other cause
/// concerns the token, which step 1 decoded completely, and is returned.
fn signature_failed(
    reasons: &mut Reasons,
    ess_bound: &Result<EssBound, Missing>,
    cause: VerifyError,
) -> Result<Missing, VerifyError> {
    match (cause, ess_bound) {
        (VerifyError::TsaSignatureInvalid, Err(_)) => {
            Ok(not_bound(reasons, VerifyError::TsaSignatureInvalid))
        }
        (cause, _) => Err(cause),
    }
}

/// Register `violation` of a candidate that is not bound to the token
/// (X1, X2).
fn not_bound(reasons: &mut Reasons, violation: VerifyError) -> Missing {
    reasons.add(IndeterminateReason::X0NotBound {
        violation: Box::new(violation),
    })
}

/// An algorithm that the profile allows, or the registered reason why it is
/// not evaluated (P1, or `rsaEncryption` without NULL parameters). An EC key
/// on a curve outside the profile is named by its curve.
fn evaluable(
    reasons: &mut Reasons,
    class: Class,
    id: &AlgorithmIdentifier<'_>,
) -> Result<Algorithm, Missing> {
    let oid = profile::named_oid(id);
    match class {
        Class::Allowed(algorithm) => Ok(algorithm),
        Class::Unsupported => Err(reasons.add(IndeterminateReason::Unsupported { oid })),
        Class::NullParametersAbsent => {
            Err(reasons.add(IndeterminateReason::NullParametersAbsent { oid }))
        }
    }
}

/// Register P1 for `id`.
fn unsupported(reasons: &mut Reasons, id: &AlgorithmIdentifier<'_>) -> Missing {
    reasons.add(IndeterminateReason::Unsupported {
        oid: id.algorithm.to_string(),
    })
}

/// Collect embedded and caller-supplied CRLs with their sources. Report
/// decoding failures separately and exclude those CRLs from status checks.
/// Step 1 extracted the `embedded` CRLs at the TLV level.
fn collect_crls<'a>(
    embedded: Vec<&'a [u8]>,
    input: &VerifyInput<'a>,
) -> (Vec<Crl<'a>>, Vec<RejectedCrl>) {
    let inputs = [
        (CrlSource::Embedded, embedded),
        (
            CrlSource::Archived,
            input.archived_crls.iter().map(Vec::as_slice).collect(),
        ),
        (
            CrlSource::Current,
            input.current_crls.iter().map(Vec::as_slice).collect(),
        ),
    ];
    let mut crls = Vec::new();
    let mut discarded = Vec::new();
    for (source, ders) in inputs {
        let mut undecodable = Vec::new();
        for (index, der) in ders.into_iter().enumerate() {
            let reference = CrlReference { source, index };
            // An undecodable issuer cannot be assigned to any certificate.
            // Entries and extension values are checked per certificate.
            match CertificateList::from_der(der).and_then(|list| {
                fully_decode(&list.tbs().issuer)?;
                Ok(list)
            }) {
                Ok(list) => crls.push(Crl {
                    reference,
                    list,
                    der,
                }),
                Err(e) => undecodable.push((
                    der,
                    RejectedCrl {
                        crl: reference,
                        cause: CrlRejection::Undecodable {
                            error: Box::new(timestamp::pkix_error(&e)),
                        },
                    },
                )),
            }
        }
        // Per source by encoding, so that the report does not depend on the
        // input order; the reference keeps the input position.
        undecodable.sort_by(|a, b| (a.0, a.1.crl.index).cmp(&(b.0, b.1.crl.index)));
        discarded.extend(undecodable.into_iter().map(|(_, rejected)| rejected));
    }
    (crls, discarded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsa_certificate_starts_with_none_selected() {
        let x0 = TsaCertificate::default();
        assert_eq!(x0.status(), IdentityStatus::NoneSelected);
        assert_eq!(x0.certificate(), None);
    }

    #[test]
    fn candidate_keeps_the_encoding_without_establishing_it() {
        let x0 = TsaCertificate::candidate(&[0x30, 0x00]);
        assert_eq!(x0.status(), IdentityStatus::Candidate);
        assert_eq!(x0.certificate(), Some([0x30, 0x00].as_slice()));
    }

    #[test]
    fn establish_upgrades_the_selected_candidate_only() {
        let mut x0 = TsaCertificate::candidate(&[0x30, 0x00]);
        x0.establish(&X0Identity::for_test());
        assert_eq!(x0.status(), IdentityStatus::Established);
        assert_eq!(x0.certificate(), Some([0x30, 0x00].as_slice()));
        // A second proof changes nothing.
        x0.establish(&X0Identity::for_test());
        assert_eq!(x0.status(), IdentityStatus::Established);
        assert_eq!(x0.certificate(), Some([0x30, 0x00].as_slice()));
    }

    #[test]
    fn establish_without_a_selected_x0_changes_nothing() {
        let mut x0 = TsaCertificate::default();
        x0.establish(&X0Identity::for_test());
        assert_eq!(x0.status(), IdentityStatus::NoneSelected);
        assert_eq!(x0.certificate(), None);
    }
}
