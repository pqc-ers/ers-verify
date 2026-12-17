//! Verdict assembly.
//!
//! Four functions turn verification results into verdicts.
//! - [`valid_complete`] takes [`Evidence`] and creates [`ValidReport`] only
//!   when the report has no indeterminate reasons. Otherwise it calls
//!   [`indeterminate`].
//! - [`indeterminate`] builds [`NonEmptyReasons`] from the run's [`Reasons`]
//!   and the [`Missing`] of the absent proof, and gives both the report and
//!   the verdict that list.
//! - [`revoked`] requires a revocation finding and checks for [`X0Identity`].
//!   Without that proof it calls [`indeterminate`] and keeps the finding in the report.
//! - [`reject`] uses [`classify`] to construct [`Invalid`] or call [`indeterminate`].
//!
//! The fields of [`Evidence`] require the listed proof types. Each checking
//! module controls when it issues its proofs. The checks must still cover
//! every relevant input, and the caller must keep proofs from different
//! records and time-stamps separate. Every reason of a run is registered
//! once in its [`Reasons`]; each constructor writes that list into the
//! report, so a reason found before an invalid cause stays in its report.
//!
//! The first definitive failure ends verification. Revocation is evaluated
//! last and takes precedence over previously collected indeterminate reasons.

use std::time::SystemTime;

use thiserror::Error;

use crate::binding::Bound;
use crate::path::PathValidated;
use crate::record::{DigestAlgorithmsKnown, StructureChecked};
use crate::revocation::{CrlReason, RevocationFinding, StatusEstablished};
use crate::time::{GenTimeNotAfterReference, GenTimeWithinTsaValidity};
use crate::timestamp::{EkuAccepted, KeyUsageAccepted, NameConfirmed, X0Identity};
use crate::verify::PathReport;
use crate::{IndeterminateReason, VerificationReport, VerifyError};

/// The four verdicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Completely confirmed; the only verdict returned as `Ok`.
    ValidComplete,
    /// The available information does not suffice for a final result.
    Indeterminate,
    /// A certificate of the path is revoked (G5).
    Revoked,
    /// A check failed definitively.
    Invalid,
}

/// The verdict of a verification result.
pub fn verdict(result: &Result<ValidReport, Rejection>) -> Verdict {
    match result {
        Ok(_) => Verdict::ValidComplete,
        Err(rejection) => rejection.verdict(),
    }
}

/// Report of a completely confirmed verification (`ValidComplete`).
///
/// The verifier assembles this report from the required proofs. Its field
/// is private. The negative examples below target Rust error E0451 for
/// private fields. Stable rustdoc checks that compilation fails, regardless
/// of the error code.
///
/// ```compile_fail
/// let report: ers_verify::VerificationReport = todo!();
/// let _ = ers_verify::ValidReport { report };
/// ```
///
/// The report is read through [`ValidReport::report`]:
///
/// ```
/// fn reference(valid: &ers_verify::ValidReport) -> std::time::SystemTime {
///     valid.report().verification_time
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidReport {
    report: VerificationReport,
}

impl ValidReport {
    /// The report. Its `hashtree` and `timestamp` are present, the
    /// timestamp's path is present with a revocation result for every
    /// certificate, and `indeterminate` is empty.
    pub fn report(&self) -> &VerificationReport {
        &self.report
    }

    /// The report, by value.
    pub fn into_report(self) -> VerificationReport {
        self.report
    }
}

/// A verification that is not completely confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Rejection {
    /// A check failed definitively.
    #[error("invalid: {}", .0.cause)]
    Invalid(Invalid),
    /// A certificate of the path is revoked (G5), and the identity of the
    /// TSA certificate is established.
    #[error("certificate {} of the TSA path is revoked", .0.index)]
    Revoked(Revoked),
    /// The available information does not suffice.
    #[error("indeterminate: {} reason(s)", .0.reasons().len())]
    Indeterminate(Indeterminate),
}

impl Rejection {
    /// The verdict of the rejection.
    pub fn verdict(&self) -> Verdict {
        match self {
            Rejection::Invalid(_) => Verdict::Invalid,
            Rejection::Revoked(_) => Verdict::Revoked,
            Rejection::Indeterminate(_) => Verdict::Indeterminate,
        }
    }

    /// The report of the steps performed.
    pub fn report(&self) -> &VerificationReport {
        match self {
            Rejection::Invalid(invalid) => &invalid.report,
            Rejection::Revoked(revoked) => &revoked.report,
            Rejection::Indeterminate(indeterminate) => &indeterminate.report,
        }
    }
}

/// `Invalid`: the cause and the report of the steps up to it, with every
/// indeterminate reason collected before.
///
/// ```compile_fail
/// let report: ers_verify::VerificationReport = todo!();
/// let _ = ers_verify::Invalid { cause: ers_verify::VerifyError::RootMismatch, report: Box::new(report) };
/// ```
///
/// ```
/// fn cause(invalid: &ers_verify::Invalid) -> &ers_verify::VerifyError {
///     invalid.cause()
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid {
    cause: VerifyError,
    report: Box<VerificationReport>,
}

impl Invalid {
    /// The cause, one variant per cause of failure.
    pub fn cause(&self) -> &VerifyError {
        &self.cause
    }

    /// The report of the steps up to the cause.
    pub fn report(&self) -> &VerificationReport {
        &self.report
    }
}

/// `Revoked`: a certificate of the chosen path is revoked (G5), and the
/// identity of the TSA certificate is established (verified signature and an
/// evaluable signed certificate identifier that binds it).
///
/// ```compile_fail
/// let report: ers_verify::VerificationReport = todo!();
/// let _ = ers_verify::Revoked {
///     index: 0,
///     revocation_date: std::time::UNIX_EPOCH,
///     reason: None,
///     report: Box::new(report),
/// };
/// ```
///
/// ```
/// fn index(revoked: &ers_verify::Revoked) -> usize {
///     revoked.index()
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revoked {
    index: usize,
    revocation_date: SystemTime,
    reason: Option<CrlReason>,
    report: Box<VerificationReport>,
}

impl Revoked {
    /// Position of the revoked certificate in the path, x0 = 0.
    pub fn index(&self) -> usize {
        self.index
    }

    /// `revocationDate` of the CRL entry.
    pub fn revocation_date(&self) -> SystemTime {
        self.revocation_date
    }

    /// `reasonCode` of the CRL entry; `None` without one.
    pub fn reason(&self) -> Option<CrlReason> {
        self.reason
    }

    /// The report, with the revocation result of every certificate.
    pub fn report(&self) -> &VerificationReport {
        &self.report
    }
}

/// `Indeterminate`: the report with every collected reason, at least one.
///
/// ```compile_fail
/// let report: ers_verify::VerificationReport = todo!();
/// let _ = ers_verify::Indeterminate { reasons: todo!(), report: Box::new(report) };
/// ```
///
/// ```
/// fn count(indeterminate: &ers_verify::Indeterminate) -> usize {
///     indeterminate.reasons().len()
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Indeterminate {
    reasons: NonEmptyReasons,
    report: Box<VerificationReport>,
}

impl Indeterminate {
    /// The collected reasons, in the order found; never empty. The same
    /// reasons as in the report's `indeterminate`.
    pub fn reasons(&self) -> &[IndeterminateReason] {
        &self.reasons.0
    }

    /// The partial report. Fields that are `None` were not evaluated.
    pub fn report(&self) -> &VerificationReport {
        &self.report
    }
}

/// The indeterminate reasons of one verification run, in the order found.
/// Each reason is registered once where it arises; two reasons are
/// duplicates only when all their fields are equal.
#[derive(Debug, Default)]
pub(crate) struct Reasons(Vec<IndeterminateReason>);

impl Reasons {
    /// Register `reason` unless an equal one is registered, and return it as
    /// the cause of a missing proof.
    pub(crate) fn add(&mut self, reason: IndeterminateReason) -> Missing {
        if !self.0.contains(&reason) {
            self.0.push(reason.clone());
        }
        Missing(reason)
    }

    /// The registered reasons, in order.
    #[cfg(test)]
    pub(crate) fn as_slice(&self) -> &[IndeterminateReason] {
        &self.0
    }
}

/// A proof that is missing because of a registered reason. Only
/// [`Reasons::add`] creates it. It carries that reason, so that an
/// `Indeterminate` built with it is never empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Missing(IndeterminateReason);

/// The reasons of an `Indeterminate`, never empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NonEmptyReasons(Vec<IndeterminateReason>);

impl NonEmptyReasons {
    /// The reasons of the run; `missing` comes from [`Reasons::add`] of the
    /// same run and is therefore among them.
    fn new(reasons: Reasons, missing: Missing) -> Self {
        let Reasons(mut all) = reasons;
        if !all.contains(&missing.0) {
            all.push(missing.0);
        }
        Self(all)
    }
}

/// Proofs of every check that `ValidComplete` requires.
pub(crate) struct Evidence<'a> {
    /// S1 to S3, strict DER, and the decode-and-compare checks of the token.
    pub(crate) structure: StructureChecked,
    /// Every element of `digestAlgorithms` is a known algorithm (B1; an
    /// unknown OID is P1).
    pub(crate) digest_algorithms: DigestAlgorithmsKnown,
    /// B1, with the computed hash tree. Step 1 checks B2 and B3.
    pub(crate) binding: Bound,
    /// K2, K3: verified signature and an evaluable ESS identifier binding x0.
    pub(crate) identity: X0Identity,
    /// K4.
    pub(crate) extended_key_usage: EkuAccepted,
    /// K5.
    pub(crate) key_usage: KeyUsageAccepted,
    /// K6.
    pub(crate) name: NameConfirmed,
    /// K7, Z1 to Z3 with G3: the chosen path.
    pub(crate) path: PathValidated<'a>,
    /// G1.
    pub(crate) gen_time_not_after_reference: GenTimeNotAfterReference,
    /// G2.
    pub(crate) gen_time_within_tsa_validity: GenTimeWithinTsaValidity,
    /// W1 to W5, G4, G5: an established status for every certificate of the
    /// chosen path.
    pub(crate) revocation: StatusEstablished,
}

/// `ValidComplete` from a proof of every check. The hash tree and the path
/// of the report are taken from the proofs; the rest of the time-stamp
/// report, the status of x0 included, is the one in `report`, which the run
/// wrote. Any collected indeterminate
/// reason (K1 critical extension, ESS path restrictions, P1, ...) makes the
/// result indeterminate instead, with exactly the reasons of the report.
pub(crate) fn valid_complete(
    mut report: VerificationReport,
    mut reasons: Reasons,
    evidence: Evidence<'_>,
) -> Result<ValidReport, Rejection> {
    let Evidence {
        structure: StructureChecked { .. },
        digest_algorithms: DigestAlgorithmsKnown { .. },
        binding,
        identity: X0Identity { .. },
        extended_key_usage: EkuAccepted { .. },
        key_usage: KeyUsageAccepted { .. },
        name: NameConfirmed { .. },
        path,
        gen_time_not_after_reference: GenTimeNotAfterReference { .. },
        gen_time_within_tsa_validity: GenTimeWithinTsaValidity { .. },
        revocation,
    } = evidence;
    report.hashtree = Some(binding.into_hashtree());
    let (certificates, discarded_crls) = revocation.into_parts();
    let path = PathReport {
        trust_anchor: path.anchor_der(),
        certificates,
        discarded_crls,
    };
    if let Err(missing) = set_proven_path(&mut report, &mut reasons, path) {
        return Err(indeterminate(report, reasons, missing));
    }
    if reasons.0.is_empty() {
        report.indeterminate = Vec::new();
        return Ok(ValidReport { report });
    }
    report.indeterminate = reasons.0.clone();
    Err(Rejection::Indeterminate(Indeterminate {
        reasons: NonEmptyReasons(reasons.0),
        report: Box::new(report),
    }))
}

/// Put the path built from the proofs into the time-stamp report of
/// `report`. The run writes that report before it creates any proof, so it
/// is always present; without it the report could not show the path:
/// fail closed with `TimestampReportMissing`.
fn set_proven_path(
    report: &mut VerificationReport,
    reasons: &mut Reasons,
    path: PathReport,
) -> Result<(), Missing> {
    match report.timestamp.as_mut() {
        Some(timestamp) => {
            timestamp.path = Some(path);
            Ok(())
        }
        None => Err(reasons.add(IndeterminateReason::TimestampReportMissing)),
    }
}

/// `Indeterminate` for a missing proof: every reason of the run; the report
/// names the same reasons.
pub(crate) fn indeterminate(
    mut report: VerificationReport,
    reasons: Reasons,
    missing: Missing,
) -> Rejection {
    let reasons = NonEmptyReasons::new(reasons, missing);
    report.indeterminate = reasons.0.clone();
    Rejection::Indeterminate(Indeterminate {
        reasons,
        report: Box::new(report),
    })
}

/// G5 for the certificate of `finding`. `Revoked` only if the identity of x0
/// is established; otherwise indeterminate, with the reasons that left it
/// unestablished, and the revoked status stays in the report.
pub(crate) fn revoked(
    mut report: VerificationReport,
    reasons: Reasons,
    finding: RevocationFinding,
    identity: Result<X0Identity, Missing>,
) -> Rejection {
    match identity {
        Ok(X0Identity { .. }) => {
            report.indeterminate = reasons.0;
            Rejection::Revoked(Revoked {
                index: finding.index(),
                revocation_date: finding.revocation_date(),
                reason: finding.reason(),
                report: Box::new(report),
            })
        }
        Err(missing) => indeterminate(report, reasons, missing),
    }
}

/// The verdict for a failed check that ends the verification.
pub(crate) fn reject(
    cause: VerifyError,
    mut report: VerificationReport,
    mut reasons: Reasons,
) -> Rejection {
    match classify(cause) {
        Classified::Invalid(cause) => {
            report.indeterminate = reasons.0;
            Rejection::Invalid(Invalid {
                cause,
                report: Box::new(report),
            })
        }
        Classified::Indeterminate(reason) => {
            let missing = reasons.add(reason);
            indeterminate(report, reasons, missing)
        }
    }
}

/// A cause of failure, classified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Classified {
    /// A definitive violation: `Invalid` with this cause.
    Invalid(VerifyError),
    /// Not decidable with the available information: this reason.
    Indeterminate(IndeterminateReason),
}

/// The central classification of every cause into a verdict. `reject` uses
/// it, and so does every step that continues after a cause that may be
/// indeterminate.
pub(crate) fn classify(cause: VerifyError) -> Classified {
    let reason = match cause {
        // Not supported, so not evaluable (S2, S3, P1). `verify_evidence_record`
        // reports them as reasons before they could become errors; this keeps
        // the classification total.
        VerifyError::RenewalNotSupported { chains, timestamps } => {
            IndeterminateReason::RenewalNotSupported { chains, timestamps }
        }
        VerifyError::EncryptionInfoNotSupported => IndeterminateReason::EncryptionInfoNotSupported,
        VerifyError::UnknownDigestAlgorithm { oid } => IndeterminateReason::Unsupported { oid },
        // A failed input of the caller, not a defect of the evidence.
        VerifyError::DocumentRead { kind } => IndeterminateReason::DocumentNotReadable { kind },
        VerifyError::TimeOutOfRange => IndeterminateReason::TimeOutOfRange,
        VerifyError::GenTimeAfterReferenceTime {
            gen_time,
            reference_time,
        } => IndeterminateReason::GenTimeAfterReferenceTime {
            gen_time,
            reference_time,
        },
        // The TSA certificate may only be missing from the input; the signer
        // identifier that names it is not signed.
        VerifyError::TsaCertificateNotFound => IndeterminateReason::TsaCertificateNotFound,
        VerifyError::TsaCertificateNotMatched => IndeterminateReason::TsaCertificateNotMatched,
        // Definitive failures.
        cause @ (VerifyError::DocumentHashLength { .. }
        | VerifyError::RootLength { .. }
        | VerifyError::EmptyList { .. }
        | VerifyError::HashValueLength { .. }
        | VerifyError::DocumentHashNotFound
        | VerifyError::RootMismatch
        | VerifyError::NonCanonicalDer { .. }
        | VerifyError::TruncatedDer { .. }
        | VerifyError::TrailingData { .. }
        | VerifyError::MalformedDer { .. }
        | VerifyError::InvalidRecordVersion { .. }
        | VerifyError::AlgorithmParameters { .. }
        | VerifyError::DigestAlgorithmNotListed { .. }
        | VerifyError::NoArchiveTimeStamp
        | VerifyError::InvalidTimeStampToken
        | VerifyError::EmptyAttributes { .. }
        | VerifyError::MalformedAttribute { .. }
        | VerifyError::MessageImprintMismatch
        | VerifyError::MessageImprintLength { .. }
        | VerifyError::DigestAlgorithmMismatch { .. }
        | VerifyError::NotSignedData
        | VerifyError::WrongEContentType
        | VerifyError::MissingEContent
        | VerifyError::InvalidTstInfoVersion
        | VerifyError::SignerCount
        | VerifyError::SignedDataVersion { .. }
        | VerifyError::SignedAttributesMissing
        | VerifyError::SignedAttributeMissing { .. }
        | VerifyError::SignedAttributeValueCount
        | VerifyError::SignedAttributeRepeated { .. }
        | VerifyError::ContentTypeAttributeMismatch
        | VerifyError::SignatureDigestMismatch { .. }
        | VerifyError::MessageDigestMismatch
        | VerifyError::TsaSignatureInvalid
        | VerifyError::SigningCertificateAttributeMissing
        | VerifyError::SigningCertificateAttributeRepeated
        | VerifyError::SigningCertificateMismatch
        | VerifyError::TsaExtendedKeyUsage { .. }
        | VerifyError::TsaKeyUsageInvalid
        | VerifyError::TsaPolicyNotAccepted { .. }
        | VerifyError::GenTimeOutsideTsaValidity { .. }
        | VerifyError::AlgorithmNotAllowed { .. }) => return Classified::Invalid(cause),
    };
    Classified::Indeterminate(reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use std::time::UNIX_EPOCH;

    fn report() -> VerificationReport {
        VerificationReport {
            verification_time: UNIX_EPOCH,
            profile: crate::PROFILE,
            hashtree: None,
            timestamp: None,
            indeterminate: Vec::new(),
            ignored_tst_info_extensions: Vec::new(),
            tr_esor_deviations: Vec::new(),
            discarded_certificates: Vec::new(),
        }
    }

    fn name_not_confirmed() -> Reasons {
        let mut reasons = Reasons::default();
        reasons.add(IndeterminateReason::TsaNameNotConfirmed);
        reasons
    }

    // Causes that `verify_evidence_record` turns into reasons before they
    // could end the verification; `reject` keeps the classification total.
    #[test]
    fn reject_classifies_indeterminate_causes() {
        for (cause, reason) in [
            (
                VerifyError::RenewalNotSupported {
                    chains: 1,
                    timestamps: 2,
                },
                IndeterminateReason::RenewalNotSupported {
                    chains: 1,
                    timestamps: 2,
                },
            ),
            (
                VerifyError::EncryptionInfoNotSupported,
                IndeterminateReason::EncryptionInfoNotSupported,
            ),
            (
                VerifyError::UnknownDigestAlgorithm {
                    oid: "2.999.1".to_string(),
                },
                IndeterminateReason::Unsupported {
                    oid: "2.999.1".to_string(),
                },
            ),
            (
                VerifyError::DocumentRead {
                    kind: ErrorKind::BrokenPipe,
                },
                IndeterminateReason::DocumentNotReadable {
                    kind: ErrorKind::BrokenPipe,
                },
            ),
            (
                VerifyError::TimeOutOfRange,
                IndeterminateReason::TimeOutOfRange,
            ),
            (
                VerifyError::GenTimeAfterReferenceTime {
                    gen_time: crate::Instant::new(0, 0).unwrap(),
                    reference_time: crate::Instant::new(0, 0).unwrap(),
                },
                IndeterminateReason::GenTimeAfterReferenceTime {
                    gen_time: crate::Instant::new(0, 0).unwrap(),
                    reference_time: crate::Instant::new(0, 0).unwrap(),
                },
            ),
            (
                VerifyError::TsaCertificateNotFound,
                IndeterminateReason::TsaCertificateNotFound,
            ),
            (
                VerifyError::TsaCertificateNotMatched,
                IndeterminateReason::TsaCertificateNotMatched,
            ),
        ] {
            let Rejection::Indeterminate(indeterminate) =
                reject(cause, report(), name_not_confirmed())
            else {
                panic!("not Indeterminate");
            };
            // The collected reason stays, the cause follows it.
            let expected = [IndeterminateReason::TsaNameNotConfirmed, reason];
            assert_eq!(indeterminate.reasons(), expected);
            assert_eq!(indeterminate.report().indeterminate, expected);
        }
    }

    #[test]
    fn reject_classifies_definitive_causes_as_invalid() {
        for cause in [
            VerifyError::RootMismatch,
            VerifyError::SigningCertificateMismatch,
            VerifyError::GenTimeOutsideTsaValidity {
                gen_time: crate::Instant::new(0, 0).unwrap(),
            },
            VerifyError::MessageImprintLength {
                expected: 32,
                actual: 31,
            },
        ] {
            let Rejection::Invalid(invalid) = reject(cause.clone(), report(), name_not_confirmed())
            else {
                panic!("not Invalid");
            };
            assert_eq!(invalid.cause(), &cause);
            assert_eq!(
                invalid.report().indeterminate,
                [IndeterminateReason::TsaNameNotConfirmed]
            );
        }
    }

    #[test]
    fn reasons_are_registered_once_if_equal_in_all_fields() {
        let mut reasons = Reasons::default();
        let first = reasons.add(IndeterminateReason::NoTrustedPath);
        let second = reasons.add(IndeterminateReason::NoTrustedPath);
        assert_eq!(first, second);
        reasons.add(IndeterminateReason::CertificateOnHold { index: 0 });
        reasons.add(IndeterminateReason::CertificateOnHold { index: 1 });
        assert_eq!(
            reasons.as_slice(),
            [
                IndeterminateReason::NoTrustedPath,
                IndeterminateReason::CertificateOnHold { index: 0 },
                IndeterminateReason::CertificateOnHold { index: 1 },
            ]
        );
    }

    // An Indeterminate has every reason of the run, and the report names the
    // same reasons.
    #[test]
    fn indeterminate_has_the_reasons_of_the_run() {
        let mut reasons = name_not_confirmed();
        let missing = reasons.add(IndeterminateReason::NoTrustedPath);
        let Rejection::Indeterminate(indeterminate) = indeterminate(report(), reasons, missing)
        else {
            panic!("not Indeterminate");
        };
        assert_eq!(
            indeterminate.reasons(),
            [
                IndeterminateReason::TsaNameNotConfirmed,
                IndeterminateReason::NoTrustedPath
            ]
        );
        assert_eq!(
            indeterminate.report().indeterminate,
            indeterminate.reasons()
        );
    }

    fn path() -> PathReport {
        PathReport {
            trust_anchor: vec![1],
            certificates: Vec::new(),
            discarded_crls: Vec::new(),
        }
    }

    #[test]
    fn proven_path_goes_into_the_time_stamp_report() {
        let mut report = report();
        report.timestamp = Some(crate::TimestampReport {
            gen_time: crate::Instant::new(0, 0).unwrap(),
            accuracy: crate::Accuracy::Unknown,
            reference_time: None,
            message_imprint_algorithm: String::new(),
            policy: String::new(),
            serial_number: Vec::new(),
            path: None,
            tsa_certificate: crate::TsaCertificate::default(),
        });
        let mut reasons = Reasons::default();
        assert_eq!(set_proven_path(&mut report, &mut reasons, path()), Ok(()));
        assert_eq!(report.timestamp.and_then(|t| t.path), Some(path()));
        assert!(reasons.as_slice().is_empty());
    }

    // The fallback: without a time-stamp report the result is indeterminate
    // with `TimestampReportMissing`, never `ValidComplete`.
    #[test]
    fn missing_time_stamp_report_is_indeterminate() {
        let mut report = report();
        let mut reasons = name_not_confirmed();
        let missing = set_proven_path(&mut report, &mut reasons, path()).unwrap_err();
        let Rejection::Indeterminate(indeterminate) = indeterminate(report, reasons, missing)
        else {
            panic!("not Indeterminate");
        };
        let expected = [
            IndeterminateReason::TsaNameNotConfirmed,
            IndeterminateReason::TimestampReportMissing,
        ];
        assert_eq!(indeterminate.reasons(), expected);
        assert_eq!(indeterminate.report().indeterminate, expected);
        assert!(indeterminate.report().timestamp.is_none());
    }

    // Even with a `Missing` of another collection, an Indeterminate is never
    // empty.
    #[test]
    fn indeterminate_is_never_empty() {
        let missing = Reasons::default().add(IndeterminateReason::NoTrustedPath);
        let Rejection::Indeterminate(indeterminate) =
            indeterminate(report(), Reasons::default(), missing)
        else {
            panic!("not Indeterminate");
        };
        assert_eq!(
            indeterminate.reasons(),
            [IndeterminateReason::NoTrustedPath]
        );
        assert_eq!(
            indeterminate.report().indeterminate,
            indeterminate.reasons()
        );
    }
}
