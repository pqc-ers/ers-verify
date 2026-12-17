//! Revocation status of the chosen certification path (rules W1 to W5, G4 and
//! G5).
//!
//! Only complete, direct CRLs are used: no OCSP, no delta CRLs, no indirect
//! CRLs. The rules are evaluated here on Bouncy Castle's CRL types, not by its
//! path validator with revocation checking, because the profile `ERS-1B`
//! decides three points of its own:
//! `nextUpdate` is exclusive (W1), an absent `reasonCode` is distinguished
//! from `unspecified` (G4/G5, RFC 3161, Section 4), and only direct CRLs
//! signed by the issuer in the chosen path are used. The report also names
//! every CRL considered for a certificate, not only the first finding.

use std::time::SystemTime;

use bouncycastle_pkix::asn1::{Config, Decode, Encode, OID, SliceReader, Tag, header_len};
use bouncycastle_pkix::operator::AnyKeyVerifierProvider;
use bouncycastle_pkix::x509::oid::{
    ID_CE_BASIC_CONSTRAINTS, ID_CE_CRL_DISTRIBUTION_POINTS, ID_CE_CRL_NUMBER, ID_CE_CRL_REASONS,
    ID_CE_DELTA_CRL_INDICATOR, ID_CE_ISSUING_DISTRIBUTION_POINT, ID_CE_KEY_USAGE,
};
use bouncycastle_pkix::x509::{
    BasicConstraints, CRLDistributionPoints, CRLNumber, CRLReason, Certificate, CertificateList,
    DistributionPointName, Extensions, GeneralName, IssuingDistributionPoint, KeyUsage,
    ReasonFlags,
};

use crate::der::{asn1_error, fully_decode};
use crate::path::PathValidated;
use crate::profile::{self, Usage};
use crate::time::{self, Instant};
use crate::timestamp::{encode_certificate, pkix_error};
use crate::verdict::{Missing, Reasons};
use crate::{CertificateReport, IndeterminateReason, TrEsorDeviation, VerifyError};

/// CRL extensions processed here, and so accepted when critical. A delta CRL
/// is recognised by its `deltaCRLIndicator` and refused before this list
/// applies.
const CRL_EXTENSIONS: [bouncycastle_pkix::asn1::OID<'static>; 2] =
    [ID_CE_ISSUING_DISTRIBUTION_POINT, ID_CE_CRL_NUMBER];

/// CRL entry extensions processed here, and so accepted when critical
/// (RFC 5280, Section 5.3). `invalidityDate` is not processed: a critical one
/// makes the CRL unusable.
const ENTRY_EXTENSIONS: [bouncycastle_pkix::asn1::OID<'static>; 1] = [ID_CE_CRL_REASONS];

/// Every reason of `ReasonFlags` except `unused` (RFC 5280, Section 6.3.3).
const ALL_REASONS: u16 = ReasonFlags::ALL & !ReasonFlags::unused;

/// Where a CRL comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrlSource {
    /// The `crls` field of the time-stamp token's `SignedData`.
    Embedded,
    /// [`VerifyInput::archived_crls`](crate::VerifyInput::archived_crls).
    Archived,
    /// [`VerifyInput::current_crls`](crate::VerifyInput::current_crls).
    Current,
}

/// A CRL of the input: its source and its position there. For
/// [`CrlSource::Embedded`] the position counts the CRLs (`CertificateList`,
/// decodable or not) of the `crls` field in their encoded order; other
/// revocation formats are skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrlReference {
    pub source: CrlSource,
    pub index: usize,
}

/// `CRLReason` of a CRL entry (RFC 5280, Section 5.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrlReason {
    Unspecified,
    KeyCompromise,
    CaCompromise,
    AffiliationChanged,
    Superseded,
    CessationOfOperation,
    CertificateHold,
    RemoveFromCrl,
    PrivilegeWithdrawn,
    AaCompromise,
}

impl From<CRLReason> for CrlReason {
    fn from(reason: CRLReason) -> Self {
        match reason {
            CRLReason::Unspecified => Self::Unspecified,
            CRLReason::KeyCompromise => Self::KeyCompromise,
            CRLReason::CACompromise => Self::CaCompromise,
            CRLReason::AffiliationChanged => Self::AffiliationChanged,
            CRLReason::Superseded => Self::Superseded,
            CRLReason::CessationOfOperation => Self::CessationOfOperation,
            CRLReason::CertificateHold => Self::CertificateHold,
            CRLReason::RemoveFromCRL => Self::RemoveFromCrl,
            CRLReason::PrivilegeWithdrawn => Self::PrivilegeWithdrawn,
            CRLReason::AACompromise => Self::AaCompromise,
        }
    }
}

/// Why a CRL was not used for a certificate, or was discarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrlRejection {
    /// The CRL's issuer is the certificate's issuer, but its
    /// `issuingDistributionPoint` excludes the certificate: another
    /// distribution point, or only CA or only end-entity certificates. A CRL
    /// of another issuer is not addressed to the certificate and not reported.
    OutOfScope,
    /// A present key usage of the issuer's certificate lacks `cRLSign`
    /// (RFC 5280, Section 6.3.3 (f)).
    IssuerNotCrlSigner,
    /// The profile does not accept the signature algorithm, or the signature
    /// does not verify under the issuer's key with the profile's verifier
    /// policy. Holds the refusal or the original Bouncy Castle error.
    SignatureNotVerified { error: String },
    /// A delta CRL (`deltaCRLIndicator`); delta CRLs are not used.
    DeltaCrl,
    /// Its `issuingDistributionPoint` makes it indirect, partitions it by
    /// reasons, covers attribute certificates or names the distribution point
    /// relative to the issuer: not supported.
    ScopeNotSupported,
    /// A critical CRL or CRL entry extension that is not processed
    /// (RFC 5280, Sections 5.2 and 5.3). Holds its dotted OID.
    UnsupportedCriticalExtension { oid: String },
    /// An entry, for any certificate, with `removeFromCRL`, which "may only
    /// appear in delta CRLs" (RFC 5280, Section 5.3.1): the complete CRL is
    /// not usable.
    RemoveFromCrlEntry,
    /// `thisUpdate` lies outside the validity of the issuer's certificate in
    /// the path (ETSI EN 319 102-1 V1.3.1, Section 5.2.6.4, step 2).
    IssuedOutsideIssuerValidity,
    /// The CRL, one of its entries or extensions, or an extension of the
    /// certificates it is checked against does not decode. Holds the error;
    /// its offset counts from the start of that CRL or certificate.
    Undecodable { error: Box<VerifyError> },
    /// `thisUpdate`, `nextUpdate` or the certificate's `revocationDate` is a
    /// time that `SystemTime` cannot represent on this platform, so no status
    /// could report it.
    TimeOutOfRange,
    /// A usable current CRL that was not selected (W1): another one is newer,
    /// or makes the same statement and has the smaller `tbsCertList`.
    NotSelected,
}

/// A CRL that was not used for a certificate, or was discarded, with the
/// reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedCrl {
    pub crl: CrlReference,
    pub cause: CrlRejection,
}

/// Contradicting revocation data for a certificate (W1 selection and W4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationConflict {
    /// W4: `listing` lists the certificate as revoked (not on hold) with
    /// `revocationDate ≤ T_ref`, and `not_listing`, not older, does not.
    NotListed {
        listing: CrlReference,
        not_listing: CrlReference,
    },
    /// Two CRLs state different entries for the certificate (revocation date,
    /// reason, or one lists it and the other does not), and neither is the
    /// newer one, or the newer one changes a revocation that is not a hold.
    DifferentStatements {
        first: CrlReference,
        second: CrlReference,
    },
}

/// Revocation status of a certificate of the path at `T_ref`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationStatus {
    /// W1: the selected current CRL, fresh and covering every reason, does
    /// not list the certificate, and no CRL contradicts it.
    Good {
        this_update: SystemTime,
        next_update: SystemTime,
    },
    /// G4: `x0` revoked after `genTime` with a reason of the exception.
    RevokedAfterIssuance {
        revocation_date: SystemTime,
        reason: CrlReason,
    },
    /// G5: revoked; `reason` is `None` without a `reasonCode`. A conflict
    /// does not change an established revocation; it is reported beside it.
    Revoked {
        revocation_date: SystemTime,
        reason: Option<CrlReason>,
    },
    /// W2: on hold (`certificateHold`), not revoked.
    OnHold { revocation_date: SystemTime },
    /// No status could be established; holds the indeterminate reason.
    Unknown(IndeterminateReason),
    /// A certificate nearer the trust anchor has no established status, or
    /// is revoked: this one was not evaluated.
    NotEvaluated,
}

/// Revocation result of one certificate of the path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateRevocation {
    /// Status at `T_ref`.
    pub status: RevocationStatus,
    /// The current CRL selected as authoritative (W1), if one was, also when
    /// it turned out not to be fresh.
    pub crl: Option<CrlReference>,
    /// Contradicting revocation data, if any (W1 selection, W4).
    pub conflict: Option<RevocationConflict>,
    /// W5: an embedded or archived CRL current at `genTime`. Report only.
    pub archived_at_gen_time: Option<CrlReference>,
    /// The CRLs of the certificate's issuer that were not used, in a fixed
    /// order: embedded, archived, current, each by encoding.
    pub rejected: Vec<RejectedCrl>,
}

/// A decoded CRL of the input.
pub(crate) struct Crl<'a> {
    pub(crate) reference: CrlReference,
    pub(crate) list: CertificateList<'a>,
    /// The CRL's encoding, the base of the offsets of its decoding errors.
    pub(crate) der: &'a [u8],
}

/// The issuer of a certificate of the path: the next certificate, or the
/// trust anchor for the last one.
struct Issuer<'p, 'a> {
    certificate: &'p Certificate<'a>,
    /// Whether it is a certificate of the path, whose validity bounds the
    /// issuance of its CRLs. The trust anchor's validity is not checked (Z2).
    in_path: bool,
}

/// An entry of a CRL for the certificate.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Entry {
    revocation_date: i64,
    reason: Option<CrlReason>,
}

/// A usable CRL for a certificate.
struct Usable<'c, 'a> {
    crl: &'c Crl<'a>,
    this_update: i64,
    next_update: Option<i64>,
    /// `cRLNumber` as unsigned big-endian octets without leading zeros.
    number: Option<Vec<u8>>,
    /// Whether the CRL covers every reason for the certificate (RFC 5280,
    /// Section 6.3.3 (d)).
    all_reasons: bool,
    entry: Option<Entry>,
}

impl Usable<'_, '_> {
    /// Fixed order independent of the input order: source, then encoding.
    fn key(&self) -> (u8, &[u8], usize) {
        key(self.crl)
    }

    /// Whether `self` and `other` are equally recent: the same `thisUpdate`,
    /// and the same `cRLNumber` unless one of them has none.
    fn same_rank(&self, other: &Self) -> bool {
        self.this_update == other.this_update
            && match (&self.number, &other.number) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            }
    }

    /// Whether `self` is newer than `other`: a later `thisUpdate`, or the
    /// same one and a greater `cRLNumber`.
    fn newer_than(&self, other: &Self) -> bool {
        self.this_update > other.this_update
            || (self.this_update == other.this_update
                && matches!((&self.number, &other.number), (Some(a), Some(b)) if number_greater(a, b)))
    }

    /// Whether the entry lists the certificate as revoked (not on hold) by
    /// `reference_time`.
    fn lists_revoked(&self, reference_time: i64) -> bool {
        self.entry.is_some_and(|e| {
            e.revocation_date <= reference_time && e.reason != Some(CrlReason::CertificateHold)
        })
    }
}

/// Unsigned big-endian comparison of two numbers without leading zeros.
fn number_greater(a: &[u8], b: &[u8]) -> bool {
    (a.len(), a) > (b.len(), b)
}

/// Fixed order of CRLs in the report: embedded, archived, current, each by
/// encoding of `tbsCertList`, then position.
fn key<'c>(crl: &'c Crl<'_>) -> (u8, &'c [u8], usize) {
    let source = match crl.reference.source {
        CrlSource::Embedded => 0,
        CrlSource::Archived => 1,
        CrlSource::Current => 2,
    };
    (source, crl.list.tbs_raw(), crl.reference.index)
}

/// What a CRL says of a certificate.
enum Assessment<'c, 'a> {
    /// The CRL's issuer is not the certificate's issuer.
    NotAddressed,
    Rejected(CrlRejection),
    Usable(Usable<'c, 'a>),
}

/// Proof that every certificate of the chosen path has an established status
/// that permits `ValidComplete`: `Good` from a current CRL that covers every
/// reason, or, for `x0` only, `RevokedAfterIssuance` (G4); no conflict.
/// Only [`check`] creates it. Holds the report of each certificate and the
/// discarded CRLs.
#[derive(Debug)]
pub(crate) struct StatusEstablished {
    certificates: Vec<CertificateReport>,
    discarded: Vec<RejectedCrl>,
}

impl StatusEstablished {
    /// The certificate reports, x0 first, and the discarded CRLs.
    pub(crate) fn into_parts(self) -> (Vec<CertificateReport>, Vec<RejectedCrl>) {
        (self.certificates, self.discarded)
    }
}

/// G5: a certificate of the path is revoked. Only [`check`] creates it.
#[derive(Debug)]
pub(crate) struct RevocationFinding {
    index: usize,
    revocation_date: SystemTime,
    reason: Option<CrlReason>,
}

impl RevocationFinding {
    /// Position of the revoked certificate, x0 = 0.
    pub(crate) fn index(&self) -> usize {
        self.index
    }

    /// `revocationDate` of the CRL entry.
    pub(crate) fn revocation_date(&self) -> SystemTime {
        self.revocation_date
    }

    /// `reasonCode` of the CRL entry, if present.
    pub(crate) fn reason(&self) -> Option<CrlReason> {
        self.reason
    }
}

/// What the revocation step establishes for the path.
#[derive(Debug)]
pub(crate) enum Status {
    /// Every certificate has an established status that permits
    /// `ValidComplete`.
    Established(StatusEstablished),
    /// G5 for the certificate nearest the trust anchor that is revoked.
    Revoked(RevocationFinding),
    /// No status for a certificate (W1, W2, W4); the reasons are registered.
    Undetermined(Missing),
}

/// Result of the revocation step.
#[derive(Debug)]
pub(crate) struct Outcome {
    /// One report per certificate of the path, x0 first, with its
    /// revocation result.
    pub(crate) certificates: Vec<CertificateReport>,
    /// The CRLs that do not decode.
    pub(crate) discarded: Vec<RejectedCrl>,
    /// What the results establish.
    pub(crate) status: Status,
}

/// W1 to W5, G4 and G5 for the chosen `path`. `discarded` are the CRLs that
/// do not decode; they are part of the report. Every reason is registered in
/// `reasons` where it arises.
///
/// The certificates are evaluated from the one the trust anchor issued down
/// to `x0`. The first one without an established status (W1, W2, W4), or a
/// revoked one (G5), ends the evaluation; the ones below it are
/// `NotEvaluated`, because their CRLs are signed by a key whose status is not
/// established.
pub(crate) fn check(
    path: &PathValidated<'_>,
    crls: &[Crl<'_>],
    discarded: Vec<RejectedCrl>,
    gen_time: Instant,
    reference_time: Instant,
    reasons: &mut Reasons,
) -> Result<Outcome, VerifyError> {
    let pairs: Vec<_> = issued(path).into_iter().enumerate().collect();
    let path = path.certificates();
    let reference_time = reference_time.seconds();
    let mut certificates = Vec::new();
    let mut missing = None;
    let mut revoked = None;
    let mut evaluate = true;
    for (index, (certificate, issuer)) in pairs.into_iter().rev() {
        if !evaluate {
            certificates.push(CertificateRevocation {
                status: RevocationStatus::NotEvaluated,
                crl: None,
                conflict: None,
                archived_at_gen_time: None,
                rejected: Vec::new(),
            });
            continue;
        }
        let result =
            certificate_status(index, certificate, &issuer, crls, gen_time, reference_time)?;
        if let RevocationStatus::Revoked {
            revocation_date,
            reason,
        } = &result.status
        {
            revoked = Some(RevocationFinding {
                index,
                revocation_date: *revocation_date,
                reason: *reason,
            });
        }
        // Only a positive status without a conflict lets the evaluation go
        // on (W4: contradicting data never leaves a positive status).
        evaluate = matches!(
            result.status,
            RevocationStatus::Good { .. } | RevocationStatus::RevokedAfterIssuance { .. }
        ) && result.conflict.is_none();
        for reason in status_reasons(index, &result) {
            missing = Some(reasons.add(reason));
        }
        certificates.push(result);
    }
    certificates.reverse();
    let mut reports = Vec::new();
    for (certificate, revocation) in path.iter().zip(certificates) {
        reports.push(CertificateReport {
            certificate: encode_certificate(certificate)?,
            revocation: Some(revocation),
        });
    }
    let status = match (revoked, missing) {
        // A revocation ends the evaluation: no reason follows it, and none
        // precedes it, because a reason would have ended the evaluation first.
        (Some(finding), _) => Status::Revoked(finding),
        (None, Some(missing)) => Status::Undetermined(missing),
        // Established only if every result is checked again as positive,
        // independently of the loop above.
        (None, None) => match unestablished(path.len(), &reports, reasons) {
            Some(missing) => Status::Undetermined(missing),
            None => Status::Established(StatusEstablished {
                certificates: reports.clone(),
                discarded: discarded.clone(),
            }),
        },
    };
    Ok(Outcome {
        certificates: reports,
        discarded,
        status,
    })
}

/// Each certificate of the path, x0 first, with its issuer: the next
/// certificate, or the trust anchor for the last one.
fn issued<'p, 'a>(path: &'p PathValidated<'a>) -> Vec<(&'p Certificate<'a>, Issuer<'p, 'a>)> {
    let certificates = path.certificates();
    let issuers = certificates.iter().skip(1).map(|certificate| Issuer {
        certificate,
        in_path: true,
    });
    let issuers = issuers.chain(std::iter::once(Issuer {
        certificate: path.anchor(),
        in_path: false,
    }));
    certificates.iter().zip(issuers).collect()
}

/// The coverage of the certificates of the path, x0 first, by the CRLs of
/// `SignedData.crls` (TR-ESOR-ERS A3.4-2 d, A3.4-6 a): for each certificate
/// without a usable one, or without one that covers every reason, the
/// deviation. Usable is decided by `assess`, as in revocation checking, which
/// ignores currency. Only a hint: it changes no status.
pub(crate) fn embedded_deviations(
    path: &PathValidated<'_>,
    crls: &[Crl<'_>],
) -> Vec<TrEsorDeviation> {
    let mut deviations = Vec::new();
    for (index, (certificate, issuer)) in issued(path).iter().enumerate() {
        let mut usable = false;
        let mut all_reasons = false;
        for crl in crls
            .iter()
            .filter(|crl| crl.reference.source == CrlSource::Embedded)
        {
            if let Assessment::Usable(found) = assess(crl, certificate, issuer) {
                usable = true;
                all_reasons |= found.all_reasons;
            }
        }
        match (usable, all_reasons) {
            (false, _) => deviations.push(TrEsorDeviation::EmbeddedRevocationDataMissing { index }),
            (true, false) => {
                deviations.push(TrEsorDeviation::EmbeddedRevocationReasonsNotCovered { index });
            }
            (true, true) => {}
        }
    }
    deviations
}

/// Register a `RevocationNotEvaluated` reason for each certificate of a path
/// of `length` whose revocation result in `reports` does not establish a
/// status for `ValidComplete`; `None` if every certificate has one.
/// Established is `Good` or, for x0 only (G4), `RevokedAfterIssuance`, each
/// without a conflict, and a result for every certificate of the path. Any
/// other status, a missing result included, is not established.
fn unestablished(
    length: usize,
    reports: &[CertificateReport],
    reasons: &mut Reasons,
) -> Option<Missing> {
    let mut missing = None;
    for index in 0..length {
        let result = reports.get(index).and_then(|r| r.revocation.as_ref());
        let established = result.is_some_and(|result| {
            result.conflict.is_none()
                && match result.status {
                    RevocationStatus::Good { .. } => true,
                    RevocationStatus::RevokedAfterIssuance { .. } => index == 0,
                    RevocationStatus::Revoked { .. }
                    | RevocationStatus::OnHold { .. }
                    | RevocationStatus::Unknown(_)
                    | RevocationStatus::NotEvaluated => false,
                }
        });
        if !established {
            let reason = reasons.add(IndeterminateReason::RevocationNotEvaluated { index });
            missing.get_or_insert(reason);
        }
    }
    missing
}

/// The W1 choice among the usable current CRLs.
enum Selection<'u, 'c, 'a> {
    /// No usable current CRL.
    None,
    /// The authoritative CRL.
    Chosen(&'u Usable<'c, 'a>),
    /// The newest CRLs are equally recent and differ in their statement.
    Conflict(&'u Usable<'c, 'a>, &'u Usable<'c, 'a>),
}

/// W1 (ETSI EN 319 102-1 V1.3.1, Section 5.2.6.4, step 2): among
/// the usable current CRLs, which are applicable and in scope, the newest by
/// `thisUpdate`, then by `cRLNumber` where all of them have one. Equally
/// recent CRLs with different statements are a conflict; with the same
/// statement, the smaller `tbsCertList` encoding is chosen. Freshness is
/// checked afterwards, on the chosen CRL only.
fn select<'u, 'c, 'a>(candidates: &[&'u Usable<'c, 'a>]) -> Selection<'u, 'c, 'a> {
    let Some(latest) = candidates.iter().map(|u| u.this_update).max() else {
        return Selection::None;
    };
    let mut newest: Vec<&Usable<'_, '_>> = candidates
        .iter()
        .copied()
        .filter(|u| u.this_update == latest)
        .collect();
    if newest.iter().all(|u| u.number.is_some()) {
        let greatest = newest.iter().filter_map(|u| u.number.as_deref()).fold(
            None::<&[u8]>,
            |max, n| match max {
                Some(m) if !number_greater(n, m) => Some(m),
                _ => Some(n),
            },
        );
        newest.retain(|u| u.number.as_deref() == greatest);
    }
    newest.sort_by(|a, b| a.key().cmp(&b.key()));
    let Some(first) = newest.first().copied() else {
        return Selection::None;
    };
    match newest.iter().find(|u| u.entry != first.entry) {
        Some(second) => Selection::Conflict(first, second),
        None => Selection::Chosen(first),
    }
}

/// The status of the certificate at `index` from the CRLs.
fn certificate_status(
    index: usize,
    certificate: &Certificate<'_>,
    issuer: &Issuer<'_, '_>,
    crls: &[Crl<'_>],
    gen_time: Instant,
    reference_time: i64,
) -> Result<CertificateRevocation, VerifyError> {
    let mut rejected = Vec::new();
    let mut usable = Vec::new();
    let mut current_addressed = false;
    for crl in crls {
        let current = crl.reference.source == CrlSource::Current;
        match assess(crl, certificate, issuer) {
            Assessment::NotAddressed => {}
            Assessment::Rejected(cause) => {
                current_addressed |= current && cause != CrlRejection::OutOfScope;
                rejected.push((
                    key(crl),
                    RejectedCrl {
                        crl: crl.reference,
                        cause,
                    },
                ));
            }
            Assessment::Usable(found) => {
                current_addressed |= current;
                usable.push(found);
            }
        }
    }
    usable.sort_by(|a, b| a.key().cmp(&b.key()));

    let candidates: Vec<&Usable<'_, '_>> = usable
        .iter()
        .filter(|u| u.crl.reference.source == CrlSource::Current)
        .collect();
    let selection = select(&candidates);
    let selected: Vec<CrlReference> = match &selection {
        Selection::None => Vec::new(),
        Selection::Chosen(c) => vec![c.crl.reference],
        Selection::Conflict(a, b) => vec![a.crl.reference, b.crl.reference],
    };
    for found in &candidates {
        if !selected.contains(&found.crl.reference) {
            rejected.push((
                found.key(),
                RejectedCrl {
                    crl: found.crl.reference,
                    cause: CrlRejection::NotSelected,
                },
            ));
        }
    }
    rejected.sort_by(|a, b| a.0.cmp(&b.0));
    let rejected = rejected.into_iter().map(|(_, r)| r).collect();

    let archived_at_gen_time = usable
        .iter()
        .filter(|u| u.crl.reference.source != CrlSource::Current)
        .find(|u| {
            Instant::from_seconds(u.this_update) <= gen_time
                && u.next_update
                    .is_some_and(|n| gen_time < Instant::from_seconds(n))
        })
        .map(|u| u.crl.reference);

    let (status, crl, conflict) = match selection {
        Selection::None => {
            let reason = if current_addressed {
                IndeterminateReason::RevocationDataUnverifiable { index }
            } else {
                IndeterminateReason::CurrentRevocationDataMissing { index }
            };
            (RevocationStatus::Unknown(reason), None, None)
        }
        Selection::Conflict(first, second) => (
            RevocationStatus::Unknown(IndeterminateReason::ConflictingRevocationData { index }),
            None,
            Some(RevocationConflict::DifferentStatements {
                first: first.crl.reference,
                second: second.crl.reference,
            }),
        ),
        Selection::Chosen(chosen) => {
            let status = chosen_status(index, chosen, gen_time, reference_time)?;
            (status, Some(chosen.crl.reference), None)
        }
    };

    // W4 over every usable CRL issued by T_ref, also no longer current. An
    // established revocation stays; any other status becomes indeterminate.
    let not_after = time::x509_seconds(&certificate.tbs().validity.not_after);
    let (status, conflict) = match conflict {
        Some(found) => (status, Some(found)),
        None => match w4_conflict(&usable, reference_time, not_after) {
            None => (status, None),
            Some(found) => {
                let status =
                    match status {
                        RevocationStatus::Revoked { .. } | RevocationStatus::Unknown(_) => status,
                        _ => RevocationStatus::Unknown(
                            IndeterminateReason::ConflictingRevocationData { index },
                        ),
                    };
                (status, Some(found))
            }
        },
    };
    Ok(CertificateRevocation {
        status,
        crl,
        conflict,
        archived_at_gen_time,
        rejected,
    })
}

/// The indeterminate reasons of one certificate's result, each exactly once:
/// the reason of its status, then a W4 conflict unless the status already is
/// that conflict. A proven revocation stays without a conflict reason
/// (`rev-conflict-revocation-stays`); `certificate_status` gives no other
/// status a conflict.
fn status_reasons(index: usize, result: &CertificateRevocation) -> Vec<IndeterminateReason> {
    let mut found = match &result.status {
        RevocationStatus::Good { .. }
        | RevocationStatus::RevokedAfterIssuance { .. }
        | RevocationStatus::Revoked { .. } => Vec::new(),
        // `certificate_status` evaluates; a status without a reason must
        // still prevent an established status.
        RevocationStatus::NotEvaluated => {
            vec![IndeterminateReason::RevocationNotEvaluated { index }]
        }
        RevocationStatus::OnHold { .. } => vec![IndeterminateReason::CertificateOnHold { index }],
        RevocationStatus::Unknown(reason) => vec![reason.clone()],
    };
    let conflict = IndeterminateReason::ConflictingRevocationData { index };
    if result.conflict.is_some()
        && matches!(
            result.status,
            RevocationStatus::Good { .. }
                | RevocationStatus::RevokedAfterIssuance { .. }
                | RevocationStatus::Unknown(_)
        )
        && !found.contains(&conflict)
    {
        found.push(conflict);
    }
    found
}

/// The status from the selected CRL: freshness (W1), then its entry for the
/// certificate (W2, G4, G5). `assess` has checked that every time converts
/// (`times_representable`), so the conversions here do not fail.
fn chosen_status(
    index: usize,
    chosen: &Usable<'_, '_>,
    gen_time: Instant,
    reference_time: i64,
) -> Result<RevocationStatus, VerifyError> {
    let fresh = chosen.this_update <= reference_time
        && chosen.next_update.is_some_and(|next| reference_time < next);
    let unknown = |reason| Ok(RevocationStatus::Unknown(reason));
    if !fresh {
        return unknown(IndeterminateReason::RevocationDataNotCurrent { index });
    }
    match chosen.entry {
        // RFC 5280, Section 6.3.3 (l): without every reason covered, an
        // absent entry does not establish the status.
        None if !chosen.all_reasons => {
            unknown(IndeterminateReason::RevocationReasonsNotCovered { index })
        }
        None => Ok(RevocationStatus::Good {
            this_update: time::system_time(chosen.this_update)?,
            next_update: time::system_time(chosen.next_update.unwrap_or(chosen.this_update))?,
        }),
        // A fresh CRL that dates a revocation after T_ref, and so after its
        // own thisUpdate: unclear revocation data.
        Some(entry) if entry.revocation_date > reference_time => {
            unknown(IndeterminateReason::RevocationDataUnverifiable { index })
        }
        Some(Entry {
            revocation_date,
            reason: Some(CrlReason::CertificateHold),
        }) => Ok(RevocationStatus::OnHold {
            revocation_date: time::system_time(revocation_date)?,
        }),
        Some(entry) => revoked(index, entry, gen_time),
    }
}

/// G4 or G5 for a listed certificate (not on hold).
fn revoked(index: usize, entry: Entry, gen_time: Instant) -> Result<RevocationStatus, VerifyError> {
    let revocation_date = time::system_time(entry.revocation_date)?;
    // G4, only for x0: the CRL entry carries reasonCode with a value of the
    // exception of RFC 3161, Section 4, and genTime < revocationDate. An
    // absent reasonCode does not qualify for the exception, unlike explicit `unspecified`.
    let exception = matches!(
        entry.reason,
        Some(
            CrlReason::Unspecified
                | CrlReason::AffiliationChanged
                | CrlReason::Superseded
                | CrlReason::CessationOfOperation
        )
    );
    Ok(match entry.reason {
        Some(reason)
            if index == 0
                && exception
                && gen_time < Instant::from_seconds(entry.revocation_date) =>
        {
            RevocationStatus::RevokedAfterIssuance {
                revocation_date,
                reason,
            }
        }
        reason => RevocationStatus::Revoked {
            revocation_date,
            reason,
        },
    })
}

/// W4 among the usable CRLs (sorted by [`Usable::key`]) with
/// `thisUpdate ≤ T_ref`, also when they are no longer current. The first
/// conflicting pair in that order is reported:
/// - equally recent CRLs with different entries for the certificate;
/// - a CRL X that lists the certificate as revoked by `T_ref` (not on hold),
///   and a newer CRL Y with `thisUpdate(Y) ≤ notAfter` that does not list it
///   (`NotListed`) or lists it differently (`DifferentStatements`).
///
/// An older CRL without the entry, or with a hold, and a newer one with a
/// revocation is no conflict.
fn w4_conflict(
    usable: &[Usable<'_, '_>],
    reference_time: i64,
    not_after: i64,
) -> Option<RevocationConflict> {
    let issued: Vec<&Usable<'_, '_>> = usable
        .iter()
        .filter(|u| u.this_update <= reference_time)
        .collect();
    for (i, x) in issued.iter().enumerate() {
        for (j, y) in issued.iter().enumerate() {
            if i == j {
                continue;
            }
            let different = || RevocationConflict::DifferentStatements {
                first: x.crl.reference,
                second: y.crl.reference,
            };
            if x.same_rank(y) {
                if i < j && x.entry != y.entry {
                    return Some(different());
                }
                continue;
            }
            let later = y.newer_than(x) && y.this_update <= not_after;
            if !later || !x.lists_revoked(reference_time) {
                continue;
            }
            match y.entry {
                None => {
                    return Some(RevocationConflict::NotListed {
                        listing: x.crl.reference,
                        not_listing: y.crl.reference,
                    });
                }
                Some(entry) if Some(entry) != x.entry => return Some(different()),
                Some(_) => {}
            }
        }
    }
    None
}

/// What `crl` says of `certificate`, issued by `issuer`, without any time
/// condition (the matching rule shared by W1 to W5). A CRL of another issuer is
/// not addressed to it. Any decoding error makes the CRL unusable for the
/// certificate.
fn assess<'c, 'a>(
    crl: &'c Crl<'a>,
    certificate: &Certificate<'_>,
    issuer: &Issuer<'_, '_>,
) -> Assessment<'c, 'a> {
    if crl.list.tbs().issuer != certificate.tbs().issuer {
        return Assessment::NotAddressed;
    }
    match assess_addressed(crl, certificate, issuer) {
        Ok(assessment) => assessment,
        Err(error) => Assessment::Rejected(CrlRejection::Undecodable {
            error: Box::new(error),
        }),
    }
}

/// [`assess`] for a CRL of the certificate's issuer. The signature is checked
/// before any of its content is interpreted.
fn assess_addressed<'c, 'a>(
    crl: &'c Crl<'a>,
    certificate: &Certificate<'_>,
    issuer: &Issuer<'_, '_>,
) -> Result<Assessment<'c, 'a>, VerifyError> {
    let list = crl.list.tbs();
    let rejected = |cause| Ok(Assessment::Rejected(cause));
    let key_usage = read_extension::<KeyUsage>(
        Owner::Certificate(issuer.certificate),
        issuer.certificate.extensions(),
        &ID_CE_KEY_USAGE,
    )?;
    if key_usage.is_some_and(|usage| !usage.has(KeyUsage::cRLSign)) {
        return rejected(CrlRejection::IssuerNotCrlSigner);
    }
    // The profile's form of the signature algorithm, which Bouncy Castle's
    // policy cannot express (RSASSA-PSS). A parameter violation makes the CRL
    // undecodable.
    match profile::assess(&crl.list.signature_algorithm, Usage::Signature)? {
        profile::Assessment::Allowed(_) => {}
        refused @ (profile::Assessment::Unsupported
        | profile::Assessment::NullParametersAbsent
        | profile::Assessment::NotAllowed) => {
            return rejected(CrlRejection::SignatureNotVerified {
                error: format!(
                    "profile {}: {refused:?} {}",
                    profile::PROFILE,
                    crl.list.signature_algorithm.algorithm
                ),
            });
        }
    }
    let key = &issuer.certificate.tbs().subject_public_key_info;
    let verified = AnyKeyVerifierProvider::from_spki(key)
        .and_then(|provider| provider.with_policy(profile::verifier_policy()))
        .and_then(|provider| crl.list.verify_signature(&provider));
    if let Err(error) = verified {
        return rejected(CrlRejection::SignatureNotVerified {
            error: format!("{error:?}"),
        });
    }

    fully_decode(list).map_err(|e| asn1_error(&e))?;
    let extensions = list.crl_extensions.as_ref();
    let mut number = None;
    if let Some(extensions) = extensions {
        let owner = Owner::Crl(crl.der);
        if read_extension::<CRLNumber>(owner, Some(extensions), &ID_CE_DELTA_CRL_INDICATOR)?
            .is_some()
        {
            return rejected(CrlRejection::DeltaCrl);
        }
        if let Some(unknown) = extensions
            .unrecognized_critical(&CRL_EXTENSIONS)
            .map_err(|e| pkix_error(&e))?
        {
            return rejected(CrlRejection::UnsupportedCriticalExtension {
                oid: unknown.extn_id.to_string(),
            });
        }
        if let Some(found) =
            read_extension::<CRLNumber>(owner, Some(extensions), &ID_CE_CRL_NUMBER)?
        {
            let octets = found
                .0
                .unsigned_bytes()
                .map_err(|_| VerifyError::MalformedDer { offset: 0 })?;
            let start = octets.iter().position(|b| *b != 0).unwrap_or(octets.len());
            number = Some(octets.get(start..).unwrap_or_default().to_vec());
        }
    }
    let all_reasons = match scope(crl.der, extensions, certificate)? {
        Scope::Rejected(cause) => return rejected(cause),
        Scope::Covered { all_reasons } => all_reasons,
    };

    let this_update = time::x509_seconds(&list.this_update);
    if issuer.in_path {
        let validity = &issuer.certificate.tbs().validity;
        if this_update < time::x509_seconds(&validity.not_before)
            || this_update > time::x509_seconds(&validity.not_after)
        {
            return rejected(CrlRejection::IssuedOutsideIssuerValidity);
        }
    }

    // Every entry is checked, not only the certificate's: an unprocessed
    // critical extension or removeFromCRL makes the whole CRL unusable.
    let serial = certificate.tbs().serial_number.as_bytes();
    let mut entry = None;
    for revoked in list.revoked_certificates() {
        let revoked = revoked.map_err(|e| pkix_error(&e))?;
        let extensions = revoked.crl_entry_extensions.as_ref();
        if let Some(extensions) = extensions
            && let Some(unknown) = extensions
                .unrecognized_critical(&ENTRY_EXTENSIONS)
                .map_err(|e| pkix_error(&e))?
        {
            return rejected(CrlRejection::UnsupportedCriticalExtension {
                oid: unknown.extn_id.to_string(),
            });
        }
        let reason =
            read_extension::<CRLReason>(Owner::Crl(crl.der), extensions, &ID_CE_CRL_REASONS)?
                .map(CrlReason::from);
        if reason == Some(CrlReason::RemoveFromCrl) {
            return rejected(CrlRejection::RemoveFromCrlEntry);
        }
        if entry.is_none() && revoked.user_certificate.as_bytes() == serial {
            entry = Some(Entry {
                revocation_date: time::x509_seconds(&revoked.revocation_date),
                reason,
            });
        }
    }
    let next_update = list.next_update.as_ref().map(time::x509_seconds);
    // The status reports these times as `SystemTime`: a time that it cannot
    // represent makes the CRL unusable instead of ending the run.
    if !times_representable(this_update, next_update, entry.as_ref(), time::system_time) {
        return rejected(CrlRejection::TimeOutOfRange);
    }
    Ok(Assessment::Usable(Usable {
        crl,
        this_update,
        next_update,
        number,
        all_reasons,
        entry,
    }))
}

/// Whether `convert` represents every CRL time that a status reports:
/// `thisUpdate`, `nextUpdate` and the certificate's `revocationDate`.
fn times_representable(
    this_update: i64,
    next_update: Option<i64>,
    entry: Option<&Entry>,
    convert: fn(i64) -> Result<SystemTime, VerifyError>,
) -> bool {
    [
        Some(this_update),
        next_update,
        entry.map(|entry| entry.revocation_date),
    ]
    .into_iter()
    .flatten()
    .all(|seconds| convert(seconds).is_ok())
}

/// Whether a CRL covers a certificate.
enum Scope {
    Rejected(CrlRejection),
    /// In scope; `all_reasons` tells whether for every reason.
    Covered {
        all_reasons: bool,
    },
}

/// The scope of a CRL for `certificate` (RFC 5280, Section 6.3.3 (b), (d)).
///
/// The `issuingDistributionPoint`, if present, must not exclude the
/// certificate. Its distribution point name must equal a full name of a
/// distribution point of the certificate that names no CRL issuer, or, if the
/// certificate has no `cRLDistributionPoints`, its issuer. The reasons the CRL
/// covers are those of the certificate's matching distribution points (every
/// one of them if the IDP has no name): all, if one of them has no `reasons`
/// or their union is every reason; all, too, if the certificate has no
/// `cRLDistributionPoints`.
fn scope(
    crl_der: &[u8],
    extensions: Option<&Extensions<'_>>,
    certificate: &Certificate<'_>,
) -> Result<Scope, VerifyError> {
    let point = read_extension::<IssuingDistributionPoint>(
        Owner::Crl(crl_der),
        extensions,
        &ID_CE_ISSUING_DISTRIBUTION_POINT,
    )?;
    let owner = Owner::Certificate(certificate);
    let certificate_extensions = certificate.extensions();
    let points = read_extension::<CRLDistributionPoints>(
        owner,
        certificate_extensions,
        &ID_CE_CRL_DISTRIBUTION_POINTS,
    )?;
    // Both extensions have now been decoded through every DistributionPointName,
    // GeneralName (including cRLIssuer), RDN and attribute, even for relative
    // names. Only now may scope checks short-circuit.
    let mut idp_names = None;
    if let Some(point) = point {
        if point.indirect_crl
            || point.only_some_reasons.is_some()
            || point.only_contains_attribute_certs
        {
            return Ok(Scope::Rejected(CrlRejection::ScopeNotSupported));
        }
        let is_ca = read_extension::<BasicConstraints>(
            owner,
            certificate_extensions,
            &ID_CE_BASIC_CONSTRAINTS,
        )?
        .is_some_and(|basic| basic.is_ca());
        if (point.only_contains_user_certs && is_ca) || (point.only_contains_ca_certs && !is_ca) {
            return Ok(Scope::Rejected(CrlRejection::OutOfScope));
        }
        match &point.distribution_point {
            None => {}
            Some(DistributionPointName::NameRelativeToCRLIssuer(_)) => {
                return Ok(Scope::Rejected(CrlRejection::ScopeNotSupported));
            }
            Some(DistributionPointName::FullName(names)) => {
                let mut decoded = Vec::new();
                for name in names.iter() {
                    decoded.push(name.map_err(|e| asn1_error(&e))?);
                }
                idp_names = Some(decoded);
            }
        }
    }

    let Some(points) = points else {
        let issuer = GeneralName::DirectoryName(certificate.tbs().issuer.clone());
        if idp_names.is_some_and(|names| !names.contains(&issuer)) {
            return Ok(Scope::Rejected(CrlRejection::OutOfScope));
        }
        return Ok(Scope::Covered { all_reasons: true });
    };
    let mut matched = false;
    let mut reasons = 0u16;
    for point in points.iter() {
        let point = point.map_err(|e| asn1_error(&e))?;
        if point.crl_issuer.is_some() {
            continue;
        }
        if let Some(names) = &idp_names {
            let mut matches = false;
            for name in point.full_names() {
                matches |= names.contains(&name.map_err(|e| pkix_error(&e))?);
            }
            if !matches {
                continue;
            }
        }
        matched = true;
        reasons |= point
            .reasons
            .as_ref()
            .map_or(ALL_REASONS, ReasonFlags::bits);
    }
    if idp_names.is_some() && !matched {
        return Ok(Scope::Rejected(CrlRejection::OutOfScope));
    }
    Ok(Scope::Covered {
        all_reasons: matched && reasons & ALL_REASONS == ALL_REASONS,
    })
}

/// The encoding an extension belongs to, for the offsets of its errors.
#[derive(Clone, Copy)]
enum Owner<'x, 'a> {
    /// A CRL and its encoding.
    Crl(&'x [u8]),
    /// A certificate of the path or the trust anchor.
    Certificate(&'x Certificate<'a>),
}

impl Owner<'_, '_> {
    /// The offset of `part` from the start of the encoding.
    fn offset_of(self, part: &[u8]) -> Option<u64> {
        match self {
            Owner::Crl(der) => position(der, part),
            Owner::Certificate(certificate) => certificate_offset(certificate, part),
        }
    }
}

/// The offset of `part`, a slice of the `tbsCertificate` of `certificate`,
/// from the start of the certificate: the length of the certificate's
/// SEQUENCE header, from its encoded length, plus its position in
/// `tbsCertificate`, which directly follows that header.
fn certificate_offset(certificate: &Certificate<'_>, part: &[u8]) -> Option<u64> {
    let total = certificate.encoded_len().ok()?;
    let header = (2..=6usize).find(|h| {
        total
            .checked_sub(*h)
            .is_some_and(|content| header_len(Tag::SEQUENCE, true, content) == *h)
    })?;
    let within = position(certificate.tbs_raw(), part)?;
    u64::try_from(header).ok()?.checked_add(within)
}

/// Fully decode a typed extension before any lookup or scope decision.
/// Start the DER reader at the value's position in the CRL or certificate
/// so even deeply nested collection errors retain their absolute offsets.
fn read_extension<'a, T: Decode<'a> + Encode>(
    owner: Owner<'_, '_>,
    extensions: Option<&Extensions<'a>>,
    id: &OID<'_>,
) -> Result<Option<T>, VerifyError> {
    let Some(extensions) = extensions else {
        return Ok(None);
    };
    let Some(extension) = extensions.get(id).map_err(|e| pkix_error(&e))? else {
        return Ok(None);
    };
    let bytes = extension.extn_value.as_bytes();
    let base = owner
        .offset_of(bytes)
        .ok_or(VerifyError::MalformedDer { offset: 0 })?;
    let mut reader = SliceReader::with_base(bytes, base, &Config::DER);
    let value = reader.read::<T>().map_err(|e| asn1_error(&e))?;
    reader.finish().map_err(|e| asn1_error(&e))?;
    fully_decode(&value).map_err(|e| asn1_error(&e))?;
    Ok(Some(value))
}

/// The position of `part` within `whole`, if it is a subslice of it.
fn position(whole: &[u8], part: &[u8]) -> Option<u64> {
    let start = (part.as_ptr() as usize).checked_sub(whole.as_ptr() as usize)?;
    let end = start.checked_add(part.len())?;
    (end <= whole.len())
        .then_some(start)
        .and_then(|s| u64::try_from(s).ok())
}

#[cfg(test)]
mod tests {
    //! Classification of revocation results; the revocation rules themselves
    //! are covered by the vectors in `testvectors/tsp/vectors/`.

    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    fn result(status: RevocationStatus) -> CertificateReport {
        CertificateReport {
            certificate: Vec::new(),
            revocation: Some(CertificateRevocation {
                status,
                crl: None,
                conflict: None,
                archived_at_gen_time: None,
                rejected: Vec::new(),
            }),
        }
    }

    fn good() -> RevocationStatus {
        RevocationStatus::Good {
            this_update: UNIX_EPOCH,
            next_update: UNIX_EPOCH + Duration::from_secs(1),
        }
    }

    fn after_issuance() -> RevocationStatus {
        RevocationStatus::RevokedAfterIssuance {
            revocation_date: UNIX_EPOCH,
            reason: CrlReason::Superseded,
        }
    }

    /// The `RevocationNotEvaluated` indices that `unestablished` registers.
    fn unestablished_indices(length: usize, reports: &[CertificateReport]) -> Vec<usize> {
        let mut reasons = Reasons::default();
        let missing = unestablished(length, reports, &mut reasons);
        let indices: Vec<usize> = reasons
            .as_slice()
            .iter()
            .map(|reason| match reason {
                IndeterminateReason::RevocationNotEvaluated { index } => *index,
                other => panic!("unexpected reason {other:?}"),
            })
            .collect();
        assert_eq!(missing.is_some(), !indices.is_empty());
        indices
    }

    #[test]
    fn good_path_and_revoked_after_issuance_of_x0_are_established() {
        assert!(unestablished_indices(2, &[result(good()), result(good())]).is_empty());
        assert!(unestablished_indices(2, &[result(after_issuance()), result(good())]).is_empty());
    }

    #[test]
    fn any_other_result_is_not_established() {
        // RevokedAfterIssuance only for x0.
        assert_eq!(
            unestablished_indices(2, &[result(good()), result(after_issuance())]),
            [1]
        );
        assert_eq!(
            unestablished_indices(1, &[result(RevocationStatus::NotEvaluated)]),
            [0]
        );
        // A missing result, for a certificate or as a whole.
        let mut missing = result(good());
        missing.revocation = None;
        assert_eq!(unestablished_indices(2, &[result(good()), missing]), [1]);
        assert_eq!(unestablished_indices(2, &[result(good())]), [1]);
        // A conflict, even with a positive status.
        let mut conflict = result(good());
        if let Some(revocation) = conflict.revocation.as_mut() {
            revocation.conflict = Some(RevocationConflict::DifferentStatements {
                first: CrlReference {
                    source: CrlSource::Current,
                    index: 0,
                },
                second: CrlReference {
                    source: CrlSource::Current,
                    index: 1,
                },
            });
        }
        assert_eq!(unestablished_indices(1, &[conflict]), [0]);
    }

    fn with_conflict(status: RevocationStatus) -> CertificateRevocation {
        CertificateRevocation {
            status,
            crl: None,
            conflict: Some(RevocationConflict::DifferentStatements {
                first: CrlReference {
                    source: CrlSource::Current,
                    index: 0,
                },
                second: CrlReference {
                    source: CrlSource::Current,
                    index: 1,
                },
            }),
            archived_at_gen_time: None,
            rejected: Vec::new(),
        }
    }

    #[test]
    fn a_conflict_is_one_reason() {
        // `certificate_status` turns a conflict into this status: the reason
        // comes once, before any deduplication by `Reasons`.
        let conflict = IndeterminateReason::ConflictingRevocationData { index: 1 };
        let result = with_conflict(RevocationStatus::Unknown(conflict.clone()));
        assert_eq!(status_reasons(1, &result), std::slice::from_ref(&conflict));
        // Another reason of the status comes first, the conflict after it.
        let not_current = IndeterminateReason::RevocationDataNotCurrent { index: 1 };
        let result = with_conflict(RevocationStatus::Unknown(not_current.clone()));
        assert_eq!(status_reasons(1, &result), [not_current, conflict.clone()]);
        assert_eq!(status_reasons(1, &with_conflict(good())), [conflict]);
    }

    #[test]
    fn a_positive_status_or_a_revocation_has_no_reason() {
        let Some(good) = result(good()).revocation else {
            panic!("no revocation result");
        };
        assert!(status_reasons(0, &good).is_empty());
        let revoked = with_conflict(RevocationStatus::Revoked {
            revocation_date: UNIX_EPOCH,
            reason: None,
        });
        assert!(status_reasons(0, &revoked).is_empty());
    }

    /// A conversion that fails for times before 1970, as `SystemTime` can on
    /// other platforms; on Linux every `i64` converts.
    fn only_after_epoch(seconds: i64) -> Result<SystemTime, VerifyError> {
        if seconds < 0 {
            Err(VerifyError::TimeOutOfRange)
        } else {
            time::system_time(seconds)
        }
    }

    #[test]
    fn representable_crl_times_are_accepted() {
        let entry = Entry {
            revocation_date: 50,
            reason: None,
        };
        assert!(times_representable(
            0,
            Some(100),
            Some(&entry),
            only_after_epoch
        ));
        assert!(times_representable(0, None, None, time::system_time));
    }

    #[test]
    fn an_unrepresentable_crl_time_makes_the_crl_unusable() {
        let entry = |revocation_date| Entry {
            revocation_date,
            reason: None,
        };
        assert!(!times_representable(-1, Some(100), None, only_after_epoch));
        assert!(!times_representable(0, Some(-1), None, only_after_epoch));
        assert!(!times_representable(
            0,
            Some(100),
            Some(&entry(-1)),
            only_after_epoch
        ));
    }
}
