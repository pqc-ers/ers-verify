//! Test offline verification exclusively with the executable vectors in
//! `testvectors/tsp/vectors/`, each naming its rule, case and expected result.
//! See `testvectors/generate.ps1` for the format and generation procedure.
//!
//! Every verdict carries a report. For every vector, whatever the verdict,
//! the report must hold exactly the expected indeterminate reasons
//! (`reasons`, none if absent), the revocation result of each certificate of
//! the chosen path (`revocation`, none if absent), the discarded CRLs and
//! certificates with their fingerprints, the ignored `TSTInfo` extensions,
//! the deviations from the TR-ESOR profile (`tr_esor`), and the TSA
//! certificate x0 with its identity status; `trust_anchor`,
//! `path`, `gen_time`, `accuracy` and `hashtree_algorithm` (the algorithm of
//! the evaluated hash tree, by name) are compared where the vector gives
//! them. `check_verdict` checks invariants of every verdict and report
//! independently of these fields.

// Tests may panic. The workspace restrictions apply to library code.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{error_details, error_name, fields, from_hex};
use ers_verify::{
    Accuracy, AlgorithmHint, CertificateRevocation, CertificateSource, CrlReference, CrlRejection,
    CrlSource, IdentityStatus, IndeterminateReason, Instant, RejectedCrl, Rejection,
    RevocationConflict, RevocationStatus, TrEsorDeviation, TrustAnchorStore, TsaPolicyRule,
    ValidReport, Verdict, VerificationReport, VerifyInput, verdict, verify_evidence_record,
};

#[derive(Default)]
struct TestVector {
    case: String,
    document: Vec<u8>,
    record: Vec<u8>,
    verification_time: Option<SystemTime>,
    anchors: Vec<(String, TsaPolicyRule)>,
    extra_certificates: Vec<String>,
    current_crls: Vec<String>,
    archived_crls: Vec<String>,
    expect: String,
    detail: Option<String>,
    reasons: Vec<String>,
    trust_anchor: Option<String>,
    path: Vec<String>,
    embedded_crls: Vec<String>,
    revocation: Option<Vec<String>>,
    discarded: Option<String>,
    discarded_certificates: Option<String>,
    ignored_tst_info_extensions: Option<String>,
    tr_esor: Option<String>,
    gen_time: Option<String>,
    accuracy: Option<String>,
    tsa_certificate: Option<String>,
    hashtree_algorithm: Option<String>,
}

/// Format a reason as in the `reasons` field: its name and stable fields.
/// The original error text of `SignatureNotVerifiable` is not compared.
fn reason_text(reason: &IndeterminateReason) -> String {
    match reason {
        IndeterminateReason::Unsupported { oid } => format!("Unsupported oid={oid}"),
        IndeterminateReason::NullParametersAbsent { oid } => {
            format!("NullParametersAbsent oid={oid}")
        }
        IndeterminateReason::SignatureNotVerifiable { error } => {
            assert!(!error.is_empty(), "original error is missing");
            "SignatureNotVerifiable".to_string()
        }
        IndeterminateReason::TsaNameNotConfirmed => "TsaNameNotConfirmed".to_string(),
        IndeterminateReason::PathNotVerifiable { error } => {
            assert!(!error.is_empty(), "original error is missing");
            "PathNotVerifiable".to_string()
        }
        IndeterminateReason::EssPathRestrictionsNotSupported => {
            "EssPathRestrictionsNotSupported".to_string()
        }
        IndeterminateReason::NoTrustedPath => "NoTrustedPath".to_string(),
        IndeterminateReason::PathAlgorithmRejected { hint } => match hint {
            Some(AlgorithmHint::Unsupported { oid }) => {
                format!("PathAlgorithmRejected Unsupported oid={oid}")
            }
            Some(AlgorithmHint::NotAllowed { oid }) => {
                format!("PathAlgorithmRejected NotAllowed oid={oid}")
            }
            None => "PathAlgorithmRejected".to_string(),
        },
        IndeterminateReason::X0NotBound { violation } => {
            let details = error_details(violation);
            format!("X0NotBound {} {details}", error_name(violation))
                .trim_end()
                .to_string()
        }
        IndeterminateReason::CertificatePathRejected { index, failure } => {
            format!("CertificatePathRejected {failure:?} index={index}")
        }
        IndeterminateReason::CurrentRevocationDataMissing { index } => {
            format!("CurrentRevocationDataMissing index={index}")
        }
        IndeterminateReason::RevocationDataNotCurrent { index } => {
            format!("RevocationDataNotCurrent index={index}")
        }
        IndeterminateReason::RevocationDataUnverifiable { index } => {
            format!("RevocationDataUnverifiable index={index}")
        }
        IndeterminateReason::CertificateOnHold { index } => {
            format!("CertificateOnHold index={index}")
        }
        IndeterminateReason::RevocationReasonsNotCovered { index } => {
            format!("RevocationReasonsNotCovered index={index}")
        }
        IndeterminateReason::ConflictingRevocationData { index } => {
            format!("ConflictingRevocationData index={index}")
        }
        IndeterminateReason::TstInfoCriticalExtensionNotSupported { oid } => {
            format!("TstInfoCriticalExtensionNotSupported oid={oid}")
        }
        IndeterminateReason::UnsortedSignedDataSet { field } => {
            format!("UnsortedSignedDataSet field={}", field.name())
        }
        IndeterminateReason::SignedDataChoiceNotSupported { field, index } => {
            format!(
                "SignedDataChoiceNotSupported field={} index={index}",
                field.name()
            )
        }
        IndeterminateReason::SignedDataChoiceMalformed { field, index } => {
            format!(
                "SignedDataChoiceMalformed field={} index={index}",
                field.name()
            )
        }
        IndeterminateReason::RenewalNotSupported { chains, timestamps } => {
            format!("RenewalNotSupported chains={chains} timestamps={timestamps}")
        }
        IndeterminateReason::EncryptionInfoNotSupported => "EncryptionInfoNotSupported".to_string(),
        IndeterminateReason::DocumentNotReadable { kind } => {
            format!("DocumentNotReadable kind={kind:?}")
        }
        IndeterminateReason::TsaCertificateNotFound => "TsaCertificateNotFound".to_string(),
        IndeterminateReason::TsaCertificateNotMatched => "TsaCertificateNotMatched".to_string(),
        IndeterminateReason::SigningCertificateMismatchNotVerified => {
            "SigningCertificateMismatchNotVerified".to_string()
        }
        IndeterminateReason::GenTimeAfterReferenceTime {
            gen_time,
            reference_time,
        } => format!(
            "GenTimeAfterReferenceTime gen_time={} reference_time={}",
            format_instant(*gen_time),
            format_instant(*reference_time)
        ),
        IndeterminateReason::TimeOutOfRange => "TimeOutOfRange".to_string(),
        IndeterminateReason::TimestampReportMissing => "TimestampReportMissing".to_string(),
        IndeterminateReason::RevocationNotEvaluated { index } => {
            format!("RevocationNotEvaluated index={index}")
        }
    }
}

/// Format a point in time as `YYYY-MM-DDTHH:MM:SS[.f]Z` (UTC), with the
/// fraction of a second without trailing zeros.
fn format_time(time: SystemTime) -> String {
    format_instant(instant(time))
}

/// The exact instant of `time`, which is not before 1970.
fn instant(time: SystemTime) -> Instant {
    let since_epoch = time.duration_since(UNIX_EPOCH).unwrap();
    Instant::new(
        i64::try_from(since_epoch.as_secs()).unwrap(),
        since_epoch.subsec_nanos(),
    )
    .unwrap()
}

/// [`format_time`] for an exact instant (not before 1970), with all nine
/// digits, independent of the `Display` of `Instant`.
fn format_instant(time: Instant) -> String {
    let seconds = time.seconds();
    assert!(seconds >= 0, "instant before 1970");
    let fraction = match time.nanos() {
        0 => String::new(),
        nanos => format!(".{nanos:09}").trim_end_matches('0').to_string(),
    };
    let (days, rest) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    // Civil from days (H. Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}{fraction}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

/// The artefact name of a CRL of the vector.
fn crl_name(v: &TestVector, crl: CrlReference) -> String {
    let names = match crl.source {
        CrlSource::Embedded => &v.embedded_crls,
        CrlSource::Archived => &v.archived_crls,
        CrlSource::Current => &v.current_crls,
    };
    names
        .get(crl.index)
        .unwrap_or_else(|| panic!("no CRL for {crl:?}"))
        .clone()
}

/// Format the revocation result of a certificate as in the `revocation`
/// field: status, the CRL used (`crl=`), the W5 CRL (`gen=`) and the CRLs
/// not used with their cause (`rejected=`).
fn revocation_text(v: &TestVector, result: &CertificateRevocation) -> String {
    let mut text = match &result.status {
        RevocationStatus::Good {
            this_update,
            next_update,
        } => {
            assert!(
                this_update < next_update,
                "Good without a validity interval"
            );
            "Good".to_string()
        }
        RevocationStatus::RevokedAfterIssuance {
            revocation_date,
            reason,
        } => format!(
            "RevokedAfterIssuance {reason:?} date={}",
            format_time(*revocation_date)
        ),
        RevocationStatus::Revoked {
            revocation_date,
            reason,
        } => {
            let reason = reason.map_or("no-reason".to_string(), |r| format!("{r:?}"));
            format!("Revoked {reason} date={}", format_time(*revocation_date))
        }
        RevocationStatus::OnHold { revocation_date } => {
            format!("OnHold date={}", format_time(*revocation_date))
        }
        RevocationStatus::Unknown(reason) => format!("Unknown {}", reason_text(reason)),
        RevocationStatus::NotEvaluated => "NotEvaluated".to_string(),
    };
    if let Some(crl) = result.crl {
        text.push_str(&format!(" crl={}", crl_name(v, crl)));
    }
    match result.conflict {
        Some(RevocationConflict::NotListed {
            listing,
            not_listing,
        }) => text.push_str(&format!(
            " conflict=NotListed({},{})",
            crl_name(v, listing),
            crl_name(v, not_listing)
        )),
        Some(RevocationConflict::DifferentStatements { first, second }) => {
            text.push_str(&format!(
                " conflict=DifferentStatements({},{})",
                crl_name(v, first),
                crl_name(v, second)
            ));
        }
        None => {}
    }
    if let Some(crl) = result.archived_at_gen_time {
        text.push_str(&format!(" gen={}", crl_name(v, crl)));
    }
    if !result.rejected.is_empty() {
        text.push_str(&format!(
            " rejected={}",
            rejected_text(v, &result.rejected, ",")
        ));
    }
    text
}

/// Format CRLs not used, each as `<file>:<cause>`, joined by `separator`.
fn rejected_text(v: &TestVector, rejected: &[RejectedCrl], separator: &str) -> String {
    let texts: Vec<String> = rejected
        .iter()
        .map(|r| {
            let cause = match &r.cause {
                CrlRejection::SignatureNotVerified { error } => {
                    assert!(!error.is_empty(), "original error is missing");
                    "SignatureNotVerified".to_string()
                }
                CrlRejection::UnsupportedCriticalExtension { oid } => {
                    format!("UnsupportedCriticalExtension({oid})")
                }
                CrlRejection::Undecodable { error } => {
                    let details = error_details(error);
                    let details = if details.is_empty() {
                        String::new()
                    } else {
                        format!(" {details}")
                    };
                    format!("Undecodable({}{details})", error_name(error))
                }
                other => format!("{other:?}"),
            };
            format!("{}:{cause}", crl_name(v, r.crl))
        })
        .collect();
    texts.join(separator)
}

/// The chosen path of the report, if any.
fn chosen_path(report: &VerificationReport) -> Option<&ers_verify::PathReport> {
    report.timestamp.as_ref().and_then(|t| t.path.as_ref())
}

/// With `revocation`, the report must hold the revocation result of each
/// certificate of the chosen path, x0 first; without, it holds none.
fn check_revocation(context: &str, v: &TestVector, report: &VerificationReport) {
    let certificates = chosen_path(report)
        .map(|p| p.certificates.as_slice())
        .unwrap_or_default();
    let Some(expected) = &v.revocation else {
        assert!(
            certificates.iter().all(|c| c.revocation.is_none()),
            "{context}: revocation results without expectation"
        );
        return;
    };
    let collected: Vec<String> = certificates
        .iter()
        .map(|c| {
            let result = c
                .revocation
                .as_ref()
                .unwrap_or_else(|| panic!("{context}: certificate without revocation result"));
            revocation_text(v, result)
        })
        .collect();
    assert_eq!(&collected, expected, "{context}: revocation");
}

/// The last verification time that `ers-verify` supports,
/// 9999-12-31T23:59:59Z.
const LAST_SUPPORTED_TIME: u64 = 253_402_300_799;

/// `T_ref` for `verification_time`: its whole-second floor, or `None` outside
/// the supported range.
fn expected_reference_time(verification_time: SystemTime) -> Option<SystemTime> {
    let since_epoch = verification_time.duration_since(UNIX_EPOCH).ok()?;
    (since_epoch <= Duration::from_secs(LAST_SUPPORTED_TIME))
        .then(|| UNIX_EPOCH + Duration::from_secs(since_epoch.as_secs()))
}

/// With `gen_time` and `accuracy`, the time-stamp report must name exactly
/// these values. Every report with a time-stamp names `T_ref` as the
/// verification time truncated to the second, or none out of range.
fn check_timestamp(context: &str, v: &TestVector, report: &VerificationReport) {
    let Some(timestamp) = &report.timestamp else {
        assert!(
            v.gen_time.is_none() && v.accuracy.is_none(),
            "{context}: time-stamp values without a time-stamp report"
        );
        return;
    };
    assert_eq!(
        timestamp.reference_time,
        expected_reference_time(report.verification_time).map(instant),
        "{context}: reference time"
    );
    if let Some(expected) = &v.gen_time {
        assert_eq!(
            &format_instant(timestamp.gen_time),
            expected,
            "{context}: genTime"
        );
    }
    if let Some(expected) = &v.accuracy {
        let accuracy = match timestamp.accuracy {
            Accuracy::Known(duration) => format!("{duration:?}"),
            Accuracy::Unknown => "unknown".to_string(),
        };
        assert_eq!(&accuracy, expected, "{context}: accuracy");
    }
}

/// With `ignored_tst_info_extensions`, the report must name exactly these
/// non-critical `TSTInfo` extensions (dotted OIDs, `, `-separated, in encoded
/// order); without, there are none.
fn check_ignored_extensions(context: &str, v: &TestVector, report: &VerificationReport) {
    let collected = report.ignored_tst_info_extensions.join(", ");
    let expected = v.ignored_tst_info_extensions.clone().unwrap_or_default();
    assert_eq!(collected, expected, "{context}: ignored TSTInfo extensions");
}

/// With `tr_esor`, the report must name exactly these deviations from the
/// TR-ESOR profile (`; `-separated, in report order); without, there are
/// none.
fn check_tr_esor(context: &str, v: &TestVector, report: &VerificationReport) {
    let collected: Vec<String> = report
        .tr_esor_deviations
        .iter()
        .map(|deviation| match deviation {
            TrEsorDeviation::CryptoInfosPresent => "CryptoInfosPresent".to_string(),
            TrEsorDeviation::ArchiveTimeStampAttributesPresent => {
                "ArchiveTimeStampAttributesPresent".to_string()
            }
            TrEsorDeviation::SignerIdentifierNotIssuerSerial => {
                "SignerIdentifierNotIssuerSerial".to_string()
            }
            TrEsorDeviation::SignerDigestAlgorithmNotListed { oid } => {
                format!("SignerDigestAlgorithmNotListed oid={oid}")
            }
            TrEsorDeviation::SignedAttributeNotInProfile { oid } => {
                format!("SignedAttributeNotInProfile oid={oid}")
            }
            TrEsorDeviation::SigningCertificateV2Missing => {
                "SigningCertificateV2Missing".to_string()
            }
            TrEsorDeviation::UnsignedAttributesPresent => "UnsignedAttributesPresent".to_string(),
            TrEsorDeviation::FirstPartialHashtreeSingleValue => {
                "FirstPartialHashtreeSingleValue".to_string()
            }
            TrEsorDeviation::EmbeddedRevocationDataMissing { index } => {
                format!("EmbeddedRevocationDataMissing index={index}")
            }
            TrEsorDeviation::EmbeddedRevocationReasonsNotCovered { index } => {
                format!("EmbeddedRevocationReasonsNotCovered index={index}")
            }
            TrEsorDeviation::TrustAnchorNotEmbedded => "TrustAnchorNotEmbedded".to_string(),
        })
        .collect();
    let expected = v.tr_esor.clone().unwrap_or_default();
    assert_eq!(
        collected.join("; "),
        expected,
        "{context}: TR-ESOR deviations"
    );
}

/// With `discarded`, the report must name the CRLs that do not decode, with
/// their cause; without, there are none.
fn check_discarded(context: &str, v: &TestVector, report: &VerificationReport) {
    let discarded = chosen_path(report)
        .map(|p| p.discarded_crls.as_slice())
        .unwrap_or_default();
    let collected = rejected_text(v, discarded, "; ");
    let expected = v.discarded.clone().unwrap_or_default();
    assert_eq!(collected, expected, "{context}: discarded CRLs");
}

/// With `discarded_certificates`, the report must name these candidate
/// certificates as discarded, "; "-separated in report order:
/// `embedded <index>:<error>[ <details>] sha256=<hex>` for an element of
/// `SignedData.certificates`, `extra <file>:<error>[ <details>] sha256=<hex>`
/// for an extra certificate, with the SHA-256 fingerprint of the element's
/// encoding. Without the line, there are none.
fn check_discarded_certificates(context: &str, v: &TestVector, report: &VerificationReport) {
    let collected: Vec<String> = report
        .discarded_certificates
        .iter()
        .map(|d| {
            let source = match d.source {
                CertificateSource::Embedded => format!("embedded {}", d.index),
                CertificateSource::Extra => {
                    let file = v
                        .extra_certificates
                        .get(d.index)
                        .unwrap_or_else(|| panic!("{context}: no extra certificate {}", d.index));
                    format!("extra {file}")
                }
            };
            let error = format!("{} {}", error_name(&d.error), error_details(&d.error));
            let sha256: String = d.sha256.iter().map(|b| format!("{b:02x}")).collect();
            format!("{source}:{} sha256={sha256}", error.trim_end())
        })
        .collect();
    let expected = v.discarded_certificates.clone().unwrap_or_default();
    assert_eq!(
        collected.join("; "),
        expected,
        "{context}: discarded certificates"
    );
}

/// The report must name x0 and the status of its identity as
/// `tsa_certificate` does: `Established <file>`, `Candidate <file>`,
/// `NoneSelected`, or `NoTimestampReport` for a report without a time-stamp.
/// Where a path exists, x0 is its first certificate.
fn check_tsa_certificate(context: &str, v: &TestVector, report: &VerificationReport) {
    let expected = v
        .tsa_certificate
        .as_deref()
        .unwrap_or_else(|| panic!("{context}: tsa_certificate is missing"));
    let (status, file) = match expected.split_once(' ') {
        Some((status, file)) => (status, Some(file)),
        None => (expected, None),
    };
    let Some(timestamp) = &report.timestamp else {
        assert_eq!(
            expected, "NoTimestampReport",
            "{context}: no time-stamp report"
        );
        return;
    };
    let x0 = &timestamp.tsa_certificate;
    let expected_status = match status {
        "Established" => IdentityStatus::Established,
        "Candidate" => IdentityStatus::Candidate,
        "NoneSelected" => IdentityStatus::NoneSelected,
        other => panic!("{context}: unexpected tsa_certificate {other}"),
    };
    assert_eq!(x0.status(), expected_status, "{context}: status of x0");
    assert!(
        x0.certificate() == file.map(artefact).as_deref(),
        "{context}: x0 is not {}",
        file.unwrap_or("absent")
    );
    if let Some(path) = &timestamp.path {
        assert_ne!(x0.status(), IdentityStatus::NoneSelected, "{context}");
        assert!(
            x0.certificate() == path.certificates.first().map(|c| c.certificate.as_slice()),
            "{context}: x0 is not the first certificate of the path"
        );
    }
}

/// Parse `YYYY-MM-DDTHH:MM:SSZ` (UTC), as `verification_time` is given.
fn parse_time(text: &str) -> SystemTime {
    assert!(
        text.len() == 20 && text.ends_with('Z'),
        "invalid time {text}"
    );
    let num = |range: std::ops::Range<usize>| text[range].parse::<i64>().unwrap();
    let (year, month, day) = (num(0..4), num(5..7), num(8..10));
    let seconds = num(11..13) * 3600 + num(14..16) * 60 + num(17..19);
    // Days since 1970-01-01 in the proleptic Gregorian calendar.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    UNIX_EPOCH + Duration::from_secs(u64::try_from(days * 86_400 + seconds).unwrap())
}

fn parse_anchor(value: &str) -> (String, TsaPolicyRule) {
    let (file, policy) = value.split_once(" policy=").expect("anchor without policy");
    let rule = match policy {
        "any" => TsaPolicyRule::AnyAcknowledged,
        list => TsaPolicyRule::OneOf(list.split(',').map(str::to_string).collect()),
    };
    (file.to_string(), rule)
}

fn parse(text: &str) -> TestVector {
    let mut v = TestVector::default();
    for (key, value) in fields(text) {
        match key {
            "case" => v.case = value.to_string(),
            "rule" => {}
            "document" => v.document = from_hex(value),
            "record" => v.record = from_hex(value),
            "verification_time" => v.verification_time = Some(parse_time(value)),
            "anchor" => v.anchors.push(parse_anchor(value)),
            "extra_certificate" => v.extra_certificates.push(value.to_string()),
            "current_crl" => v.current_crls.push(value.to_string()),
            "archived_crl" => v.archived_crls.push(value.to_string()),
            "expect" => v.expect = value.to_string(),
            "detail" => v.detail = Some(value.to_string()),
            "reasons" => v.reasons = value.split("; ").map(str::to_string).collect(),
            "trust_anchor" => v.trust_anchor = Some(value.to_string()),
            "path" => v.path = value.split(", ").map(str::to_string).collect(),
            "embedded_crl" => v.embedded_crls.push(value.to_string()),
            "discarded" => v.discarded = Some(value.to_string()),
            "discarded_certificates" => {
                v.discarded_certificates = Some(value.to_string());
            }
            "ignored_tst_info_extensions" => {
                v.ignored_tst_info_extensions = Some(value.to_string());
            }
            "tr_esor" => v.tr_esor = Some(value.to_string()),
            "gen_time" => v.gen_time = Some(value.to_string()),
            "accuracy" => v.accuracy = Some(value.to_string()),
            "tsa_certificate" => v.tsa_certificate = Some(value.to_string()),
            "hashtree_algorithm" => v.hashtree_algorithm = Some(value.to_string()),
            "revocation" => {
                v.revocation = Some(value.split("; ").map(str::to_string).collect());
            }
            other => panic!("unknown key '{other}'"),
        }
    }
    assert!(!v.case.is_empty(), "case is missing");
    assert!(!v.record.is_empty(), "record is missing");
    assert!(!v.expect.is_empty(), "expect is missing");
    v
}

/// Read a DER artefact of `testvectors/tsp/`. Test code may use the file system.
fn artefact(name: &str) -> Vec<u8> {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "testvectors", "tsp", name]
        .iter()
        .collect();
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn artefacts(names: &[String]) -> Vec<Vec<u8>> {
    names.iter().map(|name| artefact(name)).collect()
}

/// With `trust_anchor` and `path`, the report must name the chosen path: the
/// anchor and the certificates, x0 first, as artefact files. Without either
/// and without `revocation`, the report must hold no path.
fn check_path(context: &str, v: &TestVector, report: &VerificationReport) {
    let Some(anchor) = &v.trust_anchor else {
        assert!(v.path.is_empty(), "{context}: path without trust_anchor");
        if v.revocation.is_none() {
            assert!(
                chosen_path(report).is_none(),
                "{context}: path in the report without expectation"
            );
        }
        return;
    };
    let chosen = chosen_path(report).unwrap_or_else(|| panic!("{context}: no path in the report"));
    assert!(
        chosen.trust_anchor == artefact(anchor),
        "{context}: trust anchor is not {anchor}"
    );
    let certificates: Vec<Vec<u8>> = chosen
        .certificates
        .iter()
        .map(|c| c.certificate.clone())
        .collect();
    assert!(
        certificates == artefacts(&v.path),
        "{context}: path is not {}",
        v.path.join(", ")
    );
}

/// The trust anchor store of the vector, or the refusal of an anchor.
fn store(v: &TestVector) -> Result<TrustAnchorStore, String> {
    let mut store = TrustAnchorStore::new();
    for (anchor, rule) in &v.anchors {
        store
            .add(&artefact(anchor), rule.clone())
            .map_err(|err| format!("TrustAnchor{err:?}"))?;
    }
    Ok(store)
}

/// Verify the vector at `verification_time`.
fn verify_at(
    v: &TestVector,
    store: &TrustAnchorStore,
    verification_time: SystemTime,
) -> Result<ValidReport, Rejection> {
    let extra = artefacts(&v.extra_certificates);
    let archived = artefacts(&v.archived_crls);
    let current = artefacts(&v.current_crls);
    let input = VerifyInput {
        evidence_record: &v.record,
        trust_anchors: store,
        verification_time,
        extra_certificates: &extra,
        archived_crls: &archived,
        current_crls: &current,
    };
    verify_evidence_record(&input, v.document.as_slice())
}

/// The name (`expect`), the details (`detail`) and the report of a result.
fn outcome(result: &Result<ValidReport, Rejection>) -> (String, String, &VerificationReport) {
    match result {
        Ok(valid) => ("ok".to_string(), String::new(), valid.report()),
        Err(Rejection::Invalid(invalid)) => (
            error_name(invalid.cause()).to_string(),
            error_details(invalid.cause()),
            invalid.report(),
        ),
        Err(Rejection::Revoked(revoked)) => (
            "CertificateRevoked".to_string(),
            format!("index={}", revoked.index()),
            revoked.report(),
        ),
        Err(Rejection::Indeterminate(indeterminate)) => (
            "Indeterminate".to_string(),
            String::new(),
            indeterminate.report(),
        ),
    }
}

/// The verdict that `expect` names.
fn expected_verdict(expect: &str) -> Verdict {
    match expect {
        "ok" => Verdict::ValidComplete,
        "Indeterminate" => Verdict::Indeterminate,
        "CertificateRevoked" => Verdict::Revoked,
        _ => Verdict::Invalid,
    }
}

/// Hash tree algorithms of the profile by OID (TR-ESOR-ERS 1.3, Table 22).
/// An `Unsupported { oid }` reason does not say for which usage: the same
/// OID may be allowed for the hash tree and unsupported as signer digest.
const HASHTREE_OIDS: [&str; 6] = [
    "2.16.840.1.101.3.4.2.1",
    "2.16.840.1.101.3.4.2.2",
    "2.16.840.1.101.3.4.2.3",
    "2.16.840.1.101.3.4.2.8",
    "2.16.840.1.101.3.4.2.9",
    "2.16.840.1.101.3.4.2.10",
];

/// Check report invariants independently of optional vector fields.
/// - S2 and S3 leave both the hash tree and the time-stamp report absent.
/// - An imprint algorithm that is not a hash tree algorithm leaves the hash
///   tree absent and is reported as `Unsupported { oid }`.
/// - With a time-stamp report, a readable document and a verdict other
///   than Invalid, a hash tree algorithm requires a hash tree.
/// - An Indeterminate verdict and its report list the same reasons.
fn check_report_invariants(context: &str, result: &Result<ValidReport, Rejection>) {
    let report = match result {
        Ok(valid) => valid.report(),
        Err(rejection) => rejection.report(),
    };
    let reasons = &report.indeterminate;
    let unsupported_structure = reasons.iter().any(|r| {
        matches!(
            r,
            IndeterminateReason::RenewalNotSupported { .. }
                | IndeterminateReason::EncryptionInfoNotSupported
        )
    });
    if unsupported_structure {
        assert!(
            report.hashtree.is_none() && report.timestamp.is_none(),
            "{context}: S2/S3 with a hash tree or time-stamp"
        );
    }
    if let Some(timestamp) = &report.timestamp {
        let imprint_unsupported =
            !HASHTREE_OIDS.contains(&timestamp.message_imprint_algorithm.as_str());
        if imprint_unsupported {
            assert!(
                report.hashtree.is_none(),
                "{context}: hash tree for an unsupported algorithm"
            );
            if !matches!(result, Err(Rejection::Invalid(_))) {
                assert!(
                    reasons.contains(&IndeterminateReason::Unsupported {
                        oid: timestamp.message_imprint_algorithm.clone(),
                    }),
                    "{context}: unsupported imprint algorithm without reason"
                );
            }
        }
        let unread = reasons
            .iter()
            .any(|r| matches!(r, IndeterminateReason::DocumentNotReadable { .. }));
        if !matches!(result, Err(Rejection::Invalid(_))) && !unread {
            assert_eq!(
                report.hashtree.is_none(),
                imprint_unsupported,
                "{context}: hash tree reported if and only if its algorithm is supported"
            );
        }
    }
    if let Err(Rejection::Indeterminate(indeterminate)) = result {
        assert_eq!(
            indeterminate.reasons(),
            report.indeterminate.as_slice(),
            "{context}: Indeterminate reasons differ from the report"
        );
    }
}

/// Invariants of each verdict, independent of the vector.
fn check_verdict(context: &str, result: &Result<ValidReport, Rejection>) {
    check_report_invariants(context, result);
    match result {
        Ok(valid) => {
            let report = valid.report();
            assert!(
                report.indeterminate.is_empty(),
                "{context}: Ok with reasons"
            );
            assert!(report.hashtree.is_some(), "{context}: Ok without hash tree");
            let path = chosen_path(report).unwrap_or_else(|| panic!("{context}: Ok without path"));
            for (index, certificate) in path.certificates.iter().enumerate() {
                let status = certificate
                    .revocation
                    .as_ref()
                    .map(|r| (&r.status, r.conflict.is_none()));
                assert!(
                    matches!(status, Some((RevocationStatus::Good { .. }, true)))
                        || (index == 0
                            && matches!(
                                status,
                                Some((RevocationStatus::RevokedAfterIssuance { .. }, true))
                            )),
                    "{context}: Ok with certificate {index} not established"
                );
            }
        }
        Err(rejection) => {
            assert!(!rejection.to_string().is_empty(), "{context}");
            match rejection {
                Rejection::Invalid(invalid) => {
                    assert!(!invalid.cause().to_string().is_empty(), "{context}");
                }
                Rejection::Revoked(revoked) => {
                    let path = chosen_path(revoked.report())
                        .unwrap_or_else(|| panic!("{context}: Revoked without path"));
                    let status = path
                        .certificates
                        .get(revoked.index())
                        .and_then(|c| c.revocation.as_ref())
                        .map(|r| r.status.clone());
                    assert_eq!(
                        status,
                        Some(RevocationStatus::Revoked {
                            revocation_date: revoked.revocation_date(),
                            reason: revoked.reason(),
                        }),
                        "{context}: Revoked without the revoked status in the report"
                    );
                }
                Rejection::Indeterminate(indeterminate) => {
                    assert!(
                        !indeterminate.reasons().is_empty(),
                        "{context}: Indeterminate without reasons"
                    );
                }
            }
        }
    }
}

/// Check an anchor refusal directly. Otherwise check the verdict and report
/// invariants, the expected outcome, any supplied error details and the
/// report fields described in the module documentation.
fn check_vector(file: &str, text: &str) {
    let v = parse(text);
    let context = format!("{file} ({})", v.case);
    // An anchor that the store refuses ends the vector: `expect` names the
    // refusal as `TrustAnchor<variant>`.
    let store = match store(&v) {
        Ok(store) => store,
        Err(refusal) => {
            assert_eq!(refusal, v.expect, "{context}");
            assert!(
                v.revocation.is_none()
                    && v.discarded.is_none()
                    && v.discarded_certificates.is_none()
                    && v.ignored_tst_info_extensions.is_none()
                    && v.tr_esor.is_none()
                    && v.tsa_certificate.is_none()
                    && v.hashtree_algorithm.is_none()
                    && v.reasons.is_empty(),
                "{context}: report data without a report to check it against"
            );
            return;
        }
    };
    assert!(
        !v.expect.starts_with("TrustAnchor"),
        "{context}: the store accepted every anchor, expected {}",
        v.expect
    );
    let time = v.verification_time.expect("verification_time is missing");
    let result = verify_at(&v, &store, time);
    check_verdict(&context, &result);
    let (name, details, report) = outcome(&result);
    assert_eq!(name, v.expect, "{context}: {result:?}");
    assert_eq!(verdict(&result), expected_verdict(&v.expect), "{context}");
    if let Some(expected) = &v.detail {
        assert_eq!(&details, expected, "{context}");
    }
    let collected: Vec<String> = report.indeterminate.iter().map(reason_text).collect();
    assert_eq!(collected, v.reasons, "{context}: indeterminate reasons");
    if let Some(expected) = &v.hashtree_algorithm {
        let hashtree = report.hashtree.as_ref();
        assert_eq!(
            hashtree.map(|h| h.algorithm.name()),
            Some(expected.as_str()),
            "{context}: hash tree algorithm"
        );
    }
    check_path(&context, &v, report);
    check_revocation(&context, &v, report);
    check_discarded(&context, &v, report);
    check_discarded_certificates(&context, &v, report);
    check_ignored_extensions(&context, &v, report);
    check_tr_esor(&context, &v, report);
    check_timestamp(&context, &v, report);
    check_tsa_certificate(&context, &v, report);
}

common::test_vectors! {
    "tsp/vectors/";
    ok_complete => "ok-complete.txt";
    ok_complete_single_document => "ok-complete-single-document.txt";
    ok_second_path => "ok-second-path.txt";
    ok_g4_cessation_of_operation => "ok-g4-cessation-of-operation.txt";
    ok_g4_revocation_at_tref => "ok-g4-revocation-at-tref.txt";
    ok_policy_any => "ok-policy-any.txt";
    ok_no_accuracy => "ok-no-accuracy.txt";
    ok_tsa_name => "ok-tsa-name.txt";
    ok_digest_algorithm_absent_vs_null => "ok-digest-algorithm-absent-vs-null.txt";

    err_record_version => "err-record-version.txt";
    err_imprint => "err-imprint.txt";
    ok_hashtree_sha384 => "ok-hashtree-sha384.txt";
    ok_hashtree_sha512 => "ok-hashtree-sha512.txt";
    ok_hashtree_sha3_256 => "ok-hashtree-sha3-256.txt";
    ok_hashtree_sha3_384 => "ok-hashtree-sha3-384.txt";
    ok_hashtree_sha3_512 => "ok-hashtree-sha3-512.txt";
    err_hashtree_sha512_modified_sibling => "err-hashtree-sha512-modified-sibling.txt";
    err_hashtree_sha3_256_null_parameters => "err-hashtree-sha3-256-null-parameters.txt";
    ind_hashtree_sha3_256_signer_digest_sha3_256 => "ind-hashtree-sha3-256-signer-digest-sha3-256.txt";
    ind_hashtree_sha1 => "ind-hashtree-sha1.txt";
    ind_hashtree_sha224 => "ind-hashtree-sha224.txt";
    err_digest_algorithm_mismatch => "err-digest-algorithm-mismatch.txt";
    err_digest_algorithm_not_listed => "err-digest-algorithm-not-listed.txt";

    err_two_signers => "err-two-signers.txt";
    err_message_digest => "err-message-digest.txt";
    err_signature => "err-signature.txt";
    err_no_signing_certificate => "err-no-signing-certificate.txt";
    ind_signing_certificate_swapped => "ind-signing-certificate-swapped.txt";

    err_k1_no_signer => "err-k1-no-signer.txt";
    err_k1_not_signed_data => "err-k1-not-signed-data.txt";
    err_k1_wrong_econtent_type => "err-k1-wrong-econtent-type.txt";
    err_k1_missing_econtent => "err-k1-missing-econtent.txt";
    err_k1_tstinfo_version => "err-k1-tstinfo-version.txt";
    ok_tsa_certificate_in_extra_certificates => "ok-tsa-certificate-in-extra-certificates.txt";
    ind_tsa_certificate_not_found => "ind-tsa-certificate-not-found.txt";
    ok_ess_v1_only => "ok-ess-v1-only.txt";
    ok_ess_v1_and_v2 => "ok-ess-v1-and-v2.txt";
    ok_ess_v2_sha384 => "ok-ess-v2-sha384.txt";
    ok_ess_v2_sha512 => "ok-ess-v2-sha512.txt";
    err_ess_wrong_issuer_serial => "err-ess-wrong-issuer-serial.txt";
    err_ess_v2_invalid_parameters => "err-ess-v2-invalid-parameters.txt";
    err_signed_attributes_absent => "err-signed-attributes-absent.txt";
    ind_rsa_encryption_without_null => "ind-rsa-encryption-without-null.txt";

    err_eku_missing => "err-eku-missing.txt";
    err_eku_not_critical => "err-eku-not-critical.txt";
    err_eku_additional => "err-eku-additional.txt";
    err_eku_wrong => "err-eku-wrong.txt";
    err_key_usage => "err-key-usage.txt";
    ind_tsa_name => "ind-tsa-name.txt";
    err_policy => "err-policy.txt";

    ind_no_trust_anchor => "ind-no-trust-anchor.txt";
    ind_intermediate_signature => "ind-intermediate-signature.txt";
    ind_issuer_not_ca => "ind-issuer-not-ca.txt";
    ind_unknown_critical_extension => "ind-unknown-critical-extension.txt";

    ind_gentime_after_tref => "ind-gentime-after-tref.txt";
    err_gentime_before_notbefore => "err-gentime-before-notbefore.txt";
    ind_tsa_expired => "ind-tsa-expired.txt";
    ind_ca_not_yet_valid => "ind-ca-not-yet-valid.txt";
    ind_eku_missing_ess_not_evaluable => "ind-eku-missing-ess-not-evaluable.txt";
    ind_eku_missing_signature_not_verifiable => "ind-eku-missing-signature-not-verifiable.txt";

    ind_rsa_1024 => "ind-rsa-1024.txt";
    ind_sha1_signature => "ind-sha1-signature.txt";
    ind_unknown_hash => "ind-unknown-hash.txt";
    ind_unknown_signature_algorithm => "ind-unknown-signature-algorithm.txt";

    rev_key_compromise => "rev-key-compromise.txt";
    rev_no_reason_code => "rev-no-reason-code.txt";
    rev_at_gentime => "rev-at-gentime.txt";
    rev_intermediate_ca => "rev-intermediate-ca.txt";
    rev_newer_crl_lists => "rev-newer-crl-lists.txt";
    ind_no_current_crl => "ind-no-current-crl.txt";
    ind_crl_expired => "ind-crl-expired.txt";
    ind_crl_expired_at_tref => "ind-crl-expired-at-tref.txt";
    ind_crl_future => "ind-crl-future.txt";
    ind_crl_signature => "ind-crl-signature.txt";
    ind_certificate_hold => "ind-certificate-hold.txt";
    ind_conflicting_crls => "ind-conflicting-crls.txt";
    ind_crl_without_next_update => "ind-crl-without-next-update.txt";
    ind_only_delta => "ind-only-delta.txt";
    ind_only_archived => "ind-only-archived.txt";
    ok_archived_at_gen_time => "ok-archived-at-gen-time.txt";
    ok_crl_idp_matching_point => "ok-crl-idp-matching-point.txt";
    ind_crl_idp_other_point => "ind-crl-idp-other-point.txt";
    ind_crl_idp_ca_certs_only => "ind-crl-idp-ca-certs-only.txt";
    ind_crl_idp_indirect => "ind-crl-idp-indirect.txt";
    ind_crl_unknown_critical_extension => "ind-crl-unknown-critical-extension.txt";
    ind_crl_entry_unknown_critical_extension => "ind-crl-entry-unknown-critical-extension.txt";
    ind_crl_remove_from_crl => "ind-crl-remove-from-crl.txt";
    ind_crl_sha1_signature => "ind-crl-sha1-signature.txt";
    ind_crl_issued_before_issuer_validity => "ind-crl-issued-before-issuer-validity.txt";
    ok_current_crl_newest => "ok-current-crl-newest.txt";
    ind_current_crl_undecodable => "ind-current-crl-undecodable.txt";
    ok_undecodable_crls_discarded => "ok-undecodable-crls-discarded.txt";
    ok_current_crl_newest_reversed_input => "ok-current-crl-newest-reversed-input.txt";
    ind_crl_idp_only_some_reasons => "ind-crl-idp-only-some-reasons.txt";
    ind_crl_idp_relative_name => "ind-crl-idp-relative-name.txt";
    ind_crl_entry_critical_invalidity_date => "ind-crl-entry-critical-invalidity-date.txt";
    ind_crl_remove_from_crl_other_serial => "ind-crl-remove-from-crl-other-serial.txt";
    ind_crl_future_revocation_date => "ind-crl-future-revocation-date.txt";
    ind_crl_different_statements => "ind-crl-different-statements.txt";
    ind_crl_different_statements_reversed_input => "ind-crl-different-statements-reversed-input.txt";
    ind_conflict_intermediate_ca => "ind-conflict-intermediate-ca.txt";
    rev_conflict_revocation_stays => "rev-conflict-revocation-stays.txt";
    ind_crl_issuer_not_crl_signer => "ind-crl-issuer-not-crl-signer.txt";
    ind_crl_reasons_not_covered => "ind-crl-reasons-not-covered.txt";
    ok_embedded_crl_undecodable => "ok-embedded-crl-undecodable.txt";
    ind_crl_reason_code_malformed => "ind-crl-reason-code-malformed.txt";
    ind_crl_number_malformed => "ind-crl-number-malformed.txt";
    ind_crl_idp_malformed => "ind-crl-idp-malformed.txt";
    ind_crl_cdp_name_undecodable => "ind-crl-cdp-name-undecodable.txt";
    ind_crl_cdp_directory_undecodable => "ind-crl-cdp-directory-undecodable.txt";
    ind_crl_cdp_relative_undecodable => "ind-crl-cdp-relative-undecodable.txt";
    ind_crl_idp_directory_undecodable => "ind-crl-idp-directory-undecodable.txt";
    ind_crl_idp_relative_undecodable => "ind-crl-idp-relative-undecodable.txt";
    ok_undecodable_current_crls_order_a => "ok-undecodable-current-crls-order-a.txt";
    ok_undecodable_current_crls_order_b => "ok-undecodable-current-crls-order-b.txt";
    rev_crl_number_selects => "rev-crl-number-selects.txt";
    ok_g4_unspecified => "ok-g4-unspecified.txt";
    ok_g4_affiliation_changed => "ok-g4-affiliation-changed.txt";
    ok_g4_superseded => "ok-g4-superseded.txt";
    rev_ca_compromise => "rev-ca-compromise.txt";

    ind_anchor_only_in_record => "ind-anchor-only-in-record.txt";
    ok_anchor_in_token => "ok-anchor-in-token.txt";
    ok_two_paths_policy_ca_first => "ok-two-paths-policy-ca-first.txt";
    ok_two_paths_policy_cross_first => "ok-two-paths-policy-cross-first.txt";
    ok_two_anchors_store_order_ca_first => "ok-two-anchors-store-order-ca-first.txt";
    ok_two_anchors_store_order_cross_first => "ok-two-anchors-store-order-cross-first.txt";
    ok_tsa_certificate_decoy_first_in_token => "ok-tsa-certificate-decoy-first-in-token.txt";
    ok_tsa_certificate_decoy_first_in_extra => "ok-tsa-certificate-decoy-first-in-extra.txt";
    ok_tsa_certificate_token_before_extra => "ok-tsa-certificate-token-before-extra.txt";
    ind_tsa_certificate_decoy_only => "ind-tsa-certificate-decoy-only.txt";
    ind_ess_contradiction_v1_matches => "ind-ess-contradiction-v1-matches.txt";
    ind_ess_contradiction_v1_matches_decoy_extra => "ind-ess-contradiction-v1-matches-decoy-extra.txt";
    ind_ess_contradiction_v2_matches => "ind-ess-contradiction-v2-matches.txt";
    ind_ess_contradiction_v2_matches_decoy_extra => "ind-ess-contradiction-v2-matches-decoy-extra.txt";
    err_content_type_attribute_mismatch => "err-content-type-attribute-mismatch.txt";
    err_signed_attribute_value_count => "err-signed-attribute-value-count.txt";
    err_signing_certificate_repeated => "err-signing-certificate-repeated.txt";
    err_signature_length => "err-signature-length.txt";
    err_signature_out_of_range => "err-signature-out-of-range.txt";
    ind_signature_not_verifiable => "ind-signature-not-verifiable.txt";
    ok_path_rsassa_pss => "ok-path-rsassa-pss.txt";
    ind_path_unknown_signature_algorithm => "ind-path-unknown-signature-algorithm.txt";
    ok_ess_v2_path_ca => "ok-ess-v2-path-ca.txt";
    ok_ess_v2_path_full => "ok-ess-v2-path-full.txt";
    ok_ess_v2_path_reordered => "ok-ess-v2-path-reordered.txt";
    ok_ess_v1_path => "ok-ess-v1-path.txt";
    ok_ess_v2_path_selects_cross => "ok-ess-v2-path-selects-cross.txt";
    ind_ess_v2_path_ca_not_referenced => "ind-ess-v2-path-ca-not-referenced.txt";
    ind_ess_v1_v2_path_disjoint => "ind-ess-v1-v2-path-disjoint.txt";
    ind_ess_v2_path_unsupported_hash => "ind-ess-v2-path-unsupported-hash.txt";
    ind_ess_v2_path_unsupported_hash_revoked_ca => "ind-ess-v2-path-unsupported-hash-revoked-ca.txt";
    ind_ess_v2_path_wrong_issuer_serial => "ind-ess-v2-path-wrong-issuer-serial.txt";
    err_ess_v2_path_sha1 => "err-ess-v2-path-sha1.txt";
    ind_ess_v2_path_and_policies => "ind-ess-v2-path-and-policies.txt";
    ind_ess_v2_path_anchor_not_referenced => "ind-ess-v2-path-anchor-not-referenced.txt";
    ok_ess_v2_path_anchor_referenced => "ok-ess-v2-path-anchor-referenced.txt";
    ok_ess_v2_path_anchor_not_in_store => "ok-ess-v2-path-anchor-not-in-store.txt";
    ind_ess_v2_policies_revoked_ca => "ind-ess-v2-policies-revoked-ca.txt";
    ok_ess_v2_path_x0_anchor_in_store => "ok-ess-v2-path-x0-anchor-in-store.txt";
    ind_unsorted_certificates => "ind-unsorted-certificates.txt";
    ind_unsorted_crls => "ind-unsorted-crls.txt";
    err_signed_data_version_1 => "err-signed-data-version-1.txt";
    err_signed_data_version_5 => "err-signed-data-version-5.txt";
    ind_signed_data_version_3_other_revocation => "ind-signed-data-version-3-other-revocation.txt";
    ind_signed_data_version_5_other_revocation => "ind-signed-data-version-5-other-revocation.txt";
    ind_signed_data_version_3_other_certificate => "ind-signed-data-version-3-other-certificate.txt";
    ind_other_certificate_choice => "ind-other-certificate-choice.txt";
    ind_certificate_choice_unknown_tag => "ind-certificate-choice-unknown-tag.txt";
    err_signed_data_version_1_unknown_certificate_choice => "err-signed-data-version-1-unknown-certificate-choice.txt";
    ind_certificate_choice_other_malformed => "ind-certificate-choice-other-malformed.txt";
    ind_certificate_choice_attribute_certificate_malformed => "ind-certificate-choice-attribute-certificate-malformed.txt";
    ind_crl_choice_unknown_tag => "ind-crl-choice-unknown-tag.txt";
    ind_crl_choice_other_malformed => "ind-crl-choice-other-malformed.txt";
    err_signer_version_3_issuer_serial => "err-signer-version-3-issuer-serial.txt";
    err_signer_version_1_ski => "err-signer-version-1-ski.txt";
    err_sid_unknown_tag => "err-sid-unknown-tag.txt";
    ok_signer_digest_not_listed => "ok-signer-digest-not-listed.txt";
    ok_digest_algorithms_empty => "ok-digest-algorithms-empty.txt";
    ind_crl_choice_other_octet_string => "ind-crl-choice-other-octet-string.txt";
    ind_certificate_choice_v2_attribute_certificate => "ind-certificate-choice-v2-attribute-certificate.txt";
    ind_signed_data_version_3_v2_attribute_certificate => "ind-signed-data-version-3-v2-attribute-certificate.txt";
    ind_certificate_choice_v2_attribute_certificate_other => "ind-certificate-choice-v2-attribute-certificate-other.txt";
    ind_signed_data_version_4_v2_attribute_certificate_other => "ind-signed-data-version-4-v2-attribute-certificate-other.txt";
    rev_key_compromise_other_revocation => "rev-key-compromise-other-revocation.txt";
    ind_renewal_other_revocation => "ind-renewal-other-revocation.txt";
    ok_crypto_infos => "ok-crypto-infos.txt";
    ok_ats_attributes => "ok-ats-attributes.txt";
    ok_signing_time => "ok-signing-time.txt";
    ok_unsigned_attributes => "ok-unsigned-attributes.txt";
    ind_embedded_crl_reasons_not_covered => "ind-embedded-crl-reasons-not-covered.txt";
    ind_renewal_crypto_infos => "ind-renewal-crypto-infos.txt";
    ind_renewal_second_ats_attributes => "ind-renewal-second-ats-attributes.txt";
    ind_encryption_info_crypto_infos => "ind-encryption-info-crypto-infos.txt";
    ind_encryption_info_ats_attributes => "ind-encryption-info-ats-attributes.txt";
    ind_ess_v2_path_anchor_excluded_by_policy => "ind-ess-v2-path-anchor-excluded-by-policy.txt";
    ok_ess_v2_path_no_issuer_serial => "ok-ess-v2-path-no-issuer-serial.txt";
    ind_ess_v2_path_wrong_hash => "ind-ess-v2-path-wrong-hash.txt";
    ind_ess_v2_path_x0_twice => "ind-ess-v2-path-x0-twice.txt";
    ind_ess_v2_policies => "ind-ess-v2-policies.txt";
    err_ess_v2_bad_policy => "err-ess-v2-bad-policy.txt";
    err_ess_v2_bad_second_id => "err-ess-v2-bad-second-id.txt";
    err_ess_v1_bad_second_id => "err-ess-v1-bad-second-id.txt";
    err_content_type_repeated => "err-content-type-repeated.txt";
    err_message_digest_repeated => "err-message-digest-repeated.txt";
    err_tsa_name_undecodable => "err-tsa-name-undecodable.txt";
    err_token_digest_algorithms_bad_second => "err-token-digest-algorithms-bad-second.txt";
    err_record_digest_algorithms_bad_second => "err-record-digest-algorithms-bad-second.txt";
    err_anchor_undecodable => "err-anchor-undecodable.txt";
    ind_tst_extension_critical => "ind-tst-extension-critical.txt";
    ok_tst_extension_non_critical => "ok-tst-extension-non-critical.txt";
    ind_tsa_bad_aki => "ind-tsa-bad-aki.txt";
    ind_path_bad_san => "ind-path-bad-san.txt";
    ind_path_bad_name_constraints => "ind-path-bad-name-constraints.txt";
    ind_path_bad_eku => "ind-path-bad-eku.txt";
    ind_path_bad_policy_mappings => "ind-path-bad-policy-mappings.txt";
    ind_path_bad_policy => "ind-path-bad-policy.txt";
    ok_path_bad_policy_alternative => "ok-path-bad-policy-alternative.txt";
    ind_path_many_candidates => "ind-path-many-candidates.txt";
    ind_two_anchors_rejected_root_first => "ind-two-anchors-rejected-root-first.txt";
    ind_two_anchors_rejected_cross_first => "ind-two-anchors-rejected-cross-first.txt";
    ind_gentime_after_tref_without_path => "ind-gentime-after-tref-without-path.txt";
    ok_gentime_equals_tref => "ok-gentime-equals-tref.txt";
    ok_gentime_equals_tsa_notbefore => "ok-gentime-equals-tsa-notbefore.txt";
    ok_gentime_equals_tsa_notafter => "ok-gentime-equals-tsa-notafter.txt";
    ok_tref_equals_tsa_notbefore => "ok-tref-equals-tsa-notbefore.txt";
    ok_tref_equals_tsa_notafter => "ok-tref-equals-tsa-notafter.txt";

    ind_renewal => "ind-renewal.txt";
    ind_encryption_info => "ind-encryption-info.txt";
    // Structure checked before S2/S3, genTime at full precision, Revoked only
    // with the identity of x0.
    err_encryption_info_malformed_crypto_infos => "err-encryption-info-malformed-crypto-infos.txt";
    err_renewal_bad_attributes => "err-renewal-bad-attributes.txt";
    ind_renewal_encryption_info => "ind-renewal-encryption-info.txt";
    ind_renewal_two_chains => "ind-renewal-two-chains.txt";
    ind_gentime_fraction_after_tref => "ind-gentime-fraction-after-tref.txt";
    ok_gentime_fraction_before_tref => "ok-gentime-fraction-before-tref.txt";
    ind_gentime_fraction_same_second => "ind-gentime-fraction-same-second.txt";
    err_gentime_fraction_after_tsa_notafter => "err-gentime-fraction-after-tsa-notafter.txt";
    rev_gentime_fraction_after_revocation_date => "rev-gentime-fraction-after-revocation-date.txt";
    ok_g4_gentime_fraction_before_revocation_date => "ok-g4-gentime-fraction-before-revocation-date.txt";
    ok_gentime_nine_fraction_digits => "ok-gentime-nine-fraction-digits.txt";
    err_gentime_ten_fraction_digits => "err-gentime-ten-fraction-digits.txt";
    ind_revoked_signature_not_verifiable => "ind-revoked-signature-not-verifiable.txt";
    err_message_digest_signature_not_verified => "err-message-digest-signature-not-verified.txt";
    // Independent failures alongside indeterminate conditions, discarded
    // certificates, CRL time boundaries and caller-supplied inputs.
    err_renewal_digest_algorithms_bad_second => "err-renewal-digest-algorithms-bad-second.txt";
    err_encryption_info_digest_algorithms_bad_second => "err-encryption-info-digest-algorithms-bad-second.txt";
    err_renewal_encryption_info_digest_algorithms_bad_second => "err-renewal-encryption-info-digest-algorithms-bad-second.txt";
    err_encryption_info_no_archive_time_stamp => "err-encryption-info-no-archive-time-stamp.txt";
    err_no_archive_time_stamp => "err-no-archive-time-stamp.txt";
    err_renewal_second_ats_digest_algorithm_mismatch => "err-renewal-second-ats-digest-algorithm-mismatch.txt";
    err_renewal_second_ats_empty_list => "err-renewal-second-ats-empty-list.txt";
    err_renewal_second_token_tstinfo_version => "err-renewal-second-token-tstinfo-version.txt";
    err_encryption_info_content_type_mismatch => "err-encryption-info-content-type-mismatch.txt";
    err_encryption_info_imprint_not_listed => "err-encryption-info-imprint-not-listed.txt";
    err_unknown_imprint_invalid_listed_parameters => "err-unknown-imprint-invalid-listed-parameters.txt";
    err_unknown_imprint_not_listed => "err-unknown-imprint-not-listed.txt";
    err_unknown_imprint_empty_list => "err-unknown-imprint-empty-list.txt";
    err_unknown_imprint_signature_invalid => "err-unknown-imprint-signature-invalid.txt";
    err_unknown_signature_algorithm_content_type_missing => "err-unknown-signature-algorithm-content-type-missing.txt";
    err_unknown_signature_algorithm_content_type_mismatch => "err-unknown-signature-algorithm-content-type-mismatch.txt";
    err_unknown_signer_digest_message_digest_missing => "err-unknown-signer-digest-message-digest-missing.txt";
    err_even_modulus_content_type_mismatch => "err-even-modulus-content-type-mismatch.txt";
    ind_ess_wrong_issuer_serial_signature_not_verifiable => "ind-ess-wrong-issuer-serial-signature-not-verifiable.txt";
    ind_ess_unsupported_hash_wrong_issuer_serial => "ind-ess-unsupported-hash-wrong-issuer-serial.txt";
    err_tst_extension_critical_signature => "err-tst-extension-critical-signature.txt";
    err_tsa_name_foreign_policy_not_accepted => "err-tsa-name-foreign-policy-not-accepted.txt";
    ind_additional_unknown_digest_algorithm => "ind-additional-unknown-digest-algorithm.txt";
    ind_additional_unknown_digest_algorithm_reversed => "ind-additional-unknown-digest-algorithm-reversed.txt";
    err_additional_unknown_digest_algorithm_imprint => "err-additional-unknown-digest-algorithm-imprint.txt";
    ind_renewal_additional_unknown_digest_algorithm => "ind-renewal-additional-unknown-digest-algorithm.txt";
    err_message_imprint_length => "err-message-imprint-length.txt";
    err_renewal_second_ats_message_imprint_length => "err-renewal-second-ats-message-imprint-length.txt";
    ok_malformed_unrelated_extra_certificate_first => "ok-malformed-unrelated-extra-certificate-first.txt";
    ok_malformed_unrelated_extra_certificate_last => "ok-malformed-unrelated-extra-certificate-last.txt";
    ok_gentime_equals_crl_this_update => "ok-gentime-equals-crl-this-update.txt";
    ok_gentime_equals_crl_next_update => "ok-gentime-equals-crl-next-update.txt";
    ind_empty_trust_store => "ind-empty-trust-store.txt";
    // X1/X2, candidate check (L5, Z1), K3 parameters, one reason collection per run.
    ind_unsupported_ess_decoy_invalid_validity_first => "ind-unsupported-ess-decoy-invalid-validity-first.txt";
    ind_unsupported_ess_decoy_invalid_validity_last => "ind-unsupported-ess-decoy-invalid-validity-last.txt";
    ok_ess_hash_decoy_invalid_validity => "ok-ess-hash-decoy-invalid-validity.txt";
    ind_unsupported_ess_decoy_wrong_key_first => "ind-unsupported-ess-decoy-wrong-key-first.txt";
    ind_unsupported_ess_decoy_wrong_key_last => "ind-unsupported-ess-decoy-wrong-key-last.txt";
    ok_ess_hash_decoy_wrong_key => "ok-ess-hash-decoy-wrong-key.txt";
    ind_unsupported_ess_decoy_disallowed_key_first => "ind-unsupported-ess-decoy-disallowed-key-first.txt";
    ind_unsupported_ess_decoy_disallowed_key_last => "ind-unsupported-ess-decoy-disallowed-key-last.txt";
    ok_ess_hash_decoy_disallowed_key => "ok-ess-hash-decoy-disallowed-key.txt";
    ind_signature_length_ess_unsupported_hash => "ind-signature-length-ess-unsupported-hash.txt";
    ok_ski_malformed_extra_certificate_first => "ok-ski-malformed-extra-certificate-first.txt";
    ok_ski_malformed_extra_certificate_last => "ok-ski-malformed-extra-certificate-last.txt";
    err_encryption_info_second_ess_invalid_parameters => "err-encryption-info-second-ess-invalid-parameters.txt";
    err_renewal_second_ess_invalid_parameters => "err-renewal-second-ess-invalid-parameters.txt";
    err_unknown_signature_second_ess_invalid_parameters => "err-unknown-signature-second-ess-invalid-parameters.txt";
    err_additional_unknown_digest_algorithm_imprint_length => "err-additional-unknown-digest-algorithm-imprint-length.txt";
    rev_additional_unknown_digest_algorithm => "rev-additional-unknown-digest-algorithm.txt";
    // Candidate check (L5, Z1), X1/X2 classification, K3 RSA signature length.
    ind_unsupported_ess_malformed_key_usage_first => "ind-unsupported-ess-malformed-key-usage-first.txt";
    ind_unsupported_ess_malformed_key_usage_last => "ind-unsupported-ess-malformed-key-usage-last.txt";
    ok_ski_malformed_embedded_unrelated_certificate => "ok-ski-malformed-embedded-unrelated-certificate.txt";
    ok_issuer_serial_malformed_embedded_unrelated_certificate => "ok-issuer-serial-malformed-embedded-unrelated-certificate.txt";
    ok_embedded_not_a_certificate => "ok-embedded-not-a-certificate.txt";
    ok_ski_malformed_extra_unrelated_certificate => "ok-ski-malformed-extra-unrelated-certificate.txt";
    ind_unsupported_ess_decoy_malformed_key_first => "ind-unsupported-ess-decoy-malformed-key-first.txt";
    ind_unsupported_ess_decoy_malformed_key_last => "ind-unsupported-ess-decoy-malformed-key-last.txt";
    err_signature_length_unknown_signer_digest => "err-signature-length-unknown-signer-digest.txt";
    ind_signature_length_unknown_signer_digest_unsupported_ess => "ind-signature-length-unknown-signer-digest-unsupported-ess.txt";
    // Certificate names: the comparisons of names, each with a positive control.
    ind_name_issuer_bmp => "ind-name-issuer-bmp.txt";
    ok_name_issuer_utf8 => "ok-name-issuer-utf8.txt";
    ok_name_issuer_case => "ok-name-issuer-case.txt";
    ok_name_x0_display => "ok-name-x0-display.txt";
    ind_name_tsa_utf8 => "ind-name-tsa-utf8.txt";
    ok_name_tsa_exact => "ok-name-tsa-exact.txt";
    ind_name_sid_issuer_utf8 => "ind-name-sid-issuer-utf8.txt";
    ok_name_sid_exact => "ok-name-sid-exact.txt";
    err_name_ess_issuer_utf8 => "err-name-ess-issuer-utf8.txt";
    ok_name_ess_issuer_exact => "ok-name-ess-issuer-exact.txt";
    ind_name_ess_unsupported_hash_issuer_utf8 => "ind-name-ess-unsupported-hash-issuer-utf8.txt";
    ind_name_ess_unsupported_hash_issuer_exact => "ind-name-ess-unsupported-hash-issuer-exact.txt";
    ind_name_crl_issuer_utf8 => "ind-name-crl-issuer-utf8.txt";
    ok_name_crl_issuer_exact => "ok-name-crl-issuer-exact.txt";
    ok_name_extra_truncated => "ok-name-extra-truncated.txt";
    ok_name_extra_invalid_utf8 => "ok-name-extra-invalid-utf8.txt";
    // RSASSA-PSS, SHA-1 and SHA-224, RFC 8933.
    ok_pss_sha256 => "ok-pss-sha256.txt";
    ok_pss_sha384 => "ok-pss-sha384.txt";
    ok_pss_sha512 => "ok-pss-sha512.txt";
    ok_pss_hash_parameters_absent => "ok-pss-hash-parameters-absent.txt";
    ind_pss_trailer_field_explicit => "ind-pss-trailer-field-explicit.txt";
    ind_pss_salt_20 => "ind-pss-salt-20.txt";
    ind_pss_salt_20_explicit => "ind-pss-salt-20-explicit.txt";
    ind_pss_mgf1_sha512 => "ind-pss-mgf1-sha512.txt";
    ind_pss_sha224 => "ind-pss-sha224.txt";
    ind_pss_sha1 => "ind-pss-sha1.txt";
    ind_pss_hash_unknown => "ind-pss-hash-unknown.txt";
    ind_pss_mgf_unknown => "ind-pss-mgf-unknown.txt";
    err_pss_trailer_field_2 => "err-pss-trailer-field-2.txt";
    err_pss_parameters_absent => "err-pss-parameters-absent.txt";
    err_pss_parameters_null => "err-pss-parameters-null.txt";
    err_pss_salt_negative => "err-pss-salt-negative.txt";
    err_pss_mgf1_hash_malformed => "err-pss-mgf1-hash-malformed.txt";
    err_pss_duplicate_field => "err-pss-duplicate-field.txt";
    err_pss_digest_algorithm_mismatch => "err-pss-digest-algorithm-mismatch.txt";
    err_sha256_with_rsa_digest_mismatch => "err-sha256-with-rsa-digest-mismatch.txt";
    err_sha1_with_rsa_digest_mismatch => "err-sha1-with-rsa-digest-mismatch.txt";
    err_pss_signature => "err-pss-signature.txt";
    err_pss_signature_length => "err-pss-signature-length.txt";
    ind_pss_key_id_rsassa_pss => "ind-pss-key-id-rsassa-pss.txt";
    ind_pss_key_parameters => "ind-pss-key-parameters.txt";
    ind_signer_digest_sha1 => "ind-signer-digest-sha1.txt";
    ind_sha1_with_rsa => "ind-sha1-with-rsa.txt";
    ind_signer_digest_sha224 => "ind-signer-digest-sha224.txt";
    ind_sha224_with_rsa => "ind-sha224-with-rsa.txt";
    ind_path_rsassa_pss_sha224 => "ind-path-rsassa-pss-sha224.txt";
    ind_path_rsassa_pss_salt_20 => "ind-path-rsassa-pss-salt-20.txt";
    ok_path_x1_rsassa_pss => "ok-path-x1-rsassa-pss.txt";
    ok_path_competing_pss_sha224_second => "ok-path-competing-pss-sha224-second.txt";
    ind_path_competing_pss_sha224_first => "ind-path-competing-pss-sha224-first.txt";
    ind_path_anchor_key_rsassa_pss => "ind-path-anchor-key-rsassa-pss.txt";
    ok_crl_rsassa_pss => "ok-crl-rsassa-pss.txt";
    ind_crl_rsassa_pss_sha224 => "ind-crl-rsassa-pss-sha224.txt";
    ok_crl_rsassa_pss_sha224_replaced => "ok-crl-rsassa-pss-sha224-replaced.txt";
    // RSA signature form before admission, PSS salt, RFC 8933 with SHA-3.
    err_pss_salt_31_signature_length => "err-pss-salt-31-signature-length.txt";
    err_sha1_with_rsa_signature_length => "err-sha1-with-rsa-signature-length.txt";
    err_sha224_with_rsa_signature_length => "err-sha224-with-rsa-signature-length.txt";
    ind_pss_salt_222 => "ind-pss-salt-222.txt";
    err_pss_salt_223 => "err-pss-salt-223.txt";
    err_pss_salt_oversized => "err-pss-salt-oversized.txt";
    ind_pss_hash_unknown_salt_223 => "ind-pss-hash-unknown-salt-223.txt";
    err_pss_sha3_256_digest_mismatch => "err-pss-sha3-256-digest-mismatch.txt";
    // RSAVP1 range check (RFC 8017, Section 5.2.2) before admission, bound and unbound (X2).
    err_sha1_with_rsa_signature_out_of_range => "err-sha1-with-rsa-signature-out-of-range.txt";
    err_sha224_with_rsa_signature_out_of_range => "err-sha224-with-rsa-signature-out-of-range.txt";
    err_pss_salt_31_signature_out_of_range => "err-pss-salt-31-signature-out-of-range.txt";
    ind_sha1_with_rsa_signature_out_of_range_ess_unsupported => "ind-sha1-with-rsa-signature-out-of-range-ess-unsupported.txt";
    ind_sha224_with_rsa_signature_out_of_range_ess_unsupported => "ind-sha224-with-rsa-signature-out-of-range-ess-unsupported.txt";
    ind_pss_salt_31_signature_out_of_range_ess_unsupported => "ind-pss-salt-31-signature-out-of-range-ess-unsupported.txt";
    // ECDSA on P-256 and P-384.
    ok_ecdsa_p256_sha256 => "ok-ecdsa-p256-sha256.txt";
    ok_ecdsa_p256_sha384 => "ok-ecdsa-p256-sha384.txt";
    ok_ecdsa_p256_sha512 => "ok-ecdsa-p256-sha512.txt";
    ok_ecdsa_p384_sha256 => "ok-ecdsa-p384-sha256.txt";
    ok_ecdsa_p384_sha384 => "ok-ecdsa-p384-sha384.txt";
    ok_ecdsa_p384_sha512 => "ok-ecdsa-p384-sha512.txt";
    ok_ecdsa_key_compressed => "ok-ecdsa-key-compressed.txt";
    ok_ecdsa_signature_leading_zero => "ok-ecdsa-signature-leading-zero.txt";
    // Ecdsa-Sig-Value form (X2): strict DER, r and s in [1, n - 1], nothing trailing; bound and unbound.
    err_ecdsa_signature_leading_zero_missing => "err-ecdsa-signature-leading-zero-missing.txt";
    err_ecdsa_signature_not_der => "err-ecdsa-signature-not-der.txt";
    err_ecdsa_signature_trailing_data => "err-ecdsa-signature-trailing-data.txt";
    err_ecdsa_signature_p1363 => "err-ecdsa-signature-p1363.txt";
    err_ecdsa_signature_modified => "err-ecdsa-signature-modified.txt";
    err_ecdsa_signature_s_zero => "err-ecdsa-signature-s-zero.txt";
    err_ecdsa_signature_r_equals_n => "err-ecdsa-signature-r-equals-n.txt";
    err_ecdsa_signature_s_equals_n => "err-ecdsa-signature-s-equals-n.txt";
    err_ecdsa_sha224_signature_r_equals_n => "err-ecdsa-sha224-signature-r-equals-n.txt";
    ind_ecdsa_signature_r_equals_n_ess_unsupported => "ind-ecdsa-signature-r-equals-n-ess-unsupported.txt";
    // ECDSA parameters, digest and algorithms outside the profile.
    err_ecdsa_null_parameters => "err-ecdsa-null-parameters.txt";
    err_ecdsa_digest_mismatch => "err-ecdsa-digest-mismatch.txt";
    ind_ecdsa_sha224 => "ind-ecdsa-sha224.txt";
    ind_ecdsa_sha1 => "ind-ecdsa-sha1.txt";
    ind_ecdsa_p521 => "ind-ecdsa-p521.txt";
    ind_ecdsa_brainpool256 => "ind-ecdsa-brainpool256.txt";
    // EC keys of x0 that violate the profile (RFC 5480): never used, x0 not bound.
    ind_ecdsa_key_parameters_absent => "ind-ecdsa-key-parameters-absent.txt";
    ind_ecdsa_key_implicit_curve => "ind-ecdsa-key-implicit-curve.txt";
    ind_ecdsa_key_specified_curve => "ind-ecdsa-key-specified-curve.txt";
    ind_ecdsa_key_not_on_curve => "ind-ecdsa-key-not-on-curve.txt";
    ind_ecdsa_key_hybrid => "ind-ecdsa-key-hybrid.txt";
    ind_ecdsa_key_compressed_invalid => "ind-ecdsa-key-compressed-invalid.txt";
    // EC branch of the path and ECDSA-signed CRLs.
    ok_path_ecdsa_p384 => "ok-path-ecdsa-p384.txt";
    ind_path_ecdsa_sha224 => "ind-path-ecdsa-sha224.txt";
    ind_path_ecdsa_p521_ca => "ind-path-ecdsa-p521-ca.txt";
    ok_path_competing_ecdsa_implicit_curve_first => "ok-path-competing-ecdsa-implicit-curve-first.txt";
    ok_path_competing_ecdsa_specified_curve_second => "ok-path-competing-ecdsa-specified-curve-second.txt";
    ind_crl_ecdsa_sha224 => "ind-crl-ecdsa-sha224.txt";
    ok_crl_ecdsa_sha224_replaced => "ok-crl-ecdsa-sha224-replaced.txt";
    ind_crl_ecdsa_signature_modified => "ind-crl-ecdsa-signature-modified.txt";
    // RSASSA-PSS salt bound without a known hash: sLen + 2 > emLen.
    err_pss_hash_unknown_salt_255 => "err-pss-hash-unknown-salt-255.txt";
    // Ecdsa-Sig-Value on a curve outside the profile: DER, nothing trailing, r and s >= 1 (X2).
    err_ecdsa_p521_signature_empty_sequence => "err-ecdsa-p521-signature-empty-sequence.txt";
    err_ecdsa_p521_signature_empty => "err-ecdsa-p521-signature-empty.txt";
    err_ecdsa_p521_signature_r_zero => "err-ecdsa-p521-signature-r-zero.txt";
    ind_ecdsa_p521_signature_r_zero_ess_unsupported => "ind-ecdsa-p521-signature-r-zero-ess-unsupported.txt";
    err_ecdsa_brainpool256_signature_empty_sequence => "err-ecdsa-brainpool256-signature-empty-sequence.txt";
    err_ecdsa_brainpool256_signature_empty => "err-ecdsa-brainpool256-signature-empty.txt";
    err_ecdsa_brainpool256_signature_r_zero => "err-ecdsa-brainpool256-signature-r-zero.txt";
    // Signature algorithm of the other family than the key of x0 (X2).
    err_ecdsa_signature_rsa_key => "err-ecdsa-signature-rsa-key.txt";
    ind_ecdsa_signature_rsa_key_ess_unsupported => "ind-ecdsa-signature-rsa-key-ess-unsupported.txt";
    err_rsa_signature_ec_key => "err-rsa-signature-ec-key.txt";
    ind_rsa_signature_ec_key_ess_unsupported => "ind-rsa-signature-ec-key-ess-unsupported.txt";
    err_pss_signature_ec_key => "err-pss-signature-ec-key.txt";
    // Form check for an RSA key of x0 outside the profile: id-RSASSA-PSS, rsaEncryption without NULL (X2).
    err_pss_key_signature_length => "err-pss-key-signature-length.txt";
    err_pss_key_signature_out_of_range => "err-pss-key-signature-out-of-range.txt";
    err_pss_key_ecdsa_signature => "err-pss-key-ecdsa-signature.txt";
    err_pss_key_parameters_signature_length => "err-pss-key-parameters-signature-length.txt";
    err_pss_key_parameters_signature_out_of_range => "err-pss-key-parameters-signature-out-of-range.txt";
    err_pss_key_parameters_ecdsa_signature => "err-pss-key-parameters-ecdsa-signature.txt";
    err_rsa_key_without_null_signature_length => "err-rsa-key-without-null-signature-length.txt";
    err_rsa_key_without_null_signature_out_of_range => "err-rsa-key-without-null-signature-out-of-range.txt";
    err_rsa_key_without_null_ecdsa_signature => "err-rsa-key-without-null-ecdsa-signature.txt";
    ind_pss_key_signature_out_of_range_ess_unsupported => "ind-pss-key-signature-out-of-range-ess-unsupported.txt";
    // Key BIT STRING with an unused bit: the key octets are not used, the form is not judged.
    ind_pss_key_unused_bits_signature_out_of_range => "ind-pss-key-unused-bits-signature-out-of-range.txt";
    ind_pss_key_parameters_unused_bits_signature_out_of_range => "ind-pss-key-parameters-unused-bits-signature-out-of-range.txt";
    ind_rsa_key_without_null_unused_bits_signature_out_of_range => "ind-rsa-key-without-null-unused-bits-signature-out-of-range.txt";
    ok_first_list_single_value => "ok-first-list-single-value.txt";
    ok_first_list_single_value_sha512 => "ok-first-list-single-value-sha512.txt";
    err_first_list_single_value_hashed_root => "err-first-list-single-value-hashed-root.txt";
}

/// The vector in `file` of `testvectors/tsp/vectors/`.
fn vector(file: &str) -> TestVector {
    let path = format!(
        "{}/testvectors/tsp/vectors/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    parse(&std::fs::read_to_string(path).unwrap())
}

/// `T_ref` is the verification time truncated to the second: a fraction of
/// the verification time never moves `T_ref` past `genTime` (G1).
#[test]
fn fractional_verification_time_truncates_to_tref() {
    // genTime 12:00:00.5; verification time 12:00:00.9, T_ref 12:00:00.
    let v = vector("ind-gentime-fraction-after-tref.txt");
    let time = v.verification_time.unwrap() + Duration::from_millis(900);
    let result = verify_at(&v, &store(&v).unwrap(), time);
    let Err(Rejection::Indeterminate(indeterminate)) = &result else {
        panic!("expected Indeterminate, got {result:?}");
    };
    assert_eq!(
        indeterminate
            .reasons()
            .iter()
            .map(reason_text)
            .collect::<Vec<_>>(),
        v.reasons
    );
    let timestamp = indeterminate.report().timestamp.as_ref().unwrap();
    assert_eq!(timestamp.reference_time, v.verification_time.map(instant));
    assert_eq!(indeterminate.report().verification_time, time);

    // genTime 12:00:00; verification time 12:00:00.9: accepted at T_ref 12:00:00.
    let v = vector("ok-gentime-equals-tref.txt");
    let time = v.verification_time.unwrap() + Duration::from_millis(900);
    let result = verify_at(&v, &store(&v).unwrap(), time);
    let Ok(valid) = &result else {
        panic!("expected Ok, got {result:?}");
    };
    let timestamp = valid.report().timestamp.as_ref().unwrap();
    assert_eq!(timestamp.reference_time, v.verification_time.map(instant));
    assert_eq!(Some(timestamp.gen_time), v.verification_time.map(instant));
}

/// `T_ref` is the verification time truncated to the second, so every
/// verification time in the genTime second gives `T_ref` 12:00:00, before
/// genTime 12:00:00.578 (G1). The start of the next second confirms it; a
/// caller using the current time as verification time waits for the next
/// second and reads the clock again.
#[test]
fn verification_time_in_the_gentime_second_is_indeterminate() {
    let v = vector("ind-gentime-fraction-same-second.txt");
    let store = store(&v).unwrap();
    let second = v.verification_time.unwrap();
    for nanos in [578_000_000, 578_000_001, 900_000_000, 999_999_999] {
        let time = second + Duration::from_nanos(nanos);
        let result = verify_at(&v, &store, time);
        let Err(Rejection::Indeterminate(indeterminate)) = &result else {
            panic!("{nanos} ns: expected Indeterminate, got {result:?}");
        };
        assert_eq!(
            indeterminate
                .reasons()
                .iter()
                .map(reason_text)
                .collect::<Vec<_>>(),
            v.reasons,
            "{nanos} ns"
        );
        let timestamp = indeterminate.report().timestamp.as_ref().unwrap();
        assert_eq!(timestamp.reference_time, Some(instant(second)));
    }
    let next = second + Duration::from_secs(1);
    let result = verify_at(&v, &store, next);
    let Ok(valid) = &result else {
        panic!("expected Ok at the next second, got {result:?}");
    };
    let timestamp = valid.report().timestamp.as_ref().unwrap();
    assert_eq!(timestamp.reference_time, Some(instant(next)));
}

/// Reader that always fails with `PermissionDenied`.
struct UnreadableDocument;

impl std::io::Read for UnreadableDocument {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::PermissionDenied.into())
    }
}

/// Verify the vector in `file` with a document that cannot be read.
fn verify_unreadable(file: &str) -> Result<ValidReport, Rejection> {
    let v = vector(file);
    let store = store(&v).unwrap();
    let extra = artefacts(&v.extra_certificates);
    let current = artefacts(&v.current_crls);
    let input = VerifyInput {
        evidence_record: &v.record,
        trust_anchors: &store,
        verification_time: v.verification_time.unwrap(),
        extra_certificates: &extra,
        archived_crls: &[],
        current_crls: &current,
    };
    verify_evidence_record(&input, UnreadableDocument)
}

/// A document that cannot be read is not a defect of the evidence: the
/// result is indeterminate, and every other check still runs.
#[test]
fn unreadable_document_is_indeterminate_and_other_checks_run() {
    let result = verify_unreadable("ok-complete.txt");
    check_verdict("ok-complete.txt (unreadable)", &result);
    let Err(Rejection::Indeterminate(indeterminate)) = &result else {
        panic!("expected Indeterminate, got {result:?}");
    };
    assert_eq!(
        indeterminate.reasons(),
        [IndeterminateReason::DocumentNotReadable {
            kind: std::io::ErrorKind::PermissionDenied
        }]
    );
    let report = indeterminate.report();
    assert!(report.hashtree.is_none());
    // The path and its revocation status are still established.
    let path = chosen_path(report).unwrap();
    assert!(path.certificates.iter().all(|c| matches!(
        c.revocation.as_ref().map(|r| &r.status),
        Some(RevocationStatus::Good { .. })
    )));

    // An invalid signature is still found.
    let result = verify_unreadable("err-signature.txt");
    let Err(Rejection::Invalid(invalid)) = &result else {
        panic!("expected Invalid, got {result:?}");
    };
    assert_eq!(error_name(invalid.cause()), "TsaSignatureInvalid");
    assert_eq!(
        invalid.report().indeterminate,
        [IndeterminateReason::DocumentNotReadable {
            kind: std::io::ErrorKind::PermissionDenied
        }]
    );
}

/// The verification time is checked against 9999-12-31T23:59:59Z before
/// truncation. Out of range, the result is indeterminate, and the
/// checks that do not need `T_ref` still run.
#[test]
fn verification_time_out_of_range_is_indeterminate() {
    let v = vector("ok-complete.txt");
    let store = store(&v).unwrap();
    let last = UNIX_EPOCH + Duration::from_secs(LAST_SUPPORTED_TIME);
    // The smallest step `SystemTime` represents: 1 ns, on Windows 100 ns.
    let mut step = Duration::from_nanos(1);
    while last + step == last {
        step *= 10;
    }
    for (time, in_range) in [
        (last, true),
        (last + step, false),
        (last + Duration::from_secs(1), false),
    ] {
        let result = verify_at(&v, &store, time);
        check_verdict("ok-complete.txt (time range)", &result);
        let Err(Rejection::Indeterminate(indeterminate)) = &result else {
            panic!("expected Indeterminate, got {result:?}");
        };
        let report = indeterminate.report();
        let timestamp = report.timestamp.as_ref().unwrap();
        assert_eq!(timestamp.reference_time.is_some(), in_range);
        // The binding does not need T_ref.
        assert!(report.hashtree.is_some());
        if in_range {
            // x0 has expired by 9999: the path is rejected, but evaluated.
            assert!(
                !indeterminate
                    .reasons()
                    .contains(&IndeterminateReason::TimeOutOfRange)
            );
        } else {
            assert_eq!(
                indeterminate.reasons(),
                [IndeterminateReason::TimeOutOfRange]
            );
            assert!(timestamp.path.is_none());
        }
    }

    // A defect that does not need T_ref is still found.
    let v = vector("err-signature.txt");
    let result = verify_at(&v, &store, last + Duration::from_secs(1));
    let Err(Rejection::Invalid(invalid)) = &result else {
        panic!("expected Invalid, got {result:?}");
    };
    assert_eq!(error_name(invalid.cause()), "TsaSignatureInvalid");
    assert_eq!(
        invalid.report().indeterminate,
        [IndeterminateReason::TimeOutOfRange]
    );
}

/// `embedded_crls` returns the CRLs embedded in a record's token, the
/// undecodable one included; none for a token without `crls`.
#[test]
fn embedded_crls_are_extracted() {
    for file in [
        "ind-only-archived.txt",
        "ok-archived-at-gen-time.txt",
        "ok-embedded-crl-undecodable.txt",
    ] {
        let v = vector(file);
        let mut actual = ers_verify::embedded_crls(&v.record).unwrap();
        let mut expected = artefacts(&v.embedded_crls);
        assert!(!expected.is_empty(), "{file}");
        actual.sort();
        expected.sort();
        assert_eq!(actual, expected, "{file}");
    }
    let without = vector("ok-complete.txt");
    assert!(without.embedded_crls.is_empty());
    assert_eq!(ers_verify::embedded_crls(&without.record), Ok(Vec::new()));
}

#[test]
fn embedded_crls_refuse_a_truncated_record() {
    let v = vector("ok-embedded-crl-undecodable.txt");
    assert!(ers_verify::embedded_crls(&v.record[..v.record.len() - 1]).is_err());
}

/// The public time functions agree with this file's own conversions.
#[test]
fn public_time_functions_match_the_test_conversions() {
    for text in [
        "1970-01-02T00:00:01Z",
        "2026-06-01T12:00:00Z",
        "2027-01-15T00:00:00Z",
        "2031-02-01T00:00:01Z",
    ] {
        let time = parse_time(text);
        assert_eq!(ers_verify::parse_time(text), Some(time), "{text}");
        assert_eq!(ers_verify::format_time(time), format_time(time), "{text}");
    }
    let fraction = parse_time("2026-06-01T12:00:00Z") + Duration::from_nanos(500_000_001);
    assert_eq!(ers_verify::format_time(fraction), format_time(fraction));
    // `Instant` keeps all nine digits on every platform.
    let exact = Instant::new(
        instant(parse_time("2026-06-01T12:00:00Z")).seconds(),
        123_456_789,
    )
    .unwrap();
    assert_eq!(exact.to_string(), "2026-06-01T12:00:00.123456789Z");
    assert_eq!(exact.to_string(), format_instant(exact));
}

#[test]
fn every_vector_file_has_a_test() {
    common::assert_every_vector_registered("tsp/vectors", include_str!("tsp_vectors.rs"));
}

#[test]
fn parse_time_converts_utc() {
    assert_eq!(
        parse_time("1970-01-02T00:00:01Z"),
        UNIX_EPOCH + Duration::from_secs(86_401)
    );
    assert_eq!(
        parse_time("2027-01-15T00:00:00Z"),
        UNIX_EPOCH + Duration::from_secs(1_799_971_200)
    );
}
