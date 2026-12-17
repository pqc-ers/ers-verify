//! The third-party fixtures, verified offline at a fixed `T_ref`.
//! `testvectors/third-party/bsi-ervt/` is a record of another implementation,
//! from the test resources of the BSI ERVerifyTool.
//! `testvectors/third-party/bc-java/` holds records that Bouncy Castle Java
//! built from the test PKI: all are valid; the five-document records hold
//! only the document hash in their first list, which the verifier carries
//! forward unchanged (CC-20).

// Tests may panic. The workspace restrictions apply to library code.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use bouncycastle_core::traits::Hash;
use bouncycastle_digest::sha2::SHA256;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ers_verify::{
    IdentityStatus, IndeterminateReason, Rejection, RevocationStatus, SignedDataField,
    TimestampReport, TrEsorDeviation, TrustAnchorStore, TsaPolicyRule, ValidReport, VerifyError,
    VerifyInput, embedded_crls, verify_evidence_record,
};

/// One third-party fixture: its directory, trust anchor and TSA policy.
struct Fixture {
    dir: &'static str,
    anchor: &'static str,
    policy: &'static str,
}

/// The sample record of the BSI ERVerifyTool, a Governikus test TSA with
/// policy 1.2; its test anchor is the root carried in the token.
const BSI_ERVT: Fixture = Fixture {
    dir: "bsi-ervt",
    anchor: "governikus-root-ca-3-pn.der",
    policy: "1.2",
};

/// The records of Bouncy Castle Java; anchor and policy are those of the test
/// PKI in `testvectors/tsp`, which the fixture's generator used.
const BC_JAVA: Fixture = Fixture {
    dir: "bc-java",
    anchor: "../../tsp/cert-root-ca.der",
    policy: "2.999.10.1",
};

/// 2027-01-15T00:00:00Z, `T_ref` of the Bouncy Castle Java fixture: after
/// genTime, within the validity of both test CRLs.
const BC_JAVA_T_REF: u64 = 1_799_971_200;

/// 2026-12-15T00:00:00Z, `T_ref` of the BSI ERVerifyTool fixture: after
/// genTime, within the validity of its certificates.
const T_REF: u64 = 1_797_292_800;

impl Fixture {
    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.path().join(name)).unwrap_or_else(|e| panic!("{}/{name}: {e}", self.dir))
    }

    /// The fixture's anchor, accepting `policy`.
    fn anchors_with(&self, anchor: &[u8], policy: &str) -> TrustAnchorStore {
        let mut store = TrustAnchorStore::new();
        store
            .add(anchor, TsaPolicyRule::OneOf(vec![policy.to_owned()]))
            .unwrap();
        store
    }

    fn verify_with(
        &self,
        anchors: &TrustAnchorStore,
        document: &[u8],
        time: SystemTime,
        current: &[Vec<u8>],
    ) -> Result<ValidReport, Rejection> {
        self.verify_record_with(&self.read("record.der"), anchors, document, time, current)
    }

    /// As `verify_with`, for a given (possibly changed) record.
    fn verify_record_with(
        &self,
        record: &[u8],
        anchors: &TrustAnchorStore,
        document: &[u8],
        time: SystemTime,
        current: &[Vec<u8>],
    ) -> Result<ValidReport, Rejection> {
        let input = VerifyInput {
            evidence_record: record,
            trust_anchors: anchors,
            verification_time: time,
            extra_certificates: &[],
            archived_crls: &[],
            current_crls: current,
        };
        verify_evidence_record(&input, document)
    }

    fn verify_at(
        &self,
        document: &[u8],
        time: SystemTime,
        current: &[Vec<u8>],
    ) -> Result<ValidReport, Rejection> {
        let anchors = self.anchors_with(&self.read(self.anchor), self.policy);
        self.verify_with(&anchors, document, time, current)
    }

    fn path(&self) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testvectors/third-party")
            .join(self.dir)
    }

    /// The fixture files are the ones PROVENANCE.txt names: every file of the
    /// directory except PROVENANCE.txt, each with its SHA-256 hash.
    fn check_provenance(&self) {
        let provenance = String::from_utf8(self.read("PROVENANCE.txt")).unwrap();
        if let Err(error) = provenance_matches(&self.path(), &provenance) {
            panic!("{}: {error}", self.dir);
        }
    }
}

/// Checks a PROVENANCE.txt text against `dir`: every `file:` line names a
/// distinct file, is followed by its SHA-256 hash, and the set of named files
/// equals the set of files in `dir` other than PROVENANCE.txt.
fn provenance_matches(dir: &Path, provenance: &str) -> Result<(), String> {
    let mut listed = BTreeSet::new();
    let mut name: Option<&str> = None;
    for line in provenance.lines() {
        if let Some(file) = line.strip_prefix("file: ") {
            if let Some(previous) = name.replace(file) {
                return Err(format!("{previous}: no sha256 line"));
            }
            if !listed.insert(file.to_owned()) {
                return Err(format!("{file}: listed twice"));
            }
        } else if let Some(hash) = line.strip_prefix("sha256: ") {
            let file = name.take().ok_or("sha256 line without a file line")?;
            let data = std::fs::read(dir.join(file)).map_err(|e| format!("{file}: {e}"))?;
            if sha256_hex(&data) != hash {
                return Err(format!("{file}: SHA-256 differs"));
            }
        }
    }
    if let Some(file) = name {
        return Err(format!("{file}: no sha256 line"));
    }
    let present: BTreeSet<String> = std::fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .map(|entry| entry.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    let present: BTreeSet<String> = present
        .into_iter()
        .filter(|file| file != "PROVENANCE.txt")
        .collect();
    if listed != present {
        return Err(format!("listed {listed:?}, present {present:?}"));
    }
    Ok(())
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = SHA256::new();
    hasher.do_update(data);
    hasher
        .do_final()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// x0 has an established identity and is the first certificate of the path.
fn assert_x0_established(timestamp: &TimestampReport) {
    let x0 = &timestamp.tsa_certificate;
    assert_eq!(x0.status(), IdentityStatus::Established);
    let path = timestamp.path.as_ref().unwrap();
    assert_eq!(
        x0.certificate(),
        path.certificates.first().map(|c| c.certificate.as_slice())
    );
}

fn t_ref() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(T_REF)
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// The reasons of an Indeterminate result; panics on any other result.
fn indeterminate(result: Result<ValidReport, Rejection>) -> Vec<IndeterminateReason> {
    match result {
        Err(Rejection::Indeterminate(indeterminate)) => indeterminate.reasons().to_vec(),
        other => panic!("expected Indeterminate, got {other:?}"),
    }
}

/// The reasons of an Indeterminate result and the revocation status of each
/// certificate of its path, x0 first; panics on any other result and if no
/// path was validated or step 7 was not reached.
fn indeterminate_statuses(
    result: Result<ValidReport, Rejection>,
) -> (Vec<IndeterminateReason>, Vec<RevocationStatus>) {
    let Err(Rejection::Indeterminate(indeterminate)) = result else {
        panic!("expected Indeterminate, got {result:?}");
    };
    let path = indeterminate
        .report()
        .timestamp
        .as_ref()
        .unwrap()
        .path
        .as_ref()
        .unwrap();
    let statuses = path
        .certificates
        .iter()
        .map(|c| c.revocation.as_ref().unwrap().status.clone())
        .collect();
    (indeterminate.reasons().to_vec(), statuses)
}

/// The cause of an Invalid result; panics on any other result.
fn invalid(result: Result<ValidReport, Rejection>) -> VerifyError {
    match result {
        Err(Rejection::Invalid(invalid)) => invalid.cause().clone(),
        other => panic!("expected Invalid, got {other:?}"),
    }
}

#[test]
fn bsi_ervt_fixture_matches_its_provenance() {
    BSI_ERVT.check_provenance();
}

/// Counter cases of the provenance check on the bsi-ervt fixture: a file
/// listed twice cannot hide one that is missing from the listing, although
/// the number of entries equals the number of files; an omitted entry, an
/// entry without its file and a wrong hash fail as well.
#[test]
fn provenance_check_rejects_an_inexact_listing() {
    let dir = BSI_ERVT.path();
    let provenance = String::from_utf8(BSI_ERVT.read("PROVENANCE.txt")).unwrap();
    assert_eq!(provenance_matches(&dir, &provenance), Ok(()));

    // The entries: a "file:" line with the "sha256:" line that follows it.
    let entry = |file: &str| {
        let start = provenance.find(&format!("file: {file}\n")).unwrap();
        let hash = start + provenance[start..].find("sha256: ").unwrap();
        let end = hash + provenance[hash..].find('\n').unwrap() + 1;
        provenance[start..end].to_owned()
    };
    let record = entry("record.der");
    let license = entry("LICENSE");
    assert!(record.lines().count() >= 2, "{record}");

    // LICENSE replaced by a second record.der entry: four entries, four files.
    let duplicated = provenance.replace(&license, &record);
    assert_eq!(
        duplicated
            .lines()
            .filter(|l| l.starts_with("file: "))
            .count(),
        provenance
            .lines()
            .filter(|l| l.starts_with("file: "))
            .count()
    );
    assert_eq!(
        provenance_matches(&dir, &duplicated),
        Err("record.der: listed twice".to_owned())
    );

    let omitted = provenance.replace(&license, "");
    assert!(
        provenance_matches(&dir, &omitted)
            .unwrap_err()
            .starts_with("listed ")
    );

    let absent = provenance.replace("file: LICENSE\n", "file: NOTICE\n");
    assert!(
        provenance_matches(&dir, &absent)
            .unwrap_err()
            .starts_with("NOTICE: ")
    );

    let hash = license.lines().find(|l| l.starts_with("sha256: ")).unwrap();
    let wrong = provenance.replace(hash, &format!("sha256: {}", "0".repeat(64)));
    assert_eq!(
        provenance_matches(&dir, &wrong),
        Err("LICENSE: SHA-256 differs".to_owned())
    );
}

/// The record of another implementation (BSI ERVerifyTool test
/// resources): hash tree (one list of four values), signature and x0 are
/// verified; its `crls` hold two OCSP responses (`OtherRevocationInfoFormat`),
/// which ERS-1B does not evaluate, and no CRL is given, so the
/// result is Indeterminate, never Valid.
#[test]
fn bsi_ervt_record_is_indeterminate() {
    let result = BSI_ERVT.verify_at(&BSI_ERVT.read("example.tif"), t_ref(), &[]);
    let Err(Rejection::Indeterminate(indeterminate)) = &result else {
        panic!("expected Indeterminate, got {result:?}");
    };
    assert_eq!(
        indeterminate.reasons(),
        [
            IndeterminateReason::SignedDataChoiceNotSupported {
                field: SignedDataField::Crls,
                index: 0
            },
            IndeterminateReason::SignedDataChoiceNotSupported {
                field: SignedDataField::Crls,
                index: 1
            },
            IndeterminateReason::CurrentRevocationDataMissing { index: 1 },
        ]
    );
    let report = indeterminate.report();
    assert_eq!(
        report.tr_esor_deviations,
        [
            TrEsorDeviation::SignedAttributeNotInProfile {
                oid: "1.2.840.113549.1.9.5".to_owned()
            },
            TrEsorDeviation::SignedAttributeNotInProfile {
                oid: "1.2.840.113549.1.9.52".to_owned()
            },
            TrEsorDeviation::EmbeddedRevocationDataMissing { index: 0 },
            TrEsorDeviation::EmbeddedRevocationDataMissing { index: 1 },
        ]
    );
    let timestamp = report.timestamp.as_ref().unwrap();
    assert_eq!(timestamp.gen_time.to_string(), "2022-08-18T08:12:00Z");
    assert_eq!(timestamp.policy, BSI_ERVT.policy);
    assert_x0_established(timestamp);
    let path = timestamp.path.as_ref().unwrap();
    assert_eq!(path.trust_anchor, BSI_ERVT.read(BSI_ERVT.anchor));
    assert_eq!(path.certificates.len(), 2);
}

/// Changed inputs of the BSI ERVerifyTool record give the expected
/// cause: another document, a changed signature octet (x0 bound by ESS v2,
/// X2), contradicting hash algorithm identifiers, another trust anchor.
#[test]
fn bsi_ervt_record_negative_cases() {
    let record = BSI_ERVT.read("record.der");
    let document = BSI_ERVT.read("example.tif");
    let anchors = BSI_ERVT.anchors_with(&BSI_ERVT.read(BSI_ERVT.anchor), BSI_ERVT.policy);

    // "TestDatb": its hash is not in the first list.
    let mut other = document.clone();
    *other.last_mut().unwrap() ^= 0x03;
    assert_eq!(other, b"TestDatb");
    assert_eq!(
        invalid(BSI_ERVT.verify_at(&other, t_ref(), &[])),
        VerifyError::DocumentHashNotFound
    );

    // The last octet of the record is the last octet of the signature value.
    let mut signature = record.clone();
    *signature.last_mut().unwrap() ^= 0x01;
    assert_eq!(
        invalid(BSI_ERVT.verify_record_with(&signature, &anchors, &document, t_ref(), &[])),
        VerifyError::TsaSignatureInvalid
    );

    // ArchiveTimeStamp.digestAlgorithm SHA-256 changed to SHA-512 (last OID
    // octet at offset 48), against the SHA-256 messageImprint.
    let mut algorithm = record.clone();
    assert_eq!(
        algorithm[38..49],
        [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01
        ]
    );
    algorithm[48] = 0x03;
    assert_eq!(
        invalid(BSI_ERVT.verify_record_with(&algorithm, &anchors, &document, t_ref(), &[])),
        VerifyError::DigestAlgorithmMismatch {
            ats: "2.16.840.1.101.3.4.2.3".to_owned(),
            imprint: "2.16.840.1.101.3.4.2.1".to_owned(),
        }
    );

    // Another trust anchor (the root of the test PKI): no trusted path.
    let other = BSI_ERVT.anchors_with(&BC_JAVA.read(BC_JAVA.anchor), BSI_ERVT.policy);
    let reasons = indeterminate(BSI_ERVT.verify_with(&other, &document, t_ref(), &[]));
    assert!(
        reasons.contains(&IndeterminateReason::NoTrustedPath),
        "{reasons:?}"
    );
}

#[test]
fn bc_java_fixture_matches_its_provenance() {
    BC_JAVA.check_provenance();
}

/// The one-document record of Bouncy Castle Java: no reducedHashtree, both
/// CRLs of the path embedded.
fn bc_java_single(time: SystemTime, current: &[Vec<u8>]) -> Result<ValidReport, Rejection> {
    let anchors = BC_JAVA.anchors_with(&BC_JAVA.read(BC_JAVA.anchor), BC_JAVA.policy);
    BC_JAVA.verify_record_with(
        &BC_JAVA.read("single-record.der"),
        &anchors,
        &BC_JAVA.read("document-1.txt"),
        time,
        current,
    )
}

fn bc_java_embedded() -> Vec<Vec<u8>> {
    embedded_crls(&BC_JAVA.read("single-record.der")).unwrap()
}

/// The one-document record of Bouncy Castle Java is valid with its
/// embedded CRLs, with the TR-ESOR hints signingTime and
/// CMSAlgorithmProtection and the anchor not embedded.
#[test]
fn bc_java_single_record_is_valid() {
    let tsp = |name: &str| BC_JAVA.read(&format!("../../tsp/{name}"));
    let mut embedded = bc_java_embedded();
    embedded.sort();
    let mut expected = vec![tsp("crl-ca-current.der"), tsp("crl-root-current.der")];
    expected.sort();
    assert_eq!(embedded, expected);

    let valid = bc_java_single(at(BC_JAVA_T_REF), &embedded).unwrap();
    let report = valid.report();
    assert!(report.indeterminate.is_empty());
    let mut deviations: Vec<TrEsorDeviation> = ["1.2.840.113549.1.9.5", "1.2.840.113549.1.9.52"]
        .into_iter()
        .map(|oid| TrEsorDeviation::SignedAttributeNotInProfile {
            oid: oid.to_owned(),
        })
        .collect();
    deviations.push(TrEsorDeviation::TrustAnchorNotEmbedded);
    assert_eq!(report.tr_esor_deviations, deviations);
    let timestamp = report.timestamp.as_ref().unwrap();
    assert_eq!(timestamp.gen_time.to_string(), "2026-06-01T12:00:00Z");
    assert_eq!(timestamp.policy, BC_JAVA.policy);
    assert_x0_established(timestamp);
    let path = timestamp.path.as_ref().unwrap();
    assert_eq!(path.trust_anchor, BC_JAVA.read(BC_JAVA.anchor));
    assert_eq!(path.certificates.len(), 2);
    for certificate in &path.certificates {
        let revocation = certificate.revocation.as_ref().unwrap();
        assert!(
            matches!(revocation.status, RevocationStatus::Good { .. }),
            "{revocation:?}"
        );
    }
}

/// The TR-ESOR hints of the five-document records of Bouncy Castle Java in
/// report order: those of the token (signingTime and CMSAlgorithmProtection),
/// the carried first list (CC-20), the anchor not embedded.
fn bc_java_five_record_deviations() -> Vec<TrEsorDeviation> {
    let mut deviations: Vec<TrEsorDeviation> = ["1.2.840.113549.1.9.5", "1.2.840.113549.1.9.52"]
        .into_iter()
        .map(|oid| TrEsorDeviation::SignedAttributeNotInProfile {
            oid: oid.to_owned(),
        })
        .collect();
    deviations.push(TrEsorDeviation::FirstPartialHashtreeSingleValue);
    deviations.push(TrEsorDeviation::TrustAnchorNotEmbedded);
    deviations
}

/// CC-20: Bouncy Castle Java puts only H(document) into the first list and
/// every sibling into a list of its own. The verifier carries that first list
/// forward unchanged (RFC 6283, Section 3.1.1), so every five-document
/// record is valid with its embedded CRLs and names the carried first list as
/// a hint.
#[test]
fn bc_java_five_document_records_are_valid() {
    let anchors = BC_JAVA.anchors_with(&BC_JAVA.read(BC_JAVA.anchor), BC_JAVA.policy);
    for (k, lists) in [(1, 4), (2, 4), (3, 4), (4, 4), (5, 2)] {
        let record = BC_JAVA.read(&format!("five-record-{k}.der"));
        let document = BC_JAVA.read(&format!("document-{k}.txt"));
        let embedded = embedded_crls(&record).unwrap();
        let valid = BC_JAVA
            .verify_record_with(&record, &anchors, &document, at(BC_JAVA_T_REF), &embedded)
            .unwrap_or_else(|rejection| panic!("record {k}: {rejection:?}"));
        let report = valid.report();
        assert!(report.indeterminate.is_empty(), "record {k}");
        assert_eq!(
            report.tr_esor_deviations,
            bc_java_five_record_deviations(),
            "record {k}"
        );
        let hashtree = report.hashtree.as_ref().unwrap();
        assert!(hashtree.first_list_carried, "record {k}");
        assert_eq!(hashtree.tree_levels, lists, "record {k}");
        let timestamp = report.timestamp.as_ref().unwrap();
        assert_eq!(timestamp.policy, BC_JAVA.policy, "record {k}");
        assert_x0_established(timestamp);
        let path = timestamp.path.as_ref().unwrap();
        assert_eq!(
            path.trust_anchor,
            BC_JAVA.read(BC_JAVA.anchor),
            "record {k}"
        );
        for certificate in &path.certificates {
            let revocation = certificate.revocation.as_ref().unwrap();
            assert!(
                matches!(revocation.status, RevocationStatus::Good { .. }),
                "record {k}: {revocation:?}"
            );
        }
    }
}

/// One bit flipped in the value of the second list, the
/// first sibling, of each five-document record changes the carried root:
/// Invalid MessageImprintMismatch. `offset` is that value's first octet: the
/// first list `30 22 04 20 H(document)` is followed by `30 22 04 20 sibling`.
#[test]
fn bc_java_five_document_records_modified_sibling() {
    let anchors = BC_JAVA.anchors_with(&BC_JAVA.read(BC_JAVA.anchor), BC_JAVA.policy);
    for (k, offset) in [(1, 90), (2, 90), (3, 90), (4, 90), (5, 89)] {
        let mut record = BC_JAVA.read(&format!("five-record-{k}.der"));
        let document = BC_JAVA.read(&format!("document-{k}.txt"));
        let embedded = embedded_crls(&record).unwrap();
        let header = [0x30, 0x22, 0x04, 0x20];
        assert_eq!(record[offset - 40..offset - 36], header, "record {k}");
        let first: String = record[offset - 36..offset - 4]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(first, sha256_hex(&document), "record {k}");
        assert_eq!(record[offset - 4..offset], header, "record {k}");
        record[offset] ^= 0x01;
        let result =
            BC_JAVA.verify_record_with(&record, &anchors, &document, at(BC_JAVA_T_REF), &embedded);
        assert_eq!(
            invalid(result),
            VerifyError::MessageImprintMismatch,
            "record {k}"
        );
    }
}

/// Changed inputs of the one-document record of Bouncy Castle Java give
/// the expected cause.
#[test]
fn bc_java_single_record_negative_cases() {
    let embedded = bc_java_embedded();
    let t_ref = at(BC_JAVA_T_REF);
    let anchors = BC_JAVA.anchors_with(&BC_JAVA.read(BC_JAVA.anchor), BC_JAVA.policy);
    let record = BC_JAVA.read("single-record.der");

    // Another document: its hash is not the imprint (no reducedHashtree).
    let result = BC_JAVA.verify_record_with(
        &record,
        &anchors,
        &BC_JAVA.read("document-2.txt"),
        t_ref,
        &embedded,
    );
    assert_eq!(invalid(result), VerifyError::MessageImprintMismatch);

    // The last octet of the record is the last octet of the signature value.
    let mut signature = record.clone();
    *signature.last_mut().unwrap() ^= 0x01;
    let result = BC_JAVA.verify_record_with(
        &signature,
        &anchors,
        &BC_JAVA.read("document-1.txt"),
        t_ref,
        &embedded,
    );
    assert_eq!(invalid(result), VerifyError::TsaSignatureInvalid);

    // Another trust anchor (the root of the BSI ERVerifyTool fixture): no
    // trusted path.
    let foreign = BC_JAVA.anchors_with(&BSI_ERVT.read(BSI_ERVT.anchor), BC_JAVA.policy);
    let result = BC_JAVA.verify_record_with(
        &record,
        &foreign,
        &BC_JAVA.read("document-1.txt"),
        t_ref,
        &embedded,
    );
    let reasons = indeterminate(result);
    assert!(
        reasons.contains(&IndeterminateReason::NoTrustedPath),
        "{reasons:?}"
    );

    // The anchor accepts only another policy (that of the BSI ERVerifyTool
    // fixture): K7.
    let other = BC_JAVA.anchors_with(&BC_JAVA.read(BC_JAVA.anchor), BSI_ERVT.policy);
    let result = BC_JAVA.verify_record_with(
        &record,
        &other,
        &BC_JAVA.read("document-1.txt"),
        t_ref,
        &embedded,
    );
    assert_eq!(
        invalid(result),
        VerifyError::TsaPolicyNotAccepted {
            policy: BC_JAVA.policy.to_owned()
        }
    );
}

/// The revocation cases of the one-document record: no current CRLs, the CA
/// CRL at its nextUpdate, and a current CA CRL that revokes x0.
#[test]
fn bc_java_single_record_revocation_cases() {
    // Revocation is evaluated from x1 down: x0 is not evaluated.
    let missing = IndeterminateReason::CurrentRevocationDataMissing { index: 1 };
    assert_eq!(
        indeterminate_statuses(bc_java_single(at(BC_JAVA_T_REF), &[])),
        (
            vec![missing.clone()],
            vec![
                RevocationStatus::NotEvaluated,
                RevocationStatus::Unknown(missing)
            ]
        )
    );

    // 2027-01-20T00:00:00Z, nextUpdate of the CA CRL (exclusive, W1).
    let stale = IndeterminateReason::RevocationDataNotCurrent { index: 0 };
    let (reasons, statuses) =
        indeterminate_statuses(bc_java_single(at(1_800_403_200), &bc_java_embedded()));
    assert_eq!(reasons, std::slice::from_ref(&stale));
    assert!(
        matches!(
            statuses.as_slice(),
            [RevocationStatus::Unknown(reason), RevocationStatus::Good { .. }] if *reason == stale
        ),
        "{statuses:?}"
    );

    // x0 revoked on 2026-09-01 (keyCompromise) by a current CA CRL.
    let tsp = |name: &str| BC_JAVA.read(&format!("../../tsp/{name}"));
    let revoking = [
        tsp("crl-ca-current-revoked-tsa-key-compromise.der"),
        tsp("crl-root-current.der"),
    ];
    match bc_java_single(at(BC_JAVA_T_REF), &revoking) {
        Err(Rejection::Revoked(revoked)) => assert_eq!(revoked.index(), 0),
        other => panic!("expected Revoked, got {other:?}"),
    }
}

/// Changed inputs of a five-document record: a document whose hash is not in
/// the first list, and contradicting hash algorithm identifiers (only the
/// five-document records carry ArchiveTimeStamp.digestAlgorithm).
#[test]
fn bc_java_five_document_record_negative_cases() {
    let record = BC_JAVA.read("five-record-1.der");
    let embedded = embedded_crls(&record).unwrap();
    let anchors = BC_JAVA.anchors_with(&BC_JAVA.read(BC_JAVA.anchor), BC_JAVA.policy);
    let t_ref = at(BC_JAVA_T_REF);

    let result = BC_JAVA.verify_record_with(
        &record,
        &anchors,
        &BC_JAVA.read("document-2.txt"),
        t_ref,
        &embedded,
    );
    assert_eq!(invalid(result), VerifyError::DocumentHashNotFound);

    // ArchiveTimeStamp.digestAlgorithm ([0] at offset 34) SHA-256 changed to
    // SHA-512 (last OID octet at offset 46), against the SHA-256 imprint.
    let mut algorithm = record.clone();
    assert_eq!(
        algorithm[34..47],
        [
            0xa0, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01
        ]
    );
    algorithm[46] = 0x03;
    let result = BC_JAVA.verify_record_with(
        &algorithm,
        &anchors,
        &BC_JAVA.read("document-1.txt"),
        t_ref,
        &embedded,
    );
    assert_eq!(
        invalid(result),
        VerifyError::DigestAlgorithmMismatch {
            ats: "2.16.840.1.101.3.4.2.3".to_owned(),
            imprint: "2.16.840.1.101.3.4.2.1".to_owned(),
        }
    );
}
