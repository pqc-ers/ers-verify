//! Test Evidence Record decoding and root reconstruction exclusively with
//! the vectors in `testvectors/records/`.
//! See `testvectors/generate.ps1` for the format and generation procedure.

// Tests may panic. The workspace restrictions apply to library code.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{error_details, error_name, fields, from_hex};
use ers_verify::{EvidenceRecord, HashAlgorithm, VerifyError, decode_evidence_record};

#[derive(Default)]
struct TestVector {
    doc: Vec<u8>,
    record: Vec<u8>,
    expect: String,
    detail: Option<String>,
    alg: Option<String>,
    root: Option<Vec<u8>>,
    levels: Option<usize>,
    absent: Vec<String>,
    /// `carried: yes`: the first list, holding only the document hash, is
    /// carried forward unchanged (CC-20); absent means it is not.
    carried: bool,
}

fn parse(text: &str) -> TestVector {
    let mut v = TestVector::default();
    let mut seen = Vec::new();
    for (key, value) in fields(text) {
        seen.push(key.to_string());
        match key {
            "doc" => v.doc = from_hex(value),
            "record" => v.record = from_hex(value),
            "expect" => v.expect = value.to_string(),
            "detail" => v.detail = Some(value.to_string()),
            "alg" => v.alg = Some(value.to_string()),
            "root" => v.root = Some(from_hex(value)),
            "levels" => v.levels = Some(value.parse().unwrap()),
            "absent" => v.absent = value.split_whitespace().map(str::to_string).collect(),
            "carried" => {
                assert_eq!(value, "yes", "carried");
                v.carried = true;
            }
            other => panic!("unknown key '{other}'"),
        }
    }
    for required in ["doc", "record", "expect"] {
        assert!(seen.iter().any(|k| k == required), "{required} is missing");
    }
    v
}

fn decode_and_reconstruct(
    bytes: &[u8],
    doc: &[u8],
) -> Result<(EvidenceRecord, ers_verify::HashtreeReport), VerifyError> {
    let record = decode_evidence_record(bytes)?;
    let report = record.reconstruct_root(doc)?;
    Ok((record, report))
}

fn check_vector(file: &str, text: &str) {
    let v = parse(text);
    match decode_and_reconstruct(&v.record, &v.doc) {
        Ok((record, report)) => {
            assert_eq!(v.expect, "ok", "{file}: expected {}, got ok", v.expect);
            let alg = HashAlgorithm::from_name(v.alg.as_deref().expect("alg is missing")).unwrap();
            assert_eq!(report.algorithm, alg, "{file}");
            assert_eq!(Some(&report.root), v.root.as_ref(), "{file}");
            assert_eq!(Some(report.tree_levels), v.levels, "{file}");
            assert_eq!(report.first_list_carried, v.carried, "{file}");

            // Check the fields of the only archive time-stamp against the vector.
            assert_eq!(record.chains.len(), 1, "{file}");
            assert_eq!(record.chains[0].len(), 1, "{file}");
            let ats = &record.chains[0][0];
            assert_eq!(ats.hashtree_algorithm, alg, "{file}");
            assert!(record.digest_algorithms.contains(&alg), "{file}");
            let algorithm_absent = v.absent.iter().any(|f| f == "digestAlgorithm");
            assert_eq!(ats.digest_algorithm.is_none(), algorithm_absent, "{file}");
            let tree_absent = v.absent.iter().any(|f| f == "reducedHashtree");
            assert_eq!(ats.reduced_hashtree.is_none(), tree_absent, "{file}");
            // The record preserves the token unchanged.
            assert!(
                v.record
                    .windows(ats.time_stamp.len())
                    .any(|w| w == ats.time_stamp.as_slice()),
                "{file}"
            );
        }
        Err(err) => {
            assert!(!err.to_string().is_empty(), "{file}");
            assert_eq!(error_name(&err), v.expect, "{file}: {err}");
            if let Some(expected) = &v.detail {
                assert_eq!(&error_details(&err), expected, "{file}");
            }
        }
    }
}

common::test_vectors! {
    "records/";
    ok_cms_sorted_sets => "ok-cms-sorted-sets.txt";
    err_cms_unsorted_certificates => "err-cms-unsorted-certificates.txt";
    err_cms_unsorted_crls => "err-cms-unsorted-crls.txt";
    err_cms_unsorted_signed_attrs => "err-cms-unsorted-signed-attrs.txt";
    err_cms_unsorted_unsigned_attrs => "err-cms-unsorted-unsigned-attrs.txt";
    ok_single_document => "ok-single-document.txt";
    ok_single_document_algorithm_from_token => "ok-single-document-algorithm-from-token.txt";
    ok_5_documents_triple => "ok-5-documents-triple.txt";
    ok_1000_documents => "ok-1000-documents.txt";
    ok_unsorted_lists => "ok-unsorted-lists.txt";
    ok_null_parameters => "ok-null-parameters.txt";
    ok_digest_algorithm_absent_vs_null => "ok-digest-algorithm-absent-vs-null.txt";
    ok_attributes_and_crypto_infos => "ok-attributes-and-crypto-infos.txt";
    ok_sha512 => "ok-sha512.txt";
    err_version_2 => "err-version-2.txt";
    err_encryption_info => "err-encryption-info.txt";
    err_unknown_algorithm => "err-unknown-algorithm.txt";
    err_unknown_token_algorithm => "err-unknown-token-algorithm.txt";
    err_invalid_algorithm_parameters => "err-invalid-algorithm-parameters.txt";
    err_algorithm_not_listed => "err-algorithm-not-listed.txt";
    err_no_chains => "err-no-chains.txt";
    err_empty_chain => "err-empty-chain.txt";
    err_renewal_in_chain => "err-renewal-in-chain.txt";
    err_renewal_two_chains => "err-renewal-two-chains.txt";
    err_invalid_time_stamp_token => "err-invalid-time-stamp-token.txt";
    err_document_not_included => "err-document-not-included.txt";
    err_document_hash_too_short => "err-document-hash-too-short.txt";
    err_wrong_sibling_length => "err-wrong-sibling-length.txt";
    err_empty_list => "err-empty-list.txt";
    err_der_empty => "err-der-empty.txt";
    err_der_missing_last_byte => "err-der-missing-last-byte.txt";
    err_der_truncated_halfway => "err-der-truncated-halfway.txt";
    err_der_trailing_bytes => "err-der-trailing-bytes.txt";
    err_der_non_minimal_length => "err-der-non-minimal-length.txt";
    err_der_indefinite_length => "err-der-indefinite-length.txt";
    err_der_non_minimal_integer => "err-der-non-minimal-integer.txt";
    err_der_constructed_octet_string => "err-der-constructed-octet-string.txt";
    err_der_value_exceeds_list => "err-der-value-exceeds-list.txt";
    err_der_non_canonical_token => "err-der-non-canonical-token.txt";
    err_der_unsorted_set => "err-der-unsorted-set.txt";
    err_der_unsorted_attributes => "err-der-unsorted-attributes.txt";
    err_der_wrong_tag => "err-der-wrong-tag.txt";
    err_der_non_minimal_oid => "err-der-non-minimal-oid.txt";
    err_der_extra_component => "err-der-extra-component.txt";
    err_der_tstinfo_time_fraction => "err-der-tstinfo-time-fraction.txt";
    err_der_tstinfo_default_ordering => "err-der-tstinfo-default-ordering.txt";
    ok_single_attribute => "ok-single-attribute.txt";
    err_attributes_empty_crypto_infos => "err-attributes-empty-crypto-infos.txt";
    err_attributes_empty_set => "err-attributes-empty-set.txt";
    err_attributes_not_an_attribute => "err-attributes-not-an-attribute.txt";
    err_attributes_missing_oid => "err-attributes-missing-oid.txt";
    ok_first_list_single_value => "ok-first-list-single-value.txt";
}

/// Register every file in `testvectors/records/` above.
#[test]
fn all_vectors_are_registered() {
    common::assert_every_vector_registered("records", include_str!("records.rs"));
}
