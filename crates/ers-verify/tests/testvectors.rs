//! Test `ers-verify` exclusively with vectors from `testvectors/`.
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
use ers_verify::{HashAlgorithm, verify_reduced_tree};

struct TestVector {
    alg: String,
    doc: Vec<u8>,
    root: Vec<u8>,
    lists: Vec<Vec<Vec<u8>>>,
    expect: String,
    /// Expected error details, if specified by the vector.
    detail: Option<String>,
    /// `carried: yes`: the first list, holding only the document hash, is
    /// carried forward unchanged (CC-20); absent means it is not.
    carried: bool,
}

fn parse(text: &str) -> TestVector {
    let mut alg = None;
    let mut doc = None;
    let mut root = None;
    let mut lists = Vec::new();
    let mut expect = None;
    let mut detail = None;
    let mut carried = false;
    for (key, value) in fields(text) {
        match key {
            "alg" => alg = Some(value.to_string()),
            "doc" => doc = Some(from_hex(value)),
            "root" => root = Some(from_hex(value)),
            "list" => lists.push(value.split_whitespace().map(from_hex).collect()),
            "expect" => expect = Some(value.to_string()),
            "detail" => detail = Some(value.to_string()),
            "carried" => {
                assert_eq!(value, "yes", "carried");
                carried = true;
            }
            other => panic!("unknown key '{other}'"),
        }
    }
    TestVector {
        alg: alg.expect("alg is missing"),
        doc: doc.expect("doc is missing"),
        root: root.expect("root is missing"),
        lists,
        expect: expect.expect("expect is missing"),
        detail,
        carried,
    }
}

fn check_vector(file: &str, text: &str) {
    let v = parse(text);
    let (outcome, details) = match HashAlgorithm::from_name(&v.alg) {
        None => ("UnknownAlgorithm", None),
        Some(alg) => match verify_reduced_tree(alg, &v.doc, &v.lists, &v.root) {
            Ok(report) => {
                assert_eq!(report.algorithm, alg, "{file}");
                assert_eq!(report.root, v.root, "{file}");
                assert_eq!(report.tree_levels, v.lists.len(), "{file}");
                assert_eq!(report.first_list_carried, v.carried, "{file}");
                ("ok", None)
            }
            Err(err) => {
                assert!(!err.to_string().is_empty(), "{file}");
                (error_name(&err), Some(error_details(&err)))
            }
        },
    };
    assert_eq!(outcome, v.expect, "{file}");
    if let Some(expected) = &v.detail {
        let details = details
            .unwrap_or_else(|| panic!("{file}: error details supplied for a successful result"));
        assert_eq!(&details, expected, "{file}");
    }
}

common::test_vectors! {
    "";
    ok_1_document => "ok-1-document.txt";
    ok_2_documents => "ok-2-documents.txt";
    ok_3_documents_triple => "ok-3-documents-triple.txt";
    ok_5_documents_pair => "ok-5-documents-pair.txt";
    ok_5_documents_triple => "ok-5-documents-triple.txt";
    ok_5_documents_sha384 => "ok-5-documents-sha384.txt";
    ok_5_documents_sha512 => "ok-5-documents-sha512.txt";
    ok_5_documents_sha3_256 => "ok-5-documents-sha3-256.txt";
    ok_5_documents_sha3_384 => "ok-5-documents-sha3-384.txt";
    ok_5_documents_sha3_512 => "ok-5-documents-sha3-512.txt";
    ok_1000_documents => "ok-1000-documents.txt";
    ok_reversed_order => "ok-reversed-order.txt";
    ok_sorted_order => "ok-sorted-order.txt";
    err_unrelated_document_hash => "err-unrelated-document-hash.txt";
    err_document_hash_only_in_higher_list => "err-document-hash-only-in-higher-list.txt";
    err_modified_sibling => "err-modified-sibling.txt";
    err_wrong_root => "err-wrong-root.txt";
    err_wrong_root_sha3_512 => "err-wrong-root-sha3-512.txt";
    err_1_document_wrong_root => "err-1-document-wrong-root.txt";
    err_missing_list => "err-missing-list.txt";
    err_empty_list => "err-empty-list.txt";
    err_document_hash_too_short => "err-document-hash-too-short.txt";
    err_root_too_long => "err-root-too-long.txt";
    err_wrong_sibling_length => "err-wrong-sibling-length.txt";
    err_unknown_algorithm => "err-unknown-algorithm.txt";
    ok_first_list_single_value => "ok-first-list-single-value.txt";
    ok_first_list_single_value_2_documents => "ok-first-list-single-value-2-documents.txt";
    ok_first_list_single_value_sha512 => "ok-first-list-single-value-sha512.txt";
    ok_first_list_only_document => "ok-first-list-only-document.txt";
    ok_first_list_document_twice => "ok-first-list-document-twice.txt";
    ok_first_list_single_value_repeated => "ok-first-list-single-value-repeated.txt";
    err_first_list_single_value_hashed_root => "err-first-list-single-value-hashed-root.txt";
    err_first_list_single_value_hashed_root_sha512 => "err-first-list-single-value-hashed-root-sha512.txt";
    err_first_list_only_document_hashed_root => "err-first-list-only-document-hashed-root.txt";
    err_first_list_single_value_not_document => "err-first-list-single-value-not-document.txt";
    err_first_list_single_value_empty_follow_up => "err-first-list-single-value-empty-follow-up.txt";
    err_first_list_single_value_short_follow_up => "err-first-list-single-value-short-follow-up.txt";
}

/// Register every vector file in `testvectors/` above.
#[test]
fn all_vectors_are_registered() {
    common::assert_every_vector_registered("", include_str!("testvectors.rs"));
}
