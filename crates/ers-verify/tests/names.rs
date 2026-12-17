//! Display of certificate names (`ers_verify::display`, display only),
//! tested exclusively with the vectors in `testvectors/tsp/names/`. Each
//! vector names a certificate artefact of `testvectors/tsp/` and the expected
//! subject, issuer and serial number as written by hand in
//! `testvectors/generate.ps1`, or `names: unavailable`. Vectors with `limit`
//! also give `display_limited(limit)` of the subject.

// Tests may panic. The workspace restrictions apply to library code.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

// Only the field parser and the vector macros of the shared helpers apply here.
#[allow(dead_code)]
mod common;

use std::path::PathBuf;

use common::fields;
use ers_verify::display::{CertificateNames, describe_certificate};

#[derive(Default)]
struct NameVector {
    certificate: String,
    unavailable: bool,
    subject: Option<String>,
    issuer: Option<String>,
    serial: Option<String>,
    limit: Option<usize>,
    subject_limited: Option<String>,
    subject_truncated: Option<bool>,
    subject_chars: Option<usize>,
}

fn parse(text: &str) -> NameVector {
    let mut v = NameVector::default();
    for (key, value) in fields(text) {
        match key {
            "certificate" => v.certificate = value.to_owned(),
            "names" => {
                assert_eq!(value, "unavailable");
                v.unavailable = true;
            }
            "subject" => v.subject = Some(value.to_owned()),
            "issuer" => v.issuer = Some(value.to_owned()),
            "serial" => v.serial = Some(value.to_owned()),
            "limit" => v.limit = Some(value.parse().unwrap()),
            "subject_limited" => v.subject_limited = Some(value.to_owned()),
            "subject_truncated" => v.subject_truncated = Some(value.parse().unwrap()),
            "subject_chars" => v.subject_chars = Some(value.parse().unwrap()),
            other => panic!("unknown field {other}"),
        }
    }
    assert!(!v.certificate.is_empty(), "certificate is missing");
    assert_eq!(
        v.unavailable,
        v.subject.is_none() && v.issuer.is_none() && v.serial.is_none(),
        "names: unavailable excludes subject, issuer and serial"
    );
    v
}

fn artefact(name: &str) -> Vec<u8> {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "testvectors", "tsp", name]
        .iter()
        .collect();
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn check_vector(file: &str, text: &str) {
    let v = parse(text);
    let names = describe_certificate(&artefact(&v.certificate));
    match names {
        CertificateNames::Unavailable => {
            assert!(v.unavailable, "{file}: names unavailable");
        }
        CertificateNames::Available {
            subject,
            issuer,
            serial_number,
        } => {
            assert!(!v.unavailable, "{file}: names available");
            assert_eq!(Some(subject.to_string()), v.subject, "{file}: subject");
            assert_eq!(Some(issuer.to_string()), v.issuer, "{file}: issuer");
            assert_eq!(Some(serial_number), v.serial, "{file}: serial");
            if let Some(limit) = v.limit {
                let limited = subject.display_limited(limit);
                assert_eq!(Some(limited.text), v.subject_limited, "{file}: limited");
                assert_eq!(
                    Some(limited.truncated),
                    v.subject_truncated,
                    "{file}: truncated"
                );
                assert_eq!(
                    Some(limited.total_chars),
                    v.subject_chars,
                    "{file}: characters"
                );
            }
        }
    }
}

common::test_vectors! {
    "tsp/names/";
    printable_alphabet => "printable-alphabet.txt";
    ia5_alphabet => "ia5-alphabet.txt";
    short_names => "short-names.txt";
    issuer_invalid => "issuer-invalid.txt";
    cut_backslash => "cut-backslash.txt";
    cut_space => "cut-space.txt";
    truncated => "truncated.txt";
    bmp_odd_length => "bmp-odd-length.txt";
    bmp_surrogate => "bmp-surrogate.txt";
    bmp_universal_teletex => "bmp-universal-teletex.txt";
    cert_tsa_ca => "cert-tsa-ca.txt";
    cert_tsa => "cert-tsa.txt";
    control_characters => "control-characters.txt";
    cut_escape => "cut-escape.txt";
    cut_hex => "cut-hex.txt";
    cut_multibyte => "cut-multibyte.txt";
    empty => "empty.txt";
    invalid_utf8 => "invalid-utf8.txt";
    length_255 => "length-255.txt";
    length_256 => "length-256.txt";
    length_257 => "length-257.txt";
    multi_valued => "multi-valued.txt";
    oid_attributes => "oid-attributes.txt";
    printable => "printable.txt";
    second_attribute_invalid => "second-attribute-invalid.txt";
    second_rdn_invalid => "second-rdn-invalid.txt";
    serial_0080 => "serial-0080.txt";
    serial_20_octets => "serial-20-octets.txt";
    serial_negative => "serial-negative.txt";
    serial_zero => "serial-zero.txt";
    special_characters => "special-characters.txt";
    trailing_data => "trailing-data.txt";
    tsa_ca_utf8 => "tsa-ca-utf8.txt";
    tsa_display => "tsa-display.txt";
    tsa_issuer_bmp => "tsa-issuer-bmp.txt";
    tsa_issuer_case => "tsa-issuer-case.txt";
    universal_above_max => "universal-above-max.txt";
    universal_length => "universal-length.txt";
    universal_surrogate => "universal-surrogate.txt";
}

#[test]
fn every_vector_file_has_a_test() {
    common::assert_every_vector_registered("tsp/names", include_str!("names.rs"));
}
