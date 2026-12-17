//! Shared test vector helpers.

use ers_verify::VerifyError;

/// Generate one `#[test]` per vector file under `testvectors/<dir>`. The
/// test calls `check_vector(file, text)` of the invoking file.
macro_rules! test_vectors {
    ($dir:literal; $($name:ident => $file:literal;)*) => {
        $(
            #[test]
            fn $name() {
                let text = include_str!(concat!(
                    env!("CARGO_MANIFEST_DIR"), "/testvectors/", $dir, $file
                ));
                check_vector($file, text);
            }
        )*
    };
}
pub(crate) use test_vectors;

/// Assert that `source`, the text of a test file, names every vector file
/// (`*.txt`) in `testvectors/<dir>`.
pub fn assert_every_vector_registered(dir: &str, source: &str) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testvectors")
        .join(dir);
    for entry in std::fs::read_dir(&path).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if !name.ends_with(".txt") {
            continue;
        }
        assert!(
            source.contains(&format!("\"{name}\"")),
            "{name} in {} has no test",
            path.display()
        );
    }
}

pub fn from_hex(hex: &str) -> Vec<u8> {
    assert!(
        hex.len().is_multiple_of(2),
        "odd number of hexadecimal digits: {hex}"
    );
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// Read "key: value" lines, skipping blank lines and comments. A value in
/// double quotes loses exactly that one pair of quotes; its inside is kept
/// as written, spaces and inner quotes included.
pub fn fields(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let (key, value) = line.split_once(':').expect("missing colon in line");
            (key, unquote(value.trim()))
        })
}

/// `value` without one enclosing pair of double quotes, if it starts with one.
fn unquote(value: &str) -> &str {
    match value.strip_prefix('"') {
        Some(inner) => inner
            .strip_suffix('"')
            .unwrap_or_else(|| panic!("unterminated quoted value: {value}")),
        None => value,
    }
}

/// Error variant name as used in the `expect` field.
pub fn error_name(err: &VerifyError) -> &'static str {
    match err {
        VerifyError::DocumentHashLength { .. } => "DocumentHashLength",
        VerifyError::RootLength { .. } => "RootLength",
        VerifyError::EmptyList { .. } => "EmptyList",
        VerifyError::HashValueLength { .. } => "HashValueLength",
        VerifyError::DocumentHashNotFound => "DocumentHashNotFound",
        VerifyError::RootMismatch => "RootMismatch",
        VerifyError::NonCanonicalDer { .. } => "NonCanonicalDer",
        VerifyError::TruncatedDer { .. } => "TruncatedDer",
        VerifyError::TrailingData { .. } => "TrailingData",
        VerifyError::MalformedDer { .. } => "MalformedDer",
        VerifyError::InvalidRecordVersion { .. } => "InvalidRecordVersion",
        VerifyError::EncryptionInfoNotSupported => "EncryptionInfoNotSupported",
        VerifyError::UnknownDigestAlgorithm { .. } => "UnknownDigestAlgorithm",
        VerifyError::AlgorithmParameters { .. } => "AlgorithmParameters",
        VerifyError::DigestAlgorithmNotListed { .. } => "DigestAlgorithmNotListed",
        VerifyError::NoArchiveTimeStamp => "NoArchiveTimeStamp",
        VerifyError::RenewalNotSupported { .. } => "RenewalNotSupported",
        VerifyError::InvalidTimeStampToken => "InvalidTimeStampToken",
        VerifyError::EmptyAttributes { .. } => "EmptyAttributes",
        VerifyError::MalformedAttribute { .. } => "MalformedAttribute",
        VerifyError::DocumentRead { .. } => "DocumentRead",
        VerifyError::MessageImprintMismatch => "MessageImprintMismatch",
        VerifyError::MessageImprintLength { .. } => "MessageImprintLength",
        VerifyError::DigestAlgorithmMismatch { .. } => "DigestAlgorithmMismatch",
        VerifyError::NotSignedData => "NotSignedData",
        VerifyError::WrongEContentType => "WrongEContentType",
        VerifyError::MissingEContent => "MissingEContent",
        VerifyError::InvalidTstInfoVersion => "InvalidTstInfoVersion",
        VerifyError::SignerCount => "SignerCount",
        VerifyError::SignedDataVersion { .. } => "SignedDataVersion",
        VerifyError::SignedAttributesMissing => "SignedAttributesMissing",
        VerifyError::SignedAttributeMissing { .. } => "SignedAttributeMissing",
        VerifyError::SignedAttributeValueCount => "SignedAttributeValueCount",
        VerifyError::SignedAttributeRepeated { .. } => "SignedAttributeRepeated",
        VerifyError::ContentTypeAttributeMismatch => "ContentTypeAttributeMismatch",
        VerifyError::SignatureDigestMismatch { .. } => "SignatureDigestMismatch",
        VerifyError::MessageDigestMismatch => "MessageDigestMismatch",
        VerifyError::TsaCertificateNotFound => "TsaCertificateNotFound",
        VerifyError::TsaCertificateNotMatched => "TsaCertificateNotMatched",
        VerifyError::TsaSignatureInvalid => "TsaSignatureInvalid",
        VerifyError::SigningCertificateAttributeMissing => "SigningCertificateAttributeMissing",
        VerifyError::SigningCertificateAttributeRepeated => "SigningCertificateAttributeRepeated",
        VerifyError::SigningCertificateMismatch => "SigningCertificateMismatch",
        VerifyError::TsaExtendedKeyUsage { .. } => "TsaExtendedKeyUsage",
        VerifyError::TsaKeyUsageInvalid => "TsaKeyUsageInvalid",
        VerifyError::TsaPolicyNotAccepted { .. } => "TsaPolicyNotAccepted",
        VerifyError::AlgorithmNotAllowed { .. } => "AlgorithmNotAllowed",
        VerifyError::GenTimeAfterReferenceTime { .. } => "GenTimeAfterReferenceTime",
        VerifyError::GenTimeOutsideTsaValidity { .. } => "GenTimeOutsideTsaValidity",
        VerifyError::TimeOutOfRange => "TimeOutOfRange",
    }
}

/// Format error fields for `detail` as space-separated key=value pairs in
/// declaration order. Return an empty string for fieldless variants.
pub fn error_details(err: &VerifyError) -> String {
    match err {
        VerifyError::DocumentHashLength { expected, actual }
        | VerifyError::RootLength { expected, actual }
        | VerifyError::MessageImprintLength { expected, actual } => {
            format!("expected={expected} actual={actual}")
        }
        VerifyError::EmptyList { list } => format!("list={list}"),
        VerifyError::HashValueLength {
            list,
            index,
            expected,
            actual,
        } => format!("list={list} index={index} expected={expected} actual={actual}"),
        VerifyError::NonCanonicalDer { offset }
        | VerifyError::TruncatedDer { offset }
        | VerifyError::TrailingData { offset }
        | VerifyError::MalformedDer { offset } => format!("offset={offset}"),
        VerifyError::InvalidRecordVersion { version } => format!("version={version}"),
        VerifyError::SignedDataVersion { found, expected } => {
            format!("found={found} expected={expected}")
        }
        VerifyError::EmptyAttributes { field } => format!("field={}", field.name()),
        VerifyError::MalformedAttribute {
            field,
            index,
            offset,
        } => format!("field={} index={index} offset={offset}", field.name()),
        VerifyError::UnknownDigestAlgorithm { oid } => format!("oid={oid}"),
        VerifyError::DigestAlgorithmNotListed { oid } => format!("oid={oid}"),
        VerifyError::DocumentRead { kind } => format!("kind={kind:?}"),
        VerifyError::DigestAlgorithmMismatch { ats, imprint } => {
            format!("ats={ats} imprint={imprint}")
        }
        VerifyError::SignatureDigestMismatch {
            signature_hash,
            digest,
        } => format!("signature_hash={signature_hash} digest={digest}"),
        VerifyError::TsaExtendedKeyUsage { problem } => format!("problem={}", problem.name()),
        VerifyError::TsaPolicyNotAccepted { policy } => format!("policy={policy}"),
        VerifyError::AlgorithmNotAllowed { oid } | VerifyError::AlgorithmParameters { oid } => {
            format!("oid={oid}")
        }
        VerifyError::SignedAttributeMissing { name }
        | VerifyError::SignedAttributeRepeated { name } => format!("name={name}"),
        VerifyError::GenTimeAfterReferenceTime { .. }
        | VerifyError::GenTimeOutsideTsaValidity { .. }
        | VerifyError::TimeOutOfRange => String::new(),
        VerifyError::RenewalNotSupported { chains, timestamps } => {
            format!("chains={chains} timestamps={timestamps}")
        }
        VerifyError::DocumentHashNotFound
        | VerifyError::RootMismatch
        | VerifyError::MessageImprintMismatch
        | VerifyError::NotSignedData
        | VerifyError::WrongEContentType
        | VerifyError::MissingEContent
        | VerifyError::InvalidTstInfoVersion
        | VerifyError::SignerCount
        | VerifyError::MessageDigestMismatch
        | VerifyError::TsaCertificateNotFound
        | VerifyError::TsaCertificateNotMatched
        | VerifyError::TsaSignatureInvalid
        | VerifyError::SigningCertificateAttributeMissing
        | VerifyError::SigningCertificateMismatch
        | VerifyError::TsaKeyUsageInvalid
        | VerifyError::SignedAttributesMissing
        | VerifyError::SignedAttributeValueCount
        | VerifyError::ContentTypeAttributeMismatch
        | VerifyError::SigningCertificateAttributeRepeated
        | VerifyError::EncryptionInfoNotSupported
        | VerifyError::NoArchiveTimeStamp
        | VerifyError::InvalidTimeStampToken => String::new(),
    }
}
