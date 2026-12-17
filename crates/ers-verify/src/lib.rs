//! Independent verifier for RFC 4998 Evidence Records.
//!
//! It shares no code with the software that creates the records it checks.

mod anchor;
mod binding;
mod der;
pub mod display;
mod hash;
mod hashtree;
mod path;
mod profile;
mod record;
mod revocation;
mod time;
mod timestamp;
mod verdict;
mod verify;

use thiserror::Error;

pub use anchor::{TrustAnchorError, TrustAnchorStore, TsaPolicyRule};
pub use hash::HashAlgorithm;
pub use hashtree::verify_reduced_tree;
pub use profile::PROFILE;
pub use record::{ArchiveTimeStamp, EvidenceRecord, decode_evidence_record, embedded_crls};
pub use revocation::{
    CertificateRevocation, CrlReason, CrlReference, CrlRejection, CrlSource, RejectedCrl,
    RevocationConflict, RevocationStatus,
};
pub use time::{Instant, format_time, parse_time};
pub use verdict::{Indeterminate, Invalid, Rejection, Revoked, ValidReport, Verdict, verdict};
pub use verify::{
    Accuracy, AlgorithmHint, CertificateReport, CertificateSource, DiscardedCertificate,
    IdentityStatus, IndeterminateReason, PathFailure, PathReport, TimestampReport, TrEsorDeviation,
    TsaCertificate, VerificationReport, VerifyInput, verify_evidence_record,
};

/// Result of the hash tree check: the root computed from the document hash
/// and the reduced hash tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashtreeReport {
    /// Hash algorithm used.
    pub algorithm: HashAlgorithm,
    /// Root computed from the document hash and the reduced hash tree.
    pub root: Vec<u8>,
    /// Number of lists stored in the reduced hash tree, a first list carried
    /// forward included (zero if the tree is absent or empty).
    pub tree_levels: usize,
    /// The first list contains exactly one value, the document hash, which
    /// was carried forward unchanged instead of hashed (rule CC-20; RFC 6283,
    /// Section 3.1.1).
    pub first_list_carried: bool,
}

/// Field of an Evidence Record that holds a collection of `Attribute` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributeField {
    /// `cryptoInfos` of the Evidence Record (RFC 4998, Section 3.1).
    CryptoInfos,
    /// `attributes` of an archive time-stamp (RFC 4998, Section 4.1).
    Attributes,
}

impl AttributeField {
    /// Field name as used in RFC 4998.
    pub fn name(self) -> &'static str {
        match self {
            AttributeField::CryptoInfos => "cryptoInfos",
            AttributeField::Attributes => "attributes",
        }
    }
}

/// Implicitly tagged `SET OF` field of the token's `SignedData` whose
/// elements are alternatives (RFC 5652, Sections 5.1, 10.2.1 and 10.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedDataField {
    /// `certificates`, a `SET OF CertificateChoices`.
    Certificates,
    /// `crls`, a `SET OF RevocationInfoChoice`.
    Crls,
}

impl SignedDataField {
    /// Field name as used in RFC 5652.
    pub fn name(self) -> &'static str {
        match self {
            SignedDataField::Certificates => "certificates",
            SignedDataField::Crls => "crls",
        }
    }
}

/// Problem with the extended key usage of the TSA certificate (rule K4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EkuProblem {
    /// No extended key usage, or `id-kp-timeStamping` is not among its purposes.
    Missing,
    /// The extension is not critical.
    NotCritical,
    /// The extension contains purposes besides `id-kp-timeStamping`.
    NotExclusive,
}

impl EkuProblem {
    /// Name of the problem.
    pub fn name(self) -> &'static str {
        match self {
            EkuProblem::Missing => "Missing",
            EkuProblem::NotCritical => "NotCritical",
            EkuProblem::NotExclusive => "NotExclusive",
        }
    }
}

/// Causes of a failed check, one variant per cause. A pure cause type:
/// it has no verdict variants. [`verify_evidence_record`] classifies each
/// cause as `Invalid` or `Indeterminate` in one place (module `verdict`);
/// [`decode_evidence_record`] returns the causes directly.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum VerifyError {
    #[error("document hash has {actual} bytes, expected {expected}")]
    DocumentHashLength { expected: usize, actual: usize },
    #[error("root has {actual} bytes, expected {expected}")]
    RootLength { expected: usize, actual: usize },
    #[error("list {list} in the reduced hash tree is empty")]
    EmptyList { list: usize },
    #[error(
        "value {index} in list {list} of the reduced hash tree has {actual} bytes, expected {expected}"
    )]
    HashValueLength {
        list: usize,
        index: usize,
        expected: usize,
        actual: usize,
    },
    #[error("document hash is missing from the first list of the reduced hash tree")]
    DocumentHashNotFound,
    #[error("computed root does not match the expected root")]
    RootMismatch,

    // Encoding (strict DER)
    /// Encoding that violates a DER restriction (X.690 clauses 10 and 11), such
    /// as a non-minimal or indefinite length, a constructed string, an encoded
    /// DEFAULT value or an unsorted `SET OF`. Also a non-minimal INTEGER, although
    /// X.690 8.3.2 already forbids it in BER. Other invalid BER, such as a
    /// non-minimal OBJECT IDENTIFIER subidentifier (X.690 8.19.2), is
    /// [`VerifyError::MalformedDer`]. An `offset` of zero can indicate an
    /// unknown location.
    #[error("non-canonical DER encoding (offset {offset})")]
    NonCanonicalDer { offset: u64 },
    /// A value ends early or extends beyond its enclosing value.
    #[error("truncated encoding (offset {offset})")]
    TruncatedDer { offset: u64 },
    #[error("trailing bytes after the Evidence Record (offset {offset})")]
    TrailingData { offset: u64 },
    /// Invalid BER or a structure inconsistent with the ASN.1 schema, such as a
    /// wrong tag, an unexpected extra component or a non-minimal OBJECT
    /// IDENTIFIER subidentifier.
    #[error("invalid encoding or unexpected ASN.1 structure (offset {offset})")]
    MalformedDer { offset: u64 },

    // Evidence Record contents
    /// S1: `EvidenceRecord.version` is not 1 (RFC 4998, Section 3).
    #[error("invalid Evidence Record version {version}, expected 1")]
    InvalidRecordVersion { version: u8 },
    /// S3: `encryptionInfo` is present. Not supported, so not evaluable:
    /// indeterminate in a verification.
    #[error("encrypted content (encryptionInfo) is not supported")]
    EncryptionInfoNotSupported,
    /// A hash algorithm that is not supported for the hash tree (P1):
    /// indeterminate in a verification.
    #[error("unknown hash algorithm {oid}")]
    UnknownDigestAlgorithm { oid: String },
    /// The parameters of an `AlgorithmIdentifier` violate the rule of its
    /// algorithm, such as NULL parameters for SHA-3 (RFC 9688, Section 2).
    #[error("invalid parameters for algorithm {oid}")]
    AlgorithmParameters { oid: String },
    /// B3: the algorithm of `messageImprint` (dotted OID) is missing from
    /// `EvidenceRecord.digestAlgorithms` (RFC 4998, Section 3.1). Compared by
    /// OID, so it is decided for an unsupported algorithm too.
    #[error("hash algorithm {oid} is missing from digestAlgorithms")]
    DigestAlgorithmNotListed { oid: String },
    #[error("Evidence Record contains no archive time-stamp")]
    NoArchiveTimeStamp,
    /// S2: more than one chain or archive time-stamp (renewal). Not
    /// supported, so not evaluable: indeterminate in a verification.
    #[error(
        "renewed Evidence Records ({chains} chains, {timestamps} archive time-stamps) are not yet supported"
    )]
    RenewalNotSupported { chains: usize, timestamps: usize },
    #[error("timeStamp is not an RFC 3161 time-stamp token")]
    InvalidTimeStampToken,
    /// `cryptoInfos` or `attributes` is present but contains no element
    /// (`SIZE (1..MAX)`, RFC 4998, Sections 3.1 and 4.1).
    #[error("{} contains no attribute", field.name())]
    EmptyAttributes { field: AttributeField },
    /// An element of `cryptoInfos` or `attributes` is not an `Attribute`
    /// (`SEQUENCE { attrType OBJECT IDENTIFIER, attrValues SET OF AttributeValue }`,
    /// RFC 5652, Section 5.3). `offset` is the start of the element.
    #[error("element {index} of {} is not an Attribute (offset {offset})", field.name())]
    MalformedAttribute {
        field: AttributeField,
        index: usize,
        offset: u64,
    },

    // Document binding (rules B1 to B3)
    /// Reading the document failed. Not a defect of the evidence:
    /// indeterminate `DocumentNotReadable` in a verification.
    #[error("reading the document failed: {kind}")]
    DocumentRead { kind: std::io::ErrorKind },
    /// `messageImprint.hashedMessage` does not have the output length of its
    /// hash algorithm (RFC 3161, Section 2.4.2: "The hash is represented as
    /// an OCTET STRING. Its length MUST match the length of the hash value
    /// for that algorithm").
    #[error("hashedMessage has {actual} bytes, expected {expected}")]
    MessageImprintLength { expected: usize, actual: usize },
    /// B1: the root computed from the document and the reduced hash tree
    /// differs from `messageImprint.hashedMessage`.
    #[error("computed root does not match the messageImprint of the time-stamp")]
    MessageImprintMismatch,
    /// B2: `ArchiveTimeStamp.digestAlgorithm` and `messageImprint.hashAlgorithm`
    /// name different algorithms (RFC 4998, Section 4.3).
    #[error("digestAlgorithm {ats} differs from the messageImprint algorithm {imprint}")]
    DigestAlgorithmMismatch { ats: String, imprint: String },

    // Time-stamp token (rules K1 to K3)
    /// K1: `timeStamp` is not signed-data.
    #[error("timeStamp is not signed-data")]
    NotSignedData,
    /// K1: the encapsulated content type is not `id-ct-TSTInfo`.
    #[error("encapsulated content type is not id-ct-TSTInfo")]
    WrongEContentType,
    /// K1: the signed-data has no encapsulated content.
    #[error("time-stamp token has no encapsulated TSTInfo")]
    MissingEContent,
    /// K1: `TSTInfo.version` is not 1.
    #[error("TSTInfo version is not 1")]
    InvalidTstInfoVersion,
    /// K1: the token does not have exactly one `SignerInfo`.
    #[error("time-stamp token does not have exactly one signer")]
    SignerCount,
    /// K1: `SignedData.version` differs from the value that RFC 5652,
    /// Section 5.1, derives from the content: 3 for `id-ct-TSTInfo`, 5 with
    /// an `other` alternative in `certificates` or `crls`.
    #[error("SignedData version {found} differs from the required version {expected}")]
    SignedDataVersion { found: u8, expected: u8 },
    /// K2: the signer has no signed attributes. They are required because
    /// `eContentType` is not `id-data` (RFC 5652, Section 5.3).
    #[error("signer of the time-stamp token has no signed attributes")]
    SignedAttributesMissing,
    /// K2/K3: a required signed attribute is missing (RFC 5652, Section 5.3).
    #[error("signed attribute {name} is missing")]
    SignedAttributeMissing { name: &'static str },
    /// K2/K3: a signed attribute does not have exactly one value.
    #[error("a signed attribute does not have exactly one value")]
    SignedAttributeValueCount,
    /// K2/K3: the content-type or message-digest attribute occurs more than
    /// once ("MUST NOT include multiple instances", RFC 5652, Sections 11.1
    /// and 11.2).
    #[error("signed attribute {name} occurs more than once")]
    SignedAttributeRepeated { name: &'static str },
    /// K3: the content-type attribute differs from `eContentType`
    /// (RFC 5652, Section 5.6).
    #[error("content-type attribute does not match the encapsulated content type")]
    ContentTypeAttributeMismatch,
    /// K3: the signature algorithm names a hash other than the signer's
    /// `digestAlgorithm`, and both are known hashes (RFC 8933, Section 3:
    /// with signed attributes "the same digest algorithm MUST be used";
    /// RFC 4056, Section 3, for RSASSA-PSS; RFC 5753, Section 2.1.1, for
    /// ECDSA). Holds the dotted OIDs of the two hashes.
    #[error("signature algorithm hashes with {signature_hash}, digestAlgorithm is {digest}")]
    SignatureDigestMismatch {
        signature_hash: String,
        digest: String,
    },
    /// K2: the message-digest attribute differs from the hash of `eContent`.
    #[error("message-digest attribute does not match the TSTInfo")]
    MessageDigestMismatch,
    /// No usable certificate named by the signer identifier remains after
    /// candidate validation. Indeterminate `TsaCertificateNotFound` in a
    /// verification: the certificate may only be missing from the input.
    #[error("TSA certificate named by the signer identifier not found")]
    TsaCertificateNotFound,
    /// Certificates named by the signer identifier exist, but none matches
    /// every signed certificate identifier (L5): by `certHash` where its hash
    /// algorithm is evaluable, otherwise by `issuerSerial`. The signer
    /// identifier is not signed, so the right certificate may only be
    /// missing: indeterminate `TsaCertificateNotMatched` in a verification.
    #[error(
        "no certificate named by the signer identifier matches the signing-certificate attribute"
    )]
    TsaCertificateNotMatched,
    /// K3: the signature of the TSA is mathematically invalid. Other failures
    /// of the verifier are indeterminate. Invalid in a verification only if an
    /// evaluable `certHash` binds `x0`; otherwise indeterminate `X0NotBound`
    /// (X2).
    #[error("signature of the time-stamp token is invalid")]
    TsaSignatureInvalid,
    /// K3: neither signing-certificate nor signing-certificate-v2 is present.
    #[error("signing-certificate attribute is missing")]
    SigningCertificateAttributeMissing,
    /// K3: the signing-certificate or signing-certificate-v2 attribute occurs
    /// more than once (RFC 2634, Section 5.4).
    #[error("signing-certificate attribute occurs more than once")]
    SigningCertificateAttributeRepeated,
    /// K3: the selected TSA certificate matches the `certHash` of a signed
    /// certificate identifier, but its `issuerSerial` names another
    /// certificate. Invalid only with a verified token signature; otherwise
    /// indeterminate `SigningCertificateMismatchNotVerified`.
    #[error("signing-certificate attribute does not match the TSA certificate")]
    SigningCertificateMismatch,

    // TSA certificate (rules K4 to K7)
    /// K4: the extended key usage of the TSA certificate is not critical and
    /// exclusively `id-kp-timeStamping` (RFC 3161, Section 2.3). Invalid in a
    /// verification only with the identity of `x0`; otherwise indeterminate
    /// `X0NotBound` (X1).
    #[error("extended key usage of the TSA certificate is invalid: {}", problem.name())]
    TsaExtendedKeyUsage { problem: EkuProblem },
    /// K5: the key usage of the TSA certificate contains neither
    /// `digitalSignature` nor `contentCommitment`. Invalid in a verification
    /// only with the identity of `x0`; otherwise indeterminate `X0NotBound`
    /// (X1).
    #[error("key usage of the TSA certificate does not allow signing")]
    TsaKeyUsageInvalid,
    /// K7: the TSA policy is not accepted by the trust anchor.
    #[error("TSA policy {policy} is not accepted by the trust anchor")]
    TsaPolicyNotAccepted { policy: String },

    // Time rules (G1, G2)
    /// G1: `genTime` is after the caller's reference time. This adds an
    /// indeterminate reason because a later reference time may satisfy G1.
    #[error("genTime is after the reference time")]
    GenTimeAfterReferenceTime {
        gen_time: Instant,
        reference_time: Instant,
    },
    /// G2: `genTime` is outside the validity period of the TSA certificate.
    /// Invalid in a verification only with the identity of `x0`; otherwise
    /// indeterminate `X0NotBound` (X1).
    #[error("genTime is outside the validity period of the TSA certificate")]
    GenTimeOutsideTsaValidity { gen_time: Instant },
    /// A time is outside the supported range: the verification time is
    /// before 1970-01-01T00:00:00Z or after 9999-12-31T23:59:59Z, or a decoded
    /// certificate or CRL time cannot be represented as a `SystemTime`
    /// (`genTime` and `T_ref` are [`Instant`]s and always can). Indeterminate
    /// `TimeOutOfRange` in a verification.
    #[error("a time is outside the supported range")]
    TimeOutOfRange,

    // Profile ERS-1B
    /// P2: the algorithm is supported but not allowed by the profile. For the
    /// key of `x0`, indeterminate `X0NotBound` in a verification (X1).
    #[error("algorithm {oid} is not allowed by profile ERS-1B")]
    AlgorithmNotAllowed { oid: String },
}
