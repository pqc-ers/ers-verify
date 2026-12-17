//! Algorithm identifiers and the verification profile `ERS-1B`.
//!
//! One rule applies to every `AlgorithmIdentifier` that ers-verify interprets:
//! 1. Parameters: every known algorithm has a parameter rule. A violation is
//!    [`VerifyError::AlgorithmParameters`]. The one exception is
//!    `rsaEncryption` without the NULL parameters that RFC 3370, Section 3.2,
//!    and RFC 3279, Section 2.3.1, require: Bouncy Castle cannot verify it, so
//!    it yields [`Class::NullParametersAbsent`] (indeterminate).
//! 2. Profile, per usage: *supported* means that ers-verify can compute the
//!    algorithm, *allowed* that the profile accepts it.
//!    - P1: unsupported yields [`Class::Unsupported`] (indeterminate).
//!    - P2: supported but not allowed yields [`VerifyError::AlgorithmNotAllowed`].
//!
//! RSASSA-PSS is supported as a signature algorithm in one form (SHA-256,
//! SHA-384 or SHA-512, MGF1 over the same hash, a salt of the hash's output
//! length, no trailer field, no DEFAULT value encoded); every other well-formed
//! form, and an RSASSA-PSS key, is P1. ECDSA is supported with SHA-256, SHA-384
//! or SHA-512 and keys on P-256 or P-384 (`namedCurve`); another named curve is
//! P1. SHA-1 and SHA-224 are P1 as the signer's digest and in every signature
//! algorithm; P2 only in `ESSCertIDv2`.

use bouncycastle_core::traits::Hash;
use bouncycastle_digest::sha1::SHA1;
use bouncycastle_pkix::asn1::{self, Config, Explicit, Int, OID, SequenceOf, SliceReader, oid};
use bouncycastle_pkix::operator::oid::{ID_SHA1, ID_SHA224, ID_SHA256, ID_SHA384, ID_SHA512};
use bouncycastle_pkix::operator::{AnyKeyVerifierProvider, VerifierPolicy};
use bouncycastle_pkix::x509::oid::{
    ECDSA_WITH_SHA224, ECDSA_WITH_SHA256, ECDSA_WITH_SHA384, ECDSA_WITH_SHA512, ID_EC_PUBLIC_KEY,
    ID_MGF1, ID_RSASSA_PSS, RSA_ENCRYPTION, SECP256R1, SECP384R1, SHA1_WITH_RSA_ENCRYPTION,
    SHA224_WITH_RSA_ENCRYPTION, SHA256_WITH_RSA_ENCRYPTION, SHA384_WITH_RSA_ENCRYPTION,
    SHA512_WITH_RSA_ENCRYPTION,
};
use bouncycastle_pkix::x509::{AlgorithmIdentifier, AlgorithmParameters, SubjectPublicKeyInfo};

use crate::VerifyError;
use crate::hash::{HashAlgorithm, hash_into};

/// Name of the verification profile.
pub const PROFILE: &str = "ERS-1B";

/// Smallest RSA modulus the profile allows, in bits.
const MIN_RSA_BITS: usize = 2048;

/// RSA modulus sizes that Bouncy Castle verifies.
const SUPPORTED_RSA_BITS: [usize; 3] = [2048, 3072, 4096];

/// Signature algorithms the Bouncy Castle verifier may use. A CMS signer under
/// `rsaEncryption` is checked as the `sha*WithRSAEncryption` of its digest.
/// Bouncy Castle admits `id-RSASSA-PSS` with every hash it serves; the
/// profile's form is checked before (signer, CRL) or after (path) it runs.
const ALLOWED_SIGNATURES: [OID<'static>; 7] = [
    SHA256_WITH_RSA_ENCRYPTION,
    SHA384_WITH_RSA_ENCRYPTION,
    SHA512_WITH_RSA_ENCRYPTION,
    ID_RSASSA_PSS,
    ECDSA_WITH_SHA256,
    ECDSA_WITH_SHA384,
    ECDSA_WITH_SHA512,
];

/// Named curves of the EC keys the profile allows (RFC 5480, Section 2.1.1.1).
const ALLOWED_CURVES: [OID<'static>; 2] = [SECP256R1, SECP384R1];

/// `ecdsa-with-SHA1 ::= { ansi-X9-62 signatures(4) 1 }` (RFC 3279, Section 2.2.3).
const ECDSA_WITH_SHA1: OID<'static> = oid!("1.2.840.10045.4.1");

/// `id-sha3-256 ::= { hashAlgs 8 }` (RFC 9688, Section 2).
const ID_SHA3_256: OID<'static> = oid!("2.16.840.1.101.3.4.2.8");

/// `id-sha3-384 ::= { hashAlgs 9 }` (RFC 9688, Section 2).
const ID_SHA3_384: OID<'static> = oid!("2.16.840.1.101.3.4.2.9");

/// `id-sha3-512 ::= { hashAlgs 10 }` (RFC 9688, Section 2).
const ID_SHA3_512: OID<'static> = oid!("2.16.840.1.101.3.4.2.10");

/// Algorithms known to ers-verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Algorithm {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    /// RSA PKCS #1 v1.5 signature or RSA public key (`rsaEncryption`).
    RsaEncryption,
    Sha1WithRsa,
    Sha224WithRsa,
    Sha256WithRsa,
    Sha384WithRsa,
    Sha512WithRsa,
    /// RSASSA-PSS (`id-RSASSA-PSS`) as a signature algorithm.
    RsassaPss(Pss),
    EcdsaWithSha1,
    EcdsaWithSha224,
    EcdsaWithSha256,
    EcdsaWithSha384,
    EcdsaWithSha512,
    /// EC public key (`id-ecPublicKey`) on a named curve; `None` for a curve
    /// that the profile does not name.
    EcPublicKey(Option<EcCurve>),
}

/// A named curve of the profile (RFC 5480, Section 2.1.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EcCurve {
    /// `secp256r1` (P-256).
    P256,
    /// `secp384r1` (P-384).
    P384,
}

impl EcCurve {
    /// The curve that `oid` names; `None` for another curve.
    fn of(oid: &OID<'_>) -> Option<EcCurve> {
        if *oid == SECP256R1 {
            Some(EcCurve::P256)
        } else if *oid == SECP384R1 {
            Some(EcCurve::P384)
        } else {
            None
        }
    }

    /// The order `n` of the base point, big-endian without leading zero
    /// octets (FIPS 186-5 and SP 800-186, Sections 3.2.1.3 and 3.2.1.4).
    fn order(self) -> &'static [u8] {
        match self {
            EcCurve::P256 => &[
                0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
                0xfc, 0x63, 0x25, 0x51,
            ],
            EcCurve::P384 => &[
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81,
                0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec,
                0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
            ],
        }
    }
}

/// What the `RSASSA-PSS-params` of a signature algorithm name, decoded
/// completely (RFC 4055, Section 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pss {
    /// The message hash, identified like every other identifier, whatever the
    /// profile admits (RFC 8933 compares it with the signer's digest); `None`
    /// for an OID that names no known hash.
    hash: Option<PssHash>,
    /// The salt length `sLen` in octets; a value beyond `u64` saturates, as
    /// it fits no modulus either (RFC 8017, Section 9.1.1, step 3).
    salt_len: u64,
    /// Whether the parameters have the profile's form: MGF1 over the message
    /// hash, a salt of the hash's output length, no trailer field, and no
    /// field encoded with its DEFAULT value. The parameters are not signed,
    /// so an encoded DEFAULT value is not proven wrong: P1, as DER deviations
    /// outside the signed content (unsorted `certificates` or `crls`) are
    /// indeterminate too (stricter archive rule).
    profile_form: bool,
}

/// A known hash as `RSASSA-PSS-params` name it: one of the hash algorithms
/// of [`Algorithm`] (a field of [`Pss`] cannot hold an [`Algorithm`] itself).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PssHash {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Sha3_384,
    Sha3_512,
}

impl PssHash {
    fn algorithm(self) -> Algorithm {
        match self {
            PssHash::Sha1 => Algorithm::Sha1,
            PssHash::Sha224 => Algorithm::Sha224,
            PssHash::Sha256 => Algorithm::Sha256,
            PssHash::Sha384 => Algorithm::Sha384,
            PssHash::Sha512 => Algorithm::Sha512,
            PssHash::Sha3_256 => Algorithm::Sha3_256,
            PssHash::Sha3_384 => Algorithm::Sha3_384,
            PssHash::Sha3_512 => Algorithm::Sha3_512,
        }
    }

    /// The hash that `algorithm` is; `None` for other algorithms.
    fn of(algorithm: Algorithm) -> Option<PssHash> {
        match algorithm {
            Algorithm::Sha1 => Some(PssHash::Sha1),
            Algorithm::Sha224 => Some(PssHash::Sha224),
            Algorithm::Sha256 => Some(PssHash::Sha256),
            Algorithm::Sha384 => Some(PssHash::Sha384),
            Algorithm::Sha512 => Some(PssHash::Sha512),
            Algorithm::Sha3_256 => Some(PssHash::Sha3_256),
            Algorithm::Sha3_384 => Some(PssHash::Sha3_384),
            Algorithm::Sha3_512 => Some(PssHash::Sha3_512),
            Algorithm::RsaEncryption
            | Algorithm::Sha1WithRsa
            | Algorithm::Sha224WithRsa
            | Algorithm::Sha256WithRsa
            | Algorithm::Sha384WithRsa
            | Algorithm::Sha512WithRsa
            | Algorithm::RsassaPss(_)
            | Algorithm::EcdsaWithSha1
            | Algorithm::EcdsaWithSha224
            | Algorithm::EcdsaWithSha256
            | Algorithm::EcdsaWithSha384
            | Algorithm::EcdsaWithSha512
            | Algorithm::EcPublicKey(_) => None,
        }
    }
}

impl Pss {
    /// Whether the profile allows it as a signature algorithm.
    fn allowed(self) -> bool {
        self.profile_form
            && matches!(
                self.hash,
                Some(PssHash::Sha256 | PssHash::Sha384 | PssHash::Sha512)
            )
    }

    /// Whether the salt fits an RSA modulus of `modulus_bits` bits: the
    /// encoded message of `emLen = ceil((modBits - 1) / 8)` octets holds at
    /// least `hLen + sLen + 2` octets, else verification outputs
    /// "inconsistent" (RFC 8017, Sections 9.1.1 and 9.1.2, step 3). Without
    /// a known hash, `hLen` is unknown, but at least 0: `sLen + 2` octets
    /// must fit whatever the hash.
    fn salt_fits(self, modulus_bits: usize) -> bool {
        let hash_len = self
            .hash
            .and_then(|hash| hash.algorithm().hash_len())
            .unwrap_or(0);
        let em_len = modulus_bits.saturating_sub(1).div_ceil(8);
        let (Ok(em_len), Ok(hash_len)) = (u64::try_from(em_len), u64::try_from(hash_len)) else {
            return false;
        };
        self.salt_len
            .checked_add(hash_len)
            .and_then(|len| len.checked_add(2))
            .is_some_and(|len| len <= em_len)
    }
}

/// Parameter rule of a known algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Parameters {
    /// Absent or NULL (RFC 5754, Sections 2 and 3.2; RFC 3370, Section 2.1).
    AbsentOrNull,
    /// Absent, not NULL (RFC 9688, Section 2; RFC 5758, Section 3.2).
    Absent,
    /// NULL (RFC 3370, Section 3.2; RFC 3279, Section 2.3.1).
    Null,
}

const KNOWN: [(OID<'static>, Algorithm, Parameters); 19] = [
    (ID_SHA1, Algorithm::Sha1, Parameters::AbsentOrNull),
    (ID_SHA224, Algorithm::Sha224, Parameters::AbsentOrNull),
    (ID_SHA256, Algorithm::Sha256, Parameters::AbsentOrNull),
    (ID_SHA384, Algorithm::Sha384, Parameters::AbsentOrNull),
    (ID_SHA512, Algorithm::Sha512, Parameters::AbsentOrNull),
    (ID_SHA3_256, Algorithm::Sha3_256, Parameters::Absent),
    (ID_SHA3_384, Algorithm::Sha3_384, Parameters::Absent),
    (ID_SHA3_512, Algorithm::Sha3_512, Parameters::Absent),
    (RSA_ENCRYPTION, Algorithm::RsaEncryption, Parameters::Null),
    (
        SHA1_WITH_RSA_ENCRYPTION,
        Algorithm::Sha1WithRsa,
        Parameters::AbsentOrNull,
    ),
    (
        SHA224_WITH_RSA_ENCRYPTION,
        Algorithm::Sha224WithRsa,
        Parameters::AbsentOrNull,
    ),
    (
        SHA256_WITH_RSA_ENCRYPTION,
        Algorithm::Sha256WithRsa,
        Parameters::AbsentOrNull,
    ),
    (
        SHA384_WITH_RSA_ENCRYPTION,
        Algorithm::Sha384WithRsa,
        Parameters::AbsentOrNull,
    ),
    (
        SHA512_WITH_RSA_ENCRYPTION,
        Algorithm::Sha512WithRsa,
        Parameters::AbsentOrNull,
    ),
    // RFC 5758, Section 3.2, and RFC 3279, Section 2.2.3: "the encoding MUST
    // omit the parameters field".
    (
        ECDSA_WITH_SHA1,
        Algorithm::EcdsaWithSha1,
        Parameters::Absent,
    ),
    (
        ECDSA_WITH_SHA224,
        Algorithm::EcdsaWithSha224,
        Parameters::Absent,
    ),
    (
        ECDSA_WITH_SHA256,
        Algorithm::EcdsaWithSha256,
        Parameters::Absent,
    ),
    (
        ECDSA_WITH_SHA384,
        Algorithm::EcdsaWithSha384,
        Parameters::Absent,
    ),
    (
        ECDSA_WITH_SHA512,
        Algorithm::EcdsaWithSha512,
        Parameters::Absent,
    ),
];

/// Where an `AlgorithmIdentifier` occurs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Usage {
    /// Hash tree and `messageImprint`.
    Hashtree,
    /// `SignerInfo.digestAlgorithm`.
    SignerDigest,
    /// `ESSCertIDv2.hashAlgorithm`.
    EssCertId,
    /// `SignerInfo.signatureAlgorithm` and the signature algorithm of a
    /// certificate or CRL.
    Signature,
    /// `SubjectPublicKeyInfo.algorithm`.
    PublicKey,
}

/// Result of the rule for one `AlgorithmIdentifier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    /// Supported and allowed.
    Allowed(Algorithm),
    /// Not supported for this usage (P1).
    Unsupported,
    /// `rsaEncryption` without NULL parameters.
    NullParametersAbsent,
}

/// Result of the parameter rule alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Identified {
    /// Unknown OID, or `id-RSASSA-PSS` other than as a signature algorithm;
    /// its parameters are not checked.
    Unknown,
    /// Known algorithm with conforming parameters.
    Known(Algorithm),
    /// `rsaEncryption` without parameters.
    NullParametersAbsent,
}

/// Step 1 of the rule: identify the algorithm and check its parameters.
/// The parameters of `id-RSASSA-PSS` depend on the usage (RFC 4055,
/// Section 3.1), so the usage is decided first: they are decoded only for a
/// signature algorithm; as a key or elsewhere the algorithm is not supported
/// (P1), with or without parameters. `id-ecPublicKey` needs a `namedCurve`
/// (RFC 5480, Section 2.1.1: it "MUST always be present"; "implicitCurve and
/// specifiedCurve MUST NOT be used in PKIX"); the curve is identified, a
/// curve the profile does not name is no error.
pub(crate) fn identify(
    id: &AlgorithmIdentifier<'_>,
    usage: Usage,
) -> Result<Identified, VerifyError> {
    if id.algorithm == ID_RSASSA_PSS {
        return match usage {
            Usage::Signature => Ok(Identified::Known(Algorithm::RsassaPss(pss(id)?))),
            Usage::Hashtree | Usage::SignerDigest | Usage::EssCertId | Usage::PublicKey => {
                Ok(Identified::Unknown)
            }
        };
    }
    if id.algorithm == ID_EC_PUBLIC_KEY {
        let Some(AlgorithmParameters::OID(curve)) = &id.parameters else {
            return Err(VerifyError::AlgorithmParameters {
                oid: id.algorithm.to_string(),
            });
        };
        return Ok(Identified::Known(Algorithm::EcPublicKey(EcCurve::of(
            curve,
        ))));
    }
    let Some((_, algorithm, rule)) = KNOWN.iter().find(|(oid, _, _)| *oid == id.algorithm) else {
        return Ok(Identified::Unknown);
    };
    match (rule, &id.parameters) {
        (Parameters::AbsentOrNull, None | Some(AlgorithmParameters::Null(_)))
        | (Parameters::Absent, None)
        | (Parameters::Null, Some(AlgorithmParameters::Null(_))) => {
            Ok(Identified::Known(*algorithm))
        }
        (Parameters::Null, None) => Ok(Identified::NullParametersAbsent),
        _ => Err(VerifyError::AlgorithmParameters {
            oid: id.algorithm.to_string(),
        }),
    }
}

/// Decode the `RSASSA-PSS-params` of a signature algorithm completely
/// (RFC 4055, Sections 2.1, 2.2 and 3.1). A violation is
/// [`VerifyError::AlgorithmParameters`]: parameters absent (they "MUST be
/// present" for a signature value) or not of that syntax, a hash identifier
/// whose parameters violate the rule of its algorithm (for SHA-1 and SHA-2
/// absent or NULL, RFC 4055, Section 2.1), MGF1 without a hash identifier, a
/// negative salt length, or a trailer field other than 1 ("MUST be 1").
fn pss(id: &AlgorithmIdentifier<'_>) -> Result<Pss, VerifyError> {
    let malformed = || VerifyError::AlgorithmParameters {
        oid: id.algorithm.to_string(),
    };
    let Some(AlgorithmParameters::Unknown(parameters)) = &id.parameters else {
        return Err(malformed());
    };
    let mut reader = SliceReader::new(parameters.raw(), &Config::DER);
    let (hash, mask, salt, trailer) = reader
        .read_sequence(|r| {
            Ok((
                r.read_optional::<Explicit<0, AlgorithmIdentifier<'_>>>()?,
                r.read_optional::<Explicit<1, AlgorithmIdentifier<'_>>>()?,
                r.read_optional::<Explicit<2, Int<'_>>>()?,
                r.read_optional::<Explicit<3, Int<'_>>>()?,
            ))
        })
        .map_err(|_| malformed())?;
    reader.finish().map_err(|_| malformed())?;
    // Whether a field is encoded with its DEFAULT value.
    let mut default_encoded = false;
    let hash = match hash {
        // sha1Identifier by DEFAULT.
        None => Some(PssHash::Sha1),
        Some(Explicit(hash)) => {
            let named = pss_hash(&hash).map_err(|_| malformed())?;
            default_encoded |= named == Some(PssHash::Sha1);
            named
        }
    };
    let mgf1_hash = match mask {
        // mgf1SHA1Identifier by DEFAULT.
        None => Some(Some(PssHash::Sha1)),
        // MGF1's parameters are the hash identifier (RFC 4055, Section 2.2).
        Some(Explicit(mask)) if mask.algorithm == ID_MGF1 => {
            let Some(AlgorithmParameters::Unknown(inner)) = &mask.parameters else {
                return Err(malformed());
            };
            let inner: AlgorithmIdentifier<'_> =
                inner.decode_as(&Config::DER).map_err(|_| malformed())?;
            let named = pss_hash(&inner).map_err(|_| malformed())?;
            default_encoded |= named == Some(PssHash::Sha1);
            Some(named)
        }
        // Another mask generation function, with parameters of its own.
        Some(_) => None,
    };
    let salt_len = match salt {
        None => 20,
        Some(Explicit(length)) if length.is_negative() => return Err(malformed()),
        Some(Explicit(length)) => {
            let length = u64::try_from(&length).unwrap_or(u64::MAX);
            default_encoded |= length == 20;
            length
        }
    };
    if let Some(Explicit(field)) = trailer {
        if u64::try_from(&field) != Ok(1) {
            return Err(malformed());
        }
        default_encoded = true;
    }
    let hash_len = hash
        .and_then(|hash| hash.algorithm().hash_len())
        .and_then(|len| u64::try_from(len).ok());
    Ok(Pss {
        hash,
        salt_len,
        profile_form: !default_encoded
            && hash.is_some()
            && mgf1_hash == Some(hash)
            && hash_len == Some(salt_len),
    })
}

/// The hash that an identifier inside `RSASSA-PSS-params` names, identified
/// like every other identifier, whatever the profile admits: `None` for an OID
/// that names no known hash. A parameter violation is an error (for SHA-1 and
/// SHA-2, RFC 4055, Section 2.1: "All implementations MUST accept both NULL and
/// absent parameters as legal and equivalent encodings"). The usage is not
/// `Signature`, so `id-RSASSA-PSS` itself is no hash and is not decoded again.
fn pss_hash(id: &AlgorithmIdentifier<'_>) -> Result<Option<PssHash>, VerifyError> {
    Ok(match identify(id, Usage::SignerDigest)? {
        Identified::Known(algorithm) => PssHash::of(algorithm),
        Identified::Unknown | Identified::NullParametersAbsent => None,
    })
}

/// K3 (RFC 8933, Section 3; RFC 4056, Section 3; RFC 5753, Section 2.1.1):
/// with signed attributes, the hash of the signature algorithm must be the
/// signer's digest algorithm. Both must be known hashes; with an unknown one,
/// the rule of P1 applies at its use. `rsaEncryption` names no hash of its own.
pub(crate) fn check_signature_digest(
    signature: Identified,
    digest: Identified,
    digest_id: &AlgorithmIdentifier<'_>,
) -> Result<(), VerifyError> {
    let (Identified::Known(signature), Identified::Known(digest)) = (signature, digest) else {
        return Ok(());
    };
    let Some(signature_hash) = signature.signature_hash() else {
        return Ok(());
    };
    if digest.hash_len().is_none() || signature_hash == digest {
        return Ok(());
    }
    Err(VerifyError::SignatureDigestMismatch {
        signature_hash: signature_hash.oid().unwrap_or_default(),
        digest: digest_id.algorithm.to_string(),
    })
}

/// Result of both steps of the rule, with P2 as a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Assessment {
    /// Supported and allowed.
    Allowed(Algorithm),
    /// Not supported for this usage (P1).
    Unsupported,
    /// `rsaEncryption` without NULL parameters.
    NullParametersAbsent,
    /// Supported but not allowed (P2).
    NotAllowed,
}

impl Assessment {
    /// P2 as the error `AlgorithmNotAllowed`, the rest as a [`Class`].
    fn class(self, id: &AlgorithmIdentifier<'_>) -> Result<Class, VerifyError> {
        match self {
            Assessment::Allowed(algorithm) => Ok(Class::Allowed(algorithm)),
            Assessment::Unsupported => Ok(Class::Unsupported),
            Assessment::NullParametersAbsent => Ok(Class::NullParametersAbsent),
            Assessment::NotAllowed => Err(VerifyError::AlgorithmNotAllowed {
                oid: id.algorithm.to_string(),
            }),
        }
    }
}

/// Step 2 of the rule for `id`, which [`identify`] has already identified as
/// `identified` for `usage`: step 1 is not repeated. P2 is the error
/// `AlgorithmNotAllowed`.
pub(crate) fn classify_identified(
    identified: Identified,
    id: &AlgorithmIdentifier<'_>,
    usage: Usage,
) -> Result<Class, VerifyError> {
    assess_identified(identified, usage).class(id)
}

/// Both steps of the rule, with P2 as [`Assessment::NotAllowed`]. Only an
/// identifier whose parameters violate the rule is an error.
pub(crate) fn assess(
    id: &AlgorithmIdentifier<'_>,
    usage: Usage,
) -> Result<Assessment, VerifyError> {
    Ok(assess_identified(identify(id, usage)?, usage))
}

/// Step 2 of the rule for an identified algorithm: P1/P2 for `usage`.
fn assess_identified(identified: Identified, usage: Usage) -> Assessment {
    let algorithm = match identified {
        Identified::Unknown => return Assessment::Unsupported,
        Identified::NullParametersAbsent => {
            return match usage {
                Usage::Signature | Usage::PublicKey => Assessment::NullParametersAbsent,
                Usage::Hashtree | Usage::SignerDigest | Usage::EssCertId => Assessment::Unsupported,
            };
        }
        Identified::Known(Algorithm::RsassaPss(pss)) => {
            return if usage == Usage::Signature && pss.allowed() {
                Assessment::Allowed(Algorithm::RsassaPss(pss))
            } else {
                Assessment::Unsupported
            };
        }
        Identified::Known(algorithm) => algorithm,
    };
    use Algorithm as A;
    let (allowed, not_allowed): (&[Algorithm], &[Algorithm]) = match usage {
        // TR-ESOR-ERS Table 22. SHA-1 and SHA-224 are not computed: P1.
        Usage::Hashtree => (
            &[
                A::Sha256,
                A::Sha384,
                A::Sha512,
                A::Sha3_256,
                A::Sha3_384,
                A::Sha3_512,
            ],
            &[],
        ),
        // SHA-1 and SHA-224 are not computed for the signer (P1):
        // an old suite stays indeterminate until it is assessed by time.
        Usage::SignerDigest => (&[A::Sha256, A::Sha384, A::Sha512], &[]),
        // A certificate identifier under SHA-1 or SHA-224 binds nothing that
        // the profile accepts (P2).
        Usage::EssCertId => (&[A::Sha256, A::Sha384, A::Sha512], &[A::Sha1, A::Sha224]),
        Usage::Signature => (
            &[
                A::RsaEncryption,
                A::Sha256WithRsa,
                A::Sha384WithRsa,
                A::Sha512WithRsa,
                A::EcdsaWithSha256,
                A::EcdsaWithSha384,
                A::EcdsaWithSha512,
            ],
            &[],
        ),
        // Another named curve is not supported (P1).
        Usage::PublicKey => (
            &[
                A::RsaEncryption,
                A::EcPublicKey(Some(EcCurve::P256)),
                A::EcPublicKey(Some(EcCurve::P384)),
            ],
            &[],
        ),
    };
    if allowed.contains(&algorithm) {
        Assessment::Allowed(algorithm)
    } else if not_allowed.contains(&algorithm) {
        Assessment::NotAllowed
    } else {
        Assessment::Unsupported
    }
}

/// Check a public key: the rule above, then RSA keys need at least 2048 bits
/// (P2), and Bouncy Castle verifies only 2048, 3072 and 4096 bits (P1 for other
/// sizes); an EC key must be a point on its curve, compressed or uncompressed
/// (RFC 5480, Section 2.2; Section 4: its properties "must be validated").
/// P2 is the error `AlgorithmNotAllowed`.
pub(crate) fn public_key(spki: &SubjectPublicKeyInfo<'_>) -> Result<Class, VerifyError> {
    assess_public_key(spki)?.class(&spki.algorithm)
}

/// [`public_key`] with P2 as [`Assessment::NotAllowed`].
pub(crate) fn assess_public_key(
    spki: &SubjectPublicKeyInfo<'_>,
) -> Result<Assessment, VerifyError> {
    let assessment = assess(&spki.algorithm, Usage::PublicKey)?;
    if let Assessment::Allowed(Algorithm::EcPublicKey(_)) = assessment {
        // Bouncy Castle's decoder validates the point (SP 800-186,
        // Appendix D.1.1.1); a hybrid or other encoding does not decode.
        AnyKeyVerifierProvider::from_spki(spki)
            .map_err(|_| VerifyError::MalformedDer { offset: 0 })?;
        return Ok(assessment);
    }
    if assessment != Assessment::Allowed(Algorithm::RsaEncryption) {
        return Ok(assessment);
    }
    let bits = rsa_modulus(spki)?.bits();
    Ok(if bits < MIN_RSA_BITS {
        Assessment::NotAllowed
    } else if SUPPORTED_RSA_BITS.contains(&bits) {
        assessment
    } else {
        Assessment::Unsupported
    })
}

/// Signature verification policy of the profile for Bouncy Castle.
pub(crate) fn verifier_policy() -> VerifierPolicy<'static> {
    VerifierPolicy::new()
        .signatures(&ALLOWED_SIGNATURES)
        .curves(&ALLOWED_CURVES)
        .min_rsa_bits(MIN_RSA_BITS)
}

/// Digest algorithm for content and certificate hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Digest {
    /// SHA-1, used only by `ESSCertID` (signing-certificate, version 1).
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Digest {
    /// Hash `data`. SHA-2 goes through [`hash_into`], the one
    /// implementation of each [`HashAlgorithm`].
    pub(crate) fn digest(self, data: &[u8]) -> Vec<u8> {
        let algorithm = match self {
            Digest::Sha1 => {
                let mut hasher = SHA1::new();
                hasher.do_update(data);
                return hasher.do_final();
            }
            Digest::Sha256 => HashAlgorithm::Sha256,
            Digest::Sha384 => HashAlgorithm::Sha384,
            Digest::Sha512 => HashAlgorithm::Sha512,
        };
        let mut output = vec![0; algorithm.output_len()];
        hash_into(algorithm, data, &mut output);
        output
    }
}

impl Algorithm {
    /// The digest this algorithm computes, if it is a hash algorithm.
    pub(crate) fn digest(self) -> Option<Digest> {
        match self {
            Algorithm::Sha1 => Some(Digest::Sha1),
            Algorithm::Sha256 => Some(Digest::Sha256),
            Algorithm::Sha384 => Some(Digest::Sha384),
            Algorithm::Sha512 => Some(Digest::Sha512),
            _ => None,
        }
    }

    /// Output length in octets of a hash algorithm; `None` for other
    /// algorithms. Defined by the algorithm, not by the profile.
    pub(crate) fn hash_len(self) -> Option<usize> {
        match self {
            Algorithm::Sha1 => Some(20),
            Algorithm::Sha224 => Some(28),
            Algorithm::Sha256 => Some(32),
            Algorithm::Sha384 => Some(48),
            Algorithm::Sha512 => Some(64),
            Algorithm::Sha3_256 => Some(32),
            Algorithm::Sha3_384 => Some(48),
            Algorithm::Sha3_512 => Some(64),
            Algorithm::RsaEncryption
            | Algorithm::Sha1WithRsa
            | Algorithm::Sha224WithRsa
            | Algorithm::Sha256WithRsa
            | Algorithm::Sha384WithRsa
            | Algorithm::Sha512WithRsa
            | Algorithm::RsassaPss(_)
            | Algorithm::EcdsaWithSha1
            | Algorithm::EcdsaWithSha224
            | Algorithm::EcdsaWithSha256
            | Algorithm::EcdsaWithSha384
            | Algorithm::EcdsaWithSha512
            | Algorithm::EcPublicKey(_) => None,
        }
    }

    /// The hash that a signature algorithm names; `None` for `rsaEncryption`,
    /// which signs with the signer's digest (RFC 3370, Section 3.2), for an
    /// RSASSA-PSS hash that is no known hash, and for other algorithms.
    fn signature_hash(self) -> Option<Algorithm> {
        match self {
            Algorithm::Sha1WithRsa => Some(Algorithm::Sha1),
            Algorithm::Sha224WithRsa => Some(Algorithm::Sha224),
            Algorithm::Sha256WithRsa => Some(Algorithm::Sha256),
            Algorithm::Sha384WithRsa => Some(Algorithm::Sha384),
            Algorithm::Sha512WithRsa => Some(Algorithm::Sha512),
            Algorithm::RsassaPss(pss) => pss.hash.map(PssHash::algorithm),
            Algorithm::EcdsaWithSha1 => Some(Algorithm::Sha1),
            Algorithm::EcdsaWithSha224 => Some(Algorithm::Sha224),
            Algorithm::EcdsaWithSha256 => Some(Algorithm::Sha256),
            Algorithm::EcdsaWithSha384 => Some(Algorithm::Sha384),
            Algorithm::EcdsaWithSha512 => Some(Algorithm::Sha512),
            Algorithm::Sha1
            | Algorithm::Sha224
            | Algorithm::Sha256
            | Algorithm::Sha384
            | Algorithm::Sha512
            | Algorithm::Sha3_256
            | Algorithm::Sha3_384
            | Algorithm::Sha3_512
            | Algorithm::RsaEncryption
            | Algorithm::EcPublicKey(_) => None,
        }
    }

    /// The dotted OBJECT IDENTIFIER of an algorithm of the table of known
    /// algorithms.
    fn oid(self) -> Option<String> {
        KNOWN
            .iter()
            .find(|(_, algorithm, _)| *algorithm == self)
            .map(|(oid, _, _)| oid.to_string())
    }

    /// The family of a signature algorithm, as `SignerInfo.signatureAlgorithm`
    /// (K3: the form of the signature value); `None` for other algorithms.
    fn signature_family(self) -> Option<Family> {
        match self {
            Algorithm::RsaEncryption
            | Algorithm::Sha1WithRsa
            | Algorithm::Sha224WithRsa
            | Algorithm::Sha256WithRsa
            | Algorithm::Sha384WithRsa
            | Algorithm::Sha512WithRsa
            | Algorithm::RsassaPss(_) => Some(Family::Rsa),
            Algorithm::EcdsaWithSha1
            | Algorithm::EcdsaWithSha224
            | Algorithm::EcdsaWithSha256
            | Algorithm::EcdsaWithSha384
            | Algorithm::EcdsaWithSha512 => Some(Family::Ecdsa),
            Algorithm::Sha1
            | Algorithm::Sha224
            | Algorithm::Sha256
            | Algorithm::Sha384
            | Algorithm::Sha512
            | Algorithm::Sha3_256
            | Algorithm::Sha3_384
            | Algorithm::Sha3_512
            | Algorithm::EcPublicKey(_) => None,
        }
    }

    /// The hash tree algorithm, if this algorithm is one.
    pub(crate) fn hashtree(self) -> Option<HashAlgorithm> {
        match self {
            Algorithm::Sha256 => Some(HashAlgorithm::Sha256),
            Algorithm::Sha384 => Some(HashAlgorithm::Sha384),
            Algorithm::Sha512 => Some(HashAlgorithm::Sha512),
            Algorithm::Sha3_256 => Some(HashAlgorithm::Sha3_256),
            Algorithm::Sha3_384 => Some(HashAlgorithm::Sha3_384),
            Algorithm::Sha3_512 => Some(HashAlgorithm::Sha3_512),
            _ => None,
        }
    }
}

/// The families of signature algorithms whose values K3 checks in form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    /// RSASSA-PKCS1-v1_5 and RSASSA-PSS.
    Rsa,
    /// ECDSA.
    Ecdsa,
}

impl Identified {
    /// The RSA or ECDSA signature algorithm this identifies, whatever the
    /// profile admits: `rsaEncryption` also without its NULL parameters.
    /// `None` for every other algorithm.
    pub(crate) fn signature(self) -> Option<Algorithm> {
        match self {
            Identified::Known(algorithm) => {
                Some(algorithm).filter(|a| a.signature_family().is_some())
            }
            Identified::NullParametersAbsent => Some(Algorithm::RsaEncryption),
            Identified::Unknown => None,
        }
    }
}

/// The key of x0 as the form check of its signature value needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SignatureKey {
    /// An RSA key: its modulus.
    Rsa(RsaModulus),
    /// An EC key on a named curve: the curve, if the profile names it
    /// (its order is then known).
    Ec(Option<EcCurve>),
}

/// The modulus `n` of an RSA public key: big-endian, without leading zero
/// octets, so that it has exactly `k` octets (RFC 8017, Section 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RsaModulus(Vec<u8>);

impl RsaModulus {
    /// Its bit length `modBits`.
    fn bits(&self) -> usize {
        let leading = self
            .0
            .first()
            .map_or(0, |b| usize::try_from(b.leading_zeros()).unwrap_or(0));
        self.0.len().saturating_mul(8).saturating_sub(leading)
    }
}

/// Whether `signature` under the signature algorithm `algorithm` can be
/// valid for `key` (K3). Admission by the profile plays no part.
/// - RSA: exactly `k` octets (RFC 8017, Sections 8.1.2 and 8.2.2, step 1), as
///   an integer `s` with `0 <= s < n` (Section 5.2.2, RSAVP1 step 1:
///   "signature representative out of range"), and for RSASSA-PSS a salt that
///   fits the modulus ([`Pss::salt_fits`]).
/// - ECDSA: [`ecdsa_signature_fits`], with the upper bound only on a curve of
///   the profile, whose order is known.
///
/// A signature algorithm of another family than the key never fits: no RSA
/// signature verifies under an EC key and no ECDSA signature under an RSA
/// key. Other algorithms are not judged here.
pub(crate) fn signature_fits(algorithm: Algorithm, signature: &[u8], key: &SignatureKey) -> bool {
    match (algorithm.signature_family(), key) {
        (Some(Family::Rsa), SignatureKey::Rsa(modulus)) => {
            // Both have k octets, big-endian: the octet order is the integer
            // order.
            signature.len() == modulus.0.len()
                && signature < modulus.0.as_slice()
                && match algorithm {
                    Algorithm::RsassaPss(pss) => pss.salt_fits(modulus.bits()),
                    _ => true,
                }
        }
        (Some(Family::Ecdsa), SignatureKey::Ec(curve)) => {
            ecdsa_signature_fits(signature, curve.map(EcCurve::order))
        }
        (Some(Family::Rsa), SignatureKey::Ec(_)) | (Some(Family::Ecdsa), SignatureKey::Rsa(_)) => {
            false
        }
        (None, _) => true,
    }
}

/// Whether `signature` is an ECDSA signature value that can be valid for a
/// curve of order `n`: the DER encoding of `Ecdsa-Sig-Value ::= SEQUENCE {
/// r INTEGER, s INTEGER }` (RFC 5753, Section 2.1.1: it "MUST contain the DER
/// encoding"; RFC 3279, Section 2.2.3), with nothing after it, and
/// `1 <= r, s <= n - 1` (FIPS 186-5, Section 6.4.2, step 1). Without a known
/// order only `r, s >= 1` is checked.
fn ecdsa_signature_fits(signature: &[u8], order: Option<&[u8]>) -> bool {
    let mut reader = SliceReader::new(signature, &Config::DER);
    let Ok((r, s)) = reader.read_sequence(|r| Ok((r.read::<Int<'_>>()?, r.read::<Int<'_>>()?)))
    else {
        return false;
    };
    reader.finish().is_ok() && scalar_in_range(&r, order) && scalar_in_range(&s, order)
}

/// Whether the INTEGER `value` lies in `[1, n - 1]` for the order `n`
/// (big-endian, without leading zero octets), or is at least 1 if `n` is not
/// known.
fn scalar_in_range(value: &Int<'_>, order: Option<&[u8]>) -> bool {
    // A DER INTEGER is minimal: its magnitude has no leading zero octet
    // unless it is zero.
    let Ok(magnitude) = value.unsigned_bytes() else {
        return false;
    };
    let zero = magnitude.iter().all(|&b| b == 0);
    !zero
        && order.is_none_or(|order| {
            magnitude.len() < order.len() || (magnitude.len() == order.len() && magnitude < order)
        })
}

/// The key under `spki` for the form check of the signature value, whatever
/// the profile admits: an RSA key or an EC key on any named curve. `None` for
/// any other key.
///
/// An RSA key is `rsaEncryption` with NULL parameters, whose `RSAPublicKey`
/// must decode, or, outside the profile (P1), `rsaEncryption` without
/// parameters or `id-RSASSA-PSS` with or without parameters (RFC 4055,
/// Section 1.2: the same `RSAPublicKey`); for these the key check reports no
/// error, so an `RSAPublicKey` that does not decode only leaves the form
/// unchecked. So does a key BIT STRING with unused bits ([`key_octets`]).
pub(crate) fn signature_key(
    spki: &SubjectPublicKeyInfo<'_>,
) -> Result<Option<SignatureKey>, VerifyError> {
    Ok(match identify(&spki.algorithm, Usage::PublicKey)? {
        Identified::Known(Algorithm::RsaEncryption) => Some(SignatureKey::Rsa(rsa_modulus(spki)?)),
        // The curve's own key check (P-256, P-384) refuses unused bits too.
        Identified::Known(Algorithm::EcPublicKey(curve)) => {
            key_octets(spki).map(|_| SignatureKey::Ec(curve))
        }
        Identified::NullParametersAbsent => rsa_modulus(spki).ok().map(SignatureKey::Rsa),
        Identified::Unknown if spki.algorithm.algorithm == ID_RSASSA_PSS => {
            rsa_modulus(spki).ok().map(SignatureKey::Rsa)
        }
        Identified::Known(_) | Identified::Unknown => None,
    })
}

/// The OBJECT IDENTIFIER that names the algorithm of `id` in a reason or a
/// hint: for an EC key on a named curve the curve, else the algorithm.
pub(crate) fn named_oid(id: &AlgorithmIdentifier<'_>) -> String {
    match &id.parameters {
        Some(AlgorithmParameters::OID(curve)) if id.algorithm == ID_EC_PUBLIC_KEY => {
            curve.to_string()
        }
        _ => id.algorithm.to_string(),
    }
}

/// The octets of the key in `spki`: a key in whole octets has no unused bits
/// in its BIT STRING (as Bouncy Castle requires before decoding an RSA or EC
/// key). `None` otherwise.
fn key_octets<'a>(spki: &SubjectPublicKeyInfo<'a>) -> Option<&'a [u8]> {
    (spki.subject_public_key.unused_bits() == 0).then(|| spki.subject_public_key.data())
}

/// The modulus of an RSA public key
/// (`RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`,
/// RFC 8017, Appendix A.1.1).
fn rsa_modulus(spki: &SubjectPublicKeyInfo<'_>) -> Result<RsaModulus, VerifyError> {
    let malformed = VerifyError::MalformedDer { offset: 0 };
    let octets = key_octets(spki).ok_or_else(|| malformed.clone())?;
    let key: SequenceOf<'_, Int<'_>> =
        asn1::decode_from_slice(octets, &Config::DER).map_err(|_| malformed.clone())?;
    let mut fields = key.iter();
    let (Some(Ok(modulus)), Some(Ok(exponent)), None) =
        (fields.next(), fields.next(), fields.next())
    else {
        return Err(malformed);
    };
    exponent.unsigned_bytes().map_err(|_| malformed.clone())?;
    let bytes = modulus.unsigned_bytes().map_err(|_| malformed.clone())?;
    let Some(first) = bytes.iter().position(|&b| b != 0) else {
        return Err(malformed);
    };
    Ok(RsaModulus(bytes.get(first..).unwrap_or_default().to_vec()))
}

#[cfg(test)]
mod tests {
    //! Profile tables. Cryptographic and ASN.1 reference cases are covered by
    //! the vectors in `testvectors/tsp/vectors/`.

    use super::*;
    use bouncycastle_pkix::asn1::{BitString, Null};
    use bouncycastle_pkix::x509::oid::ID_RSASSA_PSS;

    /// Both steps of the rule for `id` with `usage`.
    fn classify(id: &AlgorithmIdentifier<'_>, usage: Usage) -> Result<Class, VerifyError> {
        classify_identified(identify(id, usage)?, id, usage)
    }

    #[test]
    fn an_identified_algorithm_is_classified_as_its_identifier() {
        let sha256 = id(ID_SHA256, None);
        assert_eq!(
            classify_identified(
                Identified::Known(Algorithm::Sha256),
                &sha256,
                Usage::Hashtree
            ),
            classify(&sha256, Usage::Hashtree)
        );
        assert_eq!(
            classify_identified(Identified::Unknown, &sha256, Usage::Hashtree),
            Ok(Class::Unsupported)
        );
    }

    #[test]
    fn an_identified_algorithm_not_allowed_is_an_error() {
        let sha1 = id(ID_SHA1, None);
        assert_eq!(
            classify_identified(Identified::Known(Algorithm::Sha1), &sha1, Usage::EssCertId),
            Err(VerifyError::AlgorithmNotAllowed {
                oid: sha1.algorithm.to_string()
            })
        );
    }

    #[test]
    fn rsa_signature_algorithms_are_recognized() {
        for algorithm in [
            Algorithm::RsaEncryption,
            Algorithm::Sha1WithRsa,
            Algorithm::Sha224WithRsa,
            Algorithm::Sha256WithRsa,
            Algorithm::Sha384WithRsa,
            Algorithm::Sha512WithRsa,
            pss(Some(PssHash::Sha256), true),
        ] {
            assert_eq!(
                algorithm.signature_family(),
                Some(Family::Rsa),
                "{algorithm:?}"
            );
        }
    }

    #[test]
    fn ecdsa_signature_algorithms_are_recognized() {
        for algorithm in [
            Algorithm::EcdsaWithSha1,
            Algorithm::EcdsaWithSha224,
            Algorithm::EcdsaWithSha256,
            Algorithm::EcdsaWithSha384,
            Algorithm::EcdsaWithSha512,
        ] {
            assert_eq!(
                algorithm.signature_family(),
                Some(Family::Ecdsa),
                "{algorithm:?}"
            );
        }
    }

    #[test]
    fn hash_algorithms_and_keys_are_not_signatures() {
        for algorithm in [
            Algorithm::Sha1,
            Algorithm::Sha224,
            Algorithm::Sha256,
            Algorithm::Sha384,
            Algorithm::Sha512,
            Algorithm::EcPublicKey(Some(EcCurve::P256)),
            Algorithm::EcPublicKey(None),
        ] {
            assert_eq!(algorithm.signature_family(), None, "{algorithm:?}");
        }
    }

    fn id(
        oid: OID<'static>,
        parameters: Option<AlgorithmParameters<'static>>,
    ) -> AlgorithmIdentifier<'static> {
        AlgorithmIdentifier {
            algorithm: oid,
            parameters,
        }
    }

    fn null() -> Option<AlgorithmParameters<'static>> {
        Some(AlgorithmParameters::Null(Null))
    }

    fn other() -> Option<AlgorithmParameters<'static>> {
        Some(AlgorithmParameters::OID(ID_SHA256))
    }

    fn pss(hash: Option<PssHash>, profile_form: bool) -> Algorithm {
        Algorithm::RsassaPss(Pss {
            hash,
            salt_len: 32,
            profile_form,
        })
    }

    fn pss_salt(hash: Option<PssHash>, salt_len: u64) -> Pss {
        Pss {
            hash,
            salt_len,
            profile_form: false,
        }
    }

    #[test]
    fn pss_hash_is_each_hash_algorithm() {
        for algorithm in [
            Algorithm::Sha1,
            Algorithm::Sha224,
            Algorithm::Sha256,
            Algorithm::Sha384,
            Algorithm::Sha512,
            Algorithm::Sha3_256,
            Algorithm::Sha3_384,
            Algorithm::Sha3_512,
        ] {
            assert_eq!(
                PssHash::of(algorithm).map(PssHash::algorithm),
                Some(algorithm)
            );
        }
    }

    #[test]
    fn pss_hash_is_no_other_algorithm() {
        for algorithm in [
            Algorithm::RsaEncryption,
            Algorithm::Sha256WithRsa,
            pss(Some(PssHash::Sha256), true),
            Algorithm::EcdsaWithSha256,
            Algorithm::EcPublicKey(None),
        ] {
            assert_eq!(PssHash::of(algorithm), None, "{algorithm:?}");
        }
    }

    // RSA-2048: emLen = 256; SHA-256 leaves room for a salt of 256 - 32 - 2.
    #[test]
    fn pss_salt_that_fits_the_modulus_is_accepted() {
        for (hash, salt_len, bits) in [
            (PssHash::Sha256, 222, 2048),
            (PssHash::Sha256, 0, 2048),
            (PssHash::Sha512, 190, 2048),
            (PssHash::Sha3_256, 222, 2048),
            // emLen = ceil(2048 / 8) = 256 for a modulus of 2049 bits.
            (PssHash::Sha256, 222, 2049),
        ] {
            assert!(
                pss_salt(Some(hash), salt_len).salt_fits(bits),
                "{hash:?} {salt_len} {bits}"
            );
        }
        // Without a known hash, sLen + 2 octets must fit: 254 + 2 = 256.
        assert!(pss_salt(None, 254).salt_fits(2048));
    }

    #[test]
    fn pss_salt_beyond_the_modulus_is_rejected() {
        for (hash, salt_len, bits) in [
            (PssHash::Sha256, 223, 2048),
            (PssHash::Sha512, 191, 2048),
            (PssHash::Sha256, u64::MAX, 4096),
            (PssHash::Sha256, 0, 0),
        ] {
            assert!(
                !pss_salt(Some(hash), salt_len).salt_fits(bits),
                "{hash:?} {salt_len} {bits}"
            );
        }
        // Whatever the hash, sLen + 2 > emLen cannot fit.
        for salt_len in [255, u64::MAX] {
            assert!(!pss_salt(None, salt_len).salt_fits(2048), "{salt_len}");
        }
    }

    /// A 2048-bit modulus: 0xc0, then 254 octets 0x00, then 0x01.
    fn modulus_2048() -> RsaModulus {
        let mut n = vec![0; 256];
        n[0] = 0xc0;
        n[255] = 0x01;
        RsaModulus(n)
    }

    /// `n` plus `delta` (no carry beyond the last octet in these tests).
    fn modulus_plus(delta: i16) -> Vec<u8> {
        let mut s = modulus_2048().0;
        s[255] = u8::try_from(i16::from(s[255]) + delta).unwrap();
        s
    }

    #[test]
    fn modulus_bits_count_from_the_first_set_bit() {
        assert_eq!(modulus_2048().bits(), 2048);
        assert_eq!(RsaModulus(vec![0x01, 0x00]).bits(), 9);
    }

    #[test]
    fn modulus_without_octets_has_no_bits() {
        assert_eq!(RsaModulus(Vec::new()).bits(), 0);
    }

    fn rsa_2048() -> SignatureKey {
        SignatureKey::Rsa(modulus_2048())
    }

    #[test]
    fn rsa_signature_of_k_octets_below_n_with_a_fitting_salt_fits() {
        for (algorithm, signature) in [
            (Algorithm::Sha1WithRsa, vec![0; 256]),
            (Algorithm::RsaEncryption, modulus_plus(-1)),
            (
                Algorithm::RsassaPss(pss_salt(Some(PssHash::Sha256), 222)),
                vec![0x7f; 256],
            ),
            (Algorithm::RsassaPss(pss_salt(None, 254)), modulus_plus(-1)),
        ] {
            assert!(
                signature_fits(algorithm, &signature, &rsa_2048()),
                "{algorithm:?}"
            );
        }
    }

    #[test]
    fn rsa_signature_of_another_length_not_below_n_or_with_an_impossible_salt_does_not_fit() {
        for (algorithm, signature) in [
            (Algorithm::Sha224WithRsa, vec![0; 255]),
            (Algorithm::Sha256WithRsa, vec![0; 257]),
            (pss(Some(PssHash::Sha256), true), vec![0; 255]),
            (
                Algorithm::RsassaPss(pss_salt(Some(PssHash::Sha256), 223)),
                vec![0; 256],
            ),
            (Algorithm::Sha1WithRsa, modulus_2048().0),
            (Algorithm::RsaEncryption, modulus_plus(1)),
            (pss(Some(PssHash::Sha224), false), vec![0xff; 256]),
            (Algorithm::RsassaPss(pss_salt(None, 255)), vec![0; 256]),
            (Algorithm::RsassaPss(pss_salt(None, u64::MAX)), vec![0; 256]),
        ] {
            assert!(
                !signature_fits(algorithm, &signature, &rsa_2048()),
                "{algorithm:?}"
            );
        }
    }

    // A signature algorithm of another family than the key never fits, even
    // with a value that would fit the key's own family.
    #[test]
    fn signature_of_another_family_than_the_key_does_not_fit() {
        let ecdsa_value = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
        for key in [
            SignatureKey::Ec(Some(EcCurve::P256)),
            SignatureKey::Ec(Some(EcCurve::P384)),
            SignatureKey::Ec(None),
        ] {
            for algorithm in [
                Algorithm::Sha256WithRsa,
                Algorithm::Sha1WithRsa,
                Algorithm::RsaEncryption,
                pss(Some(PssHash::Sha256), false),
            ] {
                assert!(
                    !signature_fits(algorithm, &ecdsa_value, &key),
                    "{algorithm:?} {key:?}"
                );
            }
        }
        for algorithm in [Algorithm::EcdsaWithSha256, Algorithm::EcdsaWithSha224] {
            assert!(
                !signature_fits(algorithm, &[0; 256], &rsa_2048()),
                "{algorithm:?}"
            );
        }
    }

    // An algorithm that is no signature algorithm is not judged.
    #[test]
    fn non_signature_algorithm_is_not_judged() {
        for key in [rsa_2048(), SignatureKey::Ec(Some(EcCurve::P256))] {
            assert!(signature_fits(Algorithm::Sha256, &[], &key), "{key:?}");
        }
    }

    #[test]
    fn ecdsa_signature_is_judged_for_an_ec_key() {
        // Not a DER Ecdsa-Sig-Value; the DER cases are the vectors'.
        for key in [
            SignatureKey::Ec(Some(EcCurve::P256)),
            SignatureKey::Ec(None),
        ] {
            for algorithm in [Algorithm::EcdsaWithSha256, Algorithm::EcdsaWithSha224] {
                assert!(
                    !signature_fits(algorithm, &[], &key),
                    "{algorithm:?} {key:?}"
                );
            }
        }
    }

    #[test]
    fn ecdsa_value_with_positive_scalars_fits_a_curve_of_unknown_order() {
        // r = 1, s = 2^520 (beyond the order of P-256 and P-384).
        let mut wide = vec![0x30, 0x47, 0x02, 0x01, 0x01, 0x02, 0x42, 0x01];
        wide.extend_from_slice(&[0; 65]);
        let small = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x7f];
        for value in [small.as_slice(), &wide] {
            assert!(
                signature_fits(Algorithm::EcdsaWithSha512, value, &SignatureKey::Ec(None)),
                "{value:x?}"
            );
        }
        assert!(!signature_fits(
            Algorithm::EcdsaWithSha512,
            &wide,
            &SignatureKey::Ec(Some(EcCurve::P384))
        ));
    }

    #[test]
    fn ecdsa_value_malformed_or_not_positive_does_not_fit_a_curve_of_unknown_order() {
        for value in [
            vec![0x30, 0x00],
            vec![],
            vec![0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01],
            vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0xff],
            vec![0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x01],
            vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00],
            vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00],
        ] {
            assert!(
                !signature_fits(Algorithm::EcdsaWithSha256, &value, &SignatureKey::Ec(None)),
                "{value:x?}"
            );
        }
    }

    fn int(bytes: &[u8]) -> Int<'_> {
        Int::new(bytes).unwrap()
    }

    #[test]
    fn scalars_from_one_to_n_minus_one_are_in_range() {
        let n = EcCurve::P256.order();
        let mut below = n.to_vec();
        below[31] -= 1;
        let mut padded = vec![0];
        padded.extend_from_slice(&below);
        for value in [vec![0x01], vec![0x00, 0x80], vec![0x7f; 31], padded] {
            assert!(scalar_in_range(&int(&value), Some(n)), "{value:x?}");
            assert!(scalar_in_range(&int(&value), None), "{value:x?}");
        }
    }

    #[test]
    fn scalars_zero_or_negative_are_out_of_range_without_an_order() {
        for value in [vec![0x00], vec![0x80], vec![0xff], vec![0xff, 0x00]] {
            assert!(!scalar_in_range(&int(&value), None), "{value:x?}");
        }
    }

    #[test]
    fn scalars_zero_negative_or_from_n_are_out_of_range() {
        let n = EcCurve::P256.order();
        let mut padded_n = vec![0];
        padded_n.extend_from_slice(n);
        let mut above = padded_n.clone();
        above[32] += 1;
        for value in [vec![0x00], vec![0x80], vec![0xff], padded_n, above, {
            let mut wide = vec![0x01];
            wide.extend_from_slice(&[0; 32]);
            wide
        }] {
            assert!(!scalar_in_range(&int(&value), Some(n)), "{value:x?}");
        }
    }

    fn spki_with(unused_bits: u8, data: &[u8]) -> SubjectPublicKeyInfo<'_> {
        SubjectPublicKeyInfo {
            algorithm: id(RSA_ENCRYPTION, None),
            subject_public_key: BitString::new(unused_bits, data).unwrap(),
        }
    }

    #[test]
    fn key_octets_are_the_bit_string_without_unused_bits() {
        assert_eq!(
            key_octets(&spki_with(0, &[0x30, 0x00])),
            Some([0x30, 0x00].as_slice())
        );
    }

    #[test]
    fn key_octets_with_unused_bits_are_no_key() {
        for unused_bits in 1..=7 {
            assert_eq!(key_octets(&spki_with(unused_bits, &[0x30, 0x00])), None);
        }
    }

    #[test]
    fn curve_orders_have_the_length_of_the_curve() {
        assert_eq!(EcCurve::P256.order().len(), 32);
        assert_eq!(EcCurve::P384.order().len(), 48);
        for curve in [EcCurve::P256, EcCurve::P384] {
            assert_ne!(curve.order().first(), Some(&0), "{curve:?}");
        }
    }

    #[test]
    fn named_curves_of_the_profile_are_identified() {
        assert_eq!(EcCurve::of(&SECP256R1), Some(EcCurve::P256));
        assert_eq!(EcCurve::of(&SECP384R1), Some(EcCurve::P384));
    }

    #[test]
    fn other_curves_are_not_identified() {
        for oid in [
            oid!("1.3.132.0.35"),
            oid!("1.3.36.3.3.2.8.1.1.7"),
            ID_SHA256,
        ] {
            assert_eq!(EcCurve::of(&oid), None, "{oid}");
        }
    }

    #[test]
    fn identified_rsa_signatures_are_named_whatever_the_profile_admits() {
        for (identified, algorithm) in [
            (
                Identified::Known(Algorithm::Sha1WithRsa),
                Algorithm::Sha1WithRsa,
            ),
            (
                Identified::Known(pss(Some(PssHash::Sha224), false)),
                pss(Some(PssHash::Sha224), false),
            ),
            (Identified::NullParametersAbsent, Algorithm::RsaEncryption),
            (
                Identified::Known(Algorithm::EcdsaWithSha224),
                Algorithm::EcdsaWithSha224,
            ),
        ] {
            assert_eq!(identified.signature(), Some(algorithm));
        }
    }

    #[test]
    fn other_identified_algorithms_are_no_rsa_signatures() {
        for identified in [
            Identified::Unknown,
            Identified::Known(Algorithm::Sha256),
            Identified::Known(Algorithm::EcPublicKey(Some(EcCurve::P256))),
        ] {
            assert_eq!(identified.signature(), None, "{identified:?}");
        }
    }

    // RFC 5758, Section 3.2: the parameters MUST be absent.
    #[test]
    fn ecdsa_requires_absent_parameters() {
        for (oid, algorithm) in [
            (ECDSA_WITH_SHA1, Algorithm::EcdsaWithSha1),
            (ECDSA_WITH_SHA224, Algorithm::EcdsaWithSha224),
            (ECDSA_WITH_SHA256, Algorithm::EcdsaWithSha256),
            (ECDSA_WITH_SHA384, Algorithm::EcdsaWithSha384),
            (ECDSA_WITH_SHA512, Algorithm::EcdsaWithSha512),
        ] {
            assert_eq!(
                identify(&id(oid.clone(), None), Usage::Signature),
                Ok(Identified::Known(algorithm))
            );
            for parameters in [null(), other()] {
                assert_eq!(
                    identify(&id(oid.clone(), parameters), Usage::Signature),
                    Err(VerifyError::AlgorithmParameters {
                        oid: oid.to_string()
                    })
                );
            }
        }
    }

    // SHA-1 and SHA-224 are P1 in ECDSA too.
    #[test]
    fn signature_allows_ecdsa_with_sha2_but_does_not_support_sha1_and_sha224() {
        for (oid, algorithm) in [
            (ECDSA_WITH_SHA256, Algorithm::EcdsaWithSha256),
            (ECDSA_WITH_SHA384, Algorithm::EcdsaWithSha384),
            (ECDSA_WITH_SHA512, Algorithm::EcdsaWithSha512),
        ] {
            assert_eq!(
                classify(&id(oid, None), Usage::Signature),
                Ok(Class::Allowed(algorithm))
            );
        }
        for oid in [ECDSA_WITH_SHA1, ECDSA_WITH_SHA224] {
            assert_eq!(
                classify(&id(oid, None), Usage::Signature),
                Ok(Class::Unsupported)
            );
        }
    }

    fn curve(oid: OID<'static>) -> Option<AlgorithmParameters<'static>> {
        Some(AlgorithmParameters::OID(oid))
    }

    #[test]
    fn ec_key_on_p256_or_p384_is_allowed() {
        for (oid, ec) in [(SECP256R1, EcCurve::P256), (SECP384R1, EcCurve::P384)] {
            assert_eq!(
                classify(&id(ID_EC_PUBLIC_KEY, curve(oid)), Usage::PublicKey),
                Ok(Class::Allowed(Algorithm::EcPublicKey(Some(ec))))
            );
        }
    }

    // Another named curve is P1 and is named by its curve.
    #[test]
    fn ec_key_on_another_curve_is_unsupported() {
        let p521 = id(ID_EC_PUBLIC_KEY, curve(oid!("1.3.132.0.35")));
        assert_eq!(classify(&p521, Usage::PublicKey), Ok(Class::Unsupported));
        assert_eq!(named_oid(&p521), "1.3.132.0.35");
        // As a signature algorithm, an EC key is not supported either.
        assert_eq!(
            classify(&id(ID_EC_PUBLIC_KEY, curve(SECP256R1)), Usage::Signature),
            Ok(Class::Unsupported)
        );
    }

    // RFC 5480, Section 2.1.1: namedCurve only, never absent, implicitCurve
    // (NULL) or specifiedCurve.
    #[test]
    fn ec_key_requires_a_named_curve() {
        // An empty SEQUENCE in place of a SpecifiedECDomain.
        let specified = asn1::decode_from_slice(&[0x30, 0x00], &Config::DER).unwrap();
        for parameters in [None, null(), Some(AlgorithmParameters::Unknown(specified))] {
            assert_eq!(
                identify(&id(ID_EC_PUBLIC_KEY, parameters), Usage::PublicKey),
                Err(VerifyError::AlgorithmParameters {
                    oid: ID_EC_PUBLIC_KEY.to_string()
                })
            );
        }
    }

    #[test]
    fn named_oid_is_the_algorithm_for_other_identifiers() {
        assert_eq!(named_oid(&id(ID_SHA256, None)), ID_SHA256.to_string());
        assert_eq!(
            named_oid(&id(ID_EC_PUBLIC_KEY, null())),
            ID_EC_PUBLIC_KEY.to_string()
        );
    }

    #[test]
    fn hash_len_is_the_output_length_of_hash_algorithms_only() {
        assert_eq!(Algorithm::Sha1.hash_len(), Some(20));
        assert_eq!(Algorithm::Sha224.hash_len(), Some(28));
        assert_eq!(Algorithm::Sha256.hash_len(), Some(32));
        assert_eq!(Algorithm::Sha384.hash_len(), Some(48));
        assert_eq!(Algorithm::Sha512.hash_len(), Some(64));
        assert_eq!(Algorithm::Sha3_256.hash_len(), Some(32));
        assert_eq!(Algorithm::Sha3_384.hash_len(), Some(48));
        assert_eq!(Algorithm::Sha3_512.hash_len(), Some(64));
        assert_eq!(Algorithm::RsaEncryption.hash_len(), None);
        assert_eq!(Algorithm::Sha256WithRsa.hash_len(), None);
    }

    #[test]
    fn sha2_accepts_absent_and_null_parameters() {
        assert_eq!(
            identify(&id(ID_SHA384, None), Usage::Hashtree),
            Ok(Identified::Known(Algorithm::Sha384))
        );
        assert_eq!(
            identify(&id(ID_SHA384, null()), Usage::Hashtree),
            Ok(Identified::Known(Algorithm::Sha384))
        );
    }

    #[test]
    fn sha2_rejects_other_parameters() {
        assert_eq!(
            identify(&id(ID_SHA256, other()), Usage::Hashtree),
            Err(VerifyError::AlgorithmParameters {
                oid: ID_SHA256.to_string()
            })
        );
    }

    #[test]
    fn rsa_encryption_requires_null() {
        assert_eq!(
            identify(&id(RSA_ENCRYPTION, null()), Usage::Signature),
            Ok(Identified::Known(Algorithm::RsaEncryption))
        );
        assert_eq!(
            identify(&id(RSA_ENCRYPTION, None), Usage::Signature),
            Ok(Identified::NullParametersAbsent)
        );
        assert!(identify(&id(RSA_ENCRYPTION, other()), Usage::Signature).is_err());
    }

    #[test]
    fn unknown_parameters_are_not_checked() {
        for usage in [Usage::Hashtree, Usage::Signature, Usage::PublicKey] {
            assert_eq!(
                identify(&id(oid!("2.999.20.1"), other()), usage),
                Ok(Identified::Unknown)
            );
        }
    }

    #[test]
    fn hashtree_allows_table_22() {
        for (oid, algorithm) in [
            (ID_SHA256, Algorithm::Sha256),
            (ID_SHA384, Algorithm::Sha384),
            (ID_SHA512, Algorithm::Sha512),
            (ID_SHA3_256, Algorithm::Sha3_256),
            (ID_SHA3_384, Algorithm::Sha3_384),
            (ID_SHA3_512, Algorithm::Sha3_512),
        ] {
            assert_eq!(
                classify(&id(oid, None), Usage::Hashtree),
                Ok(Class::Allowed(algorithm))
            );
            assert!(algorithm.hashtree().is_some(), "{algorithm:?}");
        }
    }

    // SHA-1 and SHA-224 are not computed in the hash tree (P1), not P2.
    #[test]
    fn hashtree_does_not_support_sha1_and_sha224() {
        for (oid, algorithm) in [(ID_SHA1, Algorithm::Sha1), (ID_SHA224, Algorithm::Sha224)] {
            assert_eq!(
                classify(&id(oid.clone(), None), Usage::Hashtree),
                Ok(Class::Unsupported)
            );
            assert_eq!(algorithm.hashtree(), None);
        }
    }

    #[test]
    fn sha3_requires_absent_parameters() {
        for (oid, algorithm) in [
            (ID_SHA3_256, Algorithm::Sha3_256),
            (ID_SHA3_384, Algorithm::Sha3_384),
            (ID_SHA3_512, Algorithm::Sha3_512),
        ] {
            assert_eq!(
                identify(&id(oid.clone(), None), Usage::Hashtree),
                Ok(Identified::Known(algorithm))
            );
            for parameters in [null(), other()] {
                assert_eq!(
                    identify(&id(oid.clone(), parameters), Usage::Hashtree),
                    Err(VerifyError::AlgorithmParameters {
                        oid: oid.to_string()
                    })
                );
            }
        }
    }

    // SHA-3 is computed for the hash tree only; elsewhere it stays P1.
    #[test]
    fn sha3_is_unsupported_outside_the_hashtree() {
        for usage in [
            Usage::SignerDigest,
            Usage::EssCertId,
            Usage::Signature,
            Usage::PublicKey,
        ] {
            assert_eq!(
                classify(&id(ID_SHA3_256, None), usage),
                Ok(Class::Unsupported)
            );
        }
        assert_eq!(Algorithm::Sha3_256.digest(), None);
    }

    // SHA-1 and SHA-224 are not computed for the signer (P1).
    #[test]
    fn signer_digest_allows_sha2_but_does_not_support_sha1_and_sha224() {
        assert_eq!(
            classify(&id(ID_SHA512, None), Usage::SignerDigest),
            Ok(Class::Allowed(Algorithm::Sha512))
        );
        for oid in [ID_SHA1, ID_SHA224] {
            assert_eq!(
                classify(&id(oid, None), Usage::SignerDigest),
                Ok(Class::Unsupported)
            );
        }
    }

    #[test]
    fn ess_cert_id_allows_sha2_but_not_sha1_and_sha224() {
        assert_eq!(
            classify(&id(ID_SHA384, None), Usage::EssCertId),
            Ok(Class::Allowed(Algorithm::Sha384))
        );
        for oid in [ID_SHA1, ID_SHA224] {
            assert_eq!(
                classify(&id(oid.clone(), None), Usage::EssCertId),
                Err(VerifyError::AlgorithmNotAllowed {
                    oid: oid.to_string()
                })
            );
        }
    }

    // SHA-1 and SHA-224 are P1 in every signature algorithm.
    #[test]
    fn signature_allows_rsa_but_does_not_support_sha1_and_sha224_with_rsa() {
        assert_eq!(
            classify(&id(RSA_ENCRYPTION, null()), Usage::Signature),
            Ok(Class::Allowed(Algorithm::RsaEncryption))
        );
        for oid in [SHA1_WITH_RSA_ENCRYPTION, SHA224_WITH_RSA_ENCRYPTION] {
            assert_eq!(
                classify(&id(oid, null()), Usage::Signature),
                Ok(Class::Unsupported)
            );
        }
    }

    // RFC 4055, Section 3.1: the parameters "MUST be present" for a
    // signature value.
    #[test]
    fn rsassa_pss_signature_requires_parameters() {
        for parameters in [None, null(), other()] {
            assert_eq!(
                classify(&id(ID_RSASSA_PSS, parameters), Usage::Signature),
                Err(VerifyError::AlgorithmParameters {
                    oid: ID_RSASSA_PSS.to_string()
                })
            );
        }
    }

    // The usage is decided before the parameters: an RSASSA-PSS key is P1
    // with or without parameters, and so is the OID in any other usage.
    #[test]
    fn rsassa_pss_other_than_signature_is_unsupported() {
        for usage in [
            Usage::PublicKey,
            Usage::Hashtree,
            Usage::SignerDigest,
            Usage::EssCertId,
        ] {
            for parameters in [None, null(), other()] {
                assert_eq!(
                    classify(&id(ID_RSASSA_PSS, parameters), usage),
                    Ok(Class::Unsupported)
                );
            }
        }
    }

    #[test]
    fn rsassa_pss_profile_form_with_sha2_is_allowed() {
        let pss_id = id(ID_RSASSA_PSS, None);
        for hash in [PssHash::Sha256, PssHash::Sha384, PssHash::Sha512] {
            let algorithm = pss(Some(hash), true);
            assert_eq!(
                classify_identified(Identified::Known(algorithm), &pss_id, Usage::Signature),
                Ok(Class::Allowed(algorithm))
            );
        }
    }

    #[test]
    fn rsassa_pss_other_forms_are_unsupported() {
        let pss_id = id(ID_RSASSA_PSS, None);
        for algorithm in [
            pss(Some(PssHash::Sha1), true),
            pss(Some(PssHash::Sha224), true),
            pss(Some(PssHash::Sha256), false),
            pss(None, false),
        ] {
            assert_eq!(
                classify_identified(Identified::Known(algorithm), &pss_id, Usage::Signature),
                Ok(Class::Unsupported),
                "{algorithm:?}"
            );
        }
    }

    #[test]
    fn signature_hash_equal_to_the_digest_is_accepted() {
        let sha256 = id(ID_SHA256, None);
        for signature in [
            Algorithm::Sha256WithRsa,
            pss(Some(PssHash::Sha256), true),
            pss(Some(PssHash::Sha256), false),
            Algorithm::EcdsaWithSha256,
        ] {
            assert_eq!(
                check_signature_digest(
                    Identified::Known(signature),
                    Identified::Known(Algorithm::Sha256),
                    &sha256
                ),
                Ok(())
            );
        }
    }

    #[test]
    fn signature_hash_other_than_the_digest_is_an_error() {
        let sha384 = id(ID_SHA384, None);
        for signature in [
            Algorithm::Sha256WithRsa,
            Algorithm::Sha1WithRsa,
            pss(Some(PssHash::Sha224), true),
            pss(Some(PssHash::Sha3_384), false),
            Algorithm::EcdsaWithSha256,
            Algorithm::EcdsaWithSha224,
        ] {
            assert!(
                matches!(
                    check_signature_digest(
                        Identified::Known(signature),
                        Identified::Known(Algorithm::Sha384),
                        &sha384
                    ),
                    Err(VerifyError::SignatureDigestMismatch { .. })
                ),
                "{signature:?}"
            );
        }
        assert_eq!(
            check_signature_digest(
                Identified::Known(Algorithm::Sha512WithRsa),
                Identified::Known(Algorithm::Sha384),
                &sha384
            ),
            Err(VerifyError::SignatureDigestMismatch {
                signature_hash: ID_SHA512.to_string(),
                digest: ID_SHA384.to_string()
            })
        );
    }

    // Without a hash of its own or with an unknown algorithm, P1 applies at
    // the algorithm's use instead.
    #[test]
    fn signature_digest_without_two_known_hashes_is_not_compared() {
        let sha384 = id(ID_SHA384, None);
        for (signature, digest) in [
            (
                Identified::Known(Algorithm::RsaEncryption),
                Identified::Known(Algorithm::Sha384),
            ),
            (
                Identified::Known(pss(None, false)),
                Identified::Known(Algorithm::Sha384),
            ),
            (Identified::Unknown, Identified::Known(Algorithm::Sha384)),
            (
                Identified::Known(Algorithm::Sha256WithRsa),
                Identified::Unknown,
            ),
            (
                Identified::Known(Algorithm::Sha256WithRsa),
                Identified::Known(Algorithm::RsaEncryption),
            ),
        ] {
            assert_eq!(check_signature_digest(signature, digest, &sha384), Ok(()));
        }
    }

    #[test]
    fn algorithm_of_other_usage_is_unsupported() {
        assert_eq!(
            classify(&id(ID_SHA256, None), Usage::Signature),
            Ok(Class::Unsupported)
        );
    }

    #[test]
    fn rsa_encryption_without_null_is_indeterminate() {
        assert_eq!(
            classify(&id(RSA_ENCRYPTION, None), Usage::Signature),
            Ok(Class::NullParametersAbsent)
        );
        assert_eq!(
            classify(&id(RSA_ENCRYPTION, None), Usage::Hashtree),
            Ok(Class::Unsupported)
        );
    }

    #[test]
    fn digest_mapping() {
        assert_eq!(Algorithm::Sha384.digest(), Some(Digest::Sha384));
        assert_eq!(Algorithm::RsaEncryption.digest(), None);
        assert_eq!(Algorithm::Sha256.hashtree(), Some(HashAlgorithm::Sha256));
        assert_eq!(Algorithm::Sha512.hashtree(), Some(HashAlgorithm::Sha512));
        assert_eq!(Algorithm::RsaEncryption.hashtree(), None);
    }
}
