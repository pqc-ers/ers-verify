//! Time-stamp token and TSA certificate checks K1 to K6.
//!
//! K3 uses Bouncy Castle's `SignedData::verify_signer` for the signature and
//! checks the signing-certificate attributes itself. `TimeStampToken::verify`
//! would check the extended key usage (K4) before the signature (K3), which
//! reverses the specified order.
//!
//! Bouncy Castle errors are mapped as follows: `TsaSignatureInvalid` only for
//! a mathematically invalid signature; a verifier error that cannot be
//! classified with certainty is an indeterminate reason that keeps the
//! original error.

use std::collections::BTreeSet;

use bouncycastle_core::errors::SignatureError;
use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::{Config, OID, OctetString};
use bouncycastle_pkix::cms::oid::{ID_CONTENT_TYPE, ID_MESSAGE_DIGEST};
use bouncycastle_pkix::cms::{CMSError, SignerIdentifier};
use bouncycastle_pkix::ers;
use bouncycastle_pkix::operator::AnyKeyVerifierProvider;
use bouncycastle_pkix::tsp::oid::ID_AA_SIGNING_CERTIFICATE_V2;
use bouncycastle_pkix::tsp::{IssuerSerial, TSPError, TimeStampToken, check_tsa_certificate};
use bouncycastle_pkix::x509::oid::{ID_CE_EXT_KEY_USAGE, ID_KP_TIME_STAMPING};
use bouncycastle_pkix::x509::{
    AlgorithmIdentifier, Certificate, ExtendedKeyUsage, GeneralName, KeyUsage, PolicyInformation,
};

use crate::der::{asn1_error, decode_policy, fully_decode};
use crate::hash::sha256_fingerprint;
use crate::profile::{self, Algorithm, Class, Digest, Identified, SignatureKey, Usage, identify};
use crate::record::{check_signed_data_der, embedded_certificate_ders, embedded_crl_ders};
use crate::time::Instant;
use crate::{
    CertificateSource, DiscardedCertificate, EkuProblem, IndeterminateReason, TrEsorDeviation,
    VerifyError,
};

/// Named bits of `KeyUsage` (RFC 5280, Section 4.2.1.3).
const DIGITAL_SIGNATURE: usize = 0;
const CONTENT_COMMITMENT: usize = 1;

/// K1: decode the token of an archive time-stamp. It must be signed-data
/// with content type `id-ct-TSTInfo`, an encapsulated `TSTInfo` of version 1
/// and exactly one signer (RFC 3161, Section 2.4.2).
pub(crate) fn parse_token<'a>(
    ats: &ers::ArchiveTimeStamp<'a>,
) -> Result<TimeStampToken<'a>, VerifyError> {
    let token = TimeStampToken::from_content_info(&ats.time_stamp.value).map_err(|e| match e {
        TSPError::CMS(CMSError::NotSignedData) => VerifyError::NotSignedData,
        TSPError::NotTimeStampToken => VerifyError::WrongEContentType,
        TSPError::CMS(CMSError::NoEncapsulatedContent) => VerifyError::MissingEContent,
        TSPError::UnsupportedVersion => VerifyError::InvalidTstInfoVersion,
        TSPError::SignerCount => VerifyError::SignerCount,
        other => tsp_error(&other),
    })?;
    fully_decode(token.tst_info()).map_err(|e| asn1_error(&e))?;
    Ok(token)
}

/// A token after the checks that decoding and comparison decide alone. They
/// need no supported algorithm, so they run on every archive time-stamp, also
/// under S2 and S3, and before any algorithm is classified (P1/P2).
pub(crate) struct CheckedToken<'a> {
    /// The decoded token (K1).
    pub(crate) token: TimeStampToken<'a>,
    /// `TSTInfo.genTime` at full precision.
    pub(crate) gen_time: Instant,
    /// The signed attributes that K2/K3 use.
    pub(crate) attributes: SignedAttributesChecked,
    /// The signed certificate identifiers (K3), decoded.
    pub(crate) ess: EssIdentifiers<'a>,
    /// `SignerInfo.digestAlgorithm`, identified.
    pub(crate) digest_algorithm: Identified,
    /// `SignerInfo.signatureAlgorithm`, identified.
    pub(crate) signature_algorithm: Identified,
    /// The certificates of `SignedData`, at the TLV level, in encoded order.
    pub(crate) embedded_certificates: Vec<&'a [u8]>,
    /// The CRLs of `SignedData`, at the TLV level, in encoded order.
    pub(crate) embedded_crls: Vec<&'a [u8]>,
    /// Indeterminate reasons of `SignedData`: unsorted `certificates` or
    /// `crls`, alternatives that are not evaluable.
    pub(crate) signed_data_reasons: Vec<IndeterminateReason>,
    /// Deviations from the TR-ESOR profile (signer and signed attributes).
    pub(crate) tr_esor_deviations: Vec<TrEsorDeviation>,
}

/// The decode-and-compare checks of the token of `ats`:
/// - K1: signed-data with one signer and an encapsulated `TSTInfo` of
///   version 1, decoded completely, with a `genTime` of at most nine
///   fractional digits. Check DER ordering, the alternatives of
///   `certificates` and `crls` and the version of `SignedData`
///   ([`check_signed_data_der`]), and extract CRLs and certificates at the
///   TLV level; each is decoded on its own later (revocation checking,
///   candidate check).
/// - Note the deviations from the TR-ESOR profile: a `subjectKeyIdentifier`
///   signer identifier, a signer digest algorithm not listed in
///   `digestAlgorithms`, and those of the attributes
///   ([`attribute_deviations`]).
/// - Check the parameters of the signer's digest and signature algorithms,
///   and that the signature algorithm hashes with the digest algorithm
///   ([`profile::check_signature_digest`]).
/// - K2/K3: the structure of the signed attributes
///   ([`check_signed_attributes`]) and of the signing-certificate attributes
///   ([`decode_signing_certificates`]).
pub(crate) fn check_token<'a>(
    ats: &ers::ArchiveTimeStamp<'a>,
) -> Result<CheckedToken<'a>, VerifyError> {
    let token = parse_token(ats)?;
    let signed_data = check_signed_data_der(ats)?;
    let embedded_crls = embedded_crl_ders(ats)?;
    let embedded_certificates = embedded_certificate_ders(ats)?;
    let gen_time = Instant::of_generalized(&token.tst_info().gen_time)?;
    let signer = token.signer_info();
    let mut tr_esor_deviations = Vec::new();
    if let SignerIdentifier::SubjectKeyIdentifier(_) = signer.sid {
        tr_esor_deviations.push(TrEsorDeviation::SignerIdentifierNotIssuerSerial);
    }
    if let Some(oid) = signed_data.digest_not_listed {
        tr_esor_deviations.push(TrEsorDeviation::SignerDigestAlgorithmNotListed { oid });
    }
    let digest_algorithm = identify(&signer.digest_algorithm, Usage::SignerDigest)?;
    let signature_algorithm = identify(&signer.signature_algorithm, Usage::Signature)?;
    let attributes = check_signed_attributes(&token)?;
    profile::check_signature_digest(
        signature_algorithm,
        digest_algorithm,
        &signer.digest_algorithm,
    )?;
    let ess = decode_signing_certificates(&token)?;
    tr_esor_deviations.extend(attribute_deviations(&token)?);
    Ok(CheckedToken {
        token,
        gen_time,
        attributes,
        ess,
        digest_algorithm,
        signature_algorithm,
        embedded_certificates,
        embedded_crls,
        signed_data_reasons: signed_data.reasons,
        tr_esor_deviations,
    })
}

/// The deviations of the signer's attributes from the TR-ESOR profile (Note 8
/// of A3.4; A3.4-8 d, f; A3.4-9 c): each signed attribute type other than
/// content-type, message-digest and signingCertificateV2, once, in encoded
/// order; a missing signingCertificateV2; unsigned attributes. Called after
/// [`check_signed_attributes`] and [`decode_signing_certificates`].
fn attribute_deviations(token: &TimeStampToken<'_>) -> Result<Vec<TrEsorDeviation>, VerifyError> {
    let signer = token.signer_info();
    let mut deviations = Vec::new();
    let mut seen = BTreeSet::new();
    let mut v2 = false;
    if let Some(attributes) = &signer.signed_attrs {
        for attribute in attributes.iter() {
            let attribute = attribute.map_err(|e| asn1_error(&e))?;
            let kind = attribute.attr_type;
            if kind == ID_AA_SIGNING_CERTIFICATE_V2 {
                v2 = true;
            } else if kind != ID_CONTENT_TYPE && kind != ID_MESSAGE_DIGEST {
                let oid = kind.to_string();
                if seen.insert(oid.clone()) {
                    deviations.push(TrEsorDeviation::SignedAttributeNotInProfile { oid });
                }
            }
        }
    }
    if !v2 {
        deviations.push(TrEsorDeviation::SigningCertificateV2Missing);
    }
    if signer.unsigned_attrs.is_some() {
        deviations.push(TrEsorDeviation::UnsignedAttributesPresent);
    }
    Ok(deviations)
}

/// The signed attributes after [`check_signed_attributes`].
#[derive(Debug, Clone)]
pub(crate) struct SignedAttributesChecked {
    /// The value of the message-digest attribute.
    message_digest: Vec<u8>,
}

/// K2/K3, structure of the signed attributes, decided without any
/// algorithm (RFC 5652, Sections 5.3, 5.6, 11.1, 11.2):
/// - the signer has signed attributes; they are required because
///   `eContentType` is `id-ct-TSTInfo`, not `id-data`;
/// - content-type and message-digest each occur exactly once ("MUST NOT
///   include multiple instances") with exactly one value of their type;
/// - the content-type value equals `eContentType`.
///
/// The CMS accessors stop at the first matching attribute, so every
/// instance is decoded first.
pub(crate) fn check_signed_attributes(
    token: &TimeStampToken<'_>,
) -> Result<SignedAttributesChecked, VerifyError> {
    let attributes = token
        .signer_info()
        .signed_attrs
        .as_ref()
        .ok_or(VerifyError::SignedAttributesMissing)?;
    let mut content_types = Vec::new();
    let mut message_digests = Vec::new();
    for attribute in attributes.iter() {
        let attribute = attribute.map_err(|e| asn1_error(&e))?;
        let value = || attribute.single_value().map_err(|e| attribute_error(&e));
        if attribute.attr_type == ID_CONTENT_TYPE {
            content_types.push(
                value()?
                    .decode_as::<OID<'_>>(&Config::DER)
                    .map_err(|e| asn1_error(&e))?,
            );
        } else if attribute.attr_type == ID_MESSAGE_DIGEST {
            let digest = value()?
                .decode_as::<OctetString<'_>>(&Config::DER)
                .map_err(|e| asn1_error(&e))?;
            message_digests.push(digest.as_bytes().to_vec());
        }
    }
    if content_types.len() > 1 {
        return Err(VerifyError::SignedAttributeRepeated {
            name: "content-type",
        });
    }
    if message_digests.len() > 1 {
        return Err(VerifyError::SignedAttributeRepeated {
            name: "message-digest",
        });
    }
    let content_type = content_types
        .first()
        .ok_or(VerifyError::SignedAttributeMissing {
            name: "content-type",
        })?;
    if *content_type != token.signed_data().encap_content_info.e_content_type {
        return Err(VerifyError::ContentTypeAttributeMismatch);
    }
    let message_digest =
        message_digests
            .into_iter()
            .next()
            .ok_or(VerifyError::SignedAttributeMissing {
                name: "message-digest",
            })?;
    Ok(SignedAttributesChecked { message_digest })
}

/// K1, extensions of `TSTInfo` (RFC 3161, Section 2.4.2), with the meaning
/// of `critical` from RFC 5280, Section 4.2. `ers-verify` processes none of
/// them: a critical one makes the result indeterminate, a non-critical one
/// is ignored. Return the reasons, one per critical extension, and the
/// dotted OIDs of the ignored ones, both in encoded order. `parse_token` has
/// decoded the extensions completely.
pub(crate) fn tst_info_extensions(
    token: &TimeStampToken<'_>,
) -> Result<(Vec<IndeterminateReason>, Vec<String>), VerifyError> {
    let mut reasons = Vec::new();
    let mut ignored = Vec::new();
    for extension in token.tst_info().extensions.iter().flat_map(|e| e.iter()) {
        let extension = extension.map_err(|e| asn1_error(&e))?;
        let oid = extension.extn_id.to_string();
        if extension.critical {
            reasons.push(IndeterminateReason::TstInfoCriticalExtensionNotSupported { oid });
        } else {
            ignored.push(oid);
        }
    }
    Ok((reasons, ignored))
}

/// K2: the message-digest attribute must equal the hash of `eContent`
/// under the signer's digest algorithm (RFC 5652, Section 5.4).
pub(crate) fn check_message_digest(
    token: &TimeStampToken<'_>,
    attributes: &SignedAttributesChecked,
    digest: Digest,
) -> Result<(), VerifyError> {
    let content = token
        .signed_data()
        .content()
        .ok_or(VerifyError::MissingEContent)?;
    if attributes.message_digest != digest.digest(content) {
        return Err(VerifyError::MessageDigestMismatch);
    }
    Ok(())
}

/// A candidate certificate for `x0` or the path that passed the candidate
/// check: an embedded or extra certificate, with its encoding.
pub(crate) struct Candidate<'a> {
    pub(crate) der: &'a [u8],
    pub(crate) certificate: Certificate<'a>,
}

/// The candidate check (L5, Z1): decode every candidate completely before
/// selection, the embedded certificates of the token (encoded order) first,
/// then the extra certificates (input order). Neither field is signed, so a
/// candidate that fails is discarded and reported with its source and
/// index; it never reaches selection, K4 to K6 or the path.
pub(crate) fn check_candidates<'a>(
    embedded: &[&'a [u8]],
    extra: &'a [Vec<u8>],
) -> (Vec<Candidate<'a>>, Vec<DiscardedCertificate>) {
    let embedded = embedded
        .iter()
        .enumerate()
        .map(|(index, der)| (CertificateSource::Embedded, index, *der));
    let extra = extra
        .iter()
        .enumerate()
        .map(|(index, der)| (CertificateSource::Extra, index, der.as_slice()));
    let mut candidates = Vec::new();
    let mut discarded = Vec::new();
    for (source, index, der) in embedded.chain(extra) {
        match check_candidate(der) {
            Ok(certificate) => candidates.push(Candidate { der, certificate }),
            Err(error) => discarded.push(DiscardedCertificate {
                source,
                index,
                error,
                sha256: sha256_fingerprint(der),
            }),
        }
    }
    (candidates, discarded)
}

/// One candidate: the certificate under strict DER with every nested
/// collection, every typed extension value that the verifier reads
/// ([`crate::path::decode_extensions`]), and its encoding, which the report
/// repeats.
fn check_candidate(der: &[u8]) -> Result<Certificate<'_>, VerifyError> {
    let certificate = Certificate::from_der(der).map_err(|e| pkix_error(&e))?;
    fully_decode(&certificate).map_err(|e| asn1_error(&e))?;
    crate::path::decode_extensions(&certificate).map_err(|e| pkix_error(&e))?;
    encode_certificate(&certificate)?;
    Ok(certificate)
}

/// L5: select the TSA certificate `x0` among the candidates that the signer
/// identifier names, in candidate order. `x0` is the first of them that
/// every signed certificate identifier of `ess` selects
/// ([`SigningCertificates::selects`]). Neither the `certificates` field nor
/// the signer identifier is signed, so a decoy with the same issuer and
/// serial number must not displace the signed binding.
///
/// Without a candidate that the signer identifier names:
/// `TsaCertificateNotFound`; with candidates, but none selected:
/// `TsaCertificateNotMatched`. Both are indeterminate: the right certificate
/// may only be missing from the input.
pub(crate) fn find_tsa_certificate<'c, 'a>(
    token: &TimeStampToken<'_>,
    candidates: &'c [Candidate<'a>],
    ess: &SigningCertificates<'_>,
) -> Result<&'c Candidate<'a>, VerifyError> {
    let sid = &token.signer_info().sid;
    let mut named = false;
    for candidate in candidates {
        if names_certificate(sid, &candidate.certificate) {
            named = true;
            if ess.selects(candidate.der, &candidate.certificate) {
                return Ok(candidate);
            }
        }
    }
    Err(if named {
        VerifyError::TsaCertificateNotMatched
    } else {
        VerifyError::TsaCertificateNotFound
    })
}

/// Candidates for the certification path of `x0` (rule Z1), sorted by their
/// encoding and without duplicates. Neither source is signed, so their order
/// must not matter. Besides `x0` (encoded as `x0_der`), the target of the
/// path, only the candidates that `restriction` admits remain (K3, RFC 5035,
/// Section 3).
pub(crate) fn path_candidates<'a>(
    candidates: &[Candidate<'a>],
    x0_der: &[u8],
    restriction: &PathRestriction<'_>,
) -> Vec<Certificate<'a>> {
    let mut sorted: Vec<&Candidate<'a>> = candidates
        .iter()
        .filter(|candidate| {
            candidate.der == x0_der || restriction.admits(candidate.der, &candidate.certificate)
        })
        .collect();
    sorted.sort_by_key(|candidate| candidate.der);
    sorted.dedup_by_key(|candidate| candidate.der);
    sorted
        .into_iter()
        .map(|candidate| candidate.certificate.clone())
        .collect()
}

/// Proof that the token signature verifies under the key of `x0` (K3,
/// including the message-digest and content-type attributes that
/// `verify_signer` checks). Only [`check_signature`] creates it.
#[derive(Debug)]
pub(crate) struct SignatureVerified(());

/// Proof that an evaluable signed certificate identifier exists (K3). Only
/// [`signing_certificates`] creates it.
#[derive(Debug)]
pub(crate) struct EssBound(());

/// Proof that every evaluable signed certificate identifier names `x0` by
/// hash and, if present, by issuer and serial number. Only
/// [`check_signing_certificate`] creates it.
#[derive(Debug)]
pub(crate) struct CertificateMatched(());

/// Proof that the identity of `x0` is established: the token signature is
/// verified under its key, and an evaluable signed certificate identifier
/// binds it (X1). Required for an invalid K4, K5, G2 or key profile finding
/// and for `Revoked`.
#[derive(Debug)]
pub(crate) struct X0Identity(());

impl X0Identity {
    /// The identity from its three parts.
    pub(crate) fn establish(
        _signature: SignatureVerified,
        _bound: EssBound,
        _matched: CertificateMatched,
    ) -> Self {
        Self(())
    }
}

#[cfg(test)]
impl X0Identity {
    /// The proof for unit tests of the report, which never decide a verdict.
    pub(crate) fn for_test() -> Self {
        Self(())
    }
}

/// Proof that K4 holds. Only [`check_extended_key_usage`] creates it.
#[derive(Debug)]
pub(crate) struct EkuAccepted(());

/// Proof that K5 holds. Only [`check_key_usage`] creates it.
#[derive(Debug)]
pub(crate) struct KeyUsageAccepted(());

/// Proof that K6 holds. Only [`tsa_name_confirmed`] creates it.
#[derive(Debug)]
pub(crate) struct NameConfirmed(());

/// K3, form of the signature value ([`profile::signature_fits`]): for RSA
/// exactly `k` octets (RFC 8017, Sections 8.1.2 and 8.2.2, step 1), a signature
/// representative below the modulus (Section 5.2.2, RSAVP1 step 1), and for
/// RSASSA-PSS a salt that fits the modulus (Section 9.1.2, step 3); for ECDSA a
/// DER `Ecdsa-Sig-Value` with nothing after it and `r`, `s` in `[1, n - 1]`,
/// without a known order at least 1 (RFC 5753, Section 2.1.1; FIPS 186-5,
/// Section 6.4.2, step 1); a key of the other family never fits. `key` comes
/// from the key check. It needs neither the signer's digest, nor the profile's
/// admission of the algorithm, nor Bouncy Castle, which reports a malformed
/// value as a decoding error. The caller runs it for every identified RSA or
/// ECDSA signature algorithm and classifies a violation by X2.
pub(crate) fn check_signature_form(
    token: &TimeStampToken<'_>,
    algorithm: Algorithm,
    key: &SignatureKey,
) -> Result<(), VerifyError> {
    let signature = token.signer_info().signature.as_bytes();
    if profile::signature_fits(algorithm, signature, key) {
        Ok(())
    } else {
        Err(VerifyError::TsaSignatureInvalid)
    }
}

/// K3, signature: verify the signer with the key of `x0` under the profile
/// policy. The caller has checked the algorithms (P1/P2), the key of `x0` and
/// the form of the signature value before.
///
/// Return an indeterminate reason if the verifier fails in a way that does
/// not prove the signature invalid, including a key that Bouncy Castle does
/// not accept although the key check decoded it.
pub(crate) fn check_signature(
    token: &TimeStampToken<'_>,
    x0: &Certificate<'_>,
) -> Result<Result<SignatureVerified, IndeterminateReason>, VerifyError> {
    let provider = match AnyKeyVerifierProvider::from_certificate(x0)
        .and_then(|p| p.with_policy(profile::verifier_policy()))
    {
        Ok(provider) => provider,
        Err(e) => return Ok(Err(not_verifiable(&e))),
    };
    match token
        .signed_data()
        .verify_signer(token.signer_info(), &provider)
    {
        Ok(()) => Ok(Ok(SignatureVerified(()))),
        Err(e) => signature_error(e).map(Err),
    }
}

/// Map an error of `SignedData::verify_signer`: `TsaSignatureInvalid` only
/// for a mathematically invalid signature.
fn signature_error(e: CMSError) -> Result<IndeterminateReason, VerifyError> {
    Err(match e {
        CMSError::Signature(SignatureError::SignatureVerificationFailed) => {
            VerifyError::TsaSignatureInvalid
        }
        CMSError::MessageDigestMismatch => VerifyError::MessageDigestMismatch,
        CMSError::ContentTypeMismatch => VerifyError::ContentTypeAttributeMismatch,
        CMSError::MissingAttribute(name) => VerifyError::SignedAttributeMissing { name },
        CMSError::AttributeValueCount => VerifyError::SignedAttributeValueCount,
        CMSError::NoEncapsulatedContent => VerifyError::MissingEContent,
        // The token is decoded completely; an X.509 error concerns the
        // key of x0, which the key check has decoded.
        CMSError::ASN1(e) => asn1_error(&e),
        other => return Ok(not_verifiable(&other)),
    })
}

fn not_verifiable(e: &impl core::fmt::Debug) -> IndeterminateReason {
    IndeterminateReason::SignatureNotVerifiable {
        error: format!("{e:?}"),
    }
}

/// The hash algorithm of a certificate identifier.
#[derive(Clone)]
enum IdHash<'a> {
    /// `ESSCertID`: always SHA-1 (RFC 2634, Section 5.4.1).
    Sha1,
    /// `ESSCertIDv2.hashAlgorithm`, with parameters valid for its algorithm,
    /// and its identification.
    Algorithm(AlgorithmIdentifier<'a>, Identified),
}

/// A certificate identifier of a signing-certificate attribute, as decoded.
#[derive(Clone)]
struct DecodedId<'a> {
    hash: IdHash<'a>,
    cert_hash: Vec<u8>,
    issuer_serial: Option<IssuerSerial<'a>>,
}

impl<'a> DecodedId<'a> {
    /// The identifier with its supported hash algorithm `digest`.
    fn evaluable(&self, digest: Digest) -> CertId<'a> {
        CertId {
            digest,
            cert_hash: self.cert_hash.clone(),
            issuer_serial: self.issuer_serial.clone(),
        }
    }
}

/// The decoded signing-certificate attributes (K3): the identifiers of
/// signing-certificate and of signing-certificate-v2 (RFC 3161,
/// Section 2.4.2; RFC 5816, Section 2.2.1; RFC 5035, Section 2: "If both
/// attributes exist in a single message, they are independently evaluated").
pub(crate) struct EssIdentifiers<'a> {
    /// Per present attribute, signing-certificate first: its identifiers in
    /// encoded order, never empty. The first binds x0.
    attributes: Vec<Vec<DecodedId<'a>>>,
    /// Whether an attribute has `policies`.
    policies: bool,
}

/// K3: decode the signing-certificate attributes before applying the profile.
/// Require at least one version and at most one instance of each version.
/// Apply the parameter rule of each algorithm to the hash algorithm of every
/// `ESSCertIDv2` (K3). The first identifier binds x0; further identifiers
/// and policies restrict the certification path (RFC 5035, Sections 3 and
/// 5).
pub(crate) fn decode_signing_certificates<'a>(
    token: &TimeStampToken<'a>,
) -> Result<EssIdentifiers<'a>, VerifyError> {
    let v1 = token.signing_certificate().map_err(|e| ess_error(&e))?;
    let v2 = token.signing_certificate_v2().map_err(|e| ess_error(&e))?;
    if v1.is_none() && v2.is_none() {
        return Err(VerifyError::SigningCertificateAttributeMissing);
    }
    let mut attributes = Vec::new();
    if let Some(value) = &v1 {
        fully_decode(value).map_err(|e| asn1_error(&e))?;
        let mut ids = Vec::new();
        for id in &value.certs {
            let id = id.map_err(|e| asn1_error(&e))?;
            ids.push(DecodedId {
                hash: IdHash::Sha1,
                cert_hash: id.cert_hash.as_bytes().to_vec(),
                issuer_serial: id.issuer_serial,
            });
        }
        attributes.push(ids);
    }
    if let Some(value) = &v2 {
        fully_decode(value).map_err(|e| asn1_error(&e))?;
        // The parameter rule of the algorithm applies to every
        // `ESSCertIDv2.hashAlgorithm`, not only to the first, which binds x0.
        let mut ids = Vec::new();
        for id in &value.certs {
            let id = id.map_err(|e| asn1_error(&e))?;
            let identified = identify(&id.hash_algorithm, Usage::EssCertId)?;
            ids.push(DecodedId {
                hash: IdHash::Algorithm(id.hash_algorithm, identified),
                cert_hash: id.cert_hash.as_bytes().to_vec(),
                issuer_serial: id.issuer_serial,
            });
        }
        attributes.push(ids);
    }
    for policies in [
        v1.as_ref().and_then(|v| v.policies.as_ref()),
        v2.as_ref().and_then(|v| v.policies.as_ref()),
    ]
    .into_iter()
    .flatten()
    {
        for policy in policies {
            let policy = policy
                .and_then(|p| p.decode_as::<PolicyInformation<'_>>(&Config::DER))
                .map_err(|e| asn1_error(&e))?;
            decode_policy(&policy).map_err(|e| pkix_error(&e))?;
        }
    }
    if attributes.iter().any(Vec::is_empty) {
        return Err(VerifyError::SigningCertificateAttributeMissing);
    }
    let policies = v1.as_ref().is_some_and(|v| v.policies.is_some())
        || v2.as_ref().is_some_and(|v| v.policies.is_some());
    Ok(EssIdentifiers {
        attributes,
        policies,
    })
}

/// One evaluable certificate identifier of a signing-certificate attribute.
struct CertId<'a> {
    digest: Digest,
    cert_hash: Vec<u8>,
    issuer_serial: Option<IssuerSerial<'a>>,
}

impl CertId<'_> {
    /// Whether the identifier names `certificate` (encoded as `der`): by its
    /// hash and, if present, by issuer and serial number.
    fn identifies(&self, der: &[u8], certificate: &Certificate<'_>) -> bool {
        self.cert_hash == self.digest.digest(der)
            && self
                .issuer_serial
                .as_ref()
                .is_none_or(|is| is.names(certificate))
    }
}

/// The path restriction of the signing-certificate attributes (K3; RFC 5035,
/// Section 3; RFC 2634, Section 5.4): the identifiers after the first, which
/// binds x0, admit only the certificates that one of them names, in any
/// order. The attributes are evaluated independently, so a certificate must
/// be admitted by each attribute with further identifiers. Without such an
/// attribute every certificate is admitted.
pub(crate) struct PathRestriction<'a>(Vec<Vec<CertId<'a>>>);

impl PathRestriction<'_> {
    /// Whether every restricting attribute names `certificate` (encoded as
    /// `der`).
    pub(crate) fn admits(&self, der: &[u8], certificate: &Certificate<'_>) -> bool {
        self.0
            .iter()
            .all(|set| set.iter().any(|id| id.identifies(der, certificate)))
    }

    /// The anchor rule: an attribute that names a trust anchor of the store
    /// (`store`, each with its encoding) admits only the anchors it names;
    /// an attribute that names none leaves the anchor unconstrained.
    pub(crate) fn admits_anchor(
        &self,
        der: &[u8],
        anchor: &Certificate<'_>,
        store: &[(&[u8], Certificate<'_>)],
    ) -> bool {
        self.0.iter().all(|set| {
            let names = |der: &[u8], certificate: &Certificate<'_>| {
                set.iter().any(|id| id.identifies(der, certificate))
            };
            names(der, anchor) || !store.iter().any(|(der, cert)| names(der, cert))
        })
    }
}

/// The signed certificate identifiers that bind the TSA certificate, after
/// the algorithm rule (P1/P2).
pub(crate) struct SigningCertificates<'a> {
    /// Identifiers whose hash algorithm is supported.
    ids: Vec<CertId<'a>>,
    /// The `issuerSerial` of identifiers whose hash algorithm is not
    /// supported: their `certHash` cannot be compared, so they select by
    /// issuer and serial number only (L5).
    unevaluable: Vec<IssuerSerial<'a>>,
    /// The path restriction of the further identifiers, or why it cannot be
    /// determined (at least one reason): a further identifier with an
    /// unsupported hash algorithm (P1) or `policies`
    /// (`EssPathRestrictionsNotSupported`).
    pub(crate) path: Result<PathRestriction<'a>, (IndeterminateReason, Vec<IndeterminateReason>)>,
}

/// An evaluable identifier can bind `x0` even if another identifier uses
/// an unsupported hash. Keep the unsupported reason in either case. An
/// `issuerSerial` alone can narrow the candidates but cannot prove identity.
pub(crate) type EssBinding = Result<(EssBound, Option<IndeterminateReason>), IndeterminateReason>;

impl SigningCertificates<'_> {
    /// L5: whether every identifier selects `certificate` (encoded as `der`):
    /// an evaluable one by its hash, one with an unsupported hash algorithm by
    /// a present `issuerSerial`.
    fn selects(&self, der: &[u8], certificate: &Certificate<'_>) -> bool {
        self.ids
            .iter()
            .all(|id| id.cert_hash == id.digest.digest(der))
            && self.unevaluable.iter().all(|is| is.names(certificate))
    }
}

/// The digest of an identifier's hash algorithm, or its dotted OID if the
/// algorithm is not supported (P1). SHA-1 and SHA-224 are disallowed for
/// `ESSCertIDv2` (P2, [`Usage::EssCertId`]).
fn id_digest(hash: &IdHash<'_>) -> Result<Result<Digest, String>, VerifyError> {
    Ok(match hash {
        IdHash::Sha1 => Ok(Digest::Sha1),
        IdHash::Algorithm(algorithm, identified) => {
            let digest =
                match profile::classify_identified(*identified, algorithm, Usage::EssCertId)? {
                    Class::Allowed(algorithm) => algorithm.digest(),
                    Class::Unsupported | Class::NullParametersAbsent => None,
                };
            digest.ok_or_else(|| algorithm.algorithm.to_string())
        }
    })
}

/// K3: apply the algorithm rule to the decoded identifiers, the first of
/// each attribute (binding of x0) and the further ones (path restriction).
/// If the hash algorithm of a first identifier is unsupported, keep any
/// `issuerSerial` for candidate selection.
pub(crate) fn signing_certificates<'a>(
    decoded: &EssIdentifiers<'a>,
) -> Result<(SigningCertificates<'a>, EssBinding), VerifyError> {
    let mut ids = Vec::new();
    let mut unevaluable = Vec::new();
    let mut unsupported = None;
    let mut sets = Vec::new();
    let mut unresolved = Vec::new();
    for attribute in &decoded.attributes {
        let mut identifiers = attribute.iter();
        if let Some(first) = identifiers.next() {
            match id_digest(&first.hash)? {
                Ok(digest) => ids.push(first.evaluable(digest)),
                Err(oid) => {
                    unsupported = Some(IndeterminateReason::Unsupported { oid });
                    unevaluable.extend(first.issuer_serial.clone());
                }
            }
        }
        // Only the further identifiers restrict the path (RFC 5035,
        // Section 3); a single identifier restricts nothing.
        let mut set = Vec::new();
        for id in identifiers {
            match id_digest(&id.hash)? {
                Ok(digest) => set.push(id.evaluable(digest)),
                Err(oid) => unresolved.push(IndeterminateReason::Unsupported { oid }),
            }
        }
        if attribute.len() > 1 {
            sets.push(set);
        }
    }
    if decoded.policies {
        unresolved.push(IndeterminateReason::EssPathRestrictionsNotSupported);
    }
    let binding = match (ids.is_empty(), unsupported) {
        (false, unsupported) => Ok((EssBound(()), unsupported)),
        (true, Some(reason)) => Err(reason),
        // At least one attribute is present, and each contributes an
        // identifier or the reason why it cannot.
        (true, None) => return Err(VerifyError::SigningCertificateAttributeMissing),
    };
    let mut unresolved = unresolved.into_iter();
    let certificates = SigningCertificates {
        ids,
        unevaluable,
        path: match unresolved.next() {
            None => Ok(PathRestriction(sets)),
            Some(first) => Err((first, unresolved.collect())),
        },
    };
    Ok((certificates, binding))
}

/// K3, binding: every evaluable certificate identifier names `x0` by its hash
/// and, if present, by issuer and serial number. The selection (L5) has
/// matched the hashes, so a failure is a contradiction within the signed
/// identifier: its `certHash` names `x0`, its `issuerSerial` another
/// certificate. The error is that violation; the caller classifies it by
/// whether the token signature is verified.
pub(crate) fn check_signing_certificate(
    ess: &SigningCertificates<'_>,
    x0_der: &[u8],
    x0: &Certificate<'_>,
) -> Result<CertificateMatched, VerifyError> {
    let names = |id: &CertId<'_>| id.issuer_serial.as_ref().is_none_or(|is| is.names(x0));
    // The hash comparison repeats L5 on purpose: an independent check of x0.
    if ess.selects(x0_der, x0) && ess.ids.iter().all(names) {
        Ok(CertificateMatched(()))
    } else {
        Err(VerifyError::SigningCertificateMismatch)
    }
}

/// K4: the extended key usage of `x0` is critical and contains only
/// `id-kp-timeStamping` (RFC 3161, Section 2.3). A violation and a decoding
/// error of the extension are both an error: the caller classifies either by
/// the identity of `x0` (X1).
pub(crate) fn check_extended_key_usage(x0: &Certificate<'_>) -> Result<EkuAccepted, VerifyError> {
    let problem = |problem| Err(VerifyError::TsaExtendedKeyUsage { problem });
    let Some(extension) = x0
        .extensions()
        .map(|e| e.get(&ID_CE_EXT_KEY_USAGE))
        .transpose()
        .map_err(|e| pkix_error(&e))?
        .flatten()
    else {
        return problem(EkuProblem::Missing);
    };
    let usage: ExtendedKeyUsage<'_> = extension.value().map_err(|e| pkix_error(&e))?;
    let mut purposes = Vec::new();
    for purpose in usage.iter() {
        purposes.push(purpose.map_err(|e| asn1_error(&e))?);
    }
    if !purposes.contains(&ID_KP_TIME_STAMPING) {
        return problem(EkuProblem::Missing);
    }
    if !extension.critical {
        return problem(EkuProblem::NotCritical);
    }
    if purposes.len() != 1 {
        return problem(EkuProblem::NotExclusive);
    }
    // Bouncy Castle's check must agree. A remaining difference, such as a
    // repeated extension, violates "only one instance" (RFC 3161, Section 2.3).
    match check_tsa_certificate(x0) {
        Ok(()) => Ok(EkuAccepted(())),
        Err(_) => problem(EkuProblem::NotExclusive),
    }
}

/// K5 (project rule): a present key usage of `x0` contains
/// `digitalSignature` or `contentCommitment`. A violation and a decoding
/// error are both an error, as for K4.
pub(crate) fn check_key_usage(x0: &Certificate<'_>) -> Result<KeyUsageAccepted, VerifyError> {
    let usage: Option<KeyUsage<'_>> = x0
        .extensions()
        .map(|e| e.key_usage())
        .transpose()
        .map_err(|e| pkix_error(&e))?
        .flatten();
    match usage {
        Some(KeyUsage(bits))
            if !bits.is_set(DIGITAL_SIGNATURE) && !bits.is_set(CONTENT_COMMITMENT) =>
        {
            Err(VerifyError::TsaKeyUsageInvalid)
        }
        Some(_) | None => Ok(KeyUsageAccepted(())),
    }
}

/// K6: whether a present `TSTInfo.tsa` names `x0` exactly: as a
/// `directoryName` equal to its subject, or equal to an entry of its
/// subjectAltName (RFC 3161, Section 2.4.2). Bouncy Castle's `Name` equality
/// compares attribute types, string types and values exactly. RFC 5280 name
/// matching is not implemented here, so a name without an exact match is not
/// confirmed (indeterminate), never invalid. A decoding error is an error;
/// the caller classifies it by the identity of `x0` (X1).
pub(crate) fn tsa_name_confirmed(
    tsa: Option<&GeneralName<'_>>,
    x0: &Certificate<'_>,
) -> Result<Option<NameConfirmed>, VerifyError> {
    let Some(tsa) = tsa else {
        return Ok(Some(NameConfirmed(())));
    };
    let alt_names = x0
        .extensions()
        .map(|e| e.subject_alt_name())
        .transpose()
        .map_err(|e| pkix_error(&e))?
        .flatten();
    if let Some(names) = &alt_names {
        fully_decode(names).map_err(|e| asn1_error(&e))?;
    }
    let mut matched = matches!(tsa, GeneralName::DirectoryName(name) if *name == x0.tbs().subject);
    for name in alt_names.iter().flat_map(|names| names.iter()) {
        matched |= name.map_err(|e| asn1_error(&e))? == *tsa;
    }
    Ok(matched.then_some(NameConfirmed(())))
}

/// Whether the signer identifier names `certificate` (RFC 5652, Section 5.3).
/// The candidate check has decoded its `subjectKeyIdentifier`; a decoding
/// error, which cannot occur again, would only leave the candidate unnamed.
fn names_certificate(sid: &SignerIdentifier<'_>, certificate: &Certificate<'_>) -> bool {
    let tbs = certificate.tbs();
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(ias) => {
            tbs.issuer == ias.issuer && tbs.serial_number == ias.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(ski) => certificate.extensions().is_some_and(
            |e| matches!(e.subject_key_identifier(), Ok(Some(value)) if value == *ski),
        ),
    }
}

pub(crate) fn encode_certificate(certificate: &Certificate<'_>) -> Result<Vec<u8>, VerifyError> {
    let len = certificate.encoded_len().map_err(|e| pkix_error(&e))?;
    let mut der = vec![0; len];
    certificate
        .encode_out(&mut der)
        .map_err(|e| pkix_error(&e))?;
    Ok(der)
}

/// Map errors of the signing-certificate attributes.
fn ess_error(e: &TSPError) -> VerifyError {
    match e {
        TSPError::RepeatedSigningCertificate => VerifyError::SigningCertificateAttributeRepeated,
        TSPError::CMS(e) => attribute_error(e),
        other => tsp_error(other),
    }
}

/// Map errors of the signed attribute accessors.
fn attribute_error(e: &CMSError) -> VerifyError {
    match e {
        CMSError::MissingAttribute(name) => VerifyError::SignedAttributeMissing { name },
        CMSError::AttributeValueCount => VerifyError::SignedAttributeValueCount,
        other => cms_error(other),
    }
}

fn tsp_error(e: &TSPError) -> VerifyError {
    match e {
        TSPError::ASN1(e) => asn1_error(e),
        TSPError::CMS(e) => cms_error(e),
        TSPError::X509(e) => pkix_error(e),
        _ => VerifyError::MalformedDer { offset: 0 },
    }
}

fn cms_error(e: &CMSError) -> VerifyError {
    match e {
        CMSError::ASN1(e) => asn1_error(e),
        CMSError::X509(e) => pkix_error(e),
        _ => VerifyError::MalformedDer { offset: 0 },
    }
}

pub(crate) fn pkix_error(e: &PKIXError) -> VerifyError {
    match e {
        PKIXError::ASN1(e) => asn1_error(e),
        _ => VerifyError::MalformedDer { offset: 0 },
    }
}
