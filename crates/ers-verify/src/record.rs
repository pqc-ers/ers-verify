//! Decode an Evidence Record (RFC 4998, Sections 3.1, 4.1 and 5.1)
//! and reconstruct the root from its reduced hash tree.
//!
//! Require strict DER (see [`crate::der`]). Use Bouncy Castle ASN.1 types
//! (`bouncycastle_pkix::ers`) with `Config::DER` instead of the BER decoder
//! `EvidenceRecord::from_ber`.

use bouncycastle_pkix::asn1::{self, Any, BitString, Config, OID, Tag, Tolerance, Tolerances};
use bouncycastle_pkix::cms::oid::ID_DATA;
use bouncycastle_pkix::cms::{Attribute, SignedData};
use bouncycastle_pkix::ers;
use bouncycastle_pkix::x509::AlgorithmIdentifier;

use crate::der::{asn1_error, check_der, fully_decode, is_malformed};
use crate::hash::HashAlgorithm;
use crate::hashtree::hashtree_report;
use crate::profile::{Identified, Usage, identify};
use crate::timestamp::{CheckedToken, check_token};
use crate::verdict::{Missing, Reasons};
use crate::{
    AttributeField, HashtreeReport, IndeterminateReason, SignedDataField, TrEsorDeviation,
    VerifyError,
};

/// Decoded Evidence Record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRecord {
    /// `digestAlgorithms` lists all hash algorithms used over the
    /// archival period.
    pub digest_algorithms: Vec<HashAlgorithm>,
    /// `archiveTimeStampSequence` holds the chains in order, each containing
    /// its archive time-stamps.
    pub chains: Vec<Vec<ArchiveTimeStamp>>,
}

/// Decoded archive time-stamp (`ArchiveTimeStamp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveTimeStamp {
    /// Optional `digestAlgorithm` field.
    pub digest_algorithm: Option<HashAlgorithm>,
    /// Tree hash algorithm from `digestAlgorithm` or, if absent,
    /// from the token's `messageImprint` (RFC 4998, Section 4.1).
    pub hashtree_algorithm: HashAlgorithm,
    /// `reducedHashtree` with each list in stored order,
    /// or `None` if the field is absent.
    pub reduced_hashtree: Option<Vec<Vec<Vec<u8>>>>,
    /// DER encoding of `timeStamp` (`ContentInfo`).
    pub time_stamp: Vec<u8>,
}

/// Decode a strict DER Evidence Record.
///
/// Reject versions other than 1, `encryptionInfo`, unknown hash algorithms,
/// archive time-stamp algorithms missing from `digestAlgorithms`, an empty
/// `archiveTimeStampSequence` or chain, and a `timeStamp` that is not an
/// RFC 3161 token. This function does not verify the token signature.
pub fn decode_evidence_record(der: &[u8]) -> Result<EvidenceRecord, VerifyError> {
    let (record, encrypted) = decode_record_structure(der)?;
    if encrypted {
        return Err(VerifyError::EncryptionInfoNotSupported);
    }

    let mut digest_algorithms = Vec::new();
    for id in &record.digest_algorithms {
        digest_algorithms.push(hash_algorithm(&id.map_err(|e| asn1_error(&e))?)?);
    }

    let mut chains = Vec::new();
    for chain in &record.archive_time_stamp_sequence {
        let chain = chain.map_err(|e| asn1_error(&e))?;
        let mut stamps = Vec::new();
        for ats in &chain.value {
            let ats = ats.map_err(|e| asn1_error(&e))?;
            stamps.push(decode_archive_time_stamp(&ats, &digest_algorithms)?);
        }
        if stamps.is_empty() {
            return Err(VerifyError::NoArchiveTimeStamp);
        }
        chains.push(stamps);
    }
    if chains.is_empty() {
        return Err(VerifyError::NoArchiveTimeStamp);
    }

    Ok(EvidenceRecord {
        digest_algorithms,
        chains,
    })
}

/// Shared prefix of decoding and verification: strict DER, the
/// `EvidenceRecord` structure, version 1 (S1) and the structure of
/// `cryptoInfos`. Return the record and whether `encryptionInfo` is present
/// (S3). The structural checks run first, so that S3 never hides a
/// structural defect.
pub(crate) fn decode_record_structure(
    der: &[u8],
) -> Result<(ers::EvidenceRecord<'_>, bool), VerifyError> {
    check_der(der)?;
    let record: ers::EvidenceRecord<'_> =
        asn1::decode_from_slice(der, &Config::DER).map_err(|e| asn1_error(&e))?;
    if record.version != 1 {
        return Err(VerifyError::InvalidRecordVersion {
            version: record.version,
        });
    }
    // No time-stamp protects `cryptoInfos` (RFC 4998, Section 3.1).
    // Check only its structure, not the attribute contents.
    if let Some(infos) = &record.crypto_infos {
        check_attributes(AttributeField::CryptoInfos, infos)?;
    }
    let encrypted = record.encryption_info.is_some();
    Ok((record, encrypted))
}

/// The CRLs embedded in the tokens of the Evidence Record `der`: the
/// `CertificateList` alternative of the `crls` field of each token's
/// `SignedData`, every archive time-stamp in order, each CRL as encoded.
///
/// This only extracts. It checks neither the CRLs nor the record beyond what
/// reading them needs; [`crate::verify_evidence_record`] does. A caller may
/// pass the result as `current_crls` for an offline re-verification at a
/// time within their validity.
pub fn embedded_crls(der: &[u8]) -> Result<Vec<Vec<u8>>, VerifyError> {
    let (record, _) = decode_record_structure(der)?;
    let mut crls = Vec::new();
    for chain in &record.archive_time_stamp_sequence {
        let chain = chain.map_err(|e| asn1_error(&e))?;
        for ats in &chain.value {
            let ats = ats.map_err(|e| asn1_error(&e))?;
            crls.extend(embedded_crl_ders(&ats)?.into_iter().map(<[u8]>::to_vec));
        }
    }
    Ok(crls)
}

/// Structure of a record as the verification sees it (step 1).
pub(crate) enum Structure<'a> {
    /// Exactly one chain with exactly one archive time-stamp, and no
    /// `encryptionInfo`.
    Single(Box<SingleStamp<'a>>),
    /// S2 and/or S3: every decode-and-compare check passed, but renewal or
    /// encryption is not supported. The reasons are registered: the unknown
    /// elements of `digestAlgorithms` (B1), then S2, then S3.
    Unsupported(Missing),
}

/// The only archive time-stamp of a record, after step 1.
pub(crate) struct SingleStamp<'a> {
    /// The archive time-stamp after its decode-and-compare checks.
    pub(crate) stamp: CheckedStamp<'a>,
    /// Proof of the structure checks.
    pub(crate) checked: StructureChecked,
    /// Whether every element of `digestAlgorithms` is known; otherwise the
    /// registered reason (P1).
    pub(crate) digest_algorithms: Result<DigestAlgorithmsKnown, Missing>,
}

/// Proof that the record structure was checked completely, including the
/// decode-and-compare checks of its archive time-stamp and token, and that it
/// has exactly one archive time-stamp and no `encryptionInfo` (S1 to S3). Only
/// [`check_structure`] creates it.
#[derive(Debug)]
pub(crate) struct StructureChecked(());

/// Proof that every element of `EvidenceRecord.digestAlgorithms` is a known
/// algorithm (otherwise P1). Only [`check_structure`] creates it.
#[derive(Debug)]
pub(crate) struct DigestAlgorithmsKnown(());

/// Step 1 of the verification. Every check that decoding and comparison decide
/// alone runs on every structure before S2 or S3 can end the verification:
/// - strict DER, S1 and `cryptoInfos` ([`decode_record_structure`]);
/// - every element of `digestAlgorithms`: an unknown one is a reason (P1),
///   wrong parameters of a known one are invalid;
/// - at least one chain, and at least one archive time-stamp per chain;
/// - for every archive time-stamp of every chain: its structure and
///   `attributes`, and [`check_archive_time_stamp`].
///
/// Then S2 and S3. Also return the deviations of the record and its archive
/// time-stamps from the TR-ESOR profile (A3.3-1 b, A3.3-4 b), found before S2
/// and S3 end the verification: TR-ESOR-ERS A3.6-4 requires a warning. No
/// profile or policy rule runs here (P2, K7, G1): under S2, the time-stamp
/// they apply to depends on renewal semantics, which the verifier does not
/// implement.
pub(crate) fn check_structure<'a>(
    der: &'a [u8],
    reasons: &mut Reasons,
) -> Result<(Structure<'a>, Vec<TrEsorDeviation>), VerifyError> {
    let (record, encrypted) = decode_record_structure(der)?;
    let (listed, unknown) = digest_algorithms(&record, reasons)?;
    let mut tr_esor_deviations = Vec::new();
    if record.crypto_infos.is_some() {
        tr_esor_deviations.push(TrEsorDeviation::CryptoInfosPresent);
    }
    let mut attributes_present = false;
    let mut stamps = Vec::new();
    let mut chains = 0usize;
    for chain in &record.archive_time_stamp_sequence {
        let chain = chain.map_err(|e| asn1_error(&e))?;
        chains = chains.saturating_add(1);
        let mut count = 0usize;
        for ats in &chain.value {
            let ats = ats.map_err(|e| asn1_error(&e))?;
            fully_decode(&ats).map_err(|e| asn1_error(&e))?;
            if let Some(attributes) = &ats.attributes {
                check_attributes(AttributeField::Attributes, attributes)?;
                attributes_present = true;
            }
            let stamp = check_archive_time_stamp(&listed, &ats)?;
            // Registered here, before S2 and S3, so that no time-stamp's
            // reasons are lost.
            for reason in &stamp.token.signed_data_reasons {
                reasons.add(reason.clone());
            }
            stamps.push(stamp);
            count = count.saturating_add(1);
        }
        if count == 0 {
            return Err(VerifyError::NoArchiveTimeStamp);
        }
    }
    if chains == 0 {
        return Err(VerifyError::NoArchiveTimeStamp);
    }
    let timestamps = stamps.len();
    if attributes_present {
        tr_esor_deviations.push(TrEsorDeviation::ArchiveTimeStampAttributesPresent);
    }
    let renewal = (timestamps > 1)
        .then(|| reasons.add(IndeterminateReason::RenewalNotSupported { chains, timestamps }));
    let encryption =
        encrypted.then(|| reasons.add(IndeterminateReason::EncryptionInfoNotSupported));
    if let Some(missing) = renewal.or(encryption) {
        return Ok((Structure::Unsupported(missing), tr_esor_deviations));
    }
    let digest_algorithms = match unknown {
        None => Ok(DigestAlgorithmsKnown(())),
        Some(missing) => Err(missing),
    };
    let mut stamps = stamps.into_iter();
    match (stamps.next(), stamps.next()) {
        (Some(stamp), None) => Ok((
            Structure::Single(Box::new(SingleStamp {
                stamp,
                checked: StructureChecked(()),
                digest_algorithms,
            })),
            tr_esor_deviations,
        )),
        // Empty chains and multiple time-stamps were handled above.
        (None, _) | (Some(_), Some(_)) => Err(VerifyError::NoArchiveTimeStamp),
    }
}

/// `EvidenceRecord.digestAlgorithms`, decoded completely: the OIDs in
/// encoded order. A P1 reason is registered for each element whose
/// algorithm is not known as soon as it is found; the first is returned.
/// Wrong parameters of a known algorithm are invalid.
fn digest_algorithms<'a>(
    record: &ers::EvidenceRecord<'a>,
    reasons: &mut Reasons,
) -> Result<(Vec<OID<'a>>, Option<Missing>), VerifyError> {
    fully_decode(&record.digest_algorithms).map_err(|e| asn1_error(&e))?;
    let mut listed = Vec::new();
    let mut unknown = None;
    for id in &record.digest_algorithms {
        let id = id.map_err(|e| asn1_error(&e))?;
        match identify(&id, Usage::Hashtree)? {
            Identified::Known(_) => {}
            Identified::Unknown | Identified::NullParametersAbsent => {
                let missing = reasons.add(IndeterminateReason::Unsupported {
                    oid: id.algorithm.to_string(),
                });
                unknown.get_or_insert(missing);
            }
        }
        listed.push(id.algorithm);
    }
    Ok((listed, unknown))
}

/// An archive time-stamp after [`check_archive_time_stamp`], with the values
/// that later steps use.
pub(crate) struct CheckedStamp<'a> {
    /// Its token after the decode-and-compare checks.
    pub(crate) token: CheckedToken<'a>,
    /// `reducedHashtree`, each list in stored order; empty if absent.
    pub(crate) reduced_hashtree: Vec<Vec<Vec<u8>>>,
    /// `messageImprint.hashAlgorithm`, identified.
    pub(crate) imprint_algorithm: Identified,
}

/// The decode-and-compare checks of one archive time-stamp, with its token
/// ([`check_token`]). `listed` are the OIDs of `digestAlgorithms`.
/// - Every list of `reducedHashtree` holds at least one value.
/// - `ATS.digestAlgorithm` and `messageImprint.hashAlgorithm` have parameters
///   valid for their algorithm; B2: a present `ATS.digestAlgorithm` has the
///   OID of `messageImprint.hashAlgorithm` (RFC 4998, Section 4.3).
/// - B3: `digestAlgorithms` lists that OID.
/// - If the algorithm is known, `hashedMessage` and every value of
///   `reducedHashtree` have its output length.
///
/// None of these checks needs a supported algorithm.
pub(crate) fn check_archive_time_stamp<'a>(
    listed: &[OID<'a>],
    ats: &ers::ArchiveTimeStamp<'a>,
) -> Result<CheckedStamp<'a>, VerifyError> {
    let tree = decode_reduced_hashtree(ats)?.unwrap_or_default();
    for (list, values) in tree.iter().enumerate() {
        if values.is_empty() {
            return Err(VerifyError::EmptyList { list });
        }
    }
    let token = check_token(ats)?;
    let imprint = &token.token.tst_info().message_imprint;
    let imprint_oid = &imprint.hash_algorithm.algorithm;
    if let Some(alg) = &ats.digest_algorithm
        && alg.algorithm != *imprint_oid
    {
        return Err(VerifyError::DigestAlgorithmMismatch {
            ats: alg.algorithm.to_string(),
            imprint: imprint_oid.to_string(),
        });
    }
    if let Some(alg) = &ats.digest_algorithm {
        identify(alg, Usage::Hashtree)?;
    }
    let algorithm = identify(&imprint.hash_algorithm, Usage::Hashtree)?;
    if !listed.contains(imprint_oid) {
        return Err(VerifyError::DigestAlgorithmNotListed {
            oid: imprint_oid.to_string(),
        });
    }
    let expected = match &algorithm {
        Identified::Known(algorithm) => algorithm.hash_len(),
        Identified::Unknown | Identified::NullParametersAbsent => None,
    };
    if let Some(expected) = expected {
        let actual = imprint.hashed_message.as_bytes().len();
        if actual != expected {
            return Err(VerifyError::MessageImprintLength { expected, actual });
        }
        for (list, values) in tree.iter().enumerate() {
            for (index, value) in values.iter().enumerate() {
                if value.len() != expected {
                    return Err(VerifyError::HashValueLength {
                        list,
                        index,
                        expected,
                        actual: value.len(),
                    });
                }
            }
        }
    }
    Ok(CheckedStamp {
        token,
        reduced_hashtree: tree,
        imprint_algorithm: algorithm,
    })
}

impl EvidenceRecord {
    /// Compute the root that the time-stamp must cover from `doc_hash`
    /// and the reduced hash tree.
    ///
    /// Only a single archive time-stamp is supported; renewals are not.
    /// The comparison with `messageImprint` and the token verification are
    /// part of [`crate::verify_evidence_record`].
    pub fn reconstruct_root(&self, doc_hash: &[u8]) -> Result<HashtreeReport, VerifyError> {
        let ats = self.only_archive_time_stamp()?;
        let tree = ats.reduced_hashtree.as_deref().unwrap_or_default();
        hashtree_report(ats.hashtree_algorithm, doc_hash, tree)
    }

    fn only_archive_time_stamp(&self) -> Result<&ArchiveTimeStamp, VerifyError> {
        let renewal = || VerifyError::RenewalNotSupported {
            chains: self.chains.len(),
            timestamps: self.chains.iter().map(Vec::len).sum(),
        };
        match self.chains.as_slice() {
            [chain] => match chain.as_slice() {
                [ats] => Ok(ats),
                [] => Err(VerifyError::NoArchiveTimeStamp),
                [_, _, ..] => Err(renewal()),
            },
            [] => Err(VerifyError::NoArchiveTimeStamp),
            [_, _, ..] => Err(renewal()),
        }
    }
}

fn decode_archive_time_stamp(
    ats: &ers::ArchiveTimeStamp<'_>,
    listed: &[HashAlgorithm],
) -> Result<ArchiveTimeStamp, VerifyError> {
    let token = ats
        .time_stamp_token()
        .map_err(|_| VerifyError::InvalidTimeStampToken)?;
    if check_signed_data_der(ats)?.unsorted {
        return Err(VerifyError::NonCanonicalDer {
            offset: ats.time_stamp.value.content.header().offset(),
        });
    }
    let digest_algorithm = ats
        .digest_algorithm
        .as_ref()
        .map(hash_algorithm)
        .transpose()?;
    let hashtree_id = ats
        .digest_algorithm
        .as_ref()
        .unwrap_or(&token.tst_info().message_imprint.hash_algorithm);
    let hashtree_algorithm = match digest_algorithm {
        Some(alg) => alg,
        None => hash_algorithm(hashtree_id)?,
    };
    if !listed.contains(&hashtree_algorithm) {
        return Err(VerifyError::DigestAlgorithmNotListed {
            oid: hashtree_id.algorithm.to_string(),
        });
    }
    if let Some(attributes) = &ats.attributes {
        check_attributes(AttributeField::Attributes, attributes)?;
    }

    let reduced_hashtree = decode_reduced_hashtree(ats)?;

    Ok(ArchiveTimeStamp {
        digest_algorithm,
        hashtree_algorithm,
        reduced_hashtree,
        time_stamp: ats.time_stamp.raw.to_vec(),
    })
}

/// The findings of [`check_signed_data_der`] that do not end the
/// verification.
pub(crate) struct SignedDataChecked {
    /// Whether `certificates` or `crls` is not in DER order: invalid
    /// for [`decode_evidence_record`], indeterminate for the verifier.
    pub(crate) unsorted: bool,
    /// The indeterminate reasons: unsorted fields, alternatives that are
    /// not evaluable.
    pub(crate) reasons: Vec<IndeterminateReason>,
    /// `SignerInfo.digestAlgorithm` is not listed in `digestAlgorithms`
    /// (TR-ESOR-ERS A3.4-8 c): its dotted OID, for a TR-ESOR hint.
    pub(crate) digest_not_listed: Option<String>,
}

/// Decode the token's `SignedData` again under DER and decode each
/// `SignerInfo`. The token API reads CMS as BER, and a generic TLV scan cannot
/// identify implicitly tagged `SET OF` fields.
///
/// Check `SignedData.version` against the value that RFC 5652, Section 5.1
/// derives from `eContentType`, the versions of the signers and the
/// alternatives in `certificates` and `crls`. Every element of both fields is
/// classified by its tag ([`classify_choice`]). `ers-verify` evaluates only
/// `certificate` and `crl`: any other element is a reason and proves no version
/// requirement. The version is derived from the evaluated parts alone; a
/// version below it is invalid. With an unevaluated element, a version above it
/// is not established, otherwise it is invalid.
pub(crate) fn check_signed_data_der(
    ats: &ers::ArchiveTimeStamp<'_>,
) -> Result<SignedDataChecked, VerifyError> {
    let content = &ats.time_stamp.value.content;
    let offset = content.header().offset();
    // DER, except that certificates and CRLs may be out of order: Bouncy
    // Castle records that deviation without naming the field; the scan
    // below names it.
    let config = Config::DER.with_tolerances(Tolerances::NONE.with(Tolerance::UnsortedSetOf));
    let mut reader = asn1::SliceReader::with_base(content.raw(), offset, &config);
    let signed = reader
        .read::<SignedData<'_>>()
        .map_err(|e| asn1_error(&e))?;
    let tolerated = !reader.deviations().is_empty();
    reader.finish().map_err(|e| asn1_error(&e))?;
    fully_decode(&signed.digest_algorithms).map_err(|e| asn1_error(&e))?;
    let mut checked = SignedDataChecked {
        unsorted: false,
        reasons: Vec::new(),
        digest_not_listed: None,
    };
    let mut expected = if signed.encap_content_info.e_content_type == ID_DATA {
        1
    } else {
        3
    };
    let mut listed = Vec::new();
    for algorithm in &signed.digest_algorithms {
        listed.push(algorithm.map_err(|e| asn1_error(&e))?.algorithm);
    }
    // Certificates are candidates, decoded one by one by the candidate check
    // (`embedded_certificate_ders`); CRLs independently in collect_crls.
    // SignedAttributes
    // retains raw octets, so the SignerInfo traversal alone cannot check it.
    for signer in signed.signers() {
        let signer = signer.map_err(|e| asn1_error(&e))?;
        fully_decode(&signer).map_err(|e| asn1_error(&e))?;
        if let Some(attributes) = &signer.signed_attrs {
            for attribute in attributes.iter() {
                let attribute = attribute.map_err(|e| asn1_error(&e))?;
                fully_decode(&attribute).map_err(|e| asn1_error(&e))?;
            }
        }
        if signer.version == 3 {
            expected = expected.max(3);
        }
        if !listed.contains(&signer.digest_algorithm.algorithm) {
            checked.digest_not_listed = Some(signer.digest_algorithm.algorithm.to_string());
        }
    }
    let mut evaluable = true;
    for field in [SignedDataField::Certificates, SignedDataField::Crls] {
        let choices = signed_data_choices(ats, field)?;
        if choices.windows(2).any(|pair| match pair {
            [first, second] => first.raw() > second.raw(),
            _ => false,
        }) {
            checked.unsorted = true;
            checked
                .reasons
                .push(IndeterminateReason::UnsortedSignedDataSet { field });
        }
        for (index, choice) in choices.iter().enumerate() {
            match classify_choice(field, choice) {
                Choice::Plain => {}
                Choice::NotSupported => {
                    evaluable = false;
                    checked
                        .reasons
                        .push(IndeterminateReason::SignedDataChoiceNotSupported { field, index });
                }
                Choice::Malformed => {
                    evaluable = false;
                    checked
                        .reasons
                        .push(IndeterminateReason::SignedDataChoiceMalformed { field, index });
                }
            }
        }
    }
    if tolerated && !checked.unsorted {
        return Err(VerifyError::NonCanonicalDer { offset });
    }
    if signed.version < expected || (signed.version > expected && evaluable) {
        return Err(VerifyError::SignedDataVersion {
            found: signed.version,
            expected,
        });
    }
    Ok(checked)
}

/// An element of `certificates` or `crls`, classified by its tag.
enum Choice {
    /// `certificate` or `crl`: a SEQUENCE, decoded on its own later.
    Plain,
    /// Another alternative that decodes as its type's outer structure. Its
    /// content is not evaluated.
    NotSupported,
    /// No alternative of the field, or one that does not decode.
    Malformed,
}

/// Classify an element of `field` by its tag (RFC 5652, Sections 10.2.1 and
/// 10.2.2). Every alternative is constructed. `other` (`[3]` in `certificates`, `[1]` in
/// `crls`) must decode as `SEQUENCE { OBJECT IDENTIFIER, ANY }`;
/// `extendedCertificate` (`[0]`) and the attribute certificates (`[1]`
/// version 1, `[2]` version 2) as a signed object `SEQUENCE { SEQUENCE,
/// AlgorithmIdentifier, BIT STRING }`. Their contents are not evaluated.
fn classify_choice(field: SignedDataField, choice: &Any<'_>) -> Choice {
    if !choice.constructed() {
        return Choice::Malformed;
    }
    let tag = choice.tag();
    if tag == Tag::SEQUENCE {
        return Choice::Plain;
    }
    // Context numbers of the other alternatives; `other` is the last one.
    let alternatives: &[u32] = match field {
        SignedDataField::Certificates => &[0, 1, 2, 3],
        SignedDataField::Crls => &[1],
    };
    let Some(number) = alternatives
        .iter()
        .copied()
        .find(|number| tag == Tag::context(*number))
    else {
        return Choice::Malformed;
    };
    let mut reader = choice.contents_reader(&Config::DER);
    let decodes = if alternatives.last() == Some(&number) {
        reader.read::<OID<'_>>().is_ok() && reader.read::<Any<'_>>().is_ok()
    } else {
        reader
            .read::<Any<'_>>()
            .is_ok_and(|info| info.tag() == Tag::SEQUENCE && info.constructed())
            && reader.read::<AlgorithmIdentifier<'_>>().is_ok()
            && reader.read::<BitString<'_>>().is_ok()
    };
    if decodes && reader.is_empty() {
        Choice::NotSupported
    } else {
        Choice::Malformed
    }
}

/// The encodings of the CRLs (`CertificateList`, the SEQUENCE alternative of
/// `RevocationInfoChoice`) in the `crls` field of the token's `SignedData`,
/// in encoded order; other revocation formats are skipped (RFC 5652,
/// Section 10.2.1; [`check_signed_data_der`] classifies them). Each CRL is
/// decoded on its own by the caller, so that one that does not decode is
/// discarded without hiding the others; Bouncy Castle's `SignedData::crls`
/// stops at the first. An error here means that the `SignedData` structure
/// itself is broken.
pub(crate) fn embedded_crl_ders<'a>(
    ats: &ers::ArchiveTimeStamp<'a>,
) -> Result<Vec<&'a [u8]>, VerifyError> {
    signed_data_sequences(ats, SignedDataField::Crls)
}

/// The encodings of the certificates (the SEQUENCE alternative of
/// `CertificateChoices`) in the `certificates` field of the token's
/// `SignedData`, in encoded order; other choices are skipped (RFC 5652,
/// Section 10.2.2; [`check_signed_data_der`] classifies them). Each is a
/// candidate for `x0` or the path and is decoded on its own by the candidate
/// check, so that one that does not decode is discarded and reported. An
/// error here means that the `SignedData` structure itself is broken.
pub(crate) fn embedded_certificate_ders<'a>(
    ats: &ers::ArchiveTimeStamp<'a>,
) -> Result<Vec<&'a [u8]>, VerifyError> {
    signed_data_sequences(ats, SignedDataField::Certificates)
}

/// The SEQUENCE elements of `field` of the token's `SignedData`.
fn signed_data_sequences<'a>(
    ats: &ers::ArchiveTimeStamp<'a>,
    field: SignedDataField,
) -> Result<Vec<&'a [u8]>, VerifyError> {
    Ok(signed_data_choices(ats, field)?
        .into_iter()
        .filter(|choice| choice.tag() == Tag::SEQUENCE)
        .map(|choice| choice.raw())
        .collect())
}

/// The elements of the implicitly tagged `SET OF` field `field` of the
/// token's `SignedData`, in encoded order, read at the TLV level under DER;
/// empty if the field is absent.
fn signed_data_choices<'a>(
    ats: &ers::ArchiveTimeStamp<'a>,
    field: SignedDataField,
) -> Result<Vec<Any<'a>>, VerifyError> {
    let field_tag = match field {
        SignedDataField::Certificates => Tag::context(0),
        SignedDataField::Crls => Tag::context(1),
    };
    let content = &ats.time_stamp.value.content;
    let mut fields = content.contents_reader(&Config::DER);
    // version, digestAlgorithms, encapContentInfo
    for _ in 0..3 {
        fields.read::<Any<'_>>().map_err(|e| asn1_error(&e))?;
    }
    let mut choices = Vec::new();
    while !fields.is_empty() {
        let value = fields.read::<Any<'a>>().map_err(|e| asn1_error(&e))?;
        if value.tag() != field_tag {
            continue;
        }
        let mut elements = value.contents_reader(&Config::DER);
        while !elements.is_empty() {
            choices.push(elements.read::<Any<'a>>().map_err(|e| asn1_error(&e))?);
        }
    }
    Ok(choices)
}

/// Decode `reducedHashtree` with each list in stored order, or `None` if the
/// field is absent.
fn decode_reduced_hashtree(
    ats: &ers::ArchiveTimeStamp<'_>,
) -> Result<Option<Vec<Vec<Vec<u8>>>>, VerifyError> {
    let Some(lists) = &ats.reduced_hashtree else {
        return Ok(None);
    };
    let mut decoded = Vec::new();
    for list in lists {
        let list = list.map_err(|e| asn1_error(&e))?;
        let mut values = Vec::new();
        for value in &list {
            values.push(value.map_err(|e| asn1_error(&e))?.as_bytes().to_vec());
        }
        decoded.push(values);
    }
    Ok(Some(decoded))
}

/// Check that `cryptoInfos` or `attributes` contains at least one element and
/// that every element decodes as an `Attribute` under DER (RFC 4998, Sections 3.1
/// and 4.1, Appendix B; RFC 5652, Section 5.3). Attribute values are not
/// interpreted.
///
/// Encoding errors keep their DER error variant. Structural errors, such as a
/// wrong tag or a missing `attrType`, yield [`VerifyError::MalformedAttribute`].
pub(crate) fn check_attributes<'a>(
    field: AttributeField,
    elements: impl IntoIterator<Item = Result<Any<'a>, asn1::Error>>,
) -> Result<(), VerifyError> {
    let mut empty = true;
    for (index, element) in elements.into_iter().enumerate() {
        let element = element.map_err(|e| asn1_error(&e))?;
        element
            .decode_as::<Attribute<'_>>(&Config::DER)
            .and_then(|attribute| fully_decode(&attribute))
            .map_err(|e| {
                if is_malformed(&e) {
                    VerifyError::MalformedAttribute {
                        field,
                        index,
                        offset: element.header().offset(),
                    }
                } else {
                    asn1_error(&e)
                }
            })?;
        empty = false;
    }
    if empty {
        return Err(VerifyError::EmptyAttributes { field });
    }
    Ok(())
}

/// Map an `AlgorithmIdentifier` to a hash tree algorithm. The parameters
/// follow the shared rule of [`crate::profile::identify`]; an algorithm that
/// is not a supported hash tree algorithm is unknown here.
fn hash_algorithm(id: &AlgorithmIdentifier<'_>) -> Result<HashAlgorithm, VerifyError> {
    let algorithm = match identify(id, Usage::Hashtree)? {
        Identified::Known(algorithm) => algorithm.hashtree(),
        Identified::Unknown | Identified::NullParametersAbsent => None,
    };
    algorithm.ok_or_else(|| VerifyError::UnknownDigestAlgorithm {
        oid: id.algorithm.to_string(),
    })
}
