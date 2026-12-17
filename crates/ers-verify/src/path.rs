//! Certification path of the TSA certificate (rules Z1 to Z3 and G3).
//!
//! Bouncy Castle's RFC 5280 builder and validator do the work. The trust
//! anchors come only from the [`TrustAnchorStore`](crate::TrustAnchorStore);
//! certificates in the record or among the extra certificates are candidates
//! for the path, never trust anchors.
//!
//! The result depends only on the configured trust anchors, their order and
//! rules, and the set of candidate certificates, never on the order of the
//! candidates: the caller passes them sorted and without duplicates.

use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::OID;
use bouncycastle_pkix::certpath::{
    CertPathBuilder, CertPathError, CertPathReason, PKIXBuilderParameters, PKIXParameters,
    TrustAnchor, X509CertSelector,
};
use bouncycastle_pkix::operator::VerifierPolicy;
use bouncycastle_pkix::x509::oid::ID_CE_EXT_KEY_USAGE;
use bouncycastle_pkix::x509::{AlgorithmIdentifier, Certificate, SubjectPublicKeyInfo, Time};

use crate::der::{decode_policy, fully_decode};
use crate::profile::{self, Assessment, Usage};
use crate::timestamp::{PathRestriction, pkix_error};
use crate::{AlgorithmHint, IndeterminateReason, PathFailure, TrustAnchorStore, VerifyError};

/// Extensions of the TSA certificate that rule K4 checks itself.
const RECOGNIZED_CRITICAL_EXTENSIONS: [OID<'static>; 1] = [ID_CE_EXT_KEY_USAGE];

/// A trust anchor that may end the path: its certificate and DER encoding.
/// Only [`accepting_anchors`] creates it, after rule K7.
pub(crate) struct Anchor<'a> {
    der: &'a [u8],
    certificate: Certificate<'a>,
}

/// K7 as a filter before path building: the trust anchors of `store`, in
/// store order, whose policy rule accepts `policy` (dotted OID of
/// `TSTInfo.policy`). If the store is not empty but no anchor accepts the
/// policy, the verification ends with `TsaPolicyNotAccepted`. An empty store
/// leaves no anchor, and the path step reports `NoTrustedPath`.
pub(crate) fn accepting_anchors<'a>(
    store: &'a TrustAnchorStore,
    policy: &str,
) -> Result<Vec<Anchor<'a>>, VerifyError> {
    let mut anchors = Vec::new();
    for (der, rule) in store.iter() {
        if rule.accepts(policy) {
            let certificate = Certificate::from_der(der).map_err(|e| pkix_error(&e))?;
            anchors.push(Anchor { der, certificate });
        }
    }
    if anchors.is_empty() && !store.is_empty() {
        return Err(VerifyError::TsaPolicyNotAccepted {
            policy: policy.to_string(),
        });
    }
    Ok(anchors)
}

/// The anchor rule of the ESS path restriction (K3): of `anchors`, keep those
/// that `restriction` admits. An attribute that names a trust anchor of
/// `store` requires a path to an anchor that it names; the anchor itself is
/// not part of the path (RFC 5035, Section 3; TR-ESOR-ERS A3.4-12 c).
pub(crate) fn restrict_anchors<'a>(
    anchors: Vec<Anchor<'a>>,
    store: &TrustAnchorStore,
    restriction: &PathRestriction<'_>,
) -> Result<Vec<Anchor<'a>>, VerifyError> {
    let mut decoded = Vec::new();
    for (der, _) in store.iter() {
        decoded.push((der, Certificate::from_der(der).map_err(|e| pkix_error(&e))?));
    }
    Ok(anchors
        .into_iter()
        .filter(|anchor| restriction.admits_anchor(anchor.der, &anchor.certificate, &decoded))
        .collect())
}

/// Proof of K7 and Z1 to Z3 with G3: a path from `x0` to a trust anchor that
/// accepts the policy, valid at `T_ref`. Only [`validate_path`] creates it;
/// revocation checking reads it, and the verdict takes it as evidence.
#[derive(Debug)]
pub(crate) struct PathValidated<'a> {
    anchor_der: &'a [u8],
    anchor: Certificate<'a>,
    certificates: Vec<Certificate<'a>>,
}

impl<'a> PathValidated<'a> {
    /// DER encoding of the trust anchor.
    pub(crate) fn anchor_der(&self) -> Vec<u8> {
        self.anchor_der.to_vec()
    }

    /// The trust anchor certificate. It is not part of the path.
    pub(crate) fn anchor(&self) -> &Certificate<'a> {
        &self.anchor
    }

    /// The certificates of the path, x0 first.
    pub(crate) fn certificates(&self) -> &[Certificate<'a>] {
        &self.certificates
    }
}

/// Outcome of the path step.
#[derive(Debug)]
pub(crate) enum PathOutcome<'a> {
    /// A valid path.
    Valid(Box<PathValidated<'a>>),
    /// No path could be validated, without proof that none is valid.
    Indeterminate(IndeterminateReason),
}

/// Outcome of the search towards one trust anchor.
enum Search<'a> {
    Valid(Vec<Certificate<'a>>),
    /// No chain of issuers from `x0` reaches the anchor.
    NoPath,
    /// A path reached the anchor, but none was valid.
    Rejected(IndeterminateReason),
}

/// Z1 to Z3: build and validate a path from `x0` at `reference_time`.
///
/// `candidates` are the certificates of the token and the extra certificates,
/// sorted by their DER encoding and without duplicates. `anchors` are the
/// trust anchors whose policy rule accepts the token's policy (K7), in store
/// order; each is searched on its own, and the first valid path wins (Z3).
/// Every failure is indeterminate (ETSI EN 319 102-1, Section 5.2.6.4): the
/// reason of the first anchor in store order whose search reached it, else
/// `NoTrustedPath`.
///
/// Revocation is not checked here (rules W1 to W5 follow).
pub(crate) fn validate_path<'a>(
    x0: &Certificate<'a>,
    mut candidates: Vec<Certificate<'a>>,
    anchors: &[Anchor<'a>],
    reference_time: &Time,
) -> PathOutcome<'a> {
    // The builder can skip an extension lookup error or stop at a match.
    // Never offer it an undecodable candidate, but keep alternative paths.
    if decode_extensions(x0).is_err() {
        return PathOutcome::Indeterminate(IndeterminateReason::CertificatePathRejected {
            index: 0,
            failure: PathFailure::Malformed,
        });
    }
    let mut malformed = None;
    candidates.retain(|candidate| match decode_extensions(candidate) {
        Ok(()) => true,
        Err(error) => {
            malformed.get_or_insert(error);
            false
        }
    });
    let mut rejected = None;
    for anchor in anchors {
        match search(x0, &candidates, anchor, reference_time) {
            Search::Valid(path) => {
                return PathOutcome::Valid(Box::new(PathValidated {
                    anchor_der: anchor.der,
                    anchor: anchor.certificate.clone(),
                    certificates: path,
                }));
            }
            Search::NoPath => {}
            Search::Rejected(reason) => {
                rejected.get_or_insert(reason);
            }
        }
    }
    PathOutcome::Indeterminate(rejected.unwrap_or_else(|| match malformed {
        Some(error) if !anchors.is_empty() => IndeterminateReason::PathNotVerifiable {
            error: format!("{error:?}"),
        },
        _ => IndeterminateReason::NoTrustedPath,
    }))
}

/// Decode every typed extension value that the verifier reads for a
/// candidate certificate: for the selection of `x0` (`subjectKeyIdentifier`),
/// K4 to K6 (`extKeyUsage`, `keyUsage`, `subjectAltName`) and the path
/// (key identifiers, names, constraints, policies, `basicConstraints`,
/// `keyUsage`). Distribution points are used only by step 7, where errors
/// are reported against the CRL and certificate being checked.
pub(crate) fn decode_extensions(certificate: &Certificate<'_>) -> Result<(), PKIXError> {
    let Some(extensions) = certificate.extensions() else {
        return Ok(());
    };
    extensions.subject_key_identifier()?;
    extensions.basic_constraints()?;
    extensions.key_usage()?;
    extensions.policy_constraints()?;
    extensions.inhibit_any_policy()?;
    if let Some(identifier) = extensions.authority_key_identifier()? {
        fully_decode(&identifier)?;
    }
    for names in [
        extensions.subject_alt_name()?,
        extensions.issuer_alt_name()?,
    ]
    .into_iter()
    .flatten()
    {
        fully_decode(&names)?;
    }
    if let Some(constraints) = extensions.name_constraints()? {
        fully_decode(&constraints)?;
    }
    if let Some(usage) = extensions.extended_key_usage()? {
        fully_decode(&usage)?;
    }
    if let Some(mappings) = extensions.policy_mappings()? {
        fully_decode(&mappings)?;
    }
    if let Some(policies) = extensions.certificate_policies()? {
        for policy in policies.iter() {
            decode_policy(&policy?)?;
        }
    }
    Ok(())
}

/// Search the paths from `x0` to `anchor` alone.
fn search<'a>(
    x0: &Certificate<'a>,
    candidates: &[Certificate<'a>],
    anchor: &Anchor<'a>,
    reference_time: &Time,
) -> Search<'a> {
    let anchors = [TrustAnchor::from_certificate(&anchor.certificate)];
    let anchor_key = &anchor.certificate.tbs().subject_public_key_info;
    let build = |policy| build(x0, candidates, &anchors, reference_time, policy);
    let error = match build(profile::verifier_policy()) {
        // Bouncy Castle's policy admits every RSASSA-PSS form it serves, so
        // the profile checks the path it returns (for ECDSA the policy names
        // the profile's algorithms and curves). A path that the profile
        // refuses ends the search for this anchor: another path to it is not
        // tried (fail-closed); the next anchor still is.
        Ok(path) => {
            return match classify_path(&path, anchor_key) {
                None => Search::Valid(path),
                Some(hint) => Search::Rejected(IndeterminateReason::PathAlgorithmRejected {
                    hint: Some(hint),
                }),
            };
        }
        Err(error) => error,
    };
    let reason = error.reason();
    if matches!(
        reason,
        CertPathReason::NoPath | CertPathReason::NoTrustAnchor | CertPathReason::NoTarget
    ) {
        return Search::NoPath;
    }
    if *reason == CertPathReason::AlgorithmConstrained {
        // Find the path again under everything Bouncy Castle serves, and
        // classify its algorithms with the profile. Only a hint: this run
        // never selects a path and never proves one invalid.
        let broad = VerifierPolicy::new().allow_sha1_with_rsa();
        let hint = match build(broad) {
            Ok(path) => classify_path(&path, anchor_key),
            Err(_) => None,
        };
        return Search::Rejected(IndeterminateReason::PathAlgorithmRejected { hint });
    }
    Search::Rejected(map_refusal(&error))
}

/// Build a path under `policy`. Return its certificates, x0 first.
fn build<'a>(
    x0: &Certificate<'a>,
    candidates: &[Certificate<'a>],
    anchors: &[TrustAnchor<'a>],
    reference_time: &Time,
    policy: VerifierPolicy<'_>,
) -> Result<Vec<Certificate<'a>>, CertPathError> {
    let parameters = PKIXParameters::new(anchors, reference_time.clone())
        .with_certificates(candidates)
        .with_revocation_enabled(false)
        .with_use_deltas(false)
        .with_verifier_policy(policy)
        .with_recognized_critical_extensions(&RECOGNIZED_CRITICAL_EXTENSIONS);
    let parameters =
        PKIXBuilderParameters::new(parameters, X509CertSelector::new().with_certificate(x0));
    let result = CertPathBuilder::new().build_vec_backed(&parameters)?;
    Ok(result.cert_path().certificates().cloned().collect())
}

/// Classify the algorithms that verify `path`: the signature algorithm of
/// every certificate, x0 first, and the key of every certificate after x0,
/// then the key of the trust anchor. The key of x0 verifies only the token;
/// the key check of K3 classifies it (X1). Return the first algorithm that
/// the profile does not support (P1) or does not allow (P2).
fn classify_path(
    path: &[Certificate<'_>],
    anchor_key: &SubjectPublicKeyInfo<'_>,
) -> Option<AlgorithmHint> {
    for (index, certificate) in path.iter().enumerate() {
        let tbs = certificate.tbs();
        let signature = profile::assess(&tbs.signature, Usage::Signature);
        if let Some(hint) = hint(signature, &tbs.signature) {
            return Some(hint);
        }
        if index == 0 {
            continue;
        }
        let key = &tbs.subject_public_key_info;
        if let Some(hint) = hint(profile::assess_public_key(key), &key.algorithm) {
            return Some(hint);
        }
    }
    hint(
        profile::assess_public_key(anchor_key),
        &anchor_key.algorithm,
    )
}

/// The hint for one algorithm identifier, if the profile does not accept it.
/// An identifier whose parameters or key do not decode is not supported. An
/// EC key on a curve outside the profile is named by its curve.
fn hint(
    assessment: Result<Assessment, VerifyError>,
    id: &AlgorithmIdentifier<'_>,
) -> Option<AlgorithmHint> {
    let oid = profile::named_oid(id);
    match assessment.ok() {
        Some(Assessment::Allowed(_)) => None,
        Some(Assessment::NotAllowed) => Some(AlgorithmHint::NotAllowed { oid }),
        Some(Assessment::Unsupported | Assessment::NullParametersAbsent) | None => {
            Some(AlgorithmHint::Unsupported { oid })
        }
    }
}

/// Map a refusal of the path builder other than no path. Every refusal is
/// indeterminate; a reason with the position of the certificate is the most
/// specific.
fn map_refusal(error: &CertPathError) -> IndeterminateReason {
    let not_verifiable = || IndeterminateReason::PathNotVerifiable {
        error: format!("{error:?}"),
    };
    let Some(index) = error.index() else {
        return not_verifiable();
    };
    let failure = match error.reason() {
        CertPathReason::InvalidSignature => PathFailure::SignatureInvalid,
        CertPathReason::NotYetValid => PathFailure::NotYetValid,
        CertPathReason::Expired => PathFailure::Expired,
        CertPathReason::NameChaining => PathFailure::NameChaining,
        CertPathReason::InvalidName => PathFailure::NameConstraintViolation,
        CertPathReason::InvalidPolicy => PathFailure::PolicyInvalid,
        CertPathReason::NotCACert => PathFailure::NotACaCertificate,
        CertPathReason::PathTooLong => PathFailure::PathLengthExceeded,
        CertPathReason::InvalidKeyUsage => PathFailure::CaKeyUsageInvalid,
        CertPathReason::UnrecognizedCriticalExtension => PathFailure::UnsupportedCriticalExtension,
        CertPathReason::Malformed(PKIXError::ASN1(_)) => PathFailure::Malformed,
        _ => return not_verifiable(),
    };
    IndeterminateReason::CertificatePathRejected { index, failure }
}
