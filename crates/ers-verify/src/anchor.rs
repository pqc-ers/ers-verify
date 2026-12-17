//! Configured trust anchors and their TSA policy rules (K7, Z1 to Z3).

use bouncycastle_pkix::asn1::OID;
use bouncycastle_pkix::x509::Certificate;
use thiserror::Error;

/// TSA policies that a trust anchor accepts (rule K7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsaPolicyRule {
    /// Accept only these policies: OIDs in canonical dotted decimal form
    /// (e.g. `2.999.10.1`; no leading zeros, signs or spaces). Must not be empty.
    OneOf(Vec<String>),
    /// Accept any policy. A deliberate choice that the report names.
    AnyAcknowledged,
}

impl TsaPolicyRule {
    /// Whether the rule accepts `policy` (dotted OID of `TSTInfo.policy`).
    pub(crate) fn accepts(&self, policy: &str) -> bool {
        match self {
            TsaPolicyRule::OneOf(policies) => policies.iter().any(|p| p == policy),
            TsaPolicyRule::AnyAcknowledged => true,
        }
    }
}

/// Error when adding a trust anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TrustAnchorError {
    #[error("trust anchor is not a DER-encoded X.509 certificate")]
    Decode,
    #[error("trust anchor was already added")]
    Duplicate,
    #[error("TSA policy list is empty")]
    EmptyPolicyList,
    #[error("TSA policy {index} of the list is not an OID in canonical dotted form")]
    InvalidPolicyOid { index: usize },
}

/// Whether `text` is an object identifier in canonical dotted decimal form:
/// Bouncy Castle accepts its arcs (RFC 5280 / X.660 rules for the first two)
/// and prints it back unchanged.
fn is_canonical_oid(text: &str) -> bool {
    let mut arcs = Vec::new();
    for arc in text.split('.') {
        match arc.parse::<u128>() {
            Ok(value) => arcs.push(value),
            Err(_) => return false,
        }
    }
    // A base-128 arc of a u128 takes at most 19 octets.
    let mut buffer = vec![0u8; arcs.len().saturating_mul(19)];
    OID::from_arcs(&arcs, &mut buffer).is_ok_and(|oid| oid.to_string() == text)
}

/// Trust anchors in insertion order. The verifier tries them in this order
/// (rule Z3). Uses no file system: the caller passes DER bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustAnchorStore {
    anchors: Vec<(Vec<u8>, TsaPolicyRule)>,
}

impl TrustAnchorStore {
    /// Create an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a DER-encoded certificate as a trust anchor with its TSA policy rule.
    pub fn add(
        &mut self,
        certificate_der: &[u8],
        rule: TsaPolicyRule,
    ) -> Result<(), TrustAnchorError> {
        if let TsaPolicyRule::OneOf(policies) = &rule {
            if policies.is_empty() {
                return Err(TrustAnchorError::EmptyPolicyList);
            }
            if let Some(index) = policies.iter().position(|p| !is_canonical_oid(p)) {
                return Err(TrustAnchorError::InvalidPolicyOid { index });
            }
        }
        let certificate =
            Certificate::from_der(certificate_der).map_err(|_| TrustAnchorError::Decode)?;
        crate::der::fully_decode(&certificate).map_err(|_| TrustAnchorError::Decode)?;
        if self.anchors.iter().any(|(der, _)| der == certificate_der) {
            return Err(TrustAnchorError::Duplicate);
        }
        self.anchors.push((certificate_der.to_vec(), rule));
        Ok(())
    }

    /// The trust anchors in insertion order, each as DER with its rule.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&[u8], &TsaPolicyRule)> {
        self.anchors
            .iter()
            .map(|(der, rule)| (der.as_slice(), rule))
    }

    /// Number of trust anchors.
    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    /// Whether the store contains no trust anchor.
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &[u8] = include_bytes!("../testvectors/tsp/cert-root-ca.der");
    const POLICY: &str = "2.999.10.1";

    fn one_of(policy: &str) -> TsaPolicyRule {
        TsaPolicyRule::OneOf(vec![policy.to_string()])
    }

    #[test]
    fn one_of_accepts_listed_policy() {
        assert!(one_of(POLICY).accepts(POLICY));
    }

    #[test]
    fn one_of_rejects_other_policy() {
        assert!(!one_of(POLICY).accepts("2.999.10.2"));
    }

    #[test]
    fn any_acknowledged_accepts_every_policy() {
        assert!(TsaPolicyRule::AnyAcknowledged.accepts("2.999.10.2"));
    }

    #[test]
    fn add_accepts_certificate() {
        let mut store = TrustAnchorStore::new();
        assert!(store.is_empty());
        assert_eq!(store.add(ROOT, one_of(POLICY)), Ok(()));
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn add_rejects_duplicate() {
        let mut store = TrustAnchorStore::new();
        store.add(ROOT, one_of(POLICY)).unwrap();
        assert_eq!(
            store.add(ROOT, TsaPolicyRule::AnyAcknowledged),
            Err(TrustAnchorError::Duplicate)
        );
    }

    #[test]
    fn add_rejects_empty_policy_list() {
        let mut store = TrustAnchorStore::new();
        assert_eq!(
            store.add(ROOT, TsaPolicyRule::OneOf(Vec::new())),
            Err(TrustAnchorError::EmptyPolicyList)
        );
    }

    #[test]
    fn add_accepts_canonical_policy_oids() {
        let mut store = TrustAnchorStore::new();
        let policies = ["2.999.10.1", "0.39", "1.2.840.113549.1.1.1", "2.100.3"];
        let rule = TsaPolicyRule::OneOf(policies.iter().map(|p| p.to_string()).collect());
        assert_eq!(store.add(ROOT, rule), Ok(()));
    }

    #[test]
    fn add_rejects_policy_that_is_not_a_canonical_oid() {
        for bad in [
            "",
            "2",
            "2.999.010.1",
            "+2.999",
            "2.999.",
            ".2.999",
            "2..1",
            "3.1",
            "1.40",
            " 2.999",
            "2.999 ",
            "2.x",
            "-1.2",
        ] {
            let mut store = TrustAnchorStore::new();
            let rule = TsaPolicyRule::OneOf(vec![POLICY.to_string(), bad.to_string()]);
            assert_eq!(
                store.add(ROOT, rule),
                Err(TrustAnchorError::InvalidPolicyOid { index: 1 }),
                "{bad:?}"
            );
            assert!(store.is_empty());
        }
    }

    #[test]
    fn iter_returns_anchors_with_their_rules() {
        let mut store = TrustAnchorStore::new();
        assert_eq!(store.iter().count(), 0);
        store.add(ROOT, one_of(POLICY)).unwrap();
        let anchors: Vec<_> = store.iter().collect();
        assert_eq!(anchors, vec![(ROOT, &one_of(POLICY))]);
    }

    #[test]
    fn add_rejects_non_certificate() {
        let mut store = TrustAnchorStore::new();
        assert_eq!(
            store.add(&[0x30, 0x00], one_of(POLICY)),
            Err(TrustAnchorError::Decode)
        );
    }
}
