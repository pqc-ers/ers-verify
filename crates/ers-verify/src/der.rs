//! Strict DER validation: non-canonical DER, truncated objects and trailing
//! bytes are rejected.
//!
//! Check the entire input in two passes, including the contents of time-stamp
//! tokens that the typed decoder treats as opaque values.
//! 1. Bouncy Castle's tokenizer checks each TLV for definite, minimal lengths,
//!    primitive string encodings, truncated values and trailing data.
//! 2. `is_der_form` checks universal SET tags and BOOLEAN encodings.
//!    Implicitly tagged sets require typed decoding in `record`.
//!
//! Typed decoding catches value-specific and structural errors, such as
//! non-minimal INTEGER or OBJECT IDENTIFIER encodings, wrong tags and extra
//! components. [`asn1_error`] maps the resulting errors.

use bouncycastle_pkix::PKIXError;
use bouncycastle_pkix::asn1::stream::{EventSource, StepKind, Tokenizer};
use bouncycastle_pkix::asn1::{Config, Encode, Error, ErrorKind, ValueError, is_der_form};
use bouncycastle_pkix::x509::PolicyInformation;

use crate::VerifyError;

/// Maximum nesting depth used by Bouncy Castle's `is_der_form`.
const DEPTH: usize = 32;

/// Force every lazy collection in a typed ASN.1 value before using it.
/// In the pinned Bouncy Castle version, `SequenceOf` and `SetOf` compute
/// their length by decoding every element and recursively calling its
/// `encoded_len` (asn1/collections.rs). This also preserves decoder offsets.
/// Opaque fields (ANY, extension octets and CMS SignedAttributes) need
/// separate typed decoding at the point where their schema is known.
pub(crate) fn fully_decode(value: &impl Encode) -> Result<(), Error> {
    value.encoded_len().map(|_| ())
}

/// Policy qualifiers are ANY. Decode the two standard types, including
/// every notice number, for both ESS and certificate policies.
pub(crate) fn decode_policy(policy: &PolicyInformation<'_>) -> Result<(), PKIXError> {
    for qualifier in policy.qualifiers() {
        let qualifier = qualifier?;
        qualifier.cps_uri()?;
        if let Some(notice) = qualifier.user_notice()? {
            fully_decode(&notice)?;
        }
    }
    Ok(())
}

/// Check that `der` contains exactly one canonical DER value.
pub(crate) fn check_der(der: &[u8]) -> Result<(), VerifyError> {
    let mut tokenizer = Tokenizer::<DEPTH>::new(Config::DER);
    let mut used = 0usize;
    loop {
        let rest = der.get(used..).unwrap_or_default();
        let step = tokenizer.step(rest, true).map_err(|e| match e.kind() {
            // Bytes after the single top-level value.
            ErrorKind::TrailingData => VerifyError::TrailingData { offset: e.offset() },
            _ => asn1_error(&e),
        })?;
        used = used.saturating_add(step.consumed);
        match step.kind {
            StepKind::Done => break,
            StepKind::NeedMore { .. } => {
                return Err(VerifyError::TruncatedDer {
                    offset: to_u64(der.len()),
                });
            }
            _ => {}
        }
    }
    if used != der.len() {
        return Err(VerifyError::TrailingData {
            offset: to_u64(used),
        });
    }
    if !is_der_form(der, &Config::DER) {
        // `is_der_form` does not report an offset.
        return Err(VerifyError::NonCanonicalDer { offset: 0 });
    }
    Ok(())
}

/// Map a Bouncy Castle ASN.1 error to a verification error.
///
/// Bytes after the Evidence Record are reported by [`check_der`] before typed
/// decoding starts. During typed decoding, `TrailingData` therefore means an
/// unexpected extra component inside a constructed value; it maps to
/// [`VerifyError::MalformedDer`].
pub(crate) fn asn1_error(error: &Error) -> VerifyError {
    let offset = error.offset();
    match error.kind() {
        // The value ends before its declared length or extends beyond
        // the enclosing value.
        ErrorKind::Truncated | ErrorKind::ChildOverrunsParent => {
            VerifyError::TruncatedDer { offset }
        }
        _ if is_non_canonical(error) => VerifyError::NonCanonicalDer { offset },
        _ => VerifyError::MalformedDer { offset },
    }
}

/// Whether `error` violates a DER restriction (X.690 clauses 10 and 11), or
/// the minimal INTEGER encoding, which X.690 8.3.2 already requires for BER.
fn is_non_canonical(error: &Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::NonMinimalLength
            | ErrorKind::IndefiniteNotAllowed
            | ErrorKind::ConstructedNotAllowed
            | ErrorKind::DefaultValueEncoded
            | ErrorKind::SetOfNotSorted
            | ErrorKind::InvalidValue(
                ValueError::IntegerNotMinimal
                    | ValueError::BooleanNotDER
                    | ValueError::BitStringPaddingNotZero
                    | ValueError::NamedBitsTrailingZero,
            )
    )
}

/// Whether [`asn1_error`] maps `error` to [`VerifyError::MalformedDer`]:
/// invalid BER or a structure inconsistent with the schema, not truncation
/// and not a DER restriction.
pub(crate) fn is_malformed(error: &Error) -> bool {
    !matches!(
        error.kind(),
        ErrorKind::Truncated | ErrorKind::ChildOverrunsParent
    ) && !is_non_canonical(error)
}

fn to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}
