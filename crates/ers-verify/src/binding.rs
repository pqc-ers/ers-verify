//! Step 2 verifies the document against the time-stamp's message imprint (B1).
//! Step 1 checks the algorithm identifiers (B2 and B3).

use std::io::Read;

use bouncycastle_pkix::tsp::TimeStampToken;

use crate::hash::hash_reader;
use crate::hashtree::hashtree_report;
use crate::profile::{self, Class, Identified, Usage};
use crate::{HashtreeReport, IndeterminateReason, VerifyError};

/// Proof that the root computed from the document and its reduced hash tree
/// equals `messageImprint.hashedMessage` (B1). Only [`check_binding`] creates it.
#[derive(Debug)]
pub(crate) struct Bound {
    hashtree: HashtreeReport,
}

impl Bound {
    /// The hash tree check.
    pub(crate) fn hashtree(&self) -> &HashtreeReport {
        &self.hashtree
    }

    /// The hash tree check, by value.
    pub(crate) fn into_hashtree(self) -> HashtreeReport {
        self.hashtree
    }
}

/// Step 2, document binding. B2, B3 and the lengths are checked in step 1
/// for every archive time-stamp (`record::check_archive_time_stamp`).
/// - P1: a hash algorithm that is not a hash tree algorithm of the profile
///   (TR-ESOR-ERS 1.3, Table 22), including SHA-1 and SHA-224, leaves the hash
///   tree unevaluated (`Ok(Err(reason))`). There is no P2 for the hash tree.
/// - B1: the root computed from the document and the reduced hash tree
///   equals `messageImprint.hashedMessage`. A failure to read the document is
///   `VerifyError::DocumentRead`, which the verdict classifies as
///   indeterminate.
///
/// Step 1 has decoded `reduced_hashtree` and identified the imprint's hash
/// algorithm (`imprint_algorithm`).
pub(crate) fn check_binding(
    reduced_hashtree: &[Vec<Vec<u8>>],
    imprint_algorithm: Identified,
    token: &TimeStampToken<'_>,
    document: impl Read,
) -> Result<Result<Bound, IndeterminateReason>, VerifyError> {
    let imprint = &token.tst_info().message_imprint;
    let algorithm = match profile::classify_identified(
        imprint_algorithm,
        &imprint.hash_algorithm,
        Usage::Hashtree,
    )? {
        Class::Allowed(algorithm) => algorithm.hashtree(),
        Class::Unsupported | Class::NullParametersAbsent => None,
    };
    let Some(algorithm) = algorithm else {
        return Ok(Err(IndeterminateReason::Unsupported {
            oid: imprint.hash_algorithm.algorithm.to_string(),
        }));
    };
    let doc_hash = hash_reader(algorithm, document)?;
    let hashtree = hashtree_report(algorithm, &doc_hash, reduced_hashtree)?;
    if hashtree.root.as_slice() != imprint.hashed_message.as_bytes() {
        return Err(VerifyError::MessageImprintMismatch);
    }
    Ok(Ok(Bound { hashtree }))
}
