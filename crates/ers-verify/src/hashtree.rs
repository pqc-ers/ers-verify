//! Reduced hash tree verification (RFC 4998, Section 4.3).

use crate::hash::{HashAlgorithm, hash_sorted};
use crate::{HashtreeReport, VerifyError};

/// Check that `doc_hash` leads to `root` through the reduced hash tree.
///
/// The first list must contain the document hash and its siblings.
/// Subsequent lists contain only siblings. An empty tree means the
/// document hash is the root. Values within a list can appear in any
/// order because the verifier sorts them. A first list that holds only the
/// document hash is carried forward unchanged (see [`compute_root`]).
pub fn verify_reduced_tree(
    alg: HashAlgorithm,
    doc_hash: &[u8],
    reduced_tree: &[Vec<Vec<u8>>],
    root: &[u8],
) -> Result<HashtreeReport, VerifyError> {
    check_document_hash(alg, doc_hash)?;
    let expected = alg.output_len();
    if root.len() != expected {
        return Err(VerifyError::RootLength {
            expected,
            actual: root.len(),
        });
    }
    let report = hashtree_report(alg, doc_hash, reduced_tree)?;
    if report.root.as_slice() != root {
        return Err(VerifyError::RootMismatch);
    }
    Ok(report)
}

/// Compute the root with [`compute_root`] and describe it as a report.
pub(crate) fn hashtree_report(
    alg: HashAlgorithm,
    doc_hash: &[u8],
    reduced_tree: &[Vec<Vec<u8>>],
) -> Result<HashtreeReport, VerifyError> {
    let (root, first_list_carried) = compute_root(alg, doc_hash, reduced_tree)?;
    Ok(HashtreeReport {
        algorithm: alg,
        root,
        tree_levels: reduced_tree.len(),
        first_list_carried,
    })
}

/// Compute the root from `doc_hash` and the reduced hash tree without
/// comparing it to an expected value. Check lengths, reject empty lists
/// and require the document hash in the first list when present. Also
/// return whether the first list was carried forward.
///
/// Every list is sorted, concatenated and hashed (RFC 4998, Section 4.3),
/// with one exception (rule CC-20; RFC 6283, Section 3.1.1): if the
/// first list contains exactly one value equal to the document hash, the
/// verifier carries that value forward unchanged. All subsequent lists are
/// processed normally. No alternative root computation is attempted.
fn compute_root(
    alg: HashAlgorithm,
    doc_hash: &[u8],
    reduced_tree: &[Vec<Vec<u8>>],
) -> Result<(Vec<u8>, bool), VerifyError> {
    check_document_hash(alg, doc_hash)?;
    let expected = alg.output_len();
    for (list, values) in reduced_tree.iter().enumerate() {
        if values.is_empty() {
            return Err(VerifyError::EmptyList { list });
        }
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

    match reduced_tree.split_first() {
        None => Ok((doc_hash.to_vec(), false)),
        Some((first, rest)) => {
            if !first.iter().any(|value| value.as_slice() == doc_hash) {
                return Err(VerifyError::DocumentHashNotFound);
            }
            // The value is the document hash: the check above found it in a
            // list of one.
            let carried = first.len() == 1;
            let mut current = if carried {
                doc_hash.to_vec()
            } else {
                hash_sorted(alg, first.iter().map(Vec::as_slice).collect())
            };
            for list in rest {
                let mut values: Vec<&[u8]> = list.iter().map(Vec::as_slice).collect();
                values.push(&current);
                current = hash_sorted(alg, values);
            }
            Ok((current, carried))
        }
    }
}

fn check_document_hash(alg: HashAlgorithm, doc_hash: &[u8]) -> Result<(), VerifyError> {
    let expected = alg.output_len();
    if doc_hash.len() != expected {
        return Err(VerifyError::DocumentHashLength {
            expected,
            actual: doc_hash.len(),
        });
    }
    Ok(())
}
