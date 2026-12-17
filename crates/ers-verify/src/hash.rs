//! Select a hash algorithm by identifier.

use std::io::{ErrorKind, Read};

use bouncycastle_core::traits::Hash;
use bouncycastle_digest::{sha2, sha3};

use crate::VerifyError;

/// Hash algorithm identifier: the hash tree algorithms of the profile
/// (TR-ESOR-ERS 1.3, Table 22).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashAlgorithm {
    Sha256,
    Sha384,
    Sha512,
    Sha3_256,
    Sha3_384,
    Sha3_512,
}

impl HashAlgorithm {
    /// All supported algorithms.
    pub const ALL: &'static [HashAlgorithm] = &[
        HashAlgorithm::Sha256,
        HashAlgorithm::Sha384,
        HashAlgorithm::Sha512,
        HashAlgorithm::Sha3_256,
        HashAlgorithm::Sha3_384,
        HashAlgorithm::Sha3_512,
    ];

    /// Algorithm name.
    pub fn name(self) -> &'static str {
        match self {
            HashAlgorithm::Sha256 => "sha256",
            HashAlgorithm::Sha384 => "sha384",
            HashAlgorithm::Sha512 => "sha512",
            HashAlgorithm::Sha3_256 => "sha3-256",
            HashAlgorithm::Sha3_384 => "sha3-384",
            HashAlgorithm::Sha3_512 => "sha3-512",
        }
    }

    /// Look up an algorithm by name, ignoring ASCII case.
    /// Return `None` for an unknown name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|alg| alg.name().eq_ignore_ascii_case(name))
    }

    /// Digest length in bytes.
    pub fn output_len(self) -> usize {
        match self {
            HashAlgorithm::Sha256 | HashAlgorithm::Sha3_256 => 32,
            HashAlgorithm::Sha384 | HashAlgorithm::Sha3_384 => 48,
            HashAlgorithm::Sha512 | HashAlgorithm::Sha3_512 => 64,
        }
    }

    /// Give `job` a new hasher for this algorithm. The only place that maps
    /// an algorithm to its implementation.
    fn with_hasher<J: HashJob>(self, job: J) -> J::Output {
        match self {
            HashAlgorithm::Sha256 => job.run(sha2::SHA256::new()),
            HashAlgorithm::Sha384 => job.run(sha2::SHA384::new()),
            HashAlgorithm::Sha512 => job.run(sha2::SHA512::new()),
            HashAlgorithm::Sha3_256 => job.run(sha3::SHA3_256::new()),
            HashAlgorithm::Sha3_384 => job.run(sha3::SHA3_384::new()),
            HashAlgorithm::Sha3_512 => job.run(sha3::SHA3_512::new()),
        }
    }
}

/// A computation over a hasher of any algorithm.
trait HashJob {
    type Output;
    fn run<H: Hash>(self, hasher: H) -> Self::Output;
}

/// Hash the concatenation of the parts.
struct Parts<'a>(&'a [&'a [u8]]);

impl HashJob for Parts<'_> {
    type Output = Vec<u8>;
    fn run<H: Hash>(self, hasher: H) -> Vec<u8> {
        digest_parts(hasher, self.0)
    }
}

/// Hash everything that the reader yields.
struct Reader<R>(R);

impl<R: Read> HashJob for Reader<R> {
    type Output = Result<Vec<u8>, VerifyError>;
    fn run<H: Hash>(self, hasher: H) -> Self::Output {
        digest_reader(hasher, self.0)
    }
}

/// Hash `data` into `output`.
struct IntoBuffer<'a> {
    data: &'a [u8],
    output: &'a mut [u8],
}

impl HashJob for IntoBuffer<'_> {
    type Output = ();
    fn run<H: Hash>(self, mut hasher: H) {
        hasher.do_update(self.data);
        hasher.do_final_out(self.output);
    }
}

/// Sort in ascending binary order and hash the concatenated values
/// regardless of the input order (RFC 4998, Section 4.3).
pub(crate) fn hash_sorted(alg: HashAlgorithm, mut values: Vec<&[u8]>) -> Vec<u8> {
    values.sort_unstable();
    alg.with_hasher(Parts(&values))
}

/// Hash everything that `reader` yields.
pub(crate) fn hash_reader(alg: HashAlgorithm, reader: impl Read) -> Result<Vec<u8>, VerifyError> {
    alg.with_hasher(Reader(reader))
}

/// The SHA-256 fingerprint of `data`, computed through the identifier
/// [`HashAlgorithm::Sha256`].
pub(crate) fn sha256_fingerprint(data: &[u8]) -> [u8; 32] {
    let mut fingerprint = [0; 32];
    hash_into(HashAlgorithm::Sha256, data, &mut fingerprint);
    fingerprint
}

/// Hash `data` into `output`, which holds [`HashAlgorithm::output_len`]
/// bytes.
pub(crate) fn hash_into(alg: HashAlgorithm, data: &[u8], output: &mut [u8]) {
    alg.with_hasher(IntoBuffer { data, output });
}

fn digest_reader<H: Hash>(mut hasher: H, mut reader: impl Read) -> Result<Vec<u8>, VerifyError> {
    let mut buffer = [0u8; 8192];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(hasher.do_final()),
            // A faulty reader may report more bytes than the buffer holds.
            Ok(n) => match buffer.get(..n) {
                Some(chunk) => hasher.do_update(chunk),
                None => {
                    return Err(VerifyError::DocumentRead {
                        kind: ErrorKind::InvalidData,
                    });
                }
            },
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(VerifyError::DocumentRead { kind: e.kind() }),
        }
    }
}

fn digest_parts<H: Hash>(mut hasher: H, parts: &[&[u8]]) -> Vec<u8> {
    for part in parts {
        hasher.do_update(part);
    }
    hasher.do_final()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reader that fails with the given error kind.
    struct Failing(ErrorKind);

    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(self.0.into())
        }
    }

    #[test]
    fn hash_reader_hashes_all_input() {
        let data = vec![0x61u8; 20_000];
        let expected = hash_sorted(HashAlgorithm::Sha256, vec![data.as_slice()]);
        assert_eq!(
            hash_reader(HashAlgorithm::Sha256, data.as_slice()),
            Ok(expected)
        );
    }

    /// Reports more bytes than the buffer holds.
    struct Misreporting;

    impl Read for Misreporting {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            Ok(buf.len() + 1)
        }
    }

    /// Returns `Interrupted` once, then the data.
    struct InterruptedOnce<'a> {
        data: &'a [u8],
        interrupted: bool,
    }

    impl Read for InterruptedOnce<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(ErrorKind::Interrupted.into());
            }
            self.data.read(buf)
        }
    }

    #[test]
    fn hash_reader_rejects_oversized_read() {
        assert_eq!(
            hash_reader(HashAlgorithm::Sha256, Misreporting),
            Err(VerifyError::DocumentRead {
                kind: ErrorKind::InvalidData
            })
        );
    }

    #[test]
    fn hash_reader_retries_after_interrupt() {
        let data = b"abc";
        let expected = hash_sorted(HashAlgorithm::Sha256, vec![data.as_slice()]);
        let reader = InterruptedOnce {
            data,
            interrupted: false,
        };
        assert_eq!(hash_reader(HashAlgorithm::Sha256, reader), Ok(expected));
    }

    // Reference values come from the vectors; this checks that the
    // fingerprint is the whole output of the selected algorithm.
    #[test]
    fn sha256_fingerprint_is_the_whole_sha256_output() {
        let data = b"certificate";
        let expected = hash_sorted(HashAlgorithm::Sha256, vec![data.as_slice()]);
        assert_eq!(expected.len(), HashAlgorithm::Sha256.output_len());
        assert_eq!(sha256_fingerprint(data).as_slice(), expected);
    }

    #[test]
    fn sha256_fingerprint_differs_for_other_data() {
        assert_ne!(sha256_fingerprint(b"a"), sha256_fingerprint(b"b"));
        assert_ne!(sha256_fingerprint(b"a"), [0; 32]);
    }

    // Profile table: every algorithm is found by its name, ignoring case, and
    // computes as many bytes as it declares. Reference values come from the
    // vectors.
    #[test]
    fn every_algorithm_is_found_by_name_and_has_its_output_length() {
        for &alg in HashAlgorithm::ALL {
            assert_eq!(HashAlgorithm::from_name(alg.name()), Some(alg));
            assert_eq!(
                HashAlgorithm::from_name(&alg.name().to_ascii_uppercase()),
                Some(alg)
            );
            assert_eq!(hash_sorted(alg, vec![b"a"]).len(), alg.output_len());
            let mut output = vec![0; alg.output_len()];
            hash_into(alg, b"a", &mut output);
            assert_eq!(output, hash_sorted(alg, vec![b"a"]));
        }
    }

    #[test]
    fn unknown_names_are_not_found() {
        for name in ["md5", "sha1", "sha224", "sha3", "sha3_256", ""] {
            assert_eq!(HashAlgorithm::from_name(name), None, "{name}");
        }
    }

    #[test]
    fn algorithms_of_equal_length_differ() {
        let a = hash_sorted(HashAlgorithm::Sha256, vec![b"a"]);
        let b = hash_sorted(HashAlgorithm::Sha3_256, vec![b"a"]);
        assert_ne!(a, b);
    }

    #[test]
    fn hash_reader_reports_read_error() {
        assert_eq!(
            hash_reader(HashAlgorithm::Sha256, Failing(ErrorKind::PermissionDenied)),
            Err(VerifyError::DocumentRead {
                kind: ErrorKind::PermissionDenied
            })
        );
    }
}
