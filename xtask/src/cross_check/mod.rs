//! `cargo xtask cross-check <tool> <fixture>`: the cross-checks (README.md, section
//! *Cross-checks*) with OpenSSL, Bouncy Castle Java and the BSI ERVerifyTool. They use no code of
//! ers-verify: the root is recomputed with OpenSSL (`openssl.rs`), and each tool checks the records
//! on its own. Not run in CI; they need no network.

mod bc_java;
mod ervt;
mod openssl_mode;

use std::path::{Path, PathBuf};

use crate::openssl::{self, Node, Openssl, Reading};
use crate::util::{Error, Result, fail, flip_octet, read_file, testvectors};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    Openssl,
    BcJava,
    Ervt,
}

impl Tool {
    pub const ALL: [Tool; 3] = [Tool::Openssl, Tool::BcJava, Tool::Ervt];

    pub fn name(self) -> &'static str {
        match self {
            Tool::Openssl => "openssl",
            Tool::BcJava => "bc-java",
            Tool::Ervt => "ervt",
        }
    }
}

/// A set of records to cross-check.
#[derive(Clone, Copy)]
pub struct Fixture {
    pub name: &'static str,
    pub kind: Kind,
}

#[derive(Clone, Copy)]
pub enum Kind {
    /// Records signed by the test PKI of `tsp/`, one or more documents per time-stamp.
    TestPki {
        /// SignerInfo.signatureAlgorithm as `openssl cms -print` names it.
        signature_algorithm: &'static str,
        vectors: fn() -> Result<Vec<Vector>>,
    },
}

/// The records of Bouncy Castle Java (README.md, section *Cross-checks*).
pub const BC_JAVA: Fixture = Fixture {
    name: "bc-java",
    kind: Kind::TestPki {
        signature_algorithm: "sha256WithRSAEncryption (1.2.840.113549.1.1.11)",
        vectors: bc_java_vectors,
    },
};

/// Every fixture, in the order `all` runs them.
pub fn fixtures() -> Vec<Fixture> {
    vec![BC_JAVA]
}

pub fn usage() -> String {
    let names: Vec<&str> = fixtures().iter().map(|f| f.name).collect();
    format!(
        "cargo xtask cross-check <openssl|bc-java|ervt|all> <{}|all>",
        names.join("|")
    )
}

/// Parses `<tool> <fixture>`; `all` selects every tool or fixture.
pub fn parse_args(args: &[String]) -> Result<(Vec<Tool>, Vec<Fixture>)> {
    let [tool, fixture] = args else {
        return Err(Error::Usage(usage()));
    };
    let tools = if tool == "all" {
        Tool::ALL.to_vec()
    } else {
        let one = Tool::ALL.into_iter().find(|t| t.name() == tool);
        vec![one.ok_or_else(|| Error::Usage(format!("unknown tool '{tool}'; {}", usage())))?]
    };
    let fixtures = if fixture == "all" {
        fixtures()
    } else {
        let one = fixtures().into_iter().find(|f| f.name == fixture);
        vec![one.ok_or_else(|| Error::Usage(format!("unknown fixture '{fixture}'; {}", usage())))?]
    };
    Ok((tools, fixtures))
}

/// The signer of a token, as OpenSSL shows it.
pub struct Signer {
    /// SHA-256 of the TSA certificate x0.
    pub x0_sha256: &'static str,
    /// A line of x0's public key in `openssl x509 -text`.
    pub x0_key: &'static str,
    /// SignerInfo.signatureAlgorithm as `openssl cms -print` names it.
    pub signature_algorithm: &'static str,
    /// The signing certificate attributes of the signer, in encoded order.
    pub ess: &'static [&'static str],
}

const V2: &str = "id-smime-aa-signingCertificateV2";

/// The test PKI of crates/ers-verify/testvectors/tsp, which signs the records of Bouncy Castle
/// Java: the anchor and its fingerprint, and the verification time (2027-01-15T00:00:00Z).
pub const TEST_ANCHOR: &str = "tsp/cert-root-ca.der";
pub const TEST_ANCHOR_SHA256: &str =
    "295eb70d6a660ba7bf056f7aff06533d95550c4edb2bad328c0302156c45097f";
pub const TEST_ATTIME: u64 = 1799971200;

/// The signer of the test PKI with the signature algorithm the records name.
pub fn test_signer(signature_algorithm: &'static str) -> Signer {
    Signer {
        x0_sha256: "68e7214563b01c80fe484a9bf5f827de712df5e75c501bac97dec653bd966a97",
        x0_key: "Public-Key: (2048 bit)",
        signature_algorithm,
        ess: &[V2],
    }
}

/// One time-stamp for one or more documents, one record per document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vector {
    pub name: String,
    pub dir: PathBuf,
    pub request: String,
    pub response: String,
    pub documents: Vec<String>,
    pub records: Vec<String>,
    /// The root of RFC 4998, Section 4.3, read literally differs from hashedMessage; the
    /// single-leaf reading gives it (CC-20, README.md, section *RFC 4998 hash tree and CC-20*).
    pub cc20: bool,
}

/// The vectors of Bouncy Castle Java: one record for one document, five records for five
/// documents (CC-20).
fn bc_java_vectors() -> Result<Vec<Vector>> {
    let dir = testvectors().join("third-party/bc-java");
    let five: Vec<u8> = (1..=5).collect();
    Ok(vec![
        Vector {
            name: "single".to_owned(),
            dir: dir.clone(),
            request: "single-request.tsq".to_owned(),
            response: "single-response.tsr".to_owned(),
            documents: vec!["document-1.txt".to_owned()],
            records: vec!["single-record.der".to_owned()],
            cc20: false,
        },
        Vector {
            name: "five".to_owned(),
            dir,
            request: "five-request.tsq".to_owned(),
            response: "five-response.tsr".to_owned(),
            documents: five.iter().map(|k| format!("document-{k}.txt")).collect(),
            records: five
                .iter()
                .map(|k| format!("five-record-{k}.der"))
                .collect(),
            cc20: true,
        },
    ])
}

/// One record with its document, as Bouncy Castle Java and ERVerifyTool check it.
pub struct Object {
    pub record: PathBuf,
    pub document: PathBuf,
    pub time: u64,
    pub x0_sha256: &'static str,
    pub cc20: bool,
}

impl Object {
    pub fn label(&self) -> String {
        let name = |p: &Path| {
            p.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        };
        let parent = self.record.parent().map(name).unwrap_or_default();
        format!(
            "{parent}/{} with {}",
            name(&self.record),
            name(&self.document)
        )
    }
}

/// Every record of `fixture` with its document.
pub fn objects(fixture: &Fixture) -> Result<Vec<Object>> {
    let (signature_algorithm, vectors) = match fixture.kind {
        Kind::TestPki {
            signature_algorithm,
            vectors,
        } => (signature_algorithm, vectors),
    };
    let x0 = test_signer(signature_algorithm).x0_sha256;
    let mut objects = Vec::new();
    for vector in vectors()? {
        for (record, document) in vector.records.iter().zip(&vector.documents) {
            objects.push(Object {
                record: vector.dir.join(record),
                document: vector.dir.join(document),
                time: TEST_ATTIME,
                x0_sha256: x0,
                cc20: vector.cc20,
            });
        }
    }
    Ok(objects)
}

/// A record as OpenSSL sees it, with its document hash.
pub struct Parsed {
    pub bytes: Vec<u8>,
    pub nodes: Vec<Node>,
    pub document_hash: String,
}

impl Parsed {
    pub fn read(openssl: &Openssl, record: &Path, document: &Path) -> Result<Self> {
        Ok(Parsed {
            bytes: read_file(record)?,
            nodes: openssl.structure(record)?,
            document_hash: openssl.sha256_file(document)?,
        })
    }

    pub fn root(&self, openssl: &Openssl, reading: Reading) -> Result<String> {
        let lists = openssl::tree_lists(&self.nodes)?;
        openssl::recompute_root(&lists, &self.document_hash, reading, |d| openssl.sha256(d))
    }

    pub fn has_tree(&self) -> bool {
        openssl::has_reduced_hashtree(&self.nodes)
    }

    /// The record with the first octet of one sibling hash changed (xor 0x01): the first value of
    /// reducedHashtree, in list order, that is not H(document) (in the first list if it has one; a
    /// record of Bouncy Castle Java holds only H(document) there, CC-20).
    pub fn with_changed_sibling(&self) -> Result<Vec<u8>> {
        let offset = openssl::sibling_offset(&self.nodes, &self.document_hash)?;
        flip_octet(&self.bytes, offset)
    }
}

/// The document with its first octet changed (xor 0x01).
pub fn changed_document(document: &Path) -> Result<Vec<u8>> {
    flip_octet(&read_file(document)?, 0)
}

/// The reading whose root the tools are expected to recover for an object.
pub fn reading(cc20: bool) -> Reading {
    if cc20 {
        Reading::SingleLeaf
    } else {
        Reading::Rfc
    }
}

/// Runs every selected tool on every selected fixture and prints a summary. A tool whose
/// prerequisites are missing is reported once and skipped.
pub fn run(args: &[String]) -> Result<()> {
    let (tools, fixtures) = parse_args(args)?;
    let mut results: Vec<(String, Result<()>)> = Vec::new();
    for tool in tools {
        let prepared = match tool {
            Tool::Openssl => openssl_mode::prepare().map(Prepared::Openssl),
            Tool::BcJava => bc_java::prepare().map(Prepared::BcJava),
            Tool::Ervt => ervt::prepare().map(Prepared::Ervt),
        };
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                eprintln!("{error}");
                results.push((format!("{} (all fixtures)", tool.name()), Err(error)));
                continue;
            }
        };
        for &fixture in &fixtures {
            let label = format!("{} {}", tool.name(), fixture.name);
            println!("##### cross-check {label}");
            let result = match &prepared {
                Prepared::Openssl(p) => openssl_mode::check(p, &fixture),
                Prepared::BcJava(p) => bc_java::check(p, &fixture),
                Prepared::Ervt(p) => ervt::check(p, &fixture),
            };
            match &result {
                Ok(()) => println!("--- all checks gave their expected result"),
                Err(error) => eprintln!("{error}"),
            }
            results.push((label, result));
        }
    }
    summarize(results)
}

enum Prepared {
    Openssl(openssl_mode::Prepared),
    BcJava(bc_java::Prepared),
    Ervt(ervt::Prepared),
}

/// Prints one line per run. A failed check wins over a missing prerequisite, so that a failure is
/// never hidden; a missing tool is reported as such, never as a failed check.
fn summarize(results: Vec<(String, Result<()>)>) -> Result<()> {
    println!("##### summary");
    let (mut failed, mut missing) = (false, false);
    for (label, result) in results {
        let tag = match result {
            Ok(()) => "ok",
            Err(Error::Prerequisite(_)) => {
                missing = true;
                "MISSING"
            }
            Err(Error::Usage(_) | Error::Failed(_)) => {
                failed = true;
                "FAILED"
            }
        };
        println!("{tag:<8} {label}");
    }
    if failed {
        fail("a cross-check gave an unexpected result (see above)")
    } else if missing {
        Err(Error::Prerequisite(
            "a cross-check could not run (see above)".to_owned(),
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_tool_and_fixture() {
        let (tools, fixtures) = parse_args(&args(&["openssl", "bc-java"])).unwrap();
        assert_eq!(tools, vec![Tool::Openssl]);
        let names: Vec<&str> = fixtures.iter().map(|f| f.name).collect();
        assert_eq!(names, vec!["bc-java"]);
        let (tools, all) = parse_args(&args(&["all", "all"])).unwrap();
        assert_eq!((tools.len(), all.len()), (3, 1));
    }

    #[test]
    fn rejects_unknown_or_missing_arguments() {
        assert!(matches!(
            parse_args(&args(&["openssl"])),
            Err(Error::Usage(_))
        ));
        assert!(matches!(
            parse_args(&args(&["gpg", "bc-java"])),
            Err(Error::Usage(_))
        ));
        assert!(matches!(
            parse_args(&args(&["openssl", "x"])),
            Err(Error::Usage(_))
        ));
    }

    #[test]
    fn objects_of_every_fixture_exist() {
        for fixture in fixtures() {
            let objects = objects(&fixture).unwrap();
            assert!(!objects.is_empty());
            for object in objects {
                assert!(object.record.is_file(), "{}", object.record.display());
                assert!(object.document.is_file(), "{}", object.document.display());
            }
        }
        let cc20 = |f: &Fixture| objects(f).unwrap().iter().filter(|o| o.cc20).count();
        assert_eq!(cc20(&BC_JAVA), 5);
        assert!(
            fixtures()
                .iter()
                .filter(|f| f.name != "bc-java")
                .all(|f| cc20(f) == 0)
        );
    }

    #[test]
    fn summary_reports_failure_before_missing_prerequisite() {
        assert_eq!(summarize(vec![("a".to_owned(), Ok(()))]), Ok(()));
        let both = summarize(vec![
            ("a".to_owned(), Err(Error::Prerequisite("y".to_owned()))),
            ("b".to_owned(), Err(Error::Failed("x".to_owned()))),
        ]);
        assert!(matches!(both, Err(Error::Failed(_))));
        let missing = summarize(vec![(
            "a".to_owned(),
            Err(Error::Prerequisite("y".to_owned())),
        )]);
        assert!(matches!(missing, Err(Error::Prerequisite(_))));
    }
}
