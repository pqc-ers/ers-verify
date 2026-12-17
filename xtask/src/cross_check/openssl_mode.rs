//! Cross-check with OpenSSL only (README.md, section *Cross-checks*):
//! `openssl ts -verify` with the root recomputed from OpenSSL's view of the record.

use std::path::Path;

use super::{Fixture, Kind, Parsed, Signer, TEST_ANCHOR, TEST_ANCHOR_SHA256, TEST_ATTIME, Vector};
use crate::openssl::{self, Openssl, Reading};
use crate::util::{
    Output, Result, TempDir, ensure, fail, flip_first_hex_octet, testvectors, write_file,
};

pub struct Prepared {
    openssl: Openssl,
}

pub fn prepare() -> Result<Prepared> {
    let openssl = Openssl::new()?;
    println!("{}", openssl.version()?);
    Ok(Prepared { openssl })
}

/// One fixture: the Bouncy Castle Java vectors with every record.
pub fn check(prepared: &Prepared, fixture: &Fixture) -> Result<()> {
    let work = TempDir::new("openssl")?;
    let run = Run {
        openssl: &prepared.openssl,
        work: work.path(),
    };
    match fixture.kind {
        Kind::TestPki {
            signature_algorithm,
            vectors,
        } => run.vectors(super::test_signer(signature_algorithm), vectors()?),
    }
}

struct Run<'a> {
    openssl: &'a Openssl,
    work: &'a Path,
}

impl Run<'_> {
    fn path(&self, name: &str) -> String {
        self.work.join(name).to_string_lossy().into_owned()
    }

    /// One `openssl ts -verify`; prints its output.
    fn verify(&self, label: &str, args: &[&str]) -> Result<Output> {
        println!("--- {label}");
        println!("openssl ts -verify {}", args.join(" "));
        let mut all = vec!["ts", "-verify"];
        all.extend_from_slice(args);
        let output = self.openssl.tool.run(&all)?;
        print!("{}", output.combined());
        println!("exit status: {}", output.status_text());
        Ok(output)
    }

    fn expect_ok(&self, label: &str, args: &[&str]) -> Result<()> {
        let output = self.verify(label, args)?;
        ensure(output.success, format!("{label}: non-zero exit status"))?;
        ensure(
            output.combined().lines().any(|l| l == "Verification: OK"),
            format!("{label}: no 'Verification: OK'"),
        )
    }

    fn expect_failure(&self, label: &str, text: &str, args: &[&str]) -> Result<()> {
        let output = self.verify(label, args)?;
        let all = output.combined();
        ensure(!output.success, format!("{label}: exit status 0"))?;
        ensure(
            all.lines().any(|l| l == "Verification: FAILED"),
            format!("{label}: no 'Verification: FAILED'"),
        )?;
        ensure(
            all.contains(text),
            format!("{label}: expected error text '{text}' missing"),
        )
    }

    /// Converts the DER anchor to PEM and checks its fingerprint; returns the PEM path.
    fn anchor(&self, der: &Path, sha256: &str) -> Result<String> {
        println!("--- trust anchor");
        let pem = self.path("anchor.pem");
        let der = der.to_string_lossy();
        self.openssl
            .tool
            .text(&["x509", "-inform", "DER", "-in", &der, "-out", &pem])?;
        let actual = self.openssl.fingerprint(Path::new(&pem))?;
        println!("sha256(anchor) = {actual}");
        ensure(
            actual == sha256,
            format!("anchor fingerprint differs from {sha256}"),
        )?;
        Ok(pem)
    }

    /// The token of `record` (OpenSSL finds it), written to `token.der`.
    fn token(&self, parsed: &Parsed) -> Result<String> {
        let (offset, token) = openssl::extract_token(&parsed.nodes, &parsed.bytes)?;
        println!("token at offset {offset}: {} octets", token.len());
        let path = self.path("token.der");
        write_file(Path::new(&path), &token)?;
        Ok(path)
    }

    fn hash_algorithm(&self, token: &str) -> Result<String> {
        let text = self.openssl.token_text(Path::new(token))?;
        ensure(
            text.lines().any(|l| l == "Hash Algorithm: sha256"),
            "messageImprint hash algorithm is not sha256",
        )?;
        Ok(text)
    }

    /// Signature algorithm, ESS attributes and the TSA certificate of the token.
    fn signer(&self, token: &str, signer: &Signer) -> Result<()> {
        let text = self.openssl.tool.text(&[
            "cms", "-cmsout", "-inform", "DER", "-in", token, "-print", "-noout",
        ])?;
        let (algorithm, ess) = openssl::parse_signer(&text)?;
        println!("signatureAlgorithm: {algorithm}");
        ensure(
            algorithm == signer.signature_algorithm,
            format!("signatureAlgorithm is not {}", signer.signature_algorithm),
        )?;
        println!("signing certificate attributes: {}", ess.join(" "));
        ensure(
            ess == signer.ess,
            format!(
                "signing certificate attributes are not: {}",
                signer.ess.join(" ")
            ),
        )?;
        let certificates =
            self.openssl
                .tool
                .text(&["pkcs7", "-inform", "DER", "-in", token, "-print_certs"])?;
        let mut x0 = None;
        for (index, pem) in openssl::split_pem(&certificates).iter().enumerate() {
            let path = self.path(&format!("cert-{index}.pem"));
            write_file(Path::new(&path), pem.as_bytes())?;
            if self.openssl.fingerprint(Path::new(&path))? == signer.x0_sha256 {
                x0 = Some(path);
            }
        }
        let Some(x0) = x0 else {
            return fail(format!(
                "the token does not carry the TSA certificate {}",
                signer.x0_sha256
            ));
        };
        print!(
            "{}",
            self.openssl
                .tool
                .text(&["x509", "-in", &x0, "-noout", "-subject"])?
        );
        let text = self
            .openssl
            .tool
            .text(&["x509", "-in", &x0, "-noout", "-text"])?;
        ensure(
            text.contains(signer.x0_key),
            format!("TSA certificate key: no '{}'", signer.x0_key),
        )?;
        println!("key: {}", signer.x0_key);
        Ok(())
    }

    /// The records of Bouncy Castle Java: the root is recomputed from each
    /// document and its reducedHashtree (RFC 4998, Section 4.3).
    fn vectors(&self, signer: Signer, vectors: Vec<Vector>) -> Result<()> {
        let anchor = self.anchor(&testvectors().join(TEST_ANCHOR), TEST_ANCHOR_SHA256)?;
        for vector in vectors {
            self.vector(&vector, &anchor, &signer)?;
        }
        Ok(())
    }

    fn vector(&self, vector: &Vector, anchor: &str, signer: &Signer) -> Result<()> {
        println!("=== vector {}", vector.name);
        let attime = TEST_ATTIME.to_string();
        let mut first_root: Option<String> = None;
        let mut token = String::new();
        for (record, document) in vector.records.iter().zip(&vector.documents) {
            println!("--- {record} for {document}");
            let document_path = vector.dir.join(document);
            let document_arg = document_path.to_string_lossy().into_owned();
            let parsed = Parsed::read(self.openssl, &vector.dir.join(record), &document_path)?;
            token = self.token(&parsed)?;
            self.hash_algorithm(&token)?;
            self.signer(&token, signer)?;
            let mut root = parsed.root(self.openssl, Reading::Rfc)?;
            let digest = self.openssl.hashed_message(Path::new(&token))?;
            println!("recomputed root = {root}");
            println!("hashedMessage   = {digest}");
            if vector.cc20 {
                // CC-20: the RFC 4998 root differs; the single-leaf reading gives hashedMessage.
                ensure(
                    root != digest,
                    format!("{record}: RFC 4998 root equals hashedMessage (CC-20 expected)"),
                )?;
                root = parsed.root(self.openssl, Reading::SingleLeaf)?;
                println!("single-leaf root = {root} (CC-20)");
            }
            ensure(
                root == digest,
                format!("{record}: recomputed root differs from hashedMessage"),
            )?;
            if let Some(first) = &first_root {
                ensure(
                    *first == root,
                    format!("{}: records give different roots", vector.name),
                )?;
            }
            self.expect_ok(
                &format!("positive: {record}, -digest root"),
                &[
                    "-token_in",
                    "-in",
                    &token,
                    "-digest",
                    &root,
                    "-CAfile",
                    anchor,
                    "-attime",
                    &attime,
                ],
            )?;
            if vector.documents.len() == 1 {
                self.expect_ok(
                    &format!("positive: {record}, -data {document}"),
                    &[
                        "-token_in",
                        "-in",
                        &token,
                        "-data",
                        &document_arg,
                        "-CAfile",
                        anchor,
                        "-attime",
                        &attime,
                    ],
                )?;
            }
            first_root = Some(root);
        }
        let Some(root) = first_root else {
            return fail(format!("{}: no record", vector.name));
        };
        let response = vector.dir.join(&vector.response);
        let request = vector.dir.join(&vector.request);
        self.expect_ok(
            &format!("positive: {} against {}", vector.response, vector.request),
            &[
                "-in",
                &response.to_string_lossy(),
                "-queryfile",
                &request.to_string_lossy(),
                "-CAfile",
                anchor,
                "-attime",
                &attime,
            ],
        )?;
        let wrong = flip_first_hex_octet(&root)?;
        self.expect_failure(
            &format!("negative: {}, one digest byte changed", vector.name),
            "message imprint mismatch",
            &[
                "-token_in",
                "-in",
                &token,
                "-digest",
                &wrong,
                "-CAfile",
                anchor,
                "-attime",
                &attime,
            ],
        )?;
        self.expect_failure(
            &format!("negative: {}, no -CAfile", vector.name),
            "certificate verify error",
            &[
                "-token_in",
                "-in",
                &token,
                "-digest",
                &root,
                "-attime",
                &attime,
            ],
        )
    }
}
