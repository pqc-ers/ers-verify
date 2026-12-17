//! OpenSSL as the independent tool of the cross-checks: SHA-256, the structure of a record
//! (`asn1parse`), the token, the reduced hash tree and the imprint. No code of this project's
//! crates is used; the root is recomputed from OpenSSL's view of the record (RFC 4998, Section 4.3).

use std::path::{Path, PathBuf};

use crate::util::{Error, Result, TempDir, Tool, ensure, fail, first_line, hex, read_file};

/// The OpenSSL binary: `ERS_OPENSSL`, otherwise `openssl` on the `PATH`. It runs with an empty
/// configuration file, so no check depends on the local OpenSSL configuration.
pub struct Openssl {
    pub tool: Tool,
    _config: TempDir,
}

pub const HINT: &str = "Set ERS_OPENSSL to the OpenSSL binary or put openssl on the PATH \
    (the pinned OpenSSL 3.5.10: crates/ers-verify/testvectors/README.md, section Regenerating).";

impl Openssl {
    pub fn new() -> Result<Self> {
        let program = std::env::var_os("ERS_OPENSSL")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("openssl"));
        let config = TempDir::new("openssl-conf")?;
        let file = config.path().join("openssl.cnf");
        crate::util::write_file(&file, b"")?;
        let mut tool = Tool::new(program, HINT);
        tool.env.push(("OPENSSL_CONF".to_owned(), file));
        Ok(Openssl {
            tool,
            _config: config,
        })
    }

    /// The first line of `openssl version`.
    pub fn version(&self) -> Result<String> {
        Ok(first_line(&self.tool.text(&["version"])?))
    }

    /// SHA-256 of `data`, lower-case hex.
    pub fn sha256(&self, data: &[u8]) -> Result<String> {
        let output = self
            .tool
            .run_in(&["dgst", "-sha256", "-binary"], None, Some(data))?;
        ensure(output.success, "openssl dgst -sha256 failed")?;
        ensure(
            output.stdout.len() == 32,
            "openssl dgst -sha256: not 32 octets",
        )?;
        Ok(hex(&output.stdout))
    }

    /// SHA-256 of the file `path`, lower-case hex.
    pub fn sha256_file(&self, path: &Path) -> Result<String> {
        self.sha256(&read_file(path)?)
    }

    /// The structure of the DER file `path`, one node per element.
    pub fn structure(&self, path: &Path) -> Result<Vec<Node>> {
        let path = path.to_string_lossy();
        let text = self
            .tool
            .text(&["asn1parse", "-inform", "DER", "-in", &path])?;
        parse_structure(&text)
    }

    /// `messageImprint.hashedMessage` of the token `path`, lower-case hex.
    pub fn hashed_message(&self, token: &Path) -> Result<String> {
        let text = self.token_text(token)?;
        parse_hashed_message(&text)
    }

    /// `openssl ts -reply -token_in -token_out -text` of the token `path`.
    pub fn token_text(&self, token: &Path) -> Result<String> {
        let token = token.to_string_lossy();
        self.tool.text(&[
            "ts",
            "-reply",
            "-token_in",
            "-in",
            &token,
            "-token_out",
            "-text",
        ])
    }

    /// The SHA-256 fingerprint of a PEM certificate, lower-case hex without colons.
    pub fn fingerprint(&self, pem: &Path) -> Result<String> {
        let pem = pem.to_string_lossy();
        let text = self
            .tool
            .text(&["x509", "-in", &pem, "-noout", "-fingerprint", "-sha256"])?;
        parse_fingerprint(&text)
    }
}

/// One line of `openssl asn1parse`: `offset:d=depth hl=header l=length cons|prim: tag value`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub offset: usize,
    pub depth: usize,
    pub header_len: usize,
    pub len: usize,
    pub constructed: bool,
    pub tag: String,
    pub value: String,
}

fn number(text: &str, line: &str) -> Result<usize> {
    text.trim()
        .parse()
        .map_err(|_| Error::Failed(format!("asn1parse: cannot read the line: {line}")))
}

/// Parses one line of `openssl asn1parse`.
pub fn parse_node(line: &str) -> Result<Node> {
    let bad = || Error::Failed(format!("asn1parse: cannot read the line: {line}"));
    let (offset, rest) = line.split_once(":d=").ok_or_else(bad)?;
    let (depth, rest) = rest.split_once("hl=").ok_or_else(bad)?;
    let (header_len, rest) = rest.split_once("l=").ok_or_else(bad)?;
    let (kind, rest) = if let Some(i) = rest.find("cons:") {
        (true, rest.split_at(i))
    } else if let Some(i) = rest.find("prim:") {
        (false, rest.split_at(i))
    } else {
        return Err(bad());
    };
    let (len, body) = rest;
    let body = body.get(5..).ok_or_else(bad)?.trim();
    let (tag, value) = match body.find("[HEX DUMP]:").or_else(|| body.find(':')) {
        Some(i) => body.split_at(i),
        None => (body, ""),
    };
    Ok(Node {
        offset: number(offset, line)?,
        depth: number(depth, line)?,
        header_len: number(header_len, line)?,
        len: number(len, line)?,
        constructed: kind,
        tag: tag.trim().to_owned(),
        value: value.trim().to_owned(),
    })
}

/// Parses the whole output of `openssl asn1parse`; any line it cannot read fails (fail closed).
pub fn parse_structure(text: &str) -> Result<Vec<Node>> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(parse_node)
        .collect()
}

/// The only ContentInfo (`pkcs7-signedData`) at depth 4, the `timeStamp` of the only
/// ArchiveTimeStamp. It must end the record. Returns its offset and its octets.
pub fn extract_token(nodes: &[Node], record: &[u8]) -> Result<(usize, Vec<u8>)> {
    let candidates: Vec<&Node> = nodes
        .windows(2)
        .filter_map(|pair| match pair {
            [node, next]
                if node.depth == 4
                    && node.constructed
                    && node.tag == "SEQUENCE"
                    && next.value == ":pkcs7-signedData" =>
            {
                Some(node)
            }
            _ => None,
        })
        .collect();
    let [token] = candidates.as_slice() else {
        let offsets: Vec<String> = candidates.iter().map(|n| n.offset.to_string()).collect();
        return fail(format!(
            "not exactly one token at depth 4 ({})",
            offsets.join(" ")
        ));
    };
    let end = token.offset + token.header_len + token.len;
    ensure(end == record.len(), "the token does not end the record")?;
    let bytes = record
        .get(token.offset..end)
        .ok_or_else(|| Error::Failed("the token lies outside the record".to_owned()))?;
    Ok((token.offset, bytes.to_vec()))
}

/// Whether the ArchiveTimeStamp has a `reducedHashtree` (`[2]` at depth 4).
pub fn has_reduced_hashtree(nodes: &[Node]) -> bool {
    nodes.iter().any(|n| n.depth == 4 && n.tag == "cont [ 2 ]")
}

/// The OCTET STRINGs of `reducedHashtree`, one list per `PartialHashtree`, in record order.
pub fn tree_values(nodes: &[Node]) -> Vec<Vec<&Node>> {
    let mut lists: Vec<Vec<&Node>> = Vec::new();
    let mut inside = false;
    for node in nodes {
        if node.depth <= 4 {
            inside = node.depth == 4 && node.tag == "cont [ 2 ]";
        } else if inside && node.depth == 5 && node.tag == "SEQUENCE" {
            lists.push(Vec::new());
        } else if inside
            && node.depth == 6
            && node.tag == "OCTET STRING"
            && let Some(list) = lists.last_mut()
        {
            list.push(node);
        }
    }
    lists
}

/// The lists of `reducedHashtree` as lower-case hex values.
pub fn tree_lists(nodes: &[Node]) -> Result<Vec<Vec<String>>> {
    tree_values(nodes)
        .into_iter()
        .map(|list| {
            list.into_iter()
                .map(|n| match n.value.strip_prefix("[HEX DUMP]:") {
                    Some(value) => Ok(value.to_ascii_lowercase()),
                    None => fail(format!(
                        "hash value at offset {} is not a hex dump",
                        n.offset
                    )),
                })
                .collect()
        })
        .collect()
}

/// How a first list holding only H(document) is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    /// RFC 4998, Section 4.3, read literally: every list is hashed.
    Rfc,
    /// The first list holding only h is carried forward unchanged (RFC 6283, Section 3.1.1;
    /// Bouncy Castle Java, ERVerifyTool and ers-verify; CC-20).
    SingleLeaf,
}

/// RFC 4998, Section 4.3: h = H(document); the first list must contain h; per list (h added to
/// every further list) the values are sorted in ascending binary order, concatenated and hashed
/// with `hash`. Without lists the root is h.
pub fn recompute_root(
    lists: &[Vec<String>],
    document_hash: &str,
    reading: Reading,
    hash: impl Fn(&[u8]) -> Result<String>,
) -> Result<String> {
    let mut h = document_hash.to_ascii_lowercase();
    for (index, list) in lists.iter().enumerate() {
        let mut values = list.clone();
        if index == 0 {
            ensure(
                values.contains(&h),
                "the first list does not contain H(document)",
            )?;
            if reading == Reading::SingleLeaf && values.len() == 1 {
                continue;
            }
        } else {
            values.push(h.clone());
        }
        // Equal-length lower-case hex sorts as the octets do.
        values.sort();
        h = hash(&crate::util::from_hex(&values.concat())?)?;
    }
    Ok(h)
}

/// The offset of the first content octet of the first value of `reducedHashtree`, in list order,
/// that is not H(document).
pub fn sibling_offset(nodes: &[Node], document_hash: &str) -> Result<usize> {
    let h = format!("[HEX DUMP]:{}", document_hash.to_ascii_uppercase());
    tree_values(nodes)
        .into_iter()
        .flatten()
        .find(|n| n.value.to_ascii_uppercase() != h)
        .map(|n| n.offset + n.header_len)
        .ok_or_else(|| Error::Failed("no sibling hash in reducedHashtree".to_owned()))
}

/// `messageImprint.hashedMessage` from `openssl ts -text`: the hex dump between `Message data:`
/// and `Serial number:`.
pub fn parse_hashed_message(text: &str) -> Result<String> {
    let mut inside = false;
    let mut digest = String::new();
    for line in text.lines() {
        if line.starts_with("Message data:") {
            inside = true;
        } else if line.starts_with("Serial number:") {
            break;
        } else if inside {
            let Some((_, data)) = line.split_once(" - ") else {
                continue;
            };
            let data = data.split("   ").next().unwrap_or_default();
            digest.extend(data.chars().filter(|c| c.is_ascii_hexdigit()));
        }
    }
    ensure(!digest.is_empty(), "openssl ts -text: no message data")?;
    Ok(digest.to_ascii_lowercase())
}

/// The fingerprint of `openssl x509 -fingerprint -sha256`, lower-case hex without colons.
pub fn parse_fingerprint(text: &str) -> Result<String> {
    let line = first_line(text);
    let (_, value) = line
        .split_once('=')
        .ok_or_else(|| Error::Failed(format!("not a fingerprint: {line}")))?;
    Ok(value.replace(':', "").to_ascii_lowercase())
}

/// The PEM certificates of `openssl pkcs7 -print_certs`, each from BEGIN to END line.
pub fn split_pem(text: &str) -> Vec<String> {
    let mut certificates = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if line.starts_with("-----BEGIN CERTIFICATE-----") {
            current = Some(String::new());
        }
        if let Some(pem) = current.as_mut() {
            pem.push_str(line);
            pem.push('\n');
            if line.starts_with("-----END CERTIFICATE-----") {
                certificates.push(pem.clone());
                current = None;
            }
        }
    }
    certificates
}

/// From `openssl cms -print`: the signer's `signatureAlgorithm` (as `name (oid)`) and the signing
/// certificate attributes of the signer in encoded order.
pub fn parse_signer(text: &str) -> Result<(String, Vec<String>)> {
    let lines: Vec<&str> = text
        .lines()
        .skip_while(|l| !l.trim_start().starts_with("signerInfos:"))
        .collect();
    ensure(!lines.is_empty(), "openssl cms -print: no signerInfos")?;
    let algorithm = lines
        .windows(2)
        .find_map(|pair| match pair {
            [label, next] if label.trim() == "signatureAlgorithm:" => next
                .trim()
                .strip_prefix("algorithm: ")
                .map(|a| a.trim().to_owned()),
            _ => None,
        })
        .ok_or_else(|| Error::Failed("openssl cms -print: no signatureAlgorithm".to_owned()))?;
    let ess = lines
        .iter()
        .filter_map(|l| l.trim().strip_prefix("object: "))
        .filter_map(|o| o.split(' ').next())
        .filter(|o| {
            *o == "id-smime-aa-signingCertificate" || *o == "id-smime-aa-signingCertificateV2"
        })
        .map(str::to_owned)
        .collect();
    Ok((algorithm, ess))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Lines of `openssl asn1parse` (3.5.10) for third-party/bc-java/five-record-5.der.
    const STRUCTURE: &str = "    0:d=0  hl=4 l=3636 cons: SEQUENCE
    4:d=1  hl=2 l=   1 prim: INTEGER           :01
   30:d=3  hl=4 l=3606 cons: SEQUENCE
   34:d=4  hl=2 l=  11 cons: cont [ 0 ]
   36:d=5  hl=2 l=   9 prim: OBJECT            :sha256
   47:d=4  hl=2 l=  72 cons: cont [ 2 ]
   49:d=5  hl=2 l=  34 cons: SEQUENCE
   51:d=6  hl=2 l=  32 prim: OCTET STRING      [HEX DUMP]:CC28
   85:d=5  hl=2 l=  34 cons: SEQUENCE
   87:d=6  hl=2 l=  32 prim: OCTET STRING      [HEX DUMP]:109F
  121:d=4  hl=4 l=   5 cons: SEQUENCE
  125:d=5  hl=2 l=   9 prim: OBJECT            :pkcs7-signedData
";

    fn nodes() -> Vec<Node> {
        parse_structure(STRUCTURE).unwrap()
    }

    #[test]
    fn parses_asn1parse_lines() {
        let n = nodes();
        assert_eq!(n.len(), 12);
        let value = &n[7];
        assert_eq!(
            (value.offset, value.depth, value.header_len, value.len),
            (51, 6, 2, 32)
        );
        assert!(!value.constructed);
        assert_eq!(value.tag, "OCTET STRING");
        assert_eq!(value.value, "[HEX DUMP]:CC28");
        assert_eq!(n[5].tag, "cont [ 2 ]");
        assert_eq!(n[11].value, ":pkcs7-signedData");
    }

    #[test]
    fn rejects_unreadable_line() {
        assert!(parse_node("Error parsing structure").is_err());
        assert!(parse_structure("    0:d=0  hl=4 l=inf  cons: SEQUENCE").is_err());
    }

    #[test]
    fn extracts_the_token_that_ends_the_record() {
        let record = vec![0u8; 130];
        let (offset, token) = extract_token(&nodes(), &record).unwrap();
        assert_eq!((offset, token.len()), (121, 9));
    }

    #[test]
    fn token_must_end_the_record() {
        assert!(extract_token(&nodes(), &[0u8; 131]).is_err());
        assert!(extract_token(&nodes()[..11], &[0u8; 130]).is_err());
    }

    #[test]
    fn reads_the_tree_lists() {
        assert!(has_reduced_hashtree(&nodes()));
        assert_eq!(
            tree_lists(&nodes()).unwrap(),
            vec![vec!["cc28".to_owned()], vec!["109f".to_owned()]]
        );
        let without: Vec<Node> = nodes()
            .into_iter()
            .filter(|n| n.tag != "cont [ 2 ]")
            .collect();
        assert!(!has_reduced_hashtree(&without));
        assert!(tree_lists(&without).unwrap().is_empty());
    }

    #[test]
    fn finds_the_first_sibling() {
        assert_eq!(sibling_offset(&nodes(), "cc28").unwrap(), 89);
        assert_eq!(sibling_offset(&nodes(), "aaaa").unwrap(), 53);
        let only: Vec<Node> = nodes().into_iter().take(8).collect();
        assert!(sibling_offset(&only, "cc28").is_err());
    }

    /// A stand-in hash that records its input, to test the order of the computation.
    fn concat(data: &[u8]) -> Result<String> {
        Ok(format!(
            "{:02x}{:02x}",
            data.len(),
            data.first().copied().unwrap_or(0)
        ))
    }

    #[test]
    fn recomputes_both_readings() {
        let lists = vec![vec!["0a".to_owned()], vec!["05".to_owned()]];
        // Rfc: H(0a) = "010a", then H(sorted 010a, 05) = H(01 0a 05) = "0301".
        assert_eq!(
            recompute_root(&lists, "0A", Reading::Rfc, concat).unwrap(),
            "0301"
        );
        // SingleLeaf: 0a carried, then H(sorted 05, 0a) = H(05 0a) = "0205".
        assert_eq!(
            recompute_root(&lists, "0a", Reading::SingleLeaf, concat).unwrap(),
            "0205"
        );
        assert_eq!(
            recompute_root(&[], "0a", Reading::Rfc, concat).unwrap(),
            "0a"
        );
    }

    #[test]
    fn recompute_requires_the_document_in_the_first_list() {
        let lists = vec![vec!["0b".to_owned()]];
        assert!(recompute_root(&lists, "0a", Reading::SingleLeaf, concat).is_err());
    }

    #[test]
    fn parses_hashed_message() {
        let text = "Hash Algorithm: sha256\nMessage data:\n    0000 - 7c 3f fd 25 80 55 3c c0-98 f4 4b 07 4d 03 ee f4   |?.%.U<...K.M...\n    0010 - ed fd   ..\nSerial number: 0x232D\n";
        assert_eq!(
            parse_hashed_message(text).unwrap(),
            "7c3ffd2580553cc098f44b074d03eef4edfd"
        );
        assert!(parse_hashed_message("Serial number: 0x1\n").is_err());
    }

    #[test]
    fn parses_fingerprint() {
        assert_eq!(
            parse_fingerprint("sha256 Fingerprint=68:E7:21\n").unwrap(),
            "68e721"
        );
        assert!(parse_fingerprint("no fingerprint").is_err());
    }

    #[test]
    fn splits_pem_certificates() {
        let text = "subject=A\n-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n\nsubject=B\n-----BEGIN CERTIFICATE-----\nBB\n-----END CERTIFICATE-----\n";
        let pems = split_pem(text);
        assert_eq!(pems.len(), 2);
        assert!(pems[1].contains("BB") && !pems[1].contains("subject"));
        assert!(split_pem("no certificate").is_empty());
    }

    #[test]
    fn parses_signer() {
        let text = "  signerInfos:\n      signedAttrs:\n            object: id-smime-aa-signingCertificateV2 (1.2.840.113549.1.9.16.2.47)\n        signatureAlgorithm: \n          algorithm: sha256WithRSAEncryption (1.2.840.113549.1.1.11)\n";
        let (algorithm, ess) = parse_signer(text).unwrap();
        assert_eq!(algorithm, "sha256WithRSAEncryption (1.2.840.113549.1.1.11)");
        assert_eq!(ess, vec!["id-smime-aa-signingCertificateV2"]);
        assert!(parse_signer("certificates:\n").is_err());
        assert!(parse_signer("  signerInfos:\n").is_err());
    }
}
