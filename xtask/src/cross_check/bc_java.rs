//! Cross-check with Bouncy Castle Java only (README.md, section *Cross-checks*):
//! `CrossCheckBc.java` checks each record with the ERS API of bcpkix; the root it recovers is
//! compared with the root recomputed with OpenSSL.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::{Fixture, Object, Parsed, changed_document, objects, reading};
use crate::openssl::{Openssl, Reading};
use crate::tools;
use crate::util::{Output, Result, TempDir, Tool, ensure, testvectors, write_file};

pub struct Prepared {
    openssl: Openssl,
    java: Tool,
    classpath: OsString,
}

pub fn prepare() -> Result<Prepared> {
    let openssl = Openssl::new()?;
    let java = tools::java();
    println!("{}", java.version_line(&["-version"])?);
    println!("--- jars");
    let classpath = tools::bc_classpath(&openssl)?;
    Ok(Prepared {
        openssl,
        java,
        classpath,
    })
}

/// The lines CrossCheckBc prints (standard output and error).
fn lines(output: &Output) -> Vec<String> {
    output.combined().lines().map(str::to_owned).collect()
}

fn has(lines: &[String], line: &str) -> bool {
    lines.iter().any(|l| l == line)
}

fn has_prefix_with(lines: &[String], prefix: &str, text: &str) -> bool {
    lines
        .iter()
        .any(|l| l.starts_with(prefix) && l.contains(text))
}

/// Whether a `signer:` line names x0 by its SHA-256.
pub fn signer_is(lines: &[String], x0_sha256: &str) -> bool {
    let suffix = format!(", sha256 {x0_sha256}");
    lines
        .iter()
        .any(|l| l.starts_with("signer: ") && l.ends_with(&suffix))
}

pub fn check(prepared: &Prepared, fixture: &Fixture) -> Result<()> {
    let work = TempDir::new("bc-java")?;
    for object in objects(fixture)? {
        check_object(prepared, &object, work.path())?;
    }
    Ok(())
}

fn run(
    prepared: &Prepared,
    label: &str,
    record: &Path,
    document: &Path,
    time: u64,
) -> Result<(Output, Vec<String>)> {
    println!("--- {label}");
    let program: PathBuf = testvectors().join("third-party/CrossCheckBc.java");
    let args: Vec<OsString> = vec![
        "-cp".into(),
        prepared.classpath.clone(),
        program.into(),
        record.into(),
        document.into(),
        time.to_string().into(),
    ];
    let output = prepared.java.run(&args)?;
    print!("{}", output.combined());
    println!("exit status: {}", output.status_text());
    let lines = lines(&output);
    Ok((output, lines))
}

fn check_object(prepared: &Prepared, object: &Object, work: &Path) -> Result<()> {
    println!("=== {}", object.label());
    let openssl = &prepared.openssl;
    let parsed = Parsed::read(openssl, &object.record, &object.document)?;
    let mut root = parsed.root(openssl, Reading::Rfc)?;
    println!("root recomputed with OpenSSL tools: {root}");
    if object.cc20 {
        let rfc = root;
        root = parsed.root(openssl, Reading::SingleLeaf)?;
        ensure(
            root != rfc,
            "CC-20: the single-leaf root equals the RFC 4998 root",
        )?;
        println!("single-leaf root (CC-20): {root}");
    }

    let (output, out) = run(
        prepared,
        "positive",
        &object.record,
        &object.document,
        object.time,
    )?;
    ensure(
        output.code == Some(0),
        format!("positive: exit status {}", output.status_text()),
    )?;
    for line in [
        "decode: OK".to_owned(),
        format!("imprint: {root}"),
        format!("recovered root: {root}"),
        "ers: OK".to_owned(),
        "token: OK".to_owned(),
    ] {
        ensure(has(&out, &line), format!("positive: no '{line}'"))?;
    }
    ensure(
        signer_is(&out, object.x0_sha256),
        format!(
            "positive: the signing certificate is not x0 {}",
            object.x0_sha256
        ),
    )?;

    let changed = work.join("document");
    write_file(&changed, &changed_document(&object.document)?)?;
    let (output, out) = run(
        prepared,
        "negative: first byte of the document changed",
        &object.record,
        &changed,
        object.time,
    )?;
    ensure(
        output.code == Some(1),
        format!("negative document: exit status {}", output.status_text()),
    )?;
    ensure(
        out.iter().any(|l| l.starts_with("ers: FAILED ")),
        "negative document: no 'ers: FAILED'",
    )?;
    ensure(
        has(&out, "token: OK"),
        "negative document: the token check must still pass",
    )?;

    let (output, out) = run(
        prepared,
        "negative: time 1970-01-01, before genTime",
        &object.record,
        &object.document,
        0,
    )?;
    ensure(
        output.code == Some(1),
        format!("negative time: exit status {}", output.status_text()),
    )?;
    ensure(
        has_prefix_with(
            &out,
            "ers: FAILED ",
            "timestamp generation time is in the future",
        ),
        "negative time: no 'timestamp generation time is in the future'",
    )?;

    if parsed.has_tree() {
        let record = work.join("record.der");
        write_file(&record, &parsed.with_changed_sibling()?)?;
        let changed = Parsed::read(openssl, &record, &object.document)?;
        let changed_root = changed.root(openssl, reading(object.cc20))?;
        ensure(
            changed_root != root,
            "changed sibling: the recomputed root did not change",
        )?;
        let (output, out) = run(
            prepared,
            "negative: one sibling hash changed",
            &record,
            &object.document,
            object.time,
        )?;
        ensure(
            output.code == Some(1),
            format!("changed sibling: exit status {}", output.status_text()),
        )?;
        ensure(
            has(&out, &format!("recovered root: {changed_root}")),
            format!("changed sibling: recovered root is not {changed_root}"),
        )?;
        ensure(
            has(&out, &format!("imprint: {root}")),
            format!("changed sibling: imprint is not {root}"),
        )?;
        ensure(
            has_prefix_with(&out, "ers: FAILED ", "timestamp hash does not match root"),
            "changed sibling: no 'timestamp hash does not match root'",
        )?;
        ensure(
            has(&out, "token: OK"),
            "changed sibling: the token check must still pass",
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(lines: &[&str]) -> Vec<String> {
        lines.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn finds_the_signer() {
        let out = text(&["decode: OK", "signer: CN=pqc-ers Test TSA, sha256 68e7"]);
        assert!(signer_is(&out, "68e7"));
        assert!(!signer_is(&out, "68e"));
        assert!(!signer_is(&text(&["x: CN=a, sha256 68e7"]), "68e7"));
    }

    #[test]
    fn matches_whole_lines_and_prefixed_lines() {
        let out = text(&[
            "ers: FAILED timestamp hash does not match root",
            "token: OK",
        ]);
        assert!(has(&out, "token: OK"));
        assert!(!has(&out, "token: O"));
        assert!(has_prefix_with(&out, "ers: FAILED ", "does not match root"));
        assert!(!has_prefix_with(&out, "token: ", "does not match root"));
    }
}
