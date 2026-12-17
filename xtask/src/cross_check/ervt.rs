//! Cross-check with the BSI ERVerifyTool, offline (README.md, section *Cross-checks*).
//! `checktool` always exits 0 (CC-2): the result is read from its XML report. Offline the
//! certification path is never checked, so the best overall result is InsufficientInformation
//! (CC-1). For a changed document SigMathOK is invalid only without reducedHashtree (CC-19).

use std::path::{Path, PathBuf};

use super::{Fixture, Object, Parsed, changed_document, objects};
use crate::openssl::Openssl;
use crate::tools;
use crate::util::{Error, Result, TempDir, Tool, ensure, write_file};

pub struct Prepared {
    openssl: Openssl,
    checktool: Tool,
    config: PathBuf,
}

pub fn prepare() -> Result<Prepared> {
    let openssl = Openssl::new()?;
    println!("{}", tools::java().version_line(&["-version"])?);
    let dir = tools::ervt_dir();
    let program = tools::checktool(&dir);
    let hint = "Set ERS_ERVT to the unpacked ERVerifyTool distribution (build and configuration: \
                README.md, section *Cross-checks*).";
    if !program.is_file() {
        return Err(Error::Prerequisite(format!(
            "{} not found. {hint}",
            program.display()
        )));
    }
    let config = dir.join("config/config.xml");
    let actual = openssl
        .sha256_file(&config)
        .map_err(|e| Error::Prerequisite(format!("{e}. {hint}")))?;
    if actual != tools::ERVT_CONFIG_SHA256 {
        return Err(Error::Prerequisite(format!(
            "{}: SHA-256 {actual} differs from README.md, section *Cross-checks* ({})",
            config.display(),
            tools::ERVT_CONFIG_SHA256
        )));
    }
    println!("{}: OK", config.display());
    let mut checktool = Tool::new(program, hint);
    // checktool starts Java itself: JAVA_HOME, otherwise java on the PATH.
    if let Some(home) = std::env::var_os("JAVA_HOME") {
        checktool
            .env
            .push(("JAVA_HOME".to_owned(), PathBuf::from(home)));
    }
    Ok(Prepared {
        openssl,
        checktool,
        config,
    })
}

const VALID: &str = "urn:oasis:names:tc:dss:1.0:detail:valid";
const INVALID: &str = "urn:oasis:names:tc:dss:1.0:detail:invalid";
const REQUESTER_ERROR: &str = "urn:oasis:names:tc:dss:1.0:resultmajor:RequesterError";

/// What the checks read from a report: one (element, ResultMajor) per overall Result and every
/// FormatOK, Suitability, SigMathOK and PathValiditySummary, in report order; the ResultMinor and
/// ResultMessage texts.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub results: Vec<(String, String)>,
    pub minors: Vec<String>,
    pub messages: Vec<String>,
}

impl Report {
    fn overall(&self) -> Option<&str> {
        self.results.first().map(|(_, major)| major.as_str())
    }

    fn majors(&self, element: &str) -> Vec<&str> {
        self.results
            .iter()
            .filter(|(e, _)| e == element)
            .map(|(_, m)| m.as_str())
            .collect()
    }

    fn has(&self, element: &str, major: &str) -> bool {
        self.majors(element).contains(&major)
    }

    fn print(&self) {
        for (element, major) in &self.results {
            println!("{element} {major}");
        }
        for text in self.minors.iter().chain(&self.messages) {
            println!("{text}");
        }
    }
}

/// The local name of an element tag (`<ns2:Result>` gives `Result`) and the text after it.
fn tag(line: &str) -> Option<(&str, &str)> {
    let rest = line.strip_prefix('<')?;
    if rest.starts_with('/') {
        return None;
    }
    let end = rest.find(['>', ' '])?;
    let (name, after) = rest.split_at(end);
    let local = name.rsplit(':').next().unwrap_or(name);
    Some((local, after))
}

/// The text content of a one-line element (`<x:A attr>text</x:A>`).
fn content(after: &str) -> Option<String> {
    let (_, rest) = after.split_once('>')?;
    let (text, _) = rest.split_once('<')?;
    Some(text.to_owned())
}

/// Reads the XML report of checktool, one element per line after splitting at `><`.
pub fn parse_report(xml: &str) -> Report {
    let flat = xml.replace("><", ">\n<");
    let mut report = Report::default();
    let mut element: Option<String> = None;
    for line in flat.lines().map(str::trim) {
        let Some((name, after)) = tag(line) else {
            continue;
        };
        match name {
            "Result" | "FormatOK" | "Suitability" | "SigMathOK" | "PathValiditySummary"
                if after == ">" =>
            {
                element = Some(name.to_owned());
            }
            "ResultMajor" => {
                if let (Some(e), Some(major)) = (element.take(), content(after)) {
                    report.results.push((e, major));
                }
            }
            "ResultMinor" => report.minors.extend(content(after)),
            "ResultMessage" => report.messages.extend(content(after)),
            _ => {}
        }
    }
    report
}

pub fn check(prepared: &Prepared, fixture: &Fixture) -> Result<()> {
    let work = TempDir::new("ervt")?;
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
    work: &Path,
) -> Result<Report> {
    println!("--- {label}");
    let args = [
        "-conf".as_ref(),
        prepared.config.as_os_str(),
        "-data".as_ref(),
        document.as_os_str(),
        "-er".as_ref(),
        record.as_os_str(),
    ];
    let output = prepared.checktool.run_in(&args, Some(work), None)?;
    ensure(
        output.success,
        format!(
            "checktool: exit status {}:\n{}",
            output.status_text(),
            output.combined()
        ),
    )?;
    let report = parse_report(&output.stdout_text());
    report.print();
    Ok(report)
}

fn check_object(prepared: &Prepared, object: &Object, work: &Path) -> Result<()> {
    println!("=== {}", object.label());
    let parsed = Parsed::read(&prepared.openssl, &object.record, &object.document)?;

    let report = run(prepared, "positive", &object.record, &object.document, work)?;
    ensure(
        report.overall() == Some("urn:oasis:names:tc:dss:1.0:resultmajor:InsufficientInformation"),
        "positive: overall result is not InsufficientInformation",
    )?;
    for element in ["FormatOK", "Suitability", "SigMathOK"] {
        let majors = report.majors(element);
        ensure(!majors.is_empty(), format!("positive: no {element}"))?;
        ensure(
            majors.iter().all(|m| *m == VALID),
            format!("positive: a {element} is not valid"),
        )?;
    }
    ensure(
        report.has(
            "PathValiditySummary",
            "urn:oasis:names:tc:dss:1.0:detail:indetermined",
        ),
        "positive: path validity is not indetermined",
    )?;

    let changed = work.join("document");
    write_file(&changed, &changed_document(&object.document)?)?;
    let report = run(
        prepared,
        "negative: first byte of the document changed",
        &object.record,
        &changed,
        work,
    )?;
    ensure(
        report.overall() == Some(REQUESTER_ERROR),
        "negative: overall result is not RequesterError",
    )?;
    ensure(
        report
            .minors
            .iter()
            .any(|m| m.ends_with("/resultminor/hashValueMismatch")),
        "negative: no hashValueMismatch",
    )?;
    let missing = "Missing digest(s) for: [command line parameter data]";
    ensure(
        report.messages.iter().any(|m| m.contains(missing)),
        format!("negative: no '{missing}'"),
    )?;
    // CC-19: without reducedHashtree the root is the document hash and SigMathOK fails as well;
    // with reducedHashtree the recovered root still equals the imprint and only the
    // ArchiveTimeStamp FormatOK is invalid.
    if parsed.has_tree() {
        ensure(
            report.has("SigMathOK", VALID),
            "negative (CC-19): SigMathOK is not valid",
        )?;
        ensure(
            report.has("FormatOK", INVALID),
            "negative (CC-19): no invalid FormatOK",
        )?;
        let record = work.join("record.der");
        write_file(&record, &parsed.with_changed_sibling()?)?;
        let report = run(
            prepared,
            "negative: one sibling hash changed",
            &record,
            &object.document,
            work,
        )?;
        ensure(
            report.overall() == Some(REQUESTER_ERROR),
            "changed sibling: overall result is not RequesterError",
        )?;
        ensure(
            report.has("SigMathOK", INVALID),
            "changed sibling: SigMathOK is not invalid",
        )?;
        ensure(
            report
                .minors
                .iter()
                .any(|m| m.ends_with("/resultminor/hashValueMismatch")),
            "changed sibling: no hashValueMismatch",
        )?;
        ensure(
            report
                .messages
                .iter()
                .any(|m| m.contains("does not match the calculated root hash value")),
            "changed sibling: no 'does not match the calculated root hash value'",
        )?;
        ensure(
            !report
                .messages
                .iter()
                .any(|m| m.contains("Missing digest(s)")),
            "changed sibling: the document is reported missing",
        )?;
    } else {
        ensure(
            report.has("SigMathOK", INVALID),
            "negative (CC-19): SigMathOK is not invalid",
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Shortened from a report of checktool for third-party/bc-java/five-record-5.der.
    const REPORT: &str = r#"<?xml version="1.0"?><ns2:VerificationReport><ns2:Result><ns2:ResultMajor>urn:oasis:names:tc:dss:1.0:resultmajor:InsufficientInformation</ns2:ResultMajor><ns2:ResultMessage xml:lang="en">atss/0/0/tsp: no online validation of time stamp done</ns2:ResultMessage></ns2:Result><FormatOK><ns2:ResultMajor>urn:oasis:names:tc:dss:1.0:detail:valid</ns2:ResultMajor></FormatOK><ns2:SigMathOK><ns2:ResultMajor>urn:oasis:names:tc:dss:1.0:detail:valid</ns2:ResultMajor></ns2:SigMathOK><ns2:PathValiditySummary><ns2:ResultMajor>urn:oasis:names:tc:dss:1.0:detail:indetermined</ns2:ResultMajor><ns2:ResultMinor>http://www.bsi.bund.de/ecard/tr-esor/1.3/resultminor/arl/notSupported</ns2:ResultMinor></ns2:PathValiditySummary><ns2:Other><ns2:ResultMajor>x</ns2:ResultMajor></ns2:Other></ns2:VerificationReport>"#;

    #[test]
    fn parses_a_report() {
        let report = parse_report(REPORT);
        let elements: Vec<&str> = report.results.iter().map(|(e, _)| e.as_str()).collect();
        assert_eq!(
            elements,
            vec!["Result", "FormatOK", "SigMathOK", "PathValiditySummary"]
        );
        assert_eq!(
            report.overall(),
            Some("urn:oasis:names:tc:dss:1.0:resultmajor:InsufficientInformation")
        );
        assert!(report.has("SigMathOK", VALID));
        assert_eq!(report.minors.len(), 1);
        assert_eq!(
            report.messages,
            vec!["atss/0/0/tsp: no online validation of time stamp done"]
        );
    }

    #[test]
    fn empty_or_foreign_xml_gives_no_results() {
        assert_eq!(parse_report(""), Report::default());
        let report = parse_report("<a><ResultMajor>x</ResultMajor></a>");
        assert!(report.results.is_empty());
        assert_eq!(report.overall(), None);
    }

    #[test]
    fn reads_tags() {
        assert_eq!(tag("<ns2:Result>"), Some(("Result", ">")));
        assert_eq!(
            tag("<ns2:ResultMessage xml:lang=\"en\">t</ns2:ResultMessage>").map(|t| t.0),
            Some("ResultMessage")
        );
        assert_eq!(tag("</ns2:Result>"), None);
        assert_eq!(tag("text"), None);
    }
}
