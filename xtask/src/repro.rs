//! `cargo xtask repro [--rev <rev>]`: byte-identical reproduction of every generated test vector
//! (crates/ers-verify/testvectors/README.md, sections *Generators* and *Checking byte-identical
//! reproduction*).
//!
//! The check runs in a throwaway checkout below the system's temporary directory, so the working
//! copy stays untouched. By default it checks the working tree as `git add -A` would commit it
//! (tracked and untracked files, without ignored ones); with `--rev` a commit. It deletes exactly the
//! outputs of the generators (from `git ls-files` with their pathspecs), runs the generators in
//! their order, and compares every output byte for byte with the checked-in blob.
//! A missing, differing or additional file fails the check.

use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::openssl::Openssl;
use crate::tools;
use crate::util::{Error, Result, TempDir, Tool, VERIFY_CRATE, ensure, fail, repo_root};

/// Generators with their outputs.
pub struct Generators {
    /// The PowerShell scripts, in the order they run.
    pub scripts: Vec<String>,
    /// The outputs (git pathspecs); every other file is an input and is never deleted.
    pub pathspecs: Vec<String>,
    /// The directories the scripts write to; any file there that is not checked in is reported.
    pub dirs: Vec<String>,
}

/// The generators of ers-verify's vectors: the test vectors and the test PKI
/// (crates/ers-verify/testvectors/README.md, section *Generators*).
pub fn verify_generators() -> Generators {
    let tv = format!("{VERIFY_CRATE}/testvectors");
    Generators {
        scripts: vec![format!("{tv}/generate.ps1")],
        pathspecs: vec![
            format!(":(glob){tv}/*.txt"),
            format!(":(glob){tv}/records/*.txt"),
            format!("{tv}/tsp"),
        ],
        dirs: vec![tv],
    }
}

/// Every set of generators, in the order they run.
pub fn generators() -> Vec<Generators> {
    vec![verify_generators()]
}

pub fn parse_args(args: &[String]) -> Result<Option<String>> {
    match args {
        [] => Ok(None),
        [flag, rev] if flag == "--rev" && !rev.starts_with('-') => Ok(Some(rev.clone())),
        _ => Err(Error::Usage("cargo xtask repro [--rev <rev>]".to_owned())),
    }
}

/// One entry of `git ls-files -s -z`: (object id, path).
pub fn parse_stage(text: &str) -> Result<Vec<(String, String)>> {
    text.split('\0')
        .filter(|r| !r.is_empty())
        .map(|record| {
            let bad = || Error::Failed(format!("git ls-files: cannot read '{record}'"));
            let (info, path) = record.split_once('\t').ok_or_else(bad)?;
            let mut fields = info.split(' ');
            match (fields.next(), fields.next(), fields.next(), fields.next()) {
                (Some(_mode), Some(oid), Some("0"), None) => Ok((oid.to_owned(), path.to_owned())),
                _ => Err(bad()),
            }
        })
        .collect()
}

fn git_text(git: &Tool, dir: &Path, args: &[&str]) -> Result<String> {
    let output = git.run_in(args, Some(dir), None)?;
    if !output.success {
        return fail(format!(
            "git {} failed:\n{}",
            args.join(" "),
            output.combined()
        ));
    }
    Ok(output.stdout_text())
}

/// The tree to check: of `rev`, or of the working tree through a temporary index (a copy of the
/// real one, so that the real index stays untouched). `git add -A` stores the blobs of changed
/// files in the repository's object store; they stay unreferenced.
fn snapshot(root: &Path, rev: Option<&str>, scratch: &Path) -> Result<String> {
    let git = tools::git();
    if let Some(rev) = rev {
        let tree = git_text(
            &git,
            root,
            &["rev-parse", "--verify", &format!("{rev}^{{tree}}")],
        )?;
        return Ok(tree.trim().to_owned());
    }
    let index = git_text(
        &git,
        root,
        &["rev-parse", "--path-format=absolute", "--git-path", "index"],
    )?;
    let index = PathBuf::from(index.trim());
    let copy = scratch.join("index");
    if index.is_file() {
        std::fs::copy(&index, &copy)
            .map_err(|e| Error::Failed(format!("cannot copy {}: {e}", index.display())))?;
    }
    let mut git = tools::git();
    git.env.push(("GIT_INDEX_FILE".to_owned(), copy));
    git_text(&git, root, &["add", "--all"])?;
    Ok(git_text(&git, root, &["write-tree"])?.trim().to_owned())
}

/// A throwaway checkout of `tree` in `dir`: a new repository that borrows the objects of `root`
/// (git alternates, as `git clone --shared`), with the tree read into its index and working tree.
fn checkout(root: &Path, tree: &str, dir: &Path) -> Result<()> {
    let git = tools::git();
    let objects = git_text(
        &git,
        root,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?;
    let objects = PathBuf::from(objects.trim()).join("objects");
    git_text(&git, dir, &["init", "--quiet", "."])?;
    // Line endings come from .gitattributes alone (LF everywhere), whatever the global setting.
    git_text(&git, dir, &["config", "core.autocrlf", "false"])?;
    let alternates = dir.join(".git/objects/info/alternates");
    crate::util::write_file(
        &alternates,
        format!("{}\n", objects.to_string_lossy()).as_bytes(),
    )?;
    git_text(&git, dir, &["read-tree", "--reset", "-u", tree])?;
    Ok(())
}

/// The tools that do not depend on the checked-out tree.
fn preflight() -> Result<()> {
    println!("{}", tools::git().text(&["--version"])?.trim());
    tools::require_pwsh()
}

/// The generator that pins the OpenSSL version, in the checkout: with `--rev` the pin of that
/// commit counts, not the one of the working copy.
pub fn pin_file(wt: &Path) -> PathBuf {
    wt.join(VERIFY_CRATE).join("testvectors/generate.ps1")
}

pub fn run(args: &[String]) -> Result<()> {
    let rev = parse_args(args)?;
    preflight()?;
    let root = repo_root();
    let scratch = TempDir::new("repro")?;
    let tree = snapshot(&root, rev.as_deref(), scratch.path())?;
    let wt = scratch.path().join("wt");
    std::fs::create_dir(&wt).map_err(|e| Error::Failed(format!("{}: {e}", wt.display())))?;
    println!(
        "checking {} (tree {tree}) in {}",
        rev.as_deref().unwrap_or("the working tree"),
        wt.display()
    );
    checkout(&root, &tree, &wt)?;
    tools::require_pinned_openssl(&Openssl::new()?, &pin_file(&wt))?;
    let git = tools::git();

    let mut args = vec!["ls-files", "-s", "-z", "--"];
    let sets = generators();
    args.extend(sets.iter().flat_map(|g| &g.pathspecs).map(String::as_str));
    let outputs = parse_stage(&git_text(&git, &wt, &args)?)?;
    ensure(!outputs.is_empty(), "no expected outputs found")?;

    // Delete every output, so that each file must be regenerated.
    for (_, path) in &outputs {
        let file = wt.join(path);
        std::fs::remove_file(&file)
            .map_err(|e| Error::Failed(format!("cannot delete {path}: {e}")))?;
        ensure(!file.exists(), format!("could not delete: {path}"))?;
    }

    let pwsh = tools::pwsh();
    for generator in sets.iter().flat_map(|g| &g.scripts) {
        let started = Instant::now();
        let script = wt.join(generator);
        let output = pwsh.run_in(
            &[
                "-NoProfile".as_ref(),
                "-NonInteractive".as_ref(),
                "-File".as_ref(),
                script.as_os_str(),
            ],
            Some(&wt),
            None,
        )?;
        if !output.success {
            eprint!("{}", output.combined());
            return fail(format!(
                "generator {generator} failed (exit status {})",
                output.status_text()
            ));
        }
        println!(
            "generated: {generator} ({:.1} s)",
            started.elapsed().as_secs_f64()
        );
    }

    let mut problems = 0usize;
    let mut present = Vec::new();
    for (oid, path) in &outputs {
        if wt.join(path).is_file() {
            present.push((oid, path));
        } else {
            println!("NOT REGENERATED: {path}");
            problems += 1;
        }
    }
    let paths: String = present.iter().map(|(_, p)| format!("{p}\n")).collect();
    let hashed = git.run_in(
        &["hash-object", "--no-filters", "--stdin-paths"],
        Some(&wt),
        Some(paths.as_bytes()),
    )?;
    ensure(
        hashed.success,
        format!("git hash-object failed:\n{}", hashed.combined()),
    )?;
    let oids: Vec<String> = hashed.stdout_text().lines().map(str::to_owned).collect();
    ensure(
        oids.len() == present.len(),
        "git hash-object: wrong number of results",
    )?;
    for ((expected, path), actual) in present.iter().zip(&oids) {
        if *expected != actual {
            println!("DIFFERS: {path}");
            problems += 1;
        }
    }
    let mut args = vec!["ls-files", "--others", "-z", "--"];
    args.extend(sets.iter().flat_map(|g| &g.dirs).map(String::as_str));
    for extra in git_text(&git, &wt, &args)?
        .split('\0')
        .filter(|p| !p.is_empty())
    {
        println!("ADDITIONAL: {extra}");
        problems += 1;
    }
    if problems > 0 {
        return fail(format!(
            "reproduction check: {problems} problems (see above)"
        ));
    }
    println!(
        "All {0}/{0} outputs regenerated and byte-identical.",
        outputs.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_arguments() {
        assert_eq!(parse_args(&[]).unwrap(), None);
        let rev = ["--rev".to_owned(), "HEAD".to_owned()];
        assert_eq!(parse_args(&rev).unwrap().as_deref(), Some("HEAD"));
    }

    #[test]
    fn rejects_bad_arguments() {
        assert!(matches!(
            parse_args(&["--rev".to_owned()]),
            Err(Error::Usage(_))
        ));
        let option = ["--rev".to_owned(), "--all".to_owned()];
        assert!(matches!(parse_args(&option), Err(Error::Usage(_))));
    }

    #[test]
    fn parses_ls_files_stage() {
        let text = "100644 aa11 0\tcrates/a b.txt\x00100644 bb22 0\tc.der\x00";
        assert_eq!(
            parse_stage(text).unwrap(),
            vec![
                ("aa11".to_owned(), "crates/a b.txt".to_owned()),
                ("bb22".to_owned(), "c.der".to_owned())
            ]
        );
        assert!(parse_stage("").unwrap().is_empty());
    }

    #[test]
    fn rejects_unmerged_or_malformed_entries() {
        assert!(parse_stage("100644 aa11 1\ta.txt\0").is_err());
        assert!(parse_stage("100644 aa11 0 a.txt\0").is_err());
    }

    #[test]
    fn generators_and_output_dirs_exist() {
        let root = repo_root();
        for set in generators() {
            for path in set.scripts.iter().chain(&set.dirs) {
                assert!(root.join(path).exists(), "{path}");
            }
        }
    }

    #[test]
    fn the_pin_is_read_from_the_checkout() {
        let wt = Path::new("wt");
        assert_eq!(
            pin_file(wt),
            wt.join("crates/ers-verify/testvectors/generate.ps1")
        );
        assert!(pin_file(&repo_root()).is_file());
        assert!(!pin_file(Path::new("no-such-checkout")).is_file());
    }

    #[test]
    fn verify_pathspecs_select_only_outputs_of_ers_verify() {
        let set = verify_generators();
        assert_eq!(set.pathspecs.len(), 3);
        assert!(
            set.pathspecs
                .iter()
                .all(|s| s.contains("crates/ers-verify/testvectors"))
        );
        assert!(set.pathspecs.iter().all(|s| !s.contains("test-keys.json")));
        assert!(!set.pathspecs.iter().any(|s| s.contains("third-party")));
    }
}
