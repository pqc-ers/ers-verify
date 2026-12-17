//! Errors, paths, external programs, temporary directories and small byte helpers.

use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Why a task stopped. Each kind has its own exit status (see `main.rs`).
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Wrong command line.
    Usage(String),
    /// A required tool or input is missing or has the wrong version.
    Prerequisite(String),
    /// A check gave an unexpected result, or a step failed.
    Failed(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Usage(message) => write!(f, "usage: {message}"),
            Error::Prerequisite(message) => write!(f, "MISSING PREREQUISITE: {message}"),
            Error::Failed(message) => write!(f, "FAIL: {message}"),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// A failed check.
pub fn fail<T>(message: impl Into<String>) -> Result<T> {
    Err(Error::Failed(message.into()))
}

/// Fails with `message` unless `condition` holds.
pub fn ensure(condition: bool, message: impl Into<String>) -> Result<()> {
    if condition { Ok(()) } else { fail(message) }
}

/// The repository root: the parent of this crate's directory.
pub fn repo_root() -> PathBuf {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest.parent().unwrap_or(manifest).to_path_buf()
}

/// The ers-verify crate, relative to the repository root. The only place that names it; the
/// tasks of ers-verify find its vectors below it.
pub const VERIFY_CRATE: &str = "crates/ers-verify";

/// The test vectors of ers-verify.
pub fn testvectors() -> PathBuf {
    repo_root().join(VERIFY_CRATE).join("testvectors")
}

/// The home directory (`HOME`, on Windows `USERPROFILE`).
pub fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

/// The directory named by the environment variable `variable`, or `default` below the home
/// directory.
pub fn dir_from_env(variable: &str, default: &str) -> PathBuf {
    match std::env::var_os(variable) {
        Some(value) => PathBuf::from(value),
        None => home().unwrap_or_default().join(default),
    }
}

fn read(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).map_err(|e| Error::Failed(format!("cannot read {}: {e}", path.display())))
}

/// Reads a file; any error is a failed step.
pub fn read_file(path: &Path) -> Result<Vec<u8>> {
    read(path)
}

/// Reads a UTF-8 text file.
pub fn read_text(path: &Path) -> Result<String> {
    String::from_utf8(read(path)?)
        .map_err(|_| Error::Failed(format!("{} is not UTF-8", path.display())))
}

/// Writes a file; any error is a failed step.
pub fn write_file(path: &Path, data: &[u8]) -> Result<()> {
    fs::write(path, data)
        .map_err(|e| Error::Failed(format!("cannot write {}: {e}", path.display())))
}

/// The output of an external program.
#[derive(Debug)]
pub struct Output {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Output {
    /// Standard output as text (lossy).
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    /// Standard output followed by standard error, as text (lossy).
    pub fn combined(&self) -> String {
        let mut text = self.stdout_text();
        text.push_str(&String::from_utf8_lossy(&self.stderr));
        text
    }

    /// The exit status as text.
    pub fn status_text(&self) -> String {
        match self.code {
            Some(code) => code.to_string(),
            None => "none (terminated by a signal)".to_owned(),
        }
    }
}

/// An external program with the hint that tells how to provide it.
#[derive(Debug, Clone)]
pub struct Tool {
    pub program: PathBuf,
    pub hint: String,
    pub env: Vec<(String, PathBuf)>,
}

impl Tool {
    pub fn new(program: impl Into<PathBuf>, hint: impl Into<String>) -> Self {
        Tool {
            program: program.into(),
            hint: hint.into(),
            env: Vec::new(),
        }
    }

    /// The command for `args`: without the repository-specific git variables of the calling
    /// environment ([`git_local_env_vars`]), then with `self.env`.
    pub fn command<S: AsRef<OsStr>>(&self, args: &[S]) -> Command {
        let mut command = Command::new(&self.program);
        command.args(args);
        for key in git_local_env_vars() {
            command.env_remove(key);
        }
        for (key, value) in &self.env {
            command.env(key, value);
        }
        command
    }

    /// Runs the program with `args` in `cwd`, `stdin` as standard input. Standard input is written
    /// from a separate thread while standard output and error are read, so neither side can block
    /// the other however much they exchange. If the program exits before it has read all input,
    /// the write error is reported only if the program succeeded.
    pub fn run_in<S: AsRef<OsStr>>(
        &self,
        args: &[S],
        cwd: Option<&Path>,
        stdin: Option<&[u8]>,
    ) -> Result<Output> {
        let mut command = self.command(args);
        if let Some(dir) = cwd {
            command.current_dir(dir);
        }
        command
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|e| self.spawn_error(&e))?;
        let pipe = child.stdin.take();
        let (output, written) = std::thread::scope(|scope| {
            let writer = scope.spawn(move || match (stdin, pipe) {
                // Dropping the pipe at the end closes it, so the program sees end of input.
                (Some(data), Some(mut pipe)) => pipe.write_all(data),
                _ => Ok(()),
            });
            let output = child.wait_with_output();
            let written = writer
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("the writer thread panicked")));
            (output, written)
        });
        let output = output.map_err(|e| Error::Failed(format!("{}: {e}", self.name())))?;
        if let Err(e) = written
            && output.status.success()
        {
            return fail(format!("{}: cannot write standard input: {e}", self.name()));
        }
        Ok(Output {
            success: output.status.success(),
            code: output.status.code(),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }

    /// Runs the program with `args`.
    pub fn run<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<Output> {
        self.run_in(args, None, None)
    }

    /// Runs the program and requires exit status 0; returns standard output as text.
    pub fn text<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<String> {
        let output = self.run(args)?;
        if !output.success {
            return fail(format!(
                "{} {} failed (exit status {}):\n{}",
                self.name(),
                join_args(args),
                output.status_text(),
                output.combined()
            ));
        }
        Ok(output.stdout_text())
    }

    /// The first line of the program's version output (standard output or error).
    pub fn version_line<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<String> {
        let output = self.run(args)?;
        Ok(first_line(&output.combined()))
    }

    pub fn name(&self) -> String {
        self.program.display().to_string()
    }

    fn spawn_error(&self, error: &io::Error) -> Error {
        if error.kind() == io::ErrorKind::NotFound {
            Error::Prerequisite(format!("{} not found. {}", self.name(), self.hint))
        } else {
            Error::Prerequisite(format!(
                "{} cannot be started: {error}. {}",
                self.name(),
                self.hint
            ))
        }
    }
}

fn join_args<S: AsRef<OsStr>>(args: &[S]) -> String {
    args.iter()
        .map(|a| a.as_ref().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Repository-specific git variables, always removed for child processes: they would point a git
/// command (or a generator that calls git) at the caller's repository, index or object store
/// instead of the one it works in. The list of `git rev-parse --local-env-vars` and, in case
/// git cannot give it, the variables it names in Git 2.43.
const GIT_LOCAL_ENV_VARS: [&str; 15] = [
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_OBJECT_DIRECTORY",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_GRAFT_FILE",
    "GIT_INDEX_FILE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_REPLACE_REF_BASE",
    "GIT_PREFIX",
    "GIT_SHALLOW_FILE",
    "GIT_COMMON_DIR",
];

/// [`GIT_LOCAL_ENV_VARS`] together with what `git rev-parse --local-env-vars` names (asked once,
/// itself without those variables).
pub fn git_local_env_vars() -> &'static [String] {
    static VARS: OnceLock<Vec<String>> = OnceLock::new();
    VARS.get_or_init(|| {
        let mut vars: Vec<String> = GIT_LOCAL_ENV_VARS.iter().map(|v| (*v).to_owned()).collect();
        let mut command = Command::new("git");
        command.args(["rev-parse", "--local-env-vars"]);
        for key in GIT_LOCAL_ENV_VARS {
            command.env_remove(key);
        }
        if let Ok(output) = command.stderr(Stdio::null()).output()
            && output.status.success()
        {
            for var in String::from_utf8_lossy(&output.stdout).lines() {
                let var = var.trim();
                if !var.is_empty() && !vars.iter().any(|v| v == var) {
                    vars.push(var.to_owned());
                }
            }
        }
        vars
    })
}

/// The first line of `text`, without a trailing carriage return.
pub fn first_line(text: &str) -> String {
    text.lines()
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_owned()
}

/// A directory below the system's temporary directory, removed when dropped. An interrupted task
/// may leave it behind; its name starts with `ers-xtask-`.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(label: &str) -> Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or_default();
        for attempt in 0..100u32 {
            let path = std::env::temp_dir().join(format!(
                "ers-xtask-{label}-{}-{nanos}-{attempt}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(TempDir(path)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return fail(format!("cannot create {}: {e}", path.display())),
            }
        }
        fail("cannot create a temporary directory")
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!(
                "warning: cannot remove the temporary directory {}: {e}",
                self.0.display()
            );
        }
    }
}

/// Lower-case hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The octets of the hex string `text` (either case).
pub fn from_hex(text: &str) -> Result<Vec<u8>> {
    let digits: Vec<u8> = text.bytes().collect();
    if !digits.len().is_multiple_of(2) {
        return fail(format!("odd number of hex digits: {text}"));
    }
    digits
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).unwrap_or_default();
            u8::from_str_radix(pair, 16).map_err(|_| Error::Failed(format!("not hex: {text}")))
        })
        .collect()
}

/// `data` with the octet at `offset` changed (xor 0x01).
pub fn flip_octet(data: &[u8], offset: usize) -> Result<Vec<u8>> {
    let mut changed = data.to_vec();
    match changed.get_mut(offset) {
        Some(octet) => *octet ^= 1,
        None => return fail(format!("offset {offset} is beyond {} octets", data.len())),
    }
    Ok(changed)
}

/// The hex string `value` with the low bit of its first octet changed.
pub fn flip_first_hex_octet(value: &str) -> Result<String> {
    Ok(hex(&flip_octet(&from_hex(value)?, 0)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip() {
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(from_hex("00ABff").unwrap(), vec![0x00, 0xab, 0xff]);
    }

    #[test]
    fn from_hex_rejects_odd_and_non_hex() {
        assert!(from_hex("abc").is_err());
        assert!(from_hex("zz").is_err());
    }

    #[test]
    fn flip_octet_changes_one_bit() {
        assert_eq!(flip_octet(&[0x10, 0x20], 1).unwrap(), vec![0x10, 0x21]);
        assert_eq!(flip_first_hex_octet("ec6f").unwrap(), "ed6f");
    }

    #[test]
    fn flip_octet_rejects_offset_beyond_end() {
        assert!(flip_octet(&[0x10], 1).is_err());
        assert!(flip_first_hex_octet("").is_err());
    }

    #[test]
    fn first_line_strips_carriage_return() {
        assert_eq!(first_line("one\r\ntwo\n"), "one");
        assert_eq!(first_line(""), "");
    }

    #[test]
    fn ensure_fails_only_if_false() {
        assert_eq!(ensure(true, "x"), Ok(()));
        assert_eq!(ensure(false, "x"), Err(Error::Failed("x".to_owned())));
    }

    #[test]
    fn missing_program_is_a_prerequisite_error() {
        let tool = Tool::new("ers-xtask-no-such-program", "Install it.");
        match tool.run(&["--version"]) {
            Err(Error::Prerequisite(message)) => {
                assert!(message.contains("Install it."), "{message}")
            }
            other => panic!("{other:?}"),
        }
    }

    /// More input and output than any pipe buffer holds: git prints an object id for every path
    /// while it still reads paths, so standard input must be written while the output is read.
    #[test]
    fn large_standard_input_does_not_deadlock() {
        let dir = TempDir::new("pipe").unwrap();
        // 100 characters keep the path below the 260 of Windows (MAX_PATH).
        let name = "f".repeat(100);
        write_file(&dir.path().join(&name), b"x").unwrap();
        // 20000 lines of 101 octets in (2 MB), 20000 lines of 41 octets out:
        // both far beyond any pipe buffer.
        let paths = format!("{name}\n").repeat(20_000);
        let output = Tool::new("git", "")
            .run_in(
                &["hash-object", "--no-filters", "--stdin-paths"],
                Some(dir.path()),
                Some(paths.as_bytes()),
            )
            .unwrap();
        assert!(output.success, "{}", output.combined());
        let lines: Vec<String> = output.stdout_text().lines().map(str::to_owned).collect();
        assert_eq!(lines.len(), 20_000);
        assert!(
            lines
                .iter()
                .all(|l| l == "c1b0730e0133447badcfd47fd144e254807b06e1")
        );
    }

    #[test]
    fn standard_input_to_a_failing_program_is_reported_by_its_status() {
        let dir = TempDir::new("pipe").unwrap();
        let paths = "missing\n".repeat(20_000);
        let output = Tool::new("git", "")
            .run_in(
                &["hash-object", "--stdin-paths"],
                Some(dir.path()),
                Some(paths.as_bytes()),
            )
            .unwrap();
        assert!(!output.success);
    }

    fn env_of(command: &Command, key: &str) -> Option<Option<String>> {
        command
            .get_envs()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()))
    }

    #[test]
    fn child_processes_lose_repository_specific_git_variables() {
        let command = Tool::new("pwsh", "").command(&["-v"]);
        for key in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
        ] {
            assert_eq!(env_of(&command, key), Some(None), "{key}");
        }
        assert_eq!(
            env_of(&command, "GIT_ALTERNATE_OBJECT_DIRECTORIES"),
            Some(None)
        );
        assert_eq!(env_of(&command, "GIT_COMMON_DIR"), Some(None));
        assert_eq!(env_of(&command, "GIT_PREFIX"), Some(None));
    }

    #[test]
    fn an_explicit_git_variable_is_kept() {
        let mut tool = Tool::new("git", "");
        tool.env
            .push(("GIT_INDEX_FILE".to_owned(), PathBuf::from("idx")));
        let command = tool.command(&["write-tree"]);
        assert_eq!(
            env_of(&command, "GIT_INDEX_FILE"),
            Some(Some("idx".to_owned()))
        );
        assert_eq!(env_of(&command, "HOME"), None);
    }

    #[test]
    fn temp_dir_is_removed_on_drop() {
        let dir = TempDir::new("test").unwrap();
        let path = dir.path().to_path_buf();
        write_file(&path.join("f"), b"x").unwrap();
        assert!(path.is_dir());
        drop(dir);
        assert!(!path.exists());
    }
}
