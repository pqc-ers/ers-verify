//! The external tools of the tasks, their locations and versions (`cargo xtask tools`).

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::openssl::Openssl;
use crate::util::{Error, Result, Tool, read_text, repo_root, testvectors};

/// The target triple this xtask was built for.
pub fn platform_triple() -> String {
    let arch = std::env::consts::ARCH;
    match std::env::consts::OS {
        "linux" => format!("{arch}-unknown-linux-gnu"),
        "windows" => format!("{arch}-pc-windows-msvc"),
        "macos" => format!("{arch}-apple-darwin"),
        other => format!("{arch}-{other}"),
    }
}

/// Git.
pub fn git() -> Tool {
    Tool::new("git", "Install Git and put it on the PATH.")
}

/// PowerShell 7 (`pwsh`).
pub fn pwsh() -> Tool {
    Tool::new(
        "pwsh",
        "Install PowerShell 7.5 or later (it brings .NET 9 or later) and put pwsh on the PATH: \
         https://learn.microsoft.com/powershell/scripting/install/installing-powershell",
    )
}

/// What `pwsh` reports about itself.
#[derive(Debug, PartialEq, Eq)]
pub struct PwshInfo {
    pub powershell: String,
    pub dotnet: String,
    pub sha3: bool,
}

const PWSH_PROBE: &str = "$PSVersionTable.PSVersion.ToString(); [Environment]::Version.ToString(); \
    [Security.Cryptography.SHA3_256]::IsSupported";

/// Parses the three lines of [`PWSH_PROBE`].
pub fn parse_pwsh_info(text: &str) -> Result<PwshInfo> {
    let mut lines = text.lines().map(str::trim);
    match (lines.next(), lines.next(), lines.next()) {
        (Some(powershell), Some(dotnet), Some(sha3)) => Ok(PwshInfo {
            powershell: powershell.to_owned(),
            dotnet: dotnet.to_owned(),
            sha3: sha3.eq_ignore_ascii_case("true"),
        }),
        _ => Err(Error::Failed(format!(
            "pwsh: unexpected version output: {text}"
        ))),
    }
}

pub fn pwsh_info() -> Result<PwshInfo> {
    let text = pwsh().text(&["-NoProfile", "-NonInteractive", "-Command", PWSH_PROBE])?;
    parse_pwsh_info(&text)
}

/// The generators need .NET 9 or later (PowerShell 7.5 or later) with SHA-3 support.
pub fn check_pwsh(info: &PwshInfo) -> Result<()> {
    let major: u32 = info
        .dotnet
        .split('.')
        .next()
        .and_then(|m| m.parse().ok())
        .unwrap_or(0);
    if major < 9 {
        return Err(Error::Prerequisite(format!(
            "pwsh {} runs on .NET {}; the generators need .NET 9 or later (PowerShell 7.5 or later)",
            info.powershell, info.dotnet
        )));
    }
    if !info.sha3 {
        return Err(Error::Prerequisite(format!(
            "pwsh {} (.NET {}) has no SHA-3 on this platform; crates/ers-verify/testvectors/generate.ps1 \
             needs it. .NET offers SHA-3 on Linux (OpenSSL 1.1.1 or later) and on Windows 11 / Server 2025, \
             not on macOS: run the generators on Linux or Windows",
            info.powershell, info.dotnet
        )));
    }
    Ok(())
}

/// PowerShell 7 with .NET 9 or later and SHA-3; prints the versions.
pub fn require_pwsh() -> Result<()> {
    let info = pwsh_info()?;
    println!(
        "PowerShell: {} (.NET {}, SHA-3 {})",
        info.powershell,
        info.dotnet,
        if info.sha3 {
            "supported"
        } else {
            "not supported"
        }
    );
    check_pwsh(&info)
}

/// The OpenSSL version that `generate.ps1` pins (`$OPENSSL_VERSION = '...'`).
pub fn pinned_openssl_version(generator: &str) -> Result<String> {
    generator
        .lines()
        .find_map(|l| l.strip_prefix("$OPENSSL_VERSION = '"))
        .and_then(|rest| rest.strip_suffix('\''))
        .map(str::to_owned)
        .ok_or_else(|| Error::Failed("generate.ps1 pins no $OPENSSL_VERSION".to_owned()))
}

/// The OpenSSL version that `generator` (a `generate.ps1`) pins; prints the version found and
/// stops unless it is exactly the pinned one.
pub fn require_pinned_openssl(openssl: &Openssl, generator: &Path) -> Result<()> {
    let found = openssl.version()?;
    println!("OpenSSL: {found} ({})", openssl.tool.name());
    check_pin(&found, generator)
}

/// Compares the OpenSSL version `found` with the pin of `generator`.
pub fn check_pin(found: &str, generator: &Path) -> Result<()> {
    let pinned = pinned_openssl_version(&read_text(generator)?)?;
    if found != pinned {
        return Err(Error::Prerequisite(format!(
            "the generators need exactly '{pinned}', found '{found}'. {}",
            crate::openssl::HINT
        )));
    }
    Ok(())
}

/// Java: `JAVA_HOME/bin/java`, otherwise `java` on the `PATH`.
pub fn java() -> Tool {
    let hint = "Install a JDK 11 or later and set JAVA_HOME or put java on the PATH.";
    match std::env::var_os("JAVA_HOME") {
        Some(home) => Tool::new(
            PathBuf::from(home)
                .join("bin")
                .join(format!("java{}", std::env::consts::EXE_SUFFIX)),
            hint,
        ),
        None => Tool::new("java", hint),
    }
}

/// The Bouncy Castle Java 1.87 jars (README.md, section *Cross-checks*) with their SHA-256.
pub const BC_JARS: [(&str, &str); 3] = [
    (
        "12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa",
        "bcprov-jdk18on-1.87.jar",
    ),
    (
        "a44be2660d72ed88673372b8cc2d53a25a5aaf27122fb803ed93f07147536aa1",
        "bcpkix-jdk18on-1.87.jar",
    ),
    (
        "af46dd381553fdc466cd0c18f8bf2144c7dbcb7337eee3e16cab15e96613ddf0",
        "bcutil-jdk18on-1.87.jar",
    ),
];

/// The directory with the jars: `ERS_BC_JAVA`, otherwise `~/tools/bc-java-1.87`.
pub fn bc_dir() -> PathBuf {
    crate::util::dir_from_env("ERS_BC_JAVA", "tools/bc-java-1.87")
}

/// Checks the jars by SHA-256 and returns the class path.
pub fn bc_classpath(openssl: &Openssl) -> Result<OsString> {
    let dir = bc_dir();
    let mut paths = Vec::new();
    for (sha256, name) in BC_JARS {
        let path = dir.join(name);
        if !path.is_file() {
            return Err(Error::Prerequisite(format!(
                "{} not found. Set ERS_BC_JAVA to the directory with bcprov-, bcpkix- and \
                 bcutil-jdk18on-1.87.jar (Maven Central, org.bouncycastle; SHA-256 in README.md, section *Cross-checks*)",
                path.display()
            )));
        }
        let actual = openssl.sha256_file(&path)?;
        if actual != sha256 {
            return Err(Error::Prerequisite(format!(
                "{}: SHA-256 {actual}, expected {sha256} (README.md, section *Cross-checks*)",
                path.display()
            )));
        }
        println!("{name}: OK ({sha256})");
        paths.push(path);
    }
    std::env::join_paths(paths).map_err(|e| Error::Failed(format!("class path: {e}")))
}

/// The unpacked ERVerifyTool distribution: `ERS_ERVT`, otherwise `~/tools/ervt-dist`.
pub fn ervt_dir() -> PathBuf {
    crate::util::dir_from_env("ERS_ERVT", "tools/ervt-dist")
}

/// `checktool` of the distribution (`checktool.bat` on Windows).
pub fn checktool(dir: &Path) -> PathBuf {
    let name = if cfg!(windows) {
        "checktool.bat"
    } else {
        "checktool"
    };
    dir.join("ErVerifyTool-cli-1.3.6-SNAPSHOT/bin").join(name)
}

/// SHA-256 of the configuration of README.md, section *Cross-checks*
pub const ERVT_CONFIG_SHA256: &str =
    "b4c7d7f32b239f863b9bf53b01891e7a15561fff26c9e6248dbbfef680738619";

/// `cargo xtask tools`: every tool of the tasks, where it is looked up and what it reports.
/// Informational; each task checks what it needs itself and stops with a clear message.
pub fn report() -> Result<()> {
    let line = |name: &str, status: String| println!("{name:<22} {status}");
    let shown = |r: Result<String>| match r {
        Ok(text) => text,
        Err(e) => format!("MISSING ({e})"),
    };

    println!("platform               {}", platform_triple());
    let pinned = read_text(&repo_root().join("rust-toolchain.toml"))?;
    let channel = pinned
        .lines()
        .find_map(|l| l.strip_prefix("channel = \""))
        .and_then(|c| c.strip_suffix('"'))
        .unwrap_or("?")
        .to_owned();
    let rustc = shown(Tool::new("rustc", "Install Rust with rustup.").version_line(&["--version"]));
    let status = if rustc.contains(&channel) {
        ""
    } else {
        " DIFFERS"
    };
    line(
        "rustc",
        format!("{rustc} (rust-toolchain.toml: {channel}){status}"),
    );
    line("git", shown(git().version_line(&["--version"])));

    println!("-- generators and reproduction check (cargo xtask repro)");
    line(
        "pwsh",
        match pwsh_info() {
            Ok(info) => {
                let verdict = match check_pwsh(&info) {
                    Ok(()) => "OK".to_owned(),
                    Err(e) => e.to_string(),
                };
                format!(
                    "{} (.NET {}, SHA-3 {}): {verdict}",
                    info.powershell, info.dotnet, info.sha3
                )
            }
            Err(e) => format!("MISSING ({e})"),
        },
    );
    let openssl = Openssl::new()?;
    let pinned = pinned_openssl_version(&read_text(&testvectors().join("generate.ps1"))?)?;
    line(
        "OpenSSL (ERS_OPENSSL)",
        match openssl.version() {
            Ok(found) if found == pinned => format!("{found}: OK"),
            Ok(found) => format!("{found}: the generators need '{pinned}'"),
            Err(e) => format!("MISSING ({e})"),
        },
    );

    println!("-- cross-checks and Bouncy Castle Java fixture (optional, local)");
    line("java", shown(java().version_line(&["-version"])));
    let jars: Vec<String> = BC_JARS
        .iter()
        .map(|(sha256, name)| {
            let path = bc_dir().join(name);
            match openssl.sha256_file(&path) {
                Ok(actual) if actual == *sha256 => format!("{name} OK"),
                Ok(_) => format!("{name} DIFFERS"),
                Err(_) => format!("{name} MISSING"),
            }
        })
        .collect();
    line(
        "Bouncy Castle Java",
        format!("{} ({})", jars.join(", "), bc_dir().display()),
    );
    let dir = ervt_dir();
    let config = dir.join("config/config.xml");
    let ervt = if !checktool(&dir).is_file() {
        format!("MISSING ({} not found)", checktool(&dir).display())
    } else {
        match openssl.sha256_file(&config) {
            Ok(actual) if actual == ERVT_CONFIG_SHA256 => "checktool and config.xml OK".to_owned(),
            Ok(_) => "config.xml DIFFERS from README.md, section *Cross-checks*".to_owned(),
            Err(_) => format!("MISSING ({} not readable)", config.display()),
        }
    };
    line("ERVerifyTool", format!("{ervt} ({})", dir.display()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pwsh_info() {
        let info = parse_pwsh_info("7.7.1\r\n11.0.1\r\nTrue\r\n").unwrap();
        assert_eq!(
            info,
            PwshInfo {
                powershell: "7.7.1".to_owned(),
                dotnet: "11.0.1".to_owned(),
                sha3: true
            }
        );
        assert!(check_pwsh(&info).is_ok());
        assert!(parse_pwsh_info("7.4.0\n").is_err());
    }

    #[test]
    fn rejects_old_dotnet_and_missing_sha3() {
        let old = parse_pwsh_info("7.4.6\n8.0.11\nTrue\n").unwrap();
        assert!(matches!(check_pwsh(&old), Err(Error::Prerequisite(_))));
        let mac = parse_pwsh_info("7.7.1\n11.0.1\nFalse\n").unwrap();
        match check_pwsh(&mac) {
            Err(Error::Prerequisite(m)) => assert!(m.contains("SHA-3"), "{m}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn reads_pinned_openssl_version() {
        let script = "x\n$OPENSSL_VERSION = 'OpenSSL 3.5.10 1 Dec 2026'\n";
        assert_eq!(
            pinned_openssl_version(script).unwrap(),
            "OpenSSL 3.5.10 1 Dec 2026"
        );
        assert!(pinned_openssl_version("no pin").is_err());
    }

    fn generator_pinning(dir: &crate::util::TempDir, version: &str) -> PathBuf {
        let generator = dir.path().join("generate.ps1");
        crate::util::write_file(
            &generator,
            format!("$OPENSSL_VERSION = '{version}'\n").as_bytes(),
        )
        .unwrap();
        generator
    }

    /// The pin comes from the file given, not from the working copy.
    #[test]
    fn the_pin_of_the_given_generator_counts() {
        let dir = crate::util::TempDir::new("pin").unwrap();
        let generator = generator_pinning(&dir, "OpenSSL 9.9.9 test");
        assert_eq!(check_pin("OpenSSL 9.9.9 test", &generator), Ok(()));
        assert!(matches!(
            check_pin("OpenSSL 3.5.10 1 Dec 2026", &generator),
            Err(Error::Prerequisite(_))
        ));
        assert!(check_pin("x", &dir.path().join("missing.ps1")).is_err());
    }

    /// The same with the version of a real OpenSSL. Needs an OpenSSL on the `PATH` or in
    /// `ERS_OPENSSL`; without one it reports itself as skipped (on the real standard error, which
    /// the test harness does not capture).
    #[test]
    fn the_pin_is_compared_with_the_real_openssl() {
        let openssl = Openssl::new().unwrap();
        let Ok(found) = openssl.version() else {
            let _ = std::io::Write::write_all(
                &mut std::io::stderr(),
                b"SKIPPED tools::tests::the_pin_is_compared_with_the_real_openssl: no OpenSSL\n",
            );
            return;
        };
        let dir = crate::util::TempDir::new("pin").unwrap();
        assert_eq!(
            require_pinned_openssl(&openssl, &generator_pinning(&dir, &found)),
            Ok(())
        );
        assert!(matches!(
            require_pinned_openssl(&openssl, &generator_pinning(&dir, "OpenSSL 0.0.0")),
            Err(Error::Prerequisite(_))
        ));
    }

    #[test]
    fn the_real_generator_pins_openssl() {
        let script = read_text(&testvectors().join("generate.ps1")).unwrap();
        assert!(
            pinned_openssl_version(&script)
                .unwrap()
                .starts_with("OpenSSL 3.5.10 ")
        );
    }

    #[test]
    fn platform_triple_names_the_os() {
        let triple = platform_triple();
        assert!(triple.starts_with(std::env::consts::ARCH), "{triple}");
    }
}
