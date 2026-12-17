//! Developer tasks of ers-verify, one entry point for what outsiders need to check the test
//! vectors and cross-checks: `cargo xtask <task>` (alias in .cargo/config.toml). Standard library
//! only; no dependency on ers-verify. See README.md, section *Developer tasks*.

mod bc_record;
mod cross_check;
mod openssl;
mod repro;
mod tools;
mod util;

use std::process::ExitCode;

use util::Error;

/// The usage text with the fixtures of the cross-checks.
fn help() -> String {
    let fixtures: Vec<&str> = cross_check::fixtures().iter().map(|f| f.name).collect();
    format!(
        "\
usage: cargo xtask <task>

tasks:
  repro [--rev <rev>]          regenerate every test vector in a throwaway checkout and compare
                               byte for byte (needs PowerShell 7.5+ and the pinned OpenSSL 3.5.10)
  cross-check <tool> <fixture> cross-check records with an independent implementation
                               tool: openssl | bc-java | ervt | all
                               fixture: {} | all
  bc-record [--check]          generate (or, with --check, verify) the Bouncy Castle Java fixture
                               (needs Java and OpenSSL for the jar checksums)
  tools                        show the tools the tasks use, their versions and locations

environment: ERS_OPENSSL (OpenSSL binary), JAVA_HOME, ERS_BC_JAVA (Bouncy Castle Java 1.87 jars),
             ERS_ERVT (ERVerifyTool distribution)
exit status: 0 success, 1 a check failed, 2 usage error, 3 a required tool is missing",
        fixtures.join(" | ")
    )
}

fn run(args: &[String]) -> Result<(), Error> {
    match args.split_first() {
        Some((task, rest)) => match task.as_str() {
            "repro" => repro::run(rest),
            "cross-check" => cross_check::run(rest),
            "bc-record" => bc_record::run(rest),
            "tools" if rest.is_empty() => tools::report(),
            "help" | "--help" | "-h" => {
                println!("{}", help());
                Ok(())
            }
            _ => Err(Error::Usage(format!(
                "unknown task '{}'\n{}",
                args.join(" "),
                help()
            ))),
        },
        None => Err(Error::Usage(help())),
    }
}

/// The exit status of an error.
fn exit_code(error: &Error) -> u8 {
    match error {
        Error::Failed(_) => 1,
        Error::Usage(_) => 2,
        Error::Prerequisite(_) => 3,
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(exit_code(&error))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_succeeds() {
        assert_eq!(run(&["help".to_owned()]), Ok(()));
    }

    #[test]
    fn unknown_or_missing_task_is_a_usage_error() {
        assert!(matches!(run(&[]), Err(Error::Usage(_))));
        assert!(matches!(run(&["build".to_owned()]), Err(Error::Usage(_))));
        assert!(matches!(
            run(&["tools".to_owned(), "x".to_owned()]),
            Err(Error::Usage(_))
        ));
    }

    #[test]
    fn help_lists_the_fixtures() {
        let text = help();
        assert!(text.contains("fixture: bc-java | all"));
    }

    #[test]
    fn exit_codes_are_distinct() {
        let codes = [
            exit_code(&Error::Failed(String::new())),
            exit_code(&Error::Usage(String::new())),
            exit_code(&Error::Prerequisite(String::new())),
        ];
        assert_eq!(codes, [1, 2, 3]);
    }
}
