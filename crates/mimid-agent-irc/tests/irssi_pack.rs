//! Offline conformance for the irssi MIMI verb pack.
//!
//! The Perl suite under `clients/irc/irssi/t` loads the real `mimi.pl`
//! against a stub `Irssi` package and uses the shared sent-line harness.
//! This wrapper runs it with the system Perl, so CI needs no irssi
//! installation and no network.  A missing Perl fails with an explicit
//! message rather than silently skipping the pack's only test.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn irssi_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../clients/irc/irssi")
}

#[test]
fn irssi_pack_perl_suite_passes() {
    let dir = irssi_dir();
    let test = dir.join("t/mimi.t");
    let script = dir.join("mimi.pl");
    for path in [&test, &script] {
        assert!(path.is_file(), "{} is missing", path.display());
    }

    let perl = std::env::var_os("PERL").unwrap_or_else(|| "perl".into());
    let output = Command::new(&perl)
        .arg(&test)
        .current_dir(&dir)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                panic!(
                    "perl was not found (PERL={perl:?}); install Perl 5 with the core \
                     Test::More and FindBin modules, or set PERL to its path"
                );
            }
            panic!("could not run {} with {perl:?}: {error}", test.display());
        });

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{} failed with {}\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
        test.display(),
        output.status,
    );
    assert!(
        stdout.contains("1.."),
        "{} produced no Test::More plan\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}",
        test.display()
    );
}
