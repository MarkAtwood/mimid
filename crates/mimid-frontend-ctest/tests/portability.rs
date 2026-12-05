//! The C library builds where there is no POSIX (bead mimid-wmdj.1.16;
//! decision mimid-1wgh.336 (a)): with `MFE_HAVE_FD` 0 it includes no
//! POSIX header and neither declares nor defines `mfe_conn_read_fd` and
//! `mfe_conn_write_fd`, and the rest of it is ISO C99.
//!
//! Two checks, both offline:
//!
//! - The build's own compiler with the macros that say Unix undefined
//!   (`-U__unix__` and the rest), and `<sys/socket.h>` and `<unistd.h>`
//!   replaced by headers that are an `#error`. This is a simulation: the
//!   C library and its headers are still glibc's, not Windows'. It shows
//!   that the library's own test of the target finds no POSIX there,
//!   and that no file includes the two POSIX headers then.
//! - A MinGW cross compiler (`x86_64-w64-mingw32-gcc`,
//!   `i686-w64-mingw32-gcc`), against the Windows headers, for each one
//!   on `PATH`. Skipped, and said so on stderr, for each one that is not.
//!
//! Each compiles every library source with the warnings of the build
//! script as errors, then a probe that requires `MFE_HAVE_FD` to be 0 and
//! declares the two descriptor calls' names with a conflicting type,
//! which fails to compile if `mimidfe.h` declares them.
//!
//! # Limitations
//!
//! - The simulation runs on Linux only: elsewhere the system headers
//!   depend on the macros it undefines.
//! - No MSVC check: there is no MSVC compiler here. MinGW's headers are
//!   not MSVC's, and `-std=c99 -pedantic` is GCC's reading of C99.
//! - Compiling is all: nothing built for Windows is linked or run.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

/// The C compiler the build script used.
const CC: &str = env!("MFE_CC");

/// clients/c.
fn c_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../clients/c")
}

/// The library's sources, as the build script compiles them.
fn library() -> Vec<PathBuf> {
    let c = c_dir();
    let mut files: Vec<PathBuf> = std::fs::read_dir(c.join("src"))
        .expect("clients/c/src")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "c"))
        .collect();
    files.sort();
    let vendor = c.join("vendor/tinycbor/src");
    files.push(vendor.join("cborencoder.c"));
    files.push(vendor.join("cborerrorstrings.c"));
    files
}

/// Compiles every library source and the probe with `compiler`, `extra`
/// before the usual flags, into `out`; panics with the compiler's output
/// on the first failure.
fn compile_without_posix(compiler: &str, extra: &[String], out: &Path) {
    let c = c_dir();
    let probe = out.join("probe.c");
    std::fs::write(
        &probe,
        "#include \"mimidfe.h\"\n\
         #if !defined(MFE_HAVE_FD) || MFE_HAVE_FD != 0\n\
         #error \"MFE_HAVE_FD is not 0\"\n\
         #endif\n\
         /* Conflicting types if mimidfe.h declares these. */\n\
         extern char mfe_conn_read_fd;\n\
         extern char mfe_conn_write_fd;\n\
         char mfe_conn_read_fd = 1;\n\
         char mfe_conn_write_fd = 2;\n\
         int mfe_probe(void);\n\
         int mfe_probe(void) { return mfe_conn_read_fd + mfe_conn_write_fd; }\n",
    )
    .expect("the temporary directory is writable");
    let mut sources = library();
    sources.push(probe);
    for (i, source) in sources.iter().enumerate() {
        let output = Command::new(compiler)
            .args(extra)
            .args([
                "-std=c99",
                "-pedantic",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wshadow",
                "-Wstrict-prototypes",
                "-Wmissing-prototypes",
                "-DCBOR_NO_FLOATING_POINT",
            ])
            .arg("-I")
            .arg(c.join("include"))
            .arg("-I")
            .arg(c.join("src"))
            .arg("-I")
            .arg(c.join("vendor/tinycbor/src"))
            .arg("-I")
            .arg(c.join("vendor/tinycbor/generated"))
            .arg("-c")
            .arg(source)
            .arg("-o")
            .arg(out.join(format!("{i}.o")))
            .output()
            .unwrap_or_else(|e| panic!("{compiler} runs: {e}"));
        assert!(
            output.status.success(),
            "{compiler} {extra:?} refuses {}:\n{}",
            source.display(),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// The library and the probe compile with the Unix macros undefined and
/// the two POSIX headers an `#error`.
#[cfg(target_os = "linux")]
#[test]
fn builds_without_posix_simulated() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let poisoned = dir.path().join("include");
    std::fs::create_dir_all(poisoned.join("sys")).expect("a directory");
    for header in ["sys/socket.h", "unistd.h"] {
        std::fs::write(
            poisoned.join(header),
            format!("#error \"{header} is included without POSIX\"\n"),
        )
        .expect("a header");
    }
    let mut extra: Vec<String> = [
        "__unix__",
        "__unix",
        "unix",
        "__linux__",
        "__linux",
        "linux",
        "__gnu_linux__",
    ]
    .iter()
    .map(|m| format!("-U{m}"))
    .collect();
    extra.push(format!("-I{}", poisoned.display()));
    compile_without_posix(CC, &extra, dir.path());
}

/// Where `name` is on `PATH`, if it is.
fn on_path(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())
}

/// The library and the probe compile against MinGW's Windows headers,
/// for each MinGW cross compiler on `PATH`.
#[test]
fn builds_with_mingw_where_installed() {
    for name in ["x86_64-w64-mingw32-gcc", "i686-w64-mingw32-gcc"] {
        let Some(compiler) = on_path(name) else {
            eprintln!("skipped: {name} is not on PATH, so no Windows build of clients/c");
            continue;
        };
        let dir = tempfile::tempdir().expect("a temporary directory");
        compile_without_posix(compiler.to_str().expect("a UTF-8 path"), &[], dir.path());
        eprintln!("{name}: clients/c builds for Windows");
    }
}
