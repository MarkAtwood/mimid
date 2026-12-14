//! Compiles the C client library (clients/c) and the three programs the
//! tests run (clients/c/tests) with the cc crate: warnings are errors,
//! and AddressSanitizer and UndefinedBehaviorSanitizer are on where the
//! compiler has them and a program built with them runs. Nothing is
//! linked into a Rust crate: the programs are written to OUT_DIR and
//! named to the tests through `MFE_TOOL`, `MFE_LIVE` and
//! `MFE_ALLOCFAIL` (linked with a second build of the library whose
//! allocations it can fail), what the sanitizer probe found through
//! `MFE_SANITIZERS`, and the compiler through `MFE_CC`.

use std::path::{Path, PathBuf};
use std::process::Command;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("cargo sets {name}"))
}

/// The `.c` files directly in `dir`, sorted.
fn sources(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "c"))
        .collect();
    files.sort();
    files
}

/// A build of clients/c's sources with every warning an error.
fn base(c: &Path) -> cc::Build {
    let vendor = c.join("vendor/tinycbor");
    let mut build = cc::Build::new();
    build
        .cargo_metadata(false)
        .std("c99")
        .warnings(true)
        .extra_warnings(true)
        .warnings_into_errors(true)
        .include(c.join("include"))
        .include(c.join("src"))
        .include(vendor.join("src"))
        .include(vendor.join("generated"))
        .define("CBOR_NO_FLOATING_POINT", None);
    for flag in [
        "-pedantic",
        "-Wshadow",
        "-Wstrict-prototypes",
        "-Wmissing-prototypes",
    ] {
        build.flag_if_supported(flag);
    }
    build
}

/// Whether a program built with `flags` compiles, links and runs, with
/// `asan_options` in its environment.
fn runs(compiler: &cc::Tool, out: &Path, flags: &[&str], asan_options: &str) -> bool {
    let source = out.join("probe.c");
    let program = out.join("probe");
    std::fs::write(
        &source,
        "#include <stdlib.h>\nint main(void) { char *p = malloc(4); p[0] = 1; \
         int r = p[0] - 1; free(p); return r; }\n",
    )
    .expect("OUT_DIR is writable");
    let built = compiler
        .to_command()
        .args(flags)
        .arg(&source)
        .arg("-o")
        .arg(&program)
        .output()
        .is_ok_and(|o| o.status.success());
    built
        && Command::new(&program)
            .env("ASAN_OPTIONS", asan_options)
            .output()
            .is_ok_and(|o| o.status.success())
}

/// The sanitizer flags to use, what they are, and the ASAN_OPTIONS the
/// programs need.
fn sanitizers(compiler: &cc::Tool, out: &Path) -> (Vec<&'static str>, String, String) {
    const BOTH: &[&str] = &[
        "-fsanitize=address,undefined",
        "-fno-sanitize-recover=all",
        "-fno-omit-frame-pointer",
    ];
    const UNDEFINED: &[&str] = &["-fsanitize=undefined", "-fno-sanitize-recover=all"];
    if runs(compiler, out, BOTH, "detect_leaks=1") {
        return (
            BOTH.to_vec(),
            "address,undefined,leak".to_owned(),
            "detect_leaks=1:abort_on_error=1".to_owned(),
        );
    }
    if runs(compiler, out, BOTH, "detect_leaks=0") {
        return (
            BOTH.to_vec(),
            "address,undefined (LeakSanitizer does not run here)".to_owned(),
            "detect_leaks=0:abort_on_error=1".to_owned(),
        );
    }
    if runs(compiler, out, UNDEFINED, "") {
        return (
            UNDEFINED.to_vec(),
            "undefined (AddressSanitizer does not build or run here)".to_owned(),
            String::new(),
        );
    }
    (
        Vec::new(),
        "none (the compiler builds no sanitized program that runs here)".to_owned(),
        String::new(),
    )
}

fn main() {
    let manifest = PathBuf::from(env("CARGO_MANIFEST_DIR"));
    let c = manifest.join("../../clients/c");
    let out = PathBuf::from(env("OUT_DIR"));
    println!("cargo:rerun-if-changed={}", c.display());
    for var in ["CC", "CFLAGS"] {
        println!("cargo:rerun-if-env-changed={var}");
    }

    let compiler = base(&c).get_compiler();
    let (flags, which, asan_options) = sanitizers(&compiler, &out);
    if flags.len() < 3 {
        println!("cargo:warning=clients/c tests run without full sanitizers: {which}");
    }

    let vendor = c.join("vendor/tinycbor/src");
    let mut library = sources(&c.join("src"));
    library.push(vendor.join("cborencoder.c"));
    library.push(vendor.join("cborerrorstrings.c"));

    // `failing`: the library again, in a directory of its own, with its
    // allocations through mfe_allocfail.c's functions.
    let compile = |files: &[PathBuf], failing: bool| -> Vec<PathBuf> {
        let mut build = base(&c);
        for flag in &flags {
            build.flag(flag);
        }
        if failing {
            build.out_dir(out.join("allocfail"));
            for (name, to) in [
                ("malloc", "mfe_test_malloc"),
                ("calloc", "mfe_test_calloc"),
                ("realloc", "mfe_test_realloc"),
            ] {
                build.define(name, to);
            }
        }
        build.files(files).compile_intermediates()
    };
    let objects = compile(&library, false);
    let failing = compile(&library, true);
    for (program, source, var, objects) in [
        ("mfe-tool", "mfe_tool.c", "MFE_TOOL", &objects),
        ("mfe-live", "mfe_live.c", "MFE_LIVE", &objects),
        (
            "mfe-allocfail",
            "mfe_allocfail.c",
            "MFE_ALLOCFAIL",
            &failing,
        ),
    ] {
        let main = compile(&[c.join("tests").join(source)], false);
        let path = out.join(program);
        let status = compiler
            .to_command()
            .args(&flags)
            .args(objects)
            .args(&main)
            .arg("-o")
            .arg(&path)
            .status()
            .expect("the C compiler runs");
        assert!(status.success(), "linking {program} failed");
        println!("cargo:rustc-env={var}={}", path.display());
    }
    // tests/portability.rs compiles the library again, as for a target
    // without POSIX, with the same compiler.
    println!("cargo:rustc-env=MFE_CC={}", compiler.path().display());
    println!("cargo:rustc-env=MFE_SANITIZERS={which}");
    println!("cargo:rustc-env=MFE_ASAN_OPTIONS={asan_options}");
}
