//! Compiles the C client library (clients/c) and the four programs the
//! tests run (clients/c/tests) with the cc crate: warnings are errors,
//! and AddressSanitizer and UndefinedBehaviorSanitizer are on where the
//! compiler has them and a program built with them runs. Nothing is
//! linked into a Rust crate: the programs are written to OUT_DIR and
//! named to the tests through `MFE_TOOL`, `MFE_LIVE`, `MFE_ALLOCFAIL`
//! (linked with a build of the library whose allocations it can fail) and
//! `MFE_ZERO` (an -O2 build whose allocator checks that credential buffers
//! are zero at free), what the sanitizer probe found through
//! `MFE_SANITIZERS`, and the compiler through `MFE_CC`.

use std::path::{Path, PathBuf};
use std::process::Command;

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("cargo sets {name}"))
}

/// Which allocation functions a build of the library calls.
#[derive(Clone, Copy)]
enum Allocator {
    /// The C library's.
    Plain,
    /// mfe_allocfail.c's, which can fail one allocation at a time.
    Failing,
    /// mfe_zero.c's, which also checks credential buffers at free.
    Zero,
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

/// Whether `compiler` links a program whose allocator calls can be
/// wrapped (`--wrap`), with the sanitizer flags it will use. mfe-zero needs
/// that: a preprocessor allocator would change what the compiler sees and
/// keep a memset before free alive.
fn links_wrapped_allocator(compiler: &cc::Tool, out: &Path, flags: &[&str]) -> bool {
    let source = out.join("wrap-probe.c");
    let program = out.join("wrap-probe");
    std::fs::write(
        &source,
        "#include <stdlib.h>\n\
         void *__real_malloc(size_t);\n\
         void *__real_calloc(size_t, size_t);\n\
         void *__real_realloc(void *, size_t);\n\
         void __real_free(void *);\n\
         void *__wrap_malloc(size_t);\n\
         void *__wrap_calloc(size_t, size_t);\n\
         void *__wrap_realloc(void *, size_t);\n\
         void __wrap_free(void *);\n\
         void *__wrap_malloc(size_t n) { return __real_malloc(n); }\n\
         void *__wrap_calloc(size_t n, size_t s) { return __real_calloc(n, s); }\n\
         void *__wrap_realloc(void *p, size_t n) { return __real_realloc(p, n); }\n\
         void __wrap_free(void *p) { __real_free(p); }\n\
         int main(void) { void *p = malloc(4); p = realloc(p, 8); free(p);\n\
                            p = calloc(1, 4); free(p); return p != NULL; }\n",
    )
    .expect("OUT_DIR is writable");
    let mut command = compiler.to_command();
    command.args(flags);
    for name in ["malloc", "calloc", "realloc", "free"] {
        command.arg(format!("-Wl,--wrap={name}"));
    }
    let result = command.arg(&source).arg("-o").arg(&program).output();
    match result {
        Ok(output) if output.status.success() => true,
        Ok(output) => {
            println!(
                "cargo:warning=mfe-zero's allocator wrap probe failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            false
        }
        Err(e) => {
            println!("cargo:warning=mfe-zero's allocator wrap probe did not run: {e}");
            false
        }
    }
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

    // The other library builds, each in a directory of its own, with their
    // allocations through a test program's functions. `zero` is optimised
    // even in a debug Cargo build: a memset before free is only dead at -O2.
    let compile =
        |files: &[PathBuf], allocator: Allocator, opt_level: Option<u32>| -> Vec<PathBuf> {
            let mut build = base(&c);
            for flag in &flags {
                build.flag(flag);
            }
            if let Some(level) = opt_level {
                build.opt_level(level);
            }
            match allocator {
                Allocator::Plain => {}
                Allocator::Failing => {
                    build.out_dir(out.join("allocfail"));
                    for (name, to) in [
                        ("malloc", "mfe_test_malloc"),
                        ("calloc", "mfe_test_calloc"),
                        ("realloc", "mfe_test_realloc"),
                    ] {
                        build.define(name, to);
                    }
                }
                Allocator::Zero => {
                    // No preprocessor renaming here: the compiler must
                    // see the free it may optimise a dead memset across.
                    // The link wraps the allocator after that (below).
                    // Distro GCCs also fortify memset at -O2, which calls
                    // __memset_chk; that is not the plain dead store the
                    // bug is about, so turn it off for this build.
                    build.out_dir(out.join("zero"));
                    build.flag_if_supported("-U_FORTIFY_SOURCE");
                    build.flag_if_supported("-D_FORTIFY_SOURCE=0");
                }
            }
            build.files(files).compile_intermediates()
        };
    let objects = compile(&library, Allocator::Plain, None);
    let failing = compile(&library, Allocator::Failing, None);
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
        let main = compile(&[c.join("tests").join(source)], Allocator::Plain, None);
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

    // mfe-zero: the library and its test at -O2, with the allocator wrapped
    // at link time so the compiler still sees free and removes a memset
    // before it. Where the linker cannot wrap, a program that says so is
    // built instead; the test reports the skip.
    let zero_path = out.join("mfe-zero");
    if links_wrapped_allocator(&compiler, &out, &flags) {
        let zero = compile(&library, Allocator::Zero, Some(2));
        let main = compile(
            &[c.join("tests").join("mfe_zero.c")],
            Allocator::Plain,
            Some(2),
        );
        let mut link = compiler.to_command();
        link.args(&flags);
        for name in ["malloc", "calloc", "realloc", "free"] {
            link.arg(format!("-Wl,--wrap={name}"));
        }
        let status = link
            .args(&zero)
            .args(&main)
            .arg("-o")
            .arg(&zero_path)
            .status()
            .expect("the C compiler runs");
        assert!(status.success(), "linking mfe-zero failed");
    } else {
        let source = out.join("mfe-zero-skip.c");
        std::fs::write(
            &source,
            "#include <stdio.h>\n\
             int main(void) {\n\
                 puts(\"mfe-zero: skipped (the linker has no --wrap)\");\n\
                 return 0;\n\
             }\n",
        )
        .expect("OUT_DIR is writable");
        let main = compile(&[source], Allocator::Plain, Some(2));
        let status = compiler
            .to_command()
            .args(&flags)
            .args(&main)
            .arg("-o")
            .arg(&zero_path)
            .status()
            .expect("the C compiler runs");
        assert!(status.success(), "linking mfe-zero skip failed");
    }
    println!("cargo:rustc-env=MFE_ZERO={}", zero_path.display());
    // tests/portability.rs compiles the library again, as for a target
    // without POSIX, with the same compiler.
    println!("cargo:rustc-env=MFE_CC={}", compiler.path().display());
    println!("cargo:rustc-env=MFE_SANITIZERS={which}");
    println!("cargo:rustc-env=MFE_ASAN_OPTIONS={asan_options}");
}
