//! A credential buffer is zero when the library frees it, in an
//! optimised build (bead mimid-hehk.86). `mfe-zero` is built at -O2 with a
//! test allocator around the library: every buffer the credential passes
//! through must be all zero at free. The `memset(p, 0, n); free(p);` this
//! replaced is a dead store there; ASan, which checks the allocation, cannot
//! see it. The test says so and skips where the linker cannot wrap the
//! allocator (the build probes for it).

use mimid_frontend_ctest::{ZERO, command};

#[test]
fn credential_buffers_are_zero_at_free_at_o2() {
    let output = command(ZERO).output().expect("mfe-zero runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "mfe-zero: {}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    assert!(
        stdout == "mfe-zero: ok\n" || stdout.starts_with("mfe-zero: skipped"),
        "mfe-zero printed {stdout:?}; stderr:\n{stderr}"
    );
    assert!(stderr.is_empty(), "mfe-zero: {stderr}");
}
