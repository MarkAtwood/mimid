//! The C library's limits (clients/c/include/mimidfe_limits.h) are the
//! Rust crate's: each MFE_ constant, as the compiled program prints it,
//! equals the mimid-frontend constant of the same name, and the header
//! defines no MFE_ constant this test does not check.

use std::collections::BTreeMap;

use mimid_frontend::{
    BLOB_CHUNK_LEN, BOOT_LEN, FRAME_PREFIX_LEN, MAX_CAPABILITY_LEN, MAX_FRAME_LEN,
    MAX_FRONT_END_LEN, MAX_INSTANCE_LEN, MAX_KEY_LEN, MAX_LIST_LEN, MAX_RECORD_DEPTH,
    MAX_SCRAM_LEN, MAX_SECRET_LEN, OLDEST_VERSION, VERSION, cbor, flow,
};
use mimid_frontend_ctest::tool;

fn rust() -> BTreeMap<&'static str, String> {
    [
        ("VERSION", VERSION.to_string()),
        ("OLDEST_VERSION", OLDEST_VERSION.to_string()),
        ("FRAME_PREFIX_LEN", FRAME_PREFIX_LEN.to_string()),
        ("MAX_FRAME_LEN", MAX_FRAME_LEN.to_string()),
        ("BLOB_CHUNK_LEN", BLOB_CHUNK_LEN.to_string()),
        ("BOOT_LEN", BOOT_LEN.to_string()),
        ("MAX_INSTANCE_LEN", MAX_INSTANCE_LEN.to_string()),
        ("MAX_FRONT_END_LEN", MAX_FRONT_END_LEN.to_string()),
        ("MAX_SECRET_LEN", MAX_SECRET_LEN.to_string()),
        ("MAX_SCRAM_LEN", MAX_SCRAM_LEN.to_string()),
        ("MAX_KEY_LEN", MAX_KEY_LEN.to_string()),
        ("MAX_LIST_LEN", MAX_LIST_LEN.to_string()),
        ("MAX_CAPABILITY_LEN", MAX_CAPABILITY_LEN.to_string()),
        ("MAX_DEPTH", cbor::MAX_DEPTH.to_string()),
        ("MAX_RECORD_DEPTH", MAX_RECORD_DEPTH.to_string()),
        ("MAX_OUTSTANDING", flow::MAX_OUTSTANDING.to_string()),
        ("MAX_CONNECTIONS", flow::MAX_CONNECTIONS.to_string()),
        ("HELLO_TIMEOUT_S", flow::HELLO_TIMEOUT.as_secs().to_string()),
        ("MAX_SCRAM_SESSIONS", flow::MAX_SCRAM_SESSIONS.to_string()),
        (
            "SCRAM_SESSION_LIFETIME_S",
            flow::SCRAM_SESSION_LIFETIME.as_secs().to_string(),
        ),
        ("SOCKET_NAME", flow::SOCKET_NAME.to_owned()),
    ]
    .into_iter()
    .collect()
}

#[test]
fn every_c_limit_is_the_rust_one() {
    // Whole seconds: the C header can only say those.
    assert_eq!(flow::HELLO_TIMEOUT.subsec_nanos(), 0);
    assert_eq!(flow::SCRAM_SESSION_LIFETIME.subsec_nanos(), 0);
    let c: BTreeMap<String, String> = tool(&["limits"], &[])
        .lines()
        .map(|line| {
            let (name, value) = line.split_once('=').expect("NAME=value");
            (name.to_owned(), value.to_owned())
        })
        .collect();
    let rust: BTreeMap<String, String> =
        rust().into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
    assert_eq!(c, rust);
}

#[test]
fn the_header_defines_no_limit_left_unchecked() {
    let header = include_str!("../../../clients/c/include/mimidfe_limits.h");
    let defined: Vec<&str> = header
        .lines()
        .filter_map(|line| line.strip_prefix("#define MFE_"))
        .map(|rest| rest.split_whitespace().next().unwrap_or(""))
        .collect();
    let checked = rust();
    assert_eq!(defined.len(), checked.len(), "{defined:?}");
    for name in defined {
        assert!(checked.contains_key(name), "MFE_{name} is not checked");
    }
}
