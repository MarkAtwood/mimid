//! The refusal reason of decision mimid-1wgh.354, end to end (bead
//! mimid-1wgh.55.10): a request the hub refuses is sent to two hubs
//! started on the test's store, one speaking the #190 profile to the
//! sender's domain and one speaking protocol-07. The first must answer
//! `notAllowed` with the reason's URI as the only entry of
//! `update_response_extensions`, the second the same response in
//! protocol-07's bytes, with nothing added.
//!
//! A refusal writes nothing (`hub/update.rs`), so both hubs judge the
//! request against the state the test built, and the test's own hub can
//! go on using the store afterwards.

use std::collections::BTreeMap;
use std::sync::Arc;

use mimi_mls::tls_codec::{Deserialize, Serialize};
use mimi_mls::wire::AppDataDictionary;
use mimi_protocol::{RefusalReason, UpdateRequest, UpdateResult, UpdateRoomResponse, WireProfile};
use mimid_server::config::Domain;
use mimid_server::hub::Hub;
use mimid_server::store::Store;

use crate::common::{FixedClock, domain};

/// The prefix of mimid's reason URIs, as decision mimid-1wgh.55.2 names
/// it; written out here rather than taken from the code under test.
pub const REASON: &str = "tag:reviewcommit.com,2026:mimid:reason:";

/// A hub on `store` as [`crate::common::open_hub`] starts one.
pub async fn reopen(store: Store) -> Hub {
    Hub::open(store, domain(), Arc::new(FixedClock(1_700_000_000_000)))
        .await
        .unwrap()
}

/// [`assert_reason_with`] on hubs that [`reopen`] starts.
pub async fn assert_reason(
    store: &Store,
    room_id: &str,
    from: &Domain,
    request: &[u8],
    code: &str,
) {
    assert_reason_with(store, reopen, room_id, from, request, code).await;
}

/// Sends `request`, a protocol-07 UpdateRequest, from `from` for
/// `room_id` to two hubs `open` starts on `store`. In the #190 encoding,
/// to a hub that speaks it to `from`, it must be refused with the URI
/// [`REASON`]`code` and nothing else in `update_response_extensions`; to
/// a hub that speaks protocol-07 to `from`, the answer must be that same
/// response, byte for byte as protocol-07 encodes it.
pub async fn assert_reason_with(
    store: &Store,
    open: impl AsyncFn(Store) -> Hub,
    room_id: &str,
    from: &Domain,
    request: &[u8],
    code: &str,
) {
    let extended = open(store.clone())
        .await
        .with_wire_profiles(BTreeMap::from([(from.clone(), WireProfile::Extensions190)]));
    let draft07 = open(store.clone()).await;
    assert_eq!(draft07.wire_profile(from), WireProfile::Draft07);

    let body = UpdateRequest::tls_deserialize_exact(request)
        .unwrap()
        .encode(WireProfile::Extensions190, &AppDataDictionary::default())
        .unwrap();
    let answer = extended.update(room_id, from, &body).await.unwrap();
    let (response, extensions) =
        UpdateRoomResponse::decode(WireProfile::Extensions190, &answer).unwrap();
    assert_eq!(
        response.result,
        UpdateResult::NotAllowed,
        "{code}: {response:?}"
    );
    assert_eq!(extensions.dropped(), None, "{code}");
    assert_eq!(
        extensions.dictionary().entries().count(),
        1,
        "{code}: the reason alone"
    );
    let reason = RefusalReason::from_dictionary(extensions.dictionary())
        .map(|reason| reason.unwrap().as_str().to_owned());
    assert_eq!(reason, Some(format!("{REASON}{code}")), "{response:?}");

    let answer07 = draft07.update(room_id, from, request).await.unwrap();
    assert_eq!(
        answer07,
        response.tls_serialize_detached().unwrap(),
        "{code}: protocol-07 bytes"
    );
}
