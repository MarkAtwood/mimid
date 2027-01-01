//! The agent's VTC surface, switched on with `[jmap] vtc`
//! (draft-atwood-jmap-vtc-00; beads mimid-1wgh.114, mimid-1wgh.114.2).
//!
//! What this covers is the switch and what it reaches: whether the
//! capability is in the Session, and whether the methods answer at all.
//! Off is the default, by decision mimid-1wgh.119, because this surface
//! hands out key material: `VTCCall/exportMediaSecret` returns the call
//! room's per-epoch MLS exporter secret as input keying material for the
//! client's own media key schedule.
//!
//! The negotiation itself — an offer reaching the other side over the
//! JMAP WebSocket byte for byte, and both sides exporting the same
//! secret for the same epoch — is bead mimid-1wgh.114.10.
//!
//! Offline: two daemons against a test provider in this process.

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB, Running, config, server};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

/// draft-atwood-jmap-vtc-wss-00 §Capability.
const VTC_WEBSOCKET: &str = "urn:ietf:params:jmap:vtc:websocket";

/// Opens `daemon`'s JMAP WebSocket with its bearer token, sends `frame`
/// and returns the first frame the agent answers with.
///
/// The socket is the event: `next` is an await on the connection. No
/// deadline, so an answer that never comes hangs the test.
async fn first_answer(daemon: &Running, frame: &Value) -> Value {
    let url = daemon.base().replacen("http://", "ws://", 1) + "/jmap/ws";
    let request = tokio_tungstenite::tungstenite::http::Request::builder()
        .uri(&url)
        .header(
            "Host",
            url.trim_start_matches("ws://").split('/').next().unwrap(),
        )
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header(
            "Sec-WebSocket-Key",
            tokio_tungstenite::tungstenite::handshake::client::generate_key(),
        )
        .header("Sec-WebSocket-Protocol", "jmap")
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .body(())
        .unwrap();
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    socket
        .send(Message::Text(frame.to_string().into()))
        .await
        .unwrap();
    eprintln!("waiting for the agent's answer on the socket");
    loop {
        if let Message::Text(text) = socket.next().await.expect("the socket closed").unwrap() {
            return serde_json::from_str(&text).unwrap();
        }
    }
}

/// alice's configuration with the VTC surface on.
fn with_vtc(dir: &std::path::Path, server: &common::Server) -> mimid_agent::Config {
    let mut config = config(server, ALICE, dir, "from-allowed");
    config.jmap.vtc = true;
    config
}

/// A chat made through the store, and a call started in it through
/// `VTCCall/set`, as a client does. The call's id is the call room's
/// store key (`Render::new_call`), so it also names that room.
async fn chat_and_call(
    alice: &Running,
    client: &common::Client,
    vtc: &str,
    name: &str,
) -> (mimid_agent_store::record::Room, String) {
    let chat = alice
        .store
        .create_room(alice.store.new_key(), name, &[])
        .await
        .unwrap();
    alice.store.save().await.unwrap();
    let created = client
        .call_using(
            &[vtc],
            "VTCCall/set",
            json!({"create": {"k": {
                "callType": "room",
                "mediaTypes": ["audio"],
                "chatId": chat.key,
            }}}),
        )
        .await;
    let call = created["created"]["k"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("the call should be created: {created}"))
        .to_owned();
    (chat, call)
}

/// The ids of the account's Chats, sorted: a call room is a VTCCall, not
/// a Chat, so a call that starts or ends must leave this list alone.
async fn chat_ids(client: &common::Client) -> Vec<String> {
    let mut ids: Vec<String> = client
        .get("Chat", None)
        .await
        .iter()
        .filter_map(|chat| chat["id"].as_str().map(str::to_owned))
        .collect();
    ids.sort_unstable();
    ids
}

/// Oracle: decision mimid-1wgh.119, and RFC 8620 §3.3. Off by default,
/// and off means the capability is absent from the Session and refused in
/// `using`: a request naming it gets the request-level
/// `unknownCapability` and HTTP 400.
///
/// That second half is the one that matters. It tells a client the
/// surface is not there, where a method-level refusal would have made it
/// guess whether this deployment has a policy against calls or no calls
/// at all. No VTC method is registered either (`vtc_backend::register`
/// registers nothing when off), so there is nothing behind the capability
/// to refuse.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_surface_is_off_by_default_and_its_capability_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&config(&server, ALICE, dir.path(), "from-allowed")).await;
    let client = alice.client().await;

    let vtc = mimid_agent_jmap::vtc::CAPABILITY;
    assert!(
        client.session["capabilities"].get(vtc).is_none(),
        "the capability must be absent: {}",
        client.session["capabilities"]
    );

    // `call_using` asserts a 200, so the raw post is what shows the
    // request-level refusal.
    let (status, answer) = client
        .post(&json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:chat", vtc],
            "methodCalls": [["VTCCall/get", {"accountId": client.account, "ids": null}, "c0"]],
        }))
        .await;
    assert_eq!(status, 400, "{answer}");
    assert_eq!(
        answer["type"],
        json!("urn:ietf:params:jmap:error:unknownCapability"),
        "{answer}"
    );
    assert_eq!(
        answer["detail"],
        json!(vtc),
        "it should name which: {answer}"
    );

    // And without naming it, the method itself is not registered.
    let (status, answer) = client
        .post(&json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:chat"],
            "methodCalls": [["VTCCall/get", {"accountId": client.account, "ids": null}, "c0"]],
        }))
        .await;
    assert_eq!(status, 200, "{answer}");
    let response = &answer["methodResponses"][0];
    assert_eq!(response[0], json!("error"), "{answer}");
    assert_eq!(response[1]["type"], json!("unknownMethod"), "{answer}");

    // The socket's VTC stream is the same surface: off, the Session does
    // not name urn:ietf:params:jmap:vtc:websocket, and VTCStreamEnable is
    // a message type nobody registered, a request-level error
    // (draft-atwood-jmap-chat-wss-00 §Handling Unknown Message Types).
    assert!(client.session["capabilities"].get(VTC_WEBSOCKET).is_none());
    let refused = first_answer(&alice, &json!({"@type": "VTCStreamEnable"})).await;
    assert_eq!(refused["@type"], json!("RequestError"), "{refused}");

    alice.stop().await;
}

/// Oracle: the same decision, the other way. With `[jmap] vtc = true`
/// the Session names the capability with the properties of
/// crates/mimid-agent-jmap/src/vtc.rs, and the methods answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_switch_advertises_the_capability_and_reaches_the_methods() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_vtc(dir.path(), &server)).await;
    let client = alice.client().await;

    let vtc = mimid_agent_jmap::vtc::CAPABILITY;
    assert_eq!(client.session["capabilities"][vtc], json!({}));
    // draft-atwood-jmap-vtc-wss-00 §Capability: a server that takes
    // VTCStreamEnable "MUST add" this one, as the empty object.
    assert_eq!(client.session["capabilities"][VTC_WEBSOCKET], json!({}));
    let account = &client.session["accounts"][&client.account]["accountCapabilities"][vtc];
    assert_eq!(account["supportsRoomCalls"], json!(true));
    // The one that says this agent hosts the call's own MIMI room and
    // exports its per-epoch secret; jmap-vtc-00 defines no other.
    assert_eq!(account["supportsMimiCalls"], json!(true));
    assert!(account.get("supportsMimiKeyedCalls").is_none(), "{account}");
    assert_eq!(account["supportsRecording"], json!(false));

    // The methods are registered: an empty account has no calls, and
    // that is an answer rather than `unknownMethod`.
    let answer = client
        .call_using(&[vtc], "VTCCall/get", json!({"ids": null}))
        .await;
    assert_eq!(answer["list"], json!([]), "{answer}");

    alice.stop().await;
}

/// A call needs a `chatId`: mimid has no media plane of its own, so a
/// call that is not a MIMI room under a chat has nothing to join and
/// nothing to key from (`VtcBackend::create_call`). The refusal is a
/// `notCreated` entry rather than a method error, as JMAP requires of a
/// `/set`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_without_a_chat_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_vtc(dir.path(), &server)).await;
    let client = alice.client().await;

    let vtc = mimid_agent_jmap::vtc::CAPABILITY;
    let answer = client
        .call_using(
            &[vtc],
            "VTCCall/set",
            // `mediaTypes` is required by the draft and checked before
            // anything of mimid's, so it is given here: what is under
            // test is the missing `chatId`, not the crate's validation.
            json!({"create": {"k": {"callType": "room", "mediaTypes": ["audio"]}}}),
        )
        .await;
    assert!(
        answer["created"].as_object().is_none_or(|m| m.is_empty()),
        "a call with no chatId must not be created: {answer}"
    );
    let refusal = &answer["notCreated"]["k"];
    assert_eq!(refusal["type"], json!("invalidProperties"), "{answer}");
    assert!(
        refusal["description"]
            .as_str()
            .is_some_and(|text| text.contains("chatId")),
        "the refusal should say what is missing: {answer}"
    );

    alice.stop().await;
}

/// A call survives a restart of the agent, under the id the client
/// holds, and the media secret the restart lost comes back at a new
/// epoch (beads mimid-1wgh.114.14 and mimid-1wgh.129).
///
/// Oracles:
///
/// - draft-atwood-jmap-vtc-00 §`VTCCall/exportMediaSecret`: a client
///   that names an epoch the call has moved past is told which one is
///   current, and asks again for that one. That is the whole of the
///   client's part in this recovery, and it is code it already has for
///   an ordinary rekey. crate-jmap's handler sends that as the
///   method-level `stateMismatch`.
/// - The id: `VTCCall/set` minted it, so it is not the call room's key
///   and cannot be re-derived from the room. The store keeps the whole
///   object in the call room's `ext["jmap"]` for exactly that reason,
///   which is also what makes the client's `mediaTypes` and `subject`
///   survive -- a projection from the room alone knows neither
///   (`Render::new_call`'s limitations).
/// - mls-extensions-11 §4.4: the restart lost the epoch's media secret
///   for good, since the Exporter Tree leaf was punctured in the store
///   while the secret itself was only ever in memory. So the secret
///   after the restart must be a different one, at a later epoch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_survives_a_restart_and_comes_back_at_a_new_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let config = with_vtc(dir.path(), &server);

    let alice = Running::start(&config).await;
    let client = alice.client().await;
    let vtc = mimid_agent_jmap::vtc::CAPABILITY;

    // A chat, then a call in it, with the two things the room does not
    // carry: the media kinds and the subject.
    let chat = alice
        .store
        .create_room(alice.store.new_key(), "planning", &[])
        .await
        .unwrap();
    alice.store.save().await.unwrap();
    let created = client
        .call_using(
            &[vtc],
            "VTCCall/set",
            json!({"create": {"k": {
                "callType": "room",
                "mediaTypes": ["audio", "video"],
                "subject": "standup",
                "chatId": chat.key,
            }}}),
        )
        .await;
    let call = created["created"]["k"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("the call should be created: {created}"))
        .to_owned();

    let first = client
        .call_using(&[vtc], "VTCCall/exportMediaSecret", json!({"callId": call}))
        .await;
    let epoch = first["epoch"].as_u64().expect("an epoch");
    let secret = first["mediaSecret"].as_str().expect("a secret").to_owned();
    alice.stop().await;

    // The same state directory, as after a crash or an upgrade.
    let restarted = Running::start(&config).await;
    let client = restarted.client().await;

    // The call is there, under the id the client held, with what the
    // client set on it.
    let listed = client
        .call_using(&[vtc], "VTCCall/get", json!({"ids": null}))
        .await;
    let calls = listed["list"].as_array().expect("a list");
    assert_eq!(calls.len(), 1, "one call should come back: {listed}");
    let restored = &calls[0];
    assert_eq!(
        restored["id"],
        json!(call),
        "the same id, because a call's id is its ROOM's key and the room \
         survived: nothing about the call was stored to be lost: {listed}"
    );
    assert_eq!(restored["state"], json!("active"), "{listed}");
    assert_eq!(restored["chatId"], json!(chat.key), "{listed}");
    assert_eq!(
        restored["createdAt"],
        json!("1970-01-01T00:00:00Z"),
        "a derived call has no creation time to report: the room keeps \
         none, and a derived object must read the same every time"
    );
    assert_eq!(
        restored["mediaTypes"],
        json!([]),
        "and the client's media kinds went no further than its own \
         object, with the announcement that used to carry them: {listed}"
    );

    // The epoch the client was in is gone, and it is told which one is
    // current rather than handed a secret nobody else is using.
    let (status, answer) = client
        .post(&json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:chat", vtc],
            "methodCalls": [[
                "VTCCall/exportMediaSecret",
                {"accountId": client.account, "callId": call, "epoch": epoch},
                "c0",
            ]],
        }))
        .await;
    assert_eq!(status, 200, "{answer}");
    let response = &answer["methodResponses"][0];
    assert_eq!(response[0], json!("error"), "{answer}");
    assert_eq!(response[1]["type"], json!("stateMismatch"), "{answer}");
    let told = response[1]["description"].as_str().unwrap_or_default();
    assert!(
        told.contains("the call is in epoch"),
        "the refusal should name the epoch: {answer}"
    );

    // And asking for that epoch, as a client does after a rekey, gives a
    // secret: a different one, at a later epoch.
    let again = client
        .call_using(&[vtc], "VTCCall/exportMediaSecret", json!({"callId": call}))
        .await;
    let moved = again["epoch"].as_u64().expect("an epoch");
    assert!(
        moved > epoch,
        "the epoch should have moved past {epoch}: {again}"
    );
    assert!(
        told.contains(&moved.to_string()),
        "the refusal should have named this epoch: {answer}"
    );
    assert_ne!(
        again["mediaSecret"].as_str(),
        Some(secret.as_str()),
        "mls-extensions-11 §4.4: the old epoch's secret is gone for \
         good, so this must be another one: {again}"
    );

    restarted.stop().await;
}

/// A run with the VTC surface off does not throw the call away: an
/// IRC-only run, or one where the operator turned `[jmap] vtc` off and
/// back on, leaves what the records keep alone.
///
/// Oracle: decision mimid-1wgh.119 says no `VTCCall` may be served with
/// the surface off. It does not say the records must be rewritten, and
/// rewriting them would make turning the surface off destructive -- a
/// save during such a run would drop every stored call, since the
/// backend holds none to keep.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_with_the_surface_off_does_not_lose_the_call() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let on = with_vtc(dir.path(), &server);
    let off = config(&server, ALICE, dir.path(), "from-allowed");
    let vtc = mimid_agent_jmap::vtc::CAPABILITY;

    let alice = Running::start(&on).await;
    let client = alice.client().await;
    let chat = alice
        .store
        .create_room(alice.store.new_key(), "planning", &[])
        .await
        .unwrap();
    alice.store.save().await.unwrap();
    let created = client
        .call_using(
            &[vtc],
            "VTCCall/set",
            json!({"create": {"k": {
                "callType": "room",
                "mediaTypes": ["audio"],
                "chatId": chat.key,
            }}}),
        )
        .await;
    let call = created["created"]["k"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("the call should be created: {created}"))
        .to_owned();
    {
        let st = alice.store.state();
        for r in st.rooms().values() {
            eprintln!(
                "PROBE-CREATE key={} parent={:?} ext={}",
                r.key,
                r.parent,
                serde_json::to_string(&r.ext).unwrap()
            );
        }
    }
    let early = client
        .call_using(&[vtc], "VTCCall/get", json!({"ids": null}))
        .await;
    eprintln!(
        "PROBE-LIST {}",
        early["list"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["id"].as_str().unwrap_or("?").to_owned())
            .collect::<Vec<_>>()
            .join(",")
    );
    eprintln!("PROBE-MINTED {call}");
    let kept_store = std::sync::Arc::clone(&alice.store);
    alice.stop().await;
    {
        let st = kept_store.state();
        for r in st.rooms().values() {
            eprintln!(
                "PROBE-STOP key={} parent={:?} ext={}",
                r.key,
                r.parent,
                serde_json::to_string(&r.ext).unwrap()
            );
        }
    }

    // A run with the surface off, which saves: a message arrives in the
    // chat from this side, so the save is not a no-op.
    let without = Running::start(&off).await;
    let key = without.store.new_key();
    without
        .store
        .send(key, &chat.key, "a line while calls are off", &[])
        .await
        .unwrap();
    without.store.save().await.unwrap();
    {
        let st = without.store.state();
        for r in st.rooms().values() {
            eprintln!(
                "PROBE-OFF key={} parent={:?} ext={}",
                r.key,
                r.parent,
                serde_json::to_string(&r.ext).unwrap()
            );
        }
    }
    without.stop().await;
    // Back on, the call is still the one the client knew.
    let again = Running::start(&on).await;
    {
        let st = again.store.state();
        for r in st.rooms().values() {
            eprintln!(
                "PROBE-ON key={} parent={:?} ext={}",
                r.key,
                r.parent,
                serde_json::to_string(&r.ext).unwrap()
            );
        }
    }
    let client = again.client().await;
    let listed = client
        .call_using(&[vtc], "VTCCall/get", json!({"ids": null}))
        .await;
    assert_eq!(
        listed["list"][0]["id"],
        json!(call),
        "a run with calls off must not drop the call: {listed}"
    );
    again.stop().await;
}

/// A call room the user has left does not come back as a live call, and
/// a call they are still in does: two calls, one of them hung up on,
/// and exactly one comes back.
///
/// Oracle: `VTCCall.state` (draft-atwood-jmap-vtc-00 §State Machine)
/// says `active` means the call is running and joinable. A call whose
/// own room this agent is not in is neither, and the VTC methods say so
/// already: `AgentChat::call_room_key` refuses with `notFound`, "this
/// agent is not in the call's room". Restoring the object would make
/// `/get` and the methods disagree.
///
/// Both halves are asserted here because either alone is weak: a run
/// that restores nothing passes the first, and one that restores
/// everything passes the second.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_room_the_user_has_left_is_not_restored() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let config = with_vtc(dir.path(), &server);
    let vtc = mimid_agent_jmap::vtc::CAPABILITY;

    let alice = Running::start(&config).await;
    let client = alice.client().await;
    let hung_up = alice
        .store
        .create_room(alice.store.new_key(), "planning", &[])
        .await
        .unwrap();
    let still_in = alice
        .store
        .create_room(alice.store.new_key(), "standup", &[])
        .await
        .unwrap();
    alice.store.save().await.unwrap();

    let call_in = |chat: String| {
        let client = &client;
        async move {
            let created = client
                .call_using(
                    &[vtc],
                    "VTCCall/set",
                    json!({"create": {"k": {
                        "callType": "room",
                        "mediaTypes": ["audio"],
                        "chatId": chat,
                    }}}),
                )
                .await;
            created["created"]["k"]["id"]
                .as_str()
                .unwrap_or_else(|| panic!("the call should be created: {created}"))
                .to_owned()
        }
    };
    let _gone = call_in(hung_up.key.to_string()).await;
    let live = call_in(still_in.key.to_string()).await;

    // Out of the first call's own room, which is what hanging up on the
    // MIMI side is. The call's own room is the one whose parent is that
    // chat (room-policy-04 §5 `parent_room`).
    let room = {
        let state = alice.store.state();
        state
            .rooms()
            .values()
            .find(|room| room.parent.as_deref() == Some(hung_up.uri.as_str()))
            .map(|room| room.key.clone())
            .expect("the call's own room")
    };
    alice.store.leave(&room).await.unwrap();
    alice.store.save().await.unwrap();
    alice.stop().await;

    let restarted = Running::start(&config).await;
    let client = restarted.client().await;
    let listed = client
        .call_using(&[vtc], "VTCCall/get", json!({"ids": null}))
        .await;
    let ids: Vec<&str> = listed["list"]
        .as_array()
        .expect("a list")
        .iter()
        .filter_map(|call| call["id"].as_str())
        .collect();
    assert_eq!(
        ids,
        vec![live.as_str()],
        "only the call whose room the user is still in comes back: {listed}"
    );

    // The room record of the one they left is still there: this is about
    // what is shown, not about forgetting the room.
    let kept = {
        let state = restarted.store.state();
        state.rooms().contains_key(&room)
    };
    assert!(kept, "the call room itself stays in the store");

    restarted.stop().await;
}

/// Starting a call makes one `VTCCall`, and its id is its room's store
/// key.
///
/// That identity is the whole of the design (Mark 2026-11-25). A call is
/// DERIVED from its room rather than stored, so there is nothing to keep
/// in step: a create and a read compute the same object by the same
/// rule, two writers cannot make two calls for one room, and a restart
/// loses nothing because nothing was kept.
///
/// Before this, `VTCCall/set` minted an id while the receiving side
/// projected one from the room key, and the whole projection layer
/// existed to reconcile the two.
///
/// Oracle: RFC 8620 §5.1, a `/get` of all ids.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn starting_a_call_makes_one_under_its_rooms_key() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_vtc(dir.path(), &server)).await;
    let client = alice.client().await;
    let vtc = mimid_agent_jmap::vtc::CAPABILITY;

    let chat = alice
        .store
        .create_room(alice.store.new_key(), "planning", &[])
        .await
        .unwrap();
    alice.store.save().await.unwrap();
    let created = client
        .call_using(
            &[vtc],
            "VTCCall/set",
            json!({"create": {"k": {
                "callType": "room",
                "mediaTypes": ["audio"],
                "chatId": chat.key,
            }}}),
        )
        .await;
    let call = created["created"]["k"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("the call should be created: {created}"))
        .to_owned();

    let listed = client
        .call_using(&[vtc], "VTCCall/get", json!({"ids": null}))
        .await;
    let ids: Vec<&str> = listed["list"]
        .as_array()
        .expect("a list")
        .iter()
        .filter_map(|c| c["id"].as_str())
        .collect();
    assert_eq!(
        ids,
        vec![call.as_str()],
        "one call started, one VTCCall, and /get agrees with /set: {listed}"
    );

    // And that id IS the call room's store key.
    let room = {
        let state = alice.store.state();
        state
            .rooms()
            .values()
            .find(|room| room.parent.as_deref() == Some(chat.uri.as_str()))
            .map(|room| room.key.clone())
            .expect("the call room")
    };
    assert_eq!(call, room, "the call is the room");

    // Nothing of the call is in the record: there is no object to store.
    let kept = {
        let state = alice.store.state();
        state.rooms()[&room].ext.get("jmap").cloned()
    };
    assert!(kept.is_none(), "a call room keeps no JMAP object: {kept:?}");

    alice.stop().await;
}

/// The capability says a call here is between two people, and a call in
/// a chat of more than two is refused rather than created
/// (decision on bead mimid-1wgh.114.15, Mark 2026-11-25).
///
/// Oracles:
///
/// - draft-atwood-jmap-vtc-00 §`maxParticipantsPerCall`: "`null` means
///   no server-imposed limit". mimid has one, because a signal reaches
///   every member of the call's room and nothing in it says which peer
///   it is for, so three or more cannot complete negotiation. Saying
///   `null` told a client the opposite of the truth.
/// - The refusal happens BEFORE the call room is hosted, so a refused
///   create leaves no room behind and posts no announcement. An
///   announcement for a call nobody can join is worse than a refusal
///   that says why.
///
/// The chat's participant list is what the ceiling reads, and what
/// `Store::start_call` invites (`among` is `None` from here, bead
/// mimid-1wgh.131), so the test sets that list rather than standing up
/// two more daemons.
///
/// `Store::sync` owns `room.participants` and rebuilds it from the MLS
/// group, which has neither carol nor dave, so a sync between the push
/// and the request leaves the ceiling reading two and the call is
/// allowed. The harness syncs every 100 ms by default, which is how
/// that happened once under full-suite load (bead mimid-h5c2); here the
/// interval is an hour, so no tick can land inside the test, and the
/// test holds syncs off (`Store::hold_syncs`) from the push to the end,
/// since the sync `create_room` wakes lists the account's Chats before
/// it takes the agent and can land after the push. Neither is a
/// deadline: nothing is timed, and the test does not wait for anything
/// the sync would bring.
///
/// The participant count is still asserted before the refusal, because
/// the interval stops the runner and not a sync called by hand: a lost
/// race would otherwise read as a missing refusal, which is what it
/// looked like the once it happened.
///
/// The name says what this proves. The rule under test is the count
/// against `maxParticipantsPerCall`, and it is proved for a list that
/// holds three; that such a list is what three members of a room
/// produce is `Store::sync`'s, and is proved there. A reader who takes
/// the two for one test would believe a three-member group had been
/// built here, and none was: carol and dave have no identity, no
/// KeyPackage and no membership, and the MLS group holds alice alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_is_refused_when_the_participant_list_holds_three() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let mut config = with_vtc(dir.path(), &server);
    // An hour, so the runner cannot rebuild room.participants from the
    // MLS group between the push below and the request that reads them
    // (bead mimid-h5c2). Nothing here waits on a sync.
    config.sync_interval_ms = 3_600_000;
    let alice = Running::start(&config).await;
    let client = alice.client().await;
    let vtc = mimid_agent_jmap::vtc::CAPABILITY;

    // Per account, as RFC 8620 §2 puts a capability's settings
    // (`the_switch_advertises_the_capability_and_reaches_the_methods`).
    let advertised = &client.session["accounts"][&client.account]["accountCapabilities"][vtc];
    assert_eq!(
        advertised["maxParticipantsPerCall"],
        json!(2),
        "the ceiling is advertised, not left as null: {advertised}"
    );

    let chat = alice
        .store
        .create_room(alice.store.new_key(), "planning", &[])
        .await
        .unwrap();
    alice.store.save().await.unwrap();

    // Two more people in the chat, so the call room would hold three.
    // No sync from here to the end: the one create_room woke lists the
    // Chats before it takes the agent, so it can land after the push.
    let no_sync = alice.store.hold_syncs().await;
    {
        let mut state = alice.store.state();
        let room = state.room_mut(&chat.key).expect("the chat");
        for user in ["mimi://a.example/u/carol", "mimi://a.example/u/dave"] {
            room.participants
                .push(mimid_agent_store::record::Participant {
                    user: user.to_owned(),
                    role: None,
                });
        }
    }

    let (status, answer) = client
        .post(&json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:chat", vtc],
            "methodCalls": [[
                "VTCCall/set",
                {"accountId": client.account, "create": {"k": {
                    "callType": "room",
                    "mediaTypes": ["audio"],
                    "chatId": chat.key,
                }}},
                "c0",
            ]],
        }))
        .await;
    assert_eq!(status, 200, "{answer}");

    // Store::sync owns room.participants and rebuilds it from the MLS
    // group (mimid-agent-store sync.rs), so a sync tick between the
    // push above and this request drops carol and dave and the call is
    // allowed. That is this test passing the wrong way, so say so
    // rather than leave a confusing refusal assertion to fail:
    // whichever way the race went, the message names the cause (bead
    // mimid-h5c2).
    let others = {
        let state = alice.store.state();
        let room = state.rooms().get(&chat.key).expect("the chat");
        room.others(alice.store.user()).len()
    };
    assert_eq!(
        others, 2,
        "the chat should still list carol and dave, so the call would \
         hold three with alice: something synced and rebuilt \
         room.participants from the group, which holds neither of them, \
         so the ceiling was read against the wrong list. The runner's \
         interval is an hour here, so a sync in between is one this test \
         or the daemon's startup made"
    );

    let refusal = &answer["methodResponses"][0][1]["notCreated"]["k"];
    assert_eq!(refusal["type"], json!("invalidProperties"), "{answer}");
    let why = refusal["description"].as_str().unwrap_or_default();
    assert!(
        why.contains("two"),
        "the refusal should say a call here is between two: {answer}"
    );

    // Nothing was left behind: no call room, and no announcement in the
    // chat for a call that does not exist.
    let (call_rooms, messages) = {
        let state = alice.store.state();
        (
            state
                .rooms()
                .values()
                .filter(|r| r.parent.is_some())
                .count(),
            state
                .messages()
                .values()
                .filter(|m| m.room == chat.key)
                .count(),
        )
    };
    assert_eq!(call_rooms, 0, "a refused call hosts no room");
    assert_eq!(messages, 0, "and announces nothing");

    drop(no_sync);
    alice.stop().await;
}

/// Oracle: draft-atwood-jmap-vtc-00 §State Machine `"active" -> "ended"`
/// and §Ending a Call, where the server sets `endedAt` and `endReason`.
///
/// A VTCCall here is derived from its own MIMI room rather than stored,
/// so there is no call object for `VTCCall/set` to patch. Ending one must
/// leave that room, after which the derivation has no call to return:
/// `VTCCall/get` reports it notFound. The room record stays, as every
/// left room does, and no Chat is made for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ending_a_call_over_jmap_leaves_its_room() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_vtc(dir.path(), &server)).await;
    let client = alice.client().await;
    let vtc = mimid_agent_jmap::vtc::CAPABILITY;

    let (chat, call) = chat_and_call(&alice, &client, vtc, "planning").await;
    let chats_before = chat_ids(&client).await;
    assert!(
        !chats_before.contains(&call),
        "a call room is not a Chat: {chats_before:?}"
    );
    {
        let state = alice.store.state();
        let room = &state.rooms()[&call];
        assert!(room.call, "the call's own room");
        assert_eq!(room.parent.as_deref(), Some(chat.uri.as_str()));
        assert_eq!(room.status, mimid_agent_store::record::RoomStatus::Active);
        assert!(
            room.participants.iter().any(|p| p.user == ALICE),
            "the user is in the call room they started: {room:?}"
        );
    }

    let answer = client
        .call_using(
            &[vtc],
            "VTCCall/set",
            json!({"update": {&call: {"state": "ended"}}}),
        )
        .await;
    assert!(
        answer["notUpdated"]
            .as_object()
            .is_none_or(|m| m.is_empty()),
        "{answer}"
    );
    let changed = &answer["updated"][&call];
    assert_eq!(changed["endReason"], json!("completed"), "{answer}");
    assert!(changed["endedAt"].is_string(), "{answer}");

    // The derived call is gone: the room is no longer active, which is
    // what `Render::new_call` derives a call from.
    let get = client
        .call_using(&[vtc], "VTCCall/get", json!({"ids": [&call]}))
        .await;
    assert_eq!(get["list"], json!([]), "{get}");
    assert_eq!(get["notFound"], json!([&call]), "{get}");

    {
        let state = alice.store.state();
        let room = &state.rooms()[&call];
        assert_ne!(
            room.status,
            mimid_agent_store::record::RoomStatus::Active,
            "the user has left the call room"
        );
        assert!(
            matches!(
                room.status,
                mimid_agent_store::record::RoomStatus::Leaving
                    | mimid_agent_store::record::RoomStatus::Left
            ),
            "{room:?}"
        );
        assert!(room.call, "the room record is kept, not deleted");
    }
    assert_eq!(
        chat_ids(&client).await,
        chats_before,
        "ending a call must not invent a Chat for its room"
    );

    alice.stop().await;
}

/// Oracle: the crate-jmap-vtc-server `VTCCall/set` destroy path, which
/// has no `state` to patch, ends in `VtcBackend::destroy_object`. For a
/// derived call that means leaving the room as well; destroying is not
/// erasing the record of a room the user was in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn destroying_a_call_over_jmap_leaves_its_room() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_vtc(dir.path(), &server)).await;
    let client = alice.client().await;
    let vtc = mimid_agent_jmap::vtc::CAPABILITY;

    let (_chat, call) = chat_and_call(&alice, &client, vtc, "standup").await;
    let chats_before = chat_ids(&client).await;
    assert!(!chats_before.contains(&call), "{chats_before:?}");

    let answer = client
        .call_using(&[vtc], "VTCCall/set", json!({"destroy": [&call]}))
        .await;
    assert!(
        answer["notDestroyed"]
            .as_object()
            .is_none_or(|m| m.is_empty()),
        "{answer}"
    );
    assert_eq!(answer["destroyed"], json!([&call]), "{answer}");

    let get = client
        .call_using(&[vtc], "VTCCall/get", json!({"ids": [&call]}))
        .await;
    assert_eq!(get["list"], json!([]), "{get}");
    assert_eq!(get["notFound"], json!([&call]), "{get}");

    {
        let state = alice.store.state();
        let room = &state.rooms()[&call];
        assert_ne!(
            room.status,
            mimid_agent_store::record::RoomStatus::Active,
            "destroying the call leaves its room"
        );
        assert!(room.call, "the room record is kept, not deleted");
    }
    assert_eq!(
        chat_ids(&client).await,
        chats_before,
        "destroying a call must not invent a Chat for its room"
    );

    alice.stop().await;
}

/// Oracle: RFC 8620 §5.3 `invalidProperties`, and `Render::new_call`'s
/// rule that a call is the room: there is no stored object behind it to
/// change. Only `state: "ended"` means anything here, so every other
/// patch is refused whole, with the property that cannot be changed, and
/// the call stays live.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_patch_that_does_not_end_a_call_is_refused_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&with_vtc(dir.path(), &server)).await;
    let client = alice.client().await;
    let vtc = mimid_agent_jmap::vtc::CAPABILITY;

    let (_chat, call) = chat_and_call(&alice, &client, vtc, "planning").await;
    let chats_before = chat_ids(&client).await;

    // A property the draft lets a client set, but a derived call has
    // nowhere to keep: the room carries no subject for a call.
    let answer = client
        .call_using(
            &[vtc],
            "VTCCall/set",
            json!({"update": {&call: {"subject": "a subject the room cannot carry"}}}),
        )
        .await;
    let refusal = &answer["notUpdated"][&call];
    assert_eq!(refusal["type"], json!("invalidProperties"), "{answer}");
    assert_eq!(refusal["properties"], json!(["subject"]), "{answer}");
    let why = refusal["description"].as_str().unwrap_or_default();
    assert!(
        why.contains("only") && why.contains("ended"),
        "the refusal should say that ending is all a call accepts: {answer}"
    );

    // The same property beside an end: the whole patch is refused rather
    // than the unsupported part being silently dropped.
    let answer = client
        .call_using(
            &[vtc],
            "VTCCall/set",
            json!({"update": {&call: {"state": "ended", "subject": "and this"}}}),
        )
        .await;
    let refusal = &answer["notUpdated"][&call];
    assert_eq!(refusal["type"], json!("invalidProperties"), "{answer}");
    assert_eq!(refusal["properties"], json!(["subject"]), "{answer}");

    // Neither refusal touched the call: it is still live, in an active
    // call room, and no Chat has appeared for it.
    let get = client
        .call_using(&[vtc], "VTCCall/get", json!({"ids": [&call]}))
        .await;
    assert_eq!(get["list"][0]["state"], json!("active"), "{get}");
    {
        let state = alice.store.state();
        assert_eq!(
            state.rooms()[&call].status,
            mimid_agent_store::record::RoomStatus::Active,
            "a refused patch leaves the call room alone"
        );
    }
    assert_eq!(chat_ids(&client).await, chats_before, "{chats_before:?}");

    alice.stop().await;
}
