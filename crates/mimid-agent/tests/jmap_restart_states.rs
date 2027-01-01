//! JMAP state strings across an agent restart (bead mimid-hehk.119).
//!
//! The JMAP objects live in memory and their change log starts empty at
//! each start, so a state string from before a restart names no point in
//! the new run's log. RFC 8620 §5.2: a server answers `/changes` with the
//! changes since `sinceState`, or `cannotCalculateChanges`; §5.6 says the
//! same of `/queryChanges`; §5.3: `/set` with an `ifInState` that "does
//! not match the current state" is `stateMismatch`.
//!
//! The scenario: alice's daemon makes a Chat with bob and posts to it;
//! bob's daemon receives it all, is stopped and started again on the same
//! state directory, and alice posts once more.
//!
//! Oracles:
//!
//! - `Message/changes` from bob's states of the first run is
//!   `cannotCalculateChanges`, both from a state older than the first run's
//!   messages (an early state, whose number the second run's counter has
//!   already passed) and from the state just before the stop (a number
//!   the second run's counter has not reached). Answering either with
//!   changes would leave out the first run's messages.
//! - `Message/queryChanges` from the first run's `queryState` is
//!   `cannotCalculateChanges`.
//! - `Message/set` with an `ifInState` of the first run's is
//!   `stateMismatch`, and with one of the second run's is not.
//! - A state that does not parse is `cannotCalculateChanges`.
//! - States of the second run work: `/changes` and `/queryChanges` from
//!   them name exactly alice's new message, and so does `/changes` from
//!   the `Message` state an EventSource `StateChange` carries.

#![forbid(unsafe_code)]

mod common;

use common::{ALICE, BOB, Client, Running, config, server};
use serde_json::{Value, json};

/// How many messages alice posts before bob's restart: more than the
/// second run makes before the `/changes` calls, so the first run's last
/// state is a number the second run's counter has not reached.
const BEFORE: usize = 6;
const AFTER: &str = "after the restart";

/// One method call; the whole first method response, `["error", {...},
/// "c0"]` included, which [`Client::call`] would panic on.
async fn respond(client: &Client, method: &str, mut args: Value) -> Value {
    args["accountId"] = json!(client.account);
    let (status, response) = client
        .post(&json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:chat"],
            "methodCalls": [[method, args, "c0"]],
        }))
        .await;
    assert_eq!(status, 200, "{response}");
    response["methodResponses"][0].clone()
}

/// Requires `response` to be the method-level error `kind`.
fn assert_error(response: &Value, kind: &str, what: &str) {
    assert_eq!(
        (&response[0], &response[1]["type"]),
        (&json!("error"), &json!(kind)),
        "{what}: {response}"
    );
}

async fn message_state(client: &Client) -> Value {
    client.call("Message/get", json!({"ids": []})).await["state"].clone()
}

async fn query_state(client: &Client, chat: &str) -> Value {
    client
        .call("Message/query", json!({"filter": {"chatId": chat}}))
        .await["queryState"]
        .clone()
}

/// Whether bob's records hold `n` messages from alice.
fn from_alice(store: &mimid_agent_store::Store, n: usize) -> bool {
    store
        .state()
        .messages()
        .values()
        .filter(|m| m.sender == mimid_agent_store::record::Sender::User(ALICE.to_owned()))
        .count()
        == n
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn states_from_before_a_restart_are_not_taken_for_the_new_run() {
    let dir = tempfile::tempdir().unwrap();
    let server = server(dir.path(), &[ALICE, BOB]).await;
    let alice = Running::start(&config(&server, ALICE, dir.path(), "any")).await;
    let bob_config = config(&server, BOB, dir.path(), "any");
    let bob = Running::start(&bob_config).await;
    let a = alice.client().await;
    let b = bob.client().await;

    // Before any of alice's messages.
    let early = message_state(&b).await;

    let contact = a.create("ChatContact", json!({"identity": BOB})).await;
    let chat_a = a
        .create(
            "Chat",
            json!({"kind": "group", "name": "restarted", "memberIds": [contact["id"]]}),
        )
        .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let chat_b = common::until_probe("bob's Chat of the room", &bob.store, || async {
        b.get("Chat", None)
            .await
            .into_iter()
            .find(|c| c["kind"] == json!("group"))
            .map(|c| c["id"].as_str().unwrap().to_owned())
    })
    .await;
    for i in 0..BEFORE {
        a.create(
            "Message",
            json!({"chatId": chat_a, "body": format!("before {i}"),
                   "sentAt": "2026-12-11T12:00:00Z"}),
        )
        .await;
    }
    common::until_store("alice's messages in bob's records", &bob.store, |s| {
        from_alice(s, BEFORE)
    })
    .await;

    // Just before the stop.
    let late = message_state(&b).await;
    let late_query = query_state(&b, &chat_b).await;
    bob.stop().await;

    let bob = Running::start(&bob_config).await;
    let b = bob.client().await;
    let fresh = message_state(&b).await;
    let fresh_query = query_state(&b, &chat_b).await;
    eprintln!("states: early {early}, late {late}, fresh {fresh}");

    // ifInState: the first run's is not this run's current state, even
    // where the two runs' counters stand at the same number.
    assert_error(
        &respond(&b, "Message/set", json!({"ifInState": early})).await,
        "stateMismatch",
        "an ifInState from before the restart",
    );
    let answer = respond(&b, "Message/set", json!({"ifInState": fresh})).await;
    assert_eq!(
        answer[0],
        json!("Message/set"),
        "this run's state: {answer}"
    );

    let mut events = b.events().await;
    a.create(
        "Message",
        json!({"chatId": chat_a, "body": AFTER, "sentAt": "2026-12-11T12:00:01Z"}),
    )
    .await;
    common::until_store("alice's message after the restart", &bob.store, |s| {
        from_alice(s, BEFORE + 1)
    })
    .await;
    let after = bob
        .store
        .state()
        .messages()
        .values()
        .find(|m| m.body == AFTER)
        .unwrap()
        .key
        .clone();

    // The first run's states.
    assert_error(
        &respond(&b, "Message/changes", json!({"sinceState": early})).await,
        "cannotCalculateChanges",
        "/changes from a state older than the first run's messages",
    );
    assert_error(
        &respond(&b, "Message/changes", json!({"sinceState": late})).await,
        "cannotCalculateChanges",
        "/changes from the first run's last state",
    );
    assert_error(
        &respond(
            &b,
            "Message/queryChanges",
            json!({"filter": {"chatId": chat_b}, "sinceQueryState": late_query}),
        )
        .await,
        "cannotCalculateChanges",
        "/queryChanges from the first run's queryState",
    );
    for nonsense in ["", "x", "-1", "nonsense-3"] {
        assert_error(
            &respond(&b, "Message/changes", json!({"sinceState": nonsense})).await,
            "cannotCalculateChanges",
            &format!("/changes from {nonsense:?}"),
        );
    }

    // This run's states.
    let changes = b
        .call("Message/changes", json!({"sinceState": fresh}))
        .await;
    assert_eq!(changes["created"], json!([after]), "{changes}");
    let changes = b
        .call(
            "Message/queryChanges",
            json!({"filter": {"chatId": chat_b}, "sinceQueryState": fresh_query}),
        )
        .await;
    let added: Vec<&Value> = changes["added"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| &item["id"])
        .collect();
    assert_eq!(added, [&json!(after)], "{changes}");

    // The EventSource's state is one of this run's too. `call` panics on
    // a method-level error, which `cannotCalculateChanges` is.
    let pushed = events.until_changed("Message").await;
    let state = pushed["changed"][&b.account]["Message"].clone();
    let changes = b
        .call("Message/changes", json!({"sinceState": state}))
        .await;
    assert_eq!(changes["oldState"], state, "{changes}");

    bob.stop().await;
    alice.stop().await;
}
