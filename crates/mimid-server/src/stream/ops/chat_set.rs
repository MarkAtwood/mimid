//! `SetChatAccepted`: the record, in a Chat's `privateMetadata`, that a
//! device of the user accepted the Chat's room (decision mimid-1wgh.63),
//! so that the user's other devices join it
//! (draft-ietf-jmap-metadata-05 gave the property its shape).
//!
//! The record is the namespace [`ACCEPTED_NAMESPACE`], whose value is
//! `{"accepted": true}`; clearing it removes the namespace. Every other
//! namespace of the Chat's `privateMetadata` is kept as it is. A Chat the
//! account does not have is `notFound`; a `privateMetadata` that would
//! pass [`MAX_CHAT_PRIVATE_METADATA_LEN`] octets is `overQuota`
//! (decision mimid-1wgh.63 item 3). A write that changes nothing stores
//! nothing and moves no state.

use serde_json::{Map, Value, json};

use crate::store::{MetadataUpdate, Store};
use crate::stream::auth::Account;
use crate::stream::bus::{Change, ChangeBus};
use crate::stream::{OpError, Refusal};

/// The `privateMetadata` namespace of the accepted record (decision
/// mimid-1wgh.63), which `SetChatAccepted` writes and `ListChats`
/// reads. INVENTED, NOT FROM SPEC.
pub(crate) const ACCEPTED_NAMESPACE: &str = "mimid.reviewcommit.com";

/// The most octets of JSON a Chat's `privateMetadata` may take; a write
/// past it is `overQuota`. INVENTED, NOT FROM SPEC: the value (decision
/// mimid-1wgh.63 item 3).
pub const MAX_CHAT_PRIVATE_METADATA_LEN: usize = 16_384;

/// `serverFail` for an internal failure, logged here because its text
/// does not reach the client.
fn server_fail(
    account: &Account,
    chat_id: &str,
    error: &(dyn std::error::Error + 'static),
) -> OpError {
    tracing::error!(
        name: "chat_accepted_failed",
        account_id = account.account_id(),
        user = %account.user().as_str(),
        chat_id = %chat_id,
        error,
        "SetChatAccepted failed: internal error"
    );
    OpError::server_fail("internal error")
}

/// Whether `private`, a Chat's `privateMetadata`, records the Chat's room
/// as accepted.
pub(crate) fn is_accepted(private: &Map<String, Value>) -> bool {
    private
        .get(ACCEPTED_NAMESPACE)
        .is_some_and(|record| record.get("accepted") == Some(&Value::Bool(true)))
}

/// Records (`accepted`) or clears the accepted record of the account's
/// Chat `chat_id`: `Ok(())` or the refusal.
///
/// # Errors
///
/// `serverFail` if the store fails, or if the stored `privateMetadata`
/// is not a JSON object.
pub(crate) async fn set_accepted(
    store: &Store,
    bus: &ChangeBus,
    account: &Account,
    chat_id: &str,
    accepted: bool,
) -> Result<Result<(), Refusal>, OpError> {
    let outcome = store
        .update_chat_private_metadata(account.user().as_str(), chat_id, |stored| {
            change(stored, accepted)
        })
        .await
        .map_err(|e| server_fail(account, chat_id, &e))?;
    Ok(match outcome {
        MetadataUpdate::Written => {
            bus.publish(Change::ChatMetadata {
                user_uri: account.user().as_str().to_owned(),
            });
            Ok(())
        }
        MetadataUpdate::Unchanged => Ok(()),
        MetadataUpdate::Refused(Unchangeable::Refused(refusal)) => Err(refusal),
        MetadataUpdate::Refused(Unchangeable::Corrupt(error)) => {
            return Err(server_fail(account, chat_id, &error));
        }
        // A variant added later.
        _ => Err(Refusal::new("notFound")),
    })
}

/// Why [`change`] wrote nothing.
#[derive(Debug)]
enum Unchangeable {
    /// The request's refusal, for the client.
    Refused(Refusal),
    /// The stored `privateMetadata`, or the new one, is not a JSON
    /// object: the server's failure, logged, not the client's (bead
    /// mimid-hehk.154).
    Corrupt(serde_json::Error),
}

/// The new stored `privateMetadata` with the record set or cleared over
/// `stored`, `None` if it is unchanged, or why not.
fn change(stored: Option<&str>, accepted: bool) -> Result<Option<String>, Unchangeable> {
    let current: Map<String, Value> = match stored {
        None => Map::new(),
        // The schema stores only JSON objects.
        Some(text) => serde_json::from_str(text).map_err(Unchangeable::Corrupt)?,
    };
    let mut next = current.clone();
    if accepted {
        next.insert(ACCEPTED_NAMESPACE.to_owned(), json!({"accepted": true}));
    } else {
        next.remove(ACCEPTED_NAMESPACE);
    }
    if next == current {
        return Ok(None);
    }
    let text = serde_json::to_string(&next).map_err(Unchangeable::Corrupt)?;
    if text.len() > MAX_CHAT_PRIVATE_METADATA_LEN {
        return Err(Unchangeable::Refused(
            Refusal::new("overQuota").with_description(format!(
                "a Chat's privateMetadata may take at most {MAX_CHAT_PRIVATE_METADATA_LEN} octets"
            )),
        ));
    }
    Ok(Some(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_record_is_set_and_cleared_beside_other_namespaces() {
        let other = r#"{"example.com":{"x":1}}"#;
        let set = change(Some(other), true).unwrap().unwrap();
        let set: Value = serde_json::from_str(&set).unwrap();
        assert_eq!(
            set,
            json!({"example.com": {"x": 1}, ACCEPTED_NAMESPACE: {"accepted": true}})
        );
        assert!(is_accepted(set.as_object().unwrap()));
        let cleared = change(Some(&set.to_string()), false).unwrap().unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&cleared).unwrap(),
            json!({"example.com": {"x": 1}})
        );
        assert_eq!(change(Some(other), false).unwrap(), None);
        assert_eq!(change(None, false).unwrap(), None);
    }

    #[test]
    fn a_full_private_metadata_is_over_quota() {
        let filler = "x".repeat(MAX_CHAT_PRIVATE_METADATA_LEN);
        let stored = json!({"example.com": filler}).to_string();
        let Err(Unchangeable::Refused(refusal)) = change(Some(&stored), true) else {
            panic!("not refused");
        };
        assert_eq!(refusal.code, "overQuota");
    }

    /// A stored `privateMetadata` that does not parse is the server's
    /// failure, with serde's reason, not a refusal that drops it (bead
    /// mimid-hehk.154).
    #[test]
    fn a_damaged_private_metadata_is_a_failure_with_its_reason() {
        for stored in ["{not json", "[1, 2]"] {
            match change(Some(stored), true) {
                Err(Unchangeable::Corrupt(error)) => {
                    assert!(!error.to_string().is_empty(), "{stored}");
                }
                other => panic!("{stored}: {other:?}"),
            }
        }
    }
}
