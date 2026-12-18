//! What MLS holds, read out for an operator looking at their own agent
//! (bead mimid-1wgh.172.1.1). INVENTED, NOT FROM SPEC.
//!
//! `mimid-agent dump state` describes the agent's own row, and
//! `dump <table>` writes any table including OpenMLS's, whose values
//! mimi-mls codes as JSON. Neither says what the groups are: that needs
//! an [`Identity`] and a [`Member`] per group, which means OpenMLS,
//! which `mimid-agent-store` may not use. So the view is here, in the
//! crate that owns the MLS state, and the dump asks for it.
//!
//! What it gives, per group: the group ID, the room it belongs to, the
//! epoch, this device's own leaf index, whether this device is still a
//! member, and the members as leaf index and identity. The members are
//! the ratchet tree's content for anyone asking this question; the
//! tree's own TLS encoding is [`Member::ratchet_tree`] and is not here,
//! because an operator reading a dump wants to know who is in the room
//! and at which leaf, not to re-encode a tree.
//!
//! The marks are not here either, and that is not an omission: a
//! group's out-of-sync mark is the agent's row and not OpenMLS's, which
//! is why `Member::load` gives back a member that is never out of sync
//! (decision mimid-1wgh.4.61). `dump state` has both halves beside each
//! other.

use std::path::Path;

use mimi_mls::member::Member;
use mimi_mls::{Identity, Store};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};

use crate::users::UserId;
use crate::{AgentError, with_causes};

/// Every group in the database at `path`, as JSON.
///
/// The identity comes from the `agent_state` row, which holds the user
/// URI, the signature public key as hex and the MLS group ID of each
/// room. An empty array where that row is not there yet. `user` is the
/// `users.name` whose groups to describe; `None` for the database's one
/// user, refused when it has several (docs/design/multi-user-agent.md §5).
///
/// # Errors
///
/// [`AgentError`] if the database cannot be read or the identity it
/// names cannot be loaded.
pub fn describe_groups(path: &Path, user: Option<&str>) -> Result<Value, AgentError> {
    let state = read_state(path, user)?;
    let Some((user, user_uri, signature_public_key, group_rooms)) = state else {
        return Ok(json!([]));
    };
    let key = hex::decode(&signature_public_key).map_err(|_| AgentError::State {
        path: path.to_owned(),
        detail: "the agent_state row's signature_public_key is not hex".to_owned(),
        source: None,
    })?;
    let store = Connection::open(path)
        .and_then(|connection| {
            connection.busy_timeout(crate::state::BUSY_TIMEOUT)?;
            Ok(connection)
        })
        .map_err(|error| with_causes(&error))
        .and_then(|connection| {
            Store::from_connection_for(connection, user.mls_owner())
                .map_err(|error| with_causes(&error))
        })
        .map_err(|error| AgentError::State {
            path: path.to_owned(),
            detail: format!("the MLS store could not be opened: {error}"),
            source: None,
        })?;
    let identity =
        Identity::load(user_uri.as_bytes(), &key, store).map_err(|error| AgentError::State {
            path: path.to_owned(),
            detail: format!(
                "the identity the agent_state row names could not be loaded: {}",
                with_causes(&error)
            ),
            source: None,
        })?;
    let mut groups = Vec::new();
    for (group_id_hex, room) in group_rooms {
        let Ok(group_id) = hex::decode(&group_id_hex) else {
            continue;
        };
        // A group the row names but OpenMLS no longer holds is reported
        // as that, since the pair not matching is the thing an operator
        // is looking for.
        let value = match Member::load(&identity, &group_id) {
            Ok(member) => json!({
                "groupId": group_id_hex,
                "room": room,
                "epoch": member.epoch(),
                "ownLeafIndex": member.own_leaf_index(),
                "active": member.is_active(),
                "members": member
                    .members()
                    .into_iter()
                    .map(|(index, who)| json!({
                        "leafIndex": index,
                        "identity": String::from_utf8_lossy(&who).into_owned(),
                    }))
                    .collect::<Vec<Value>>(),
            }),
            Err(error) => json!({
                "groupId": group_id_hex,
                "room": room,
                "error": with_causes(&error),
            }),
        };
        groups.push(value);
    }
    Ok(Value::Array(groups))
}

/// The user's row, the user, the signature public key as hex, and each
/// group's ID with the room it belongs to.
type Named = (UserId, String, String, Vec<(String, String)>);

/// The user, the signature public key and the group IDs the one
/// `agent_state` row holds.
fn read_state(path: &Path, named: Option<&str>) -> Result<Option<Named>, AgentError> {
    let state = |detail: String| AgentError::State {
        path: path.to_owned(),
        detail,
        source: None,
    };
    // Read-write, because a reader of a database in a write-ahead log
    // needs its shared-memory file, which a read-only open will not
    // make; `query_only` keeps this from writing.
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|error| state(format!("the database could not be opened: {error}")))?;
    connection
        .pragma_update(None, "query_only", true)
        .map_err(|error| state(format!("query_only could not be set: {error}")))?;
    let rows: Vec<(i64, String)> = match named {
        Some(name) => connection
            .prepare(
                "SELECT agent_state.user_id, agent_state.record FROM agent_state
                 JOIN users ON users.id = agent_state.user_id WHERE users.name = ?1",
            )
            .and_then(|mut select| {
                select
                    .query_map([name], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect()
            }),
        None => connection
            .prepare("SELECT user_id, record FROM agent_state ORDER BY user_id LIMIT 2")
            .and_then(|mut select| {
                select
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect()
            }),
    }
    .map_err(|error| state(format!("the agent_state row could not be read: {error}")))?;
    let (user, record) = match rows.as_slice() {
        [] => return Ok(None),
        [(user, record)] => (UserId::new(*user), record),
        _ => {
            return Err(state(
                "the database holds more than one user's agent_state row: name one with \
                 --user <name>"
                    .to_owned(),
            ));
        }
    };
    let value: Value = serde_json::from_str(record)
        .map_err(|error| state(format!("the agent_state row is not JSON: {error}")))?;
    let user_uri = value["user_uri"].as_str().unwrap_or_default().to_owned();
    let key = value["signature_public_key"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let groups = value["group_rooms"]
        .as_object()
        .map(|map| {
            map.iter()
                .map(|(group, room)| (group.clone(), room.as_str().unwrap_or_default().to_owned()))
                .collect()
        })
        .unwrap_or_default();
    Ok(Some((user, user_uri, key, groups)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A row whose key or group ID is text but not hex is an error or a
    /// skipped group, never a panic: a hex digit pair cut through the
    /// middle of a two-octet character panicked (bead mimid-hehk.170).
    #[test]
    fn a_row_that_is_not_hex_is_refused_without_a_panic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sqlite");
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch("CREATE TABLE agent_state (user_id INTEGER, record TEXT)")
            .unwrap();
        let record = json!({
            "user_uri": "mimi://a.example/u/alice",
            "signature_public_key": "a\u{e9}b",
            "group_rooms": {},
        });
        connection
            .execute(
                "INSERT INTO agent_state VALUES (1, ?1)",
                [record.to_string()],
            )
            .unwrap();
        drop(connection);
        let error = describe_groups(&path, None).unwrap_err();
        assert!(error.to_string().contains("not hex"), "{error}");
    }
}
