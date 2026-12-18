//! `users remove <name>` and `users remove <name> --abandon`
//! (docs/design/multi-user-agent.md §6.1; bead mimid-vc8m.7.3). INVENTED,
//! NOT FROM SPEC, apart from how each room is left.
//!
//! The command's own process does all of it, whether or not a daemon runs:
//!
//! 1. It takes the state directory's removal lock
//!    ([`mimid_agent_core::StateLock::take_removal`]), then has the user
//!    disabled: by the daemon that holds the state directory, whose answer
//!    means that no task of its own holds the user's store, or by itself,
//!    holding the directory. Nobody enables a user while it holds the
//!    removal lock, so the user's MLS state has this process for its one
//!    owner until the end (module `lock` of mimid-agent-core).
//! 2. It opens the user's agent and takes the user out of every room the
//!    agent is in, reading what has arrived before each
//!    ([`mimid_agent_core::Agent::depart`]): with other members, the
//!    leave's Removes (protocol-07 §3.5); from a fixed-membership room, the
//!    removal of the user's clients (room-policy-04 §5). A room the user
//!    is only invited to holds their leaf since the inviter's Commit, so
//!    it is joined and left. Each is accepted by its hub before the next.
//! 3. It closes every room of this provider's hub that no member is left
//!    in.
//! 4. It deletes the hub's account, its tokens with it in the hub's one
//!    transaction, and then the user's blobs and rows
//!    ([`mimid_agent_store::remove::delete_user`]).
//!
//! A failure stops it, and the same command goes on from there. Nothing
//! records how far it came but what is there: a room left is `Leaving` or
//! `Left` in the agent's state, in the transaction that handles the hub's
//! acceptance; proposals sent without an answer are in the outbox and are
//! sent again with the same bytes, which the hub answers as before; a
//! closed room and a deleted account answer that they are gone. With the
//! account gone there is nothing to sign in with, so the rooms are not
//! looked at again: only this command's last step deletes it, and if
//! someone else did while rooms were left, the command says so.
//!
//! # Limitations
//!
//! - The rooms are those this agent is in. One that only another device
//!   of the user's is in is not left.
//! - A room made or an invite sent between the last look and the account's
//!   deletion is missed.
//! - The first room that cannot be left stops the command, and the rooms
//!   after it are not tried.
//! - In a room whose other members never commit again, the leave's Removes
//!   wait for ever, as for any leave.

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::Arc;
use std::time::SystemTime;

use mimid_agent_core::uri::{room_uri_domain, user_uri_domain};
use mimid_agent_core::write_gate::WriteGate;
use mimid_agent_core::{
    Agent, AgentError, RoomStatus, StateLock, StoredRooms, Tenant, rooms_at, with_causes,
};
use mimid_agent_store::blobs::{BlobStore, MIN_UNREFERENCED_AGE};
use mimid_agent_store::remove::delete_user;

use super::{Admin, UsersError, Writer, database, take_removal, write_disabled, writer};
use crate::config::Config;

/// The user being removed, disabled, with the locks that keep it so.
struct Removal<'a> {
    config: &'a Config,
    name: &'a str,
    tenant: Tenant,
    user_uri: String,
    /// The removal lock, which the user's agent is opened under.
    lock: Arc<StateLock>,
    /// Whether the daemon runs the other users while this removal deletes:
    /// then a young blob may be another user's store's.
    via_daemon: bool,
}

/// `users remove <name>`: the module documentation's steps.
///
/// # Errors
///
/// [`UsersError::NoAdmin`], [`UsersError::NoSuchUser`],
/// [`UsersError::Removing`], [`UsersError::DaemonRunning`] and the
/// daemon's refusal before anything is left; then
/// [`UsersError::NotRemoved`], which names the step and the room.
pub async fn remove(config: &Config, name: &str, out: &mut dyn Write) -> Result<(), UsersError> {
    remove_with(config, name, out, None).await
}

/// `users remove` from an operator's session on the running daemon (bead
/// mimid-9pkw): the same steps, with the daemon's own roster stopping the
/// user instead of an HTTP call to the daemon.
pub(crate) async fn remove_from_operator(
    config: &Config,
    name: &str,
    roster: &crate::daemon::Roster,
    out: &mut Vec<u8>,
) -> Result<(), UsersError> {
    remove_with(config, name, out, Some(roster)).await
}

async fn remove_with<W: Write + ?Sized>(
    config: &Config,
    name: &str,
    out: &mut W,
    roster: Option<&crate::daemon::Roster>,
) -> Result<(), UsersError> {
    let admin = Admin::of(config)?;
    let removal = Removal::begin(config, name, roster).await?;
    let has_account = admin
        .has_account(&removal.user_uri)
        .await
        .map_err(removal.stopped("asking the hub for its account"))?;
    if has_account {
        removal.leave_rooms(out).await?;
    } else {
        let rooms = unleft(&removal.rooms()?);
        if !rooms.is_empty() {
            return Err(removal.stopped("leaving its rooms")(
                UsersError::NoAccount { rooms },
            ));
        }
    }
    // Every room of this hub's the user is out of, not only those left
    // just now: a run before may have stopped between the two. The hub
    // refuses a room somebody is left in, which is most of them.
    let own = user_uri_domain(&removal.user_uri);
    for room in removal.rooms()?.rooms {
        if hub_of(&room.uri).as_deref() != own {
            continue;
        }
        let closed = admin
            .close_room(&room.uri)
            .await
            .map_err(removal.stopped(format!("closing {}", room.uri)))?;
        if closed {
            writeln!(out, "Closed {}: no member was left in it.", room.uri)?;
        }
    }
    admin
        .delete_account(&removal.user_uri)
        .await
        .map_err(removal.stopped("deleting its account on the hub"))?;
    let kept = removal.delete().await?;
    writeln!(
        out,
        "Removed {name} ({}): its account on the hub and every row of its own.",
        removal.user_uri
    )?;
    say_kept(out, kept)
}

/// `users remove <name> --abandon`: the user disabled and deleted without
/// leaving any room, for when the hub is gone or the user's state is past
/// leaving. What that leaves behind is written to `out` before the rows
/// that say it are deleted: the rooms the user's client stays a member of,
/// the rooms a hub holds with nobody left in them, and the hub's account
/// if it could not be deleted.
///
/// # Errors
///
/// [`UsersError::NoSuchUser`], [`UsersError::Removing`],
/// [`UsersError::DaemonRunning`], the daemon's refusal, and
/// [`UsersError::NotRemoved`] if the rows cannot be deleted. The hub's
/// answers are not among them.
pub async fn abandon(config: &Config, name: &str, out: &mut dyn Write) -> Result<(), UsersError> {
    abandon_with(config, name, out, None).await
}

/// `users remove <name> --abandon` from an operator's session on the
/// running daemon (bead mimid-9pkw).
pub(crate) async fn abandon_from_operator(
    config: &Config,
    name: &str,
    roster: &crate::daemon::Roster,
    out: &mut Vec<u8>,
) -> Result<(), UsersError> {
    abandon_with(config, name, out, Some(roster)).await
}

async fn abandon_with<W: Write + ?Sized>(
    config: &Config,
    name: &str,
    out: &mut W,
    roster: Option<&crate::daemon::Roster>,
) -> Result<(), UsersError> {
    let removal = Removal::begin(config, name, roster).await?;
    let user_uri = &removal.user_uri;
    let mut left = match removal.rooms() {
        Ok(stored) => left_behind(&stored, &removal.others_in()),
        Err(error) => vec![format!(
            "rooms that cannot be named, since the agent's state cannot be read: {}",
            with_causes(&error)
        )],
    };
    match Admin::of(config) {
        Ok(admin) => {
            match admin.rooms_of_only(user_uri).await {
                Ok(rooms) => left.extend(
                    rooms
                        .into_iter()
                        .filter(|room| !left.iter().any(|said| said.starts_with(&held(room))))
                        .map(|room| held(&room))
                        .collect::<Vec<_>>(),
                ),
                Err(error) => left.push(format!(
                    "perhaps rooms the hub still holds with no member left, which it could \
                     not be asked for: {}",
                    with_causes(&error)
                )),
            }
            if let Err(error) = admin.delete_account(user_uri).await {
                left.push(account_left(user_uri, &error));
            }
        }
        Err(error) => left.push(account_left(user_uri, &error)),
    }
    if left.is_empty() {
        writeln!(out, "Removing {name} ({user_uri}) leaves nothing behind.")?;
    } else {
        writeln!(out, "Removing {name} ({user_uri}) leaves behind:")?;
        for what in &left {
            writeln!(out, "  {what}")?;
        }
    }
    let kept = removal.delete().await?;
    writeln!(out, "Removed every row of {name}'s.")?;
    say_kept(out, kept)
}

impl<'a> Removal<'a> {
    /// Takes the removal lock and has the user disabled (step 1): through
    /// the daemon's own roster when the command runs in the daemon (bead
    /// mimid-9pkw), else through the CLI's state-lock-or-HTTP path.
    async fn begin(
        config: &'a Config,
        name: &'a str,
        roster: Option<&'a crate::daemon::Roster>,
    ) -> Result<Self, UsersError> {
        let path = database(config);
        let find = || -> Result<(Tenant, String), UsersError> {
            mimid_agent_core::users::named_at(&path, name)?
                .ok_or_else(|| UsersError::NoSuchUser(name.to_owned()))
        };
        find()?;
        // Before the disable: an enable that came first has ended when the
        // disable is answered, and none comes after.
        let lock = Arc::new(take_removal(config)?);
        let (tenant, user_uri) = find()?;
        let via_daemon = match roster {
            Some(roster) => {
                roster.set_disabled(name, true).await?;
                true
            }
            None => {
                let writer = writer(config)?;
                write_disabled(config, &writer, name, true).await?;
                matches!(writer, Writer::Daemon(_))
            }
        };
        Ok(Self {
            config,
            name,
            tenant,
            user_uri,
            lock,
            via_daemon,
        })
    }

    /// [`UsersError::NotRemoved`] at `at`, for `map_err`.
    fn stopped<E: Into<UsersError>>(&self, at: impl Into<String>) -> impl FnOnce(E) -> UsersError {
        let (name, at) = (self.name.to_owned(), at.into());
        move |source| UsersError::NotRemoved {
            name,
            at,
            source: Box::new(source.into()),
        }
    }

    /// What the user's agent last saved of its rooms.
    fn rooms(&self) -> Result<StoredRooms, UsersError> {
        rooms_at(&database(self.config), &self.tenant)
            .map_err(self.stopped("reading which rooms it is in"))
    }

    /// Opens the user's agent and takes the user out of every room (step
    /// 2).
    async fn leave_rooms<W: Write + ?Sized>(&self, out: &mut W) -> Result<(), UsersError> {
        let opening = "signing in to leave its rooms";
        let live_token =
            mimid_agent_core::users::live_token_at(&database(self.config), &self.tenant)
                .map_err(self.stopped(opening))?;
        let agent_config =
            crate::daemon::agent_config(self.config, self.user_uri.clone(), live_token)
                .map_err(self.stopped(opening))?;
        let mut agent = Agent::open_for_held(agent_config, &self.tenant, Arc::clone(&self.lock))
            .await
            .map_err(self.stopped(opening))?;
        let left = match crate::daemon::configure(self.config, &mut agent, &mut true) {
            Ok(()) => self.leave_each(&mut agent, out).await,
            Err(error) => Err(self.stopped(opening)(error)),
        };
        agent.close().await;
        left
    }

    async fn leave_each<W: Write + ?Sized>(
        &self,
        agent: &mut Agent,
        out: &mut W,
    ) -> Result<(), UsersError> {
        loop {
            // What has happened first, the rest of the outbox with it, so
            // each room is left as the kind of room it is now. The events
            // stay in the journal, unacknowledged: the store takes them if
            // the user is enabled again instead.
            let stored = self.rooms()?;
            let next = unleft(&stored).into_iter().next();
            let (_events, _receipt) = agent.receive().await.map_err(self.stopped(match &next {
                Some(room) => format!("reading what has arrived, before leaving {room}"),
                None => "reading what has arrived".to_owned(),
            }))?;
            // Decision mimid-1wgh.375: the leaf is in that group already.
            if let Some(invite) = agent.invites().first().map(|invite| invite.number) {
                let room = match agent.invite_details(invite).await {
                    // Gone, and nothing to leave (bead mimid-hehk.279).
                    Err(AgentError::InviteDiscarded { .. }) => continue,
                    details => details.ok().and_then(|i| i.room),
                };
                let room = room.as_deref().unwrap_or(UNNAMED);
                agent
                    .join(invite)
                    .await
                    .map_err(self.stopped(format!("joining {room}, to decline an invite to it")))?;
                continue;
            }
            let stored = self.rooms()?;
            let Some(room) = active(&stored).next() else {
                // Only a Welcome still waiting for its tree is left now.
                return match unleft(&stored).first() {
                    Some(room) => Err(self.stopped(format!("leaving {room}"))(
                        UsersError::NoRatchetTree,
                    )),
                    None => Ok(()),
                };
            };
            let others = agent
                .depart(room)
                .await
                .map_err(self.stopped(format!("leaving {room}")))?;
            writeln!(out, "Left {room}.")?;
            let hub = hub_of(room);
            if !others && hub.as_deref() != user_uri_domain(&self.user_uri) {
                // Decision mimid-1wgh.375. The admin API is this provider's
                // hub's, and neither
                // protocol-07 nor room-policy-04 has a way to ask another
                // hub to close a room. The room is left, so the next run
                // goes on.
                return Err(self.stopped(format!("closing {room}"))(
                    UsersError::HeldElsewhere {
                        room: room.to_owned(),
                        hub: hub.unwrap_or_else(|| "another provider".to_owned()),
                    },
                ));
            }
        }
    }

    /// Whether a client of another user is in each room's group, by the
    /// groups in the database; empty if they cannot be read.
    fn others_in(&self) -> BTreeMap<String, bool> {
        let groups =
            mimid_agent_core::groups::describe_groups(&database(self.config), Some(self.name))
                .unwrap_or_default();
        groups
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|group| {
                let others = group["members"]
                    .as_array()?
                    .iter()
                    .any(|member| member["identity"].as_str() != Some(&self.user_uri));
                Some((group["room"].as_str()?.to_owned(), others))
            })
            .collect()
    }

    /// Deletes the user's blobs and rows (step 4): how many blobs a
    /// running daemon's other users may be about to name were kept.
    async fn delete(&self) -> Result<usize, UsersError> {
        let path = database(self.config);
        let blobs = BlobStore::open_with_access(
            self.config.state_dir.join(crate::BLOBS_DIR),
            self.config.world_access(),
        )
        .map_err(self.stopped("deleting its blobs"))?;
        let now = SystemTime::now();
        let stored_by = if self.via_daemon {
            // A store of the daemon's names a blob in the save after it
            // wrote the file, so a young file may be another user's too.
            now.checked_sub(MIN_UNREFERENCED_AGE).unwrap_or(now)
        } else {
            now
        };
        WriteGate::of(&path)
            .with_turn(|| delete_user(&path, &self.tenant, &blobs, stored_by))
            .await
            .map_err(self.stopped("deleting its rows"))
    }
}

/// How a room nothing names is spoken of.
const UNNAMED: &str = "a room whose name is not known";

/// The domain of the hub of `room`, lowercase.
fn hub_of(room: &str) -> Option<String> {
    room_uri_domain(room).map(str::to_ascii_lowercase)
}

/// The rooms the user is in and has not asked to leave.
fn active(stored: &StoredRooms) -> impl Iterator<Item = &str> {
    stored
        .rooms
        .iter()
        .filter(|room| room.status == RoomStatus::Active)
        .map(|room| room.uri.as_str())
}

/// The rooms whose group holds a leaf of the user's with no Remove of it
/// sent: the ones the user is in, and the ones they are invited to.
fn unleft(stored: &StoredRooms) -> Vec<String> {
    active(stored)
        .map(str::to_owned)
        .chain(
            stored
                .invites
                .iter()
                .map(|room| room.clone().unwrap_or_else(|| UNNAMED.to_owned())),
        )
        .collect()
}

/// `room`, held by its hub with nobody left in it.
fn held(room: &str) -> String {
    format!(
        "{room}: no member is left, and the hub{} still holds the room",
        hub_of(room).map_or_else(String::new, |hub| format!(" of {hub}"))
    )
}

/// A line for each room an abandoned user leaves something in.
fn left_behind(stored: &StoredRooms, others_in: &BTreeMap<String, bool>) -> Vec<String> {
    let mut left = Vec::new();
    for room in &stored.rooms {
        match (room.status, others_in.get(&room.uri)) {
            (RoomStatus::Left, _) => {}
            (_, Some(false)) => left.push(held(&room.uri)),
            // Its Removes are with the hub, for the next Commit.
            (RoomStatus::Leaving, _) => {}
            (RoomStatus::Active, _) => left.push(member_left(&room.uri)),
        }
    }
    for invite in &stored.invites {
        left.push(member_left(invite.as_deref().unwrap_or(UNNAMED)));
    }
    left
}

/// `room`, whose group keeps the user's leaf.
fn member_left(room: &str) -> String {
    format!("{room}: the user's client stays a member that will never update its keys")
}

/// The hub's account, which could not be deleted for `error`.
fn account_left(user_uri: &str, error: &UsersError) -> String {
    format!(
        "the hub's account for {user_uri} (mimid admin <hub config> delete-user {user_uri} \
         deletes it): {}",
        with_causes(error)
    )
}

fn say_kept<W: Write + ?Sized>(out: &mut W, kept: usize) -> Result<(), UsersError> {
    if kept > 0 {
        writeln!(
            out,
            "{kept} of its attachment files are less than an hour old and are kept, since the \
             running daemon may be storing them for another user; they go when an upload needs \
             the room."
        )?;
    }
    Ok(())
}
