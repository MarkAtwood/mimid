//! What the agent does with what arrives, and with the answers to what
//! it sent.
//!
//! [`Agent::receive`] is one pass: read what the server stored since
//! the last one, handle each message inside a write-gate turn, and
//! return the events with a receipt the caller acknowledges once it
//! has stored them. Nothing is acknowledged before it is handled, so
//! a crash between the two repeats the pass rather than losing it,
//! and the batch is the unit that makes a repeat safe.
//!
//! `finish_outbox` is the other half of the same argument. Every
//! outgoing message, Commit and set of proposals is written to the
//! outbox before it leaves and sent again with the same bytes after a
//! crash, never encrypted a second time
//! (docs/design/agent-frontends.md §3 step 10); the handlers under it
//! are how the hub's answer to each is applied, and how one that is
//! refused, expired or lost is settled rather than left half done.
//!
//! `incoming_mls` and the invite handling beside it are where a
//! message becomes MLS state: a Welcome staged against a ratchet tree
//! that may have to be fetched, a Commit applied or refused, a
//! proposal held until someone commits it.
//!
//! Split out of `agent.rs` under bead mimid-hehk.225. The methods are
//! unchanged; they are inherent methods of [`Agent`] wherever their
//! text lives, so this module adds nothing to the crate's surface and
//! rustdoc still shows them on the type.

use std::collections::BTreeSet;

use mimi_mls::member::{Incoming, Member, OutOfSync, Sender};
use mimi_mls::tls_codec::Deserialize;
use mimi_mls::wire::{ContentType, MLSMessage, RatchetTreeRepresentation, Welcome};
use mimi_protocol::component_id::ROOM_METADATA;
use mimi_protocol::components::apply_commit_op;
use mimi_protocol::{FanoutEvent, FanoutMessage, Frank, HandshakeBundle, UpdateRequest};
use tracing::Instrument;

#[cfg(feature = "fail-points")]
use super::FailPoint;
use super::{
    Agent, Batch, CommitWait, Event, Fetching, RequestKey, StagedInvite, TREE_FETCH_RETRY,
    WELCOME_HEADER, account_remains, bounded_take, commit_epoch, commit_rank, encode, forget_group,
    group_info_epoch, group_info_group_id, group_info_request, invites_full_problem, leaf_users,
    log_room_gap, merged_already, participants, proposal_wires, received, removed_events,
    room_access, room_of_group, users_of,
};
use crate::error::RequestOutcome;
use crate::journal::{self, Receipt};
use crate::lookup::{FetchFailure, Opened, RoomLookup};
use crate::provider::{Accepted, Fetched};
use crate::state::{Held, ReciprocalGrantState, RoomStatus};
use crate::uri::normalized_uri;
use crate::{AgentError, frank, outbox, with_causes, write_gate};

impl Agent {
    /// Reads what the server stored since the last poll and handles it:
    /// Welcomes become invites, Commits and proposals change the groups,
    /// application messages are decrypted. A member's leave proposals, or
    /// the hub's, are committed by the remaining member with the lowest
    /// leaf index at once, or by the next one after
    /// [`LEAVE_COMMIT_STAGGER`] per rank if nobody has (decision
    /// mimid-1wgh.214). A
    /// Welcome that came without its ratchet tree (`distributionService`)
    /// becomes an invite once the tree is fetched from the room's hub,
    /// after the Messages are handled (decision mimid-1wgh.81).
    ///
    /// First it sends again what an earlier attempt left in the outbox
    /// (module `outbox`). An entry that cannot be sent now holds back its
    /// own room only (decision mimid-1wgh.349): that room's later entries
    /// and the Messages of its Chat wait for a later call, which reads
    /// them again from the position before them, and every other room
    /// goes on. Messages this device sent are skipped, by the
    /// ids the provider named for them (findings log F18) or by digest,
    /// and so are Messages of a Chat up to the last one handled there.
    /// When the provider cannot give the changes since the last poll, it
    /// gives the Messages after the last one handled in each Chat
    /// (findings log F12).
    ///
    /// Returns every event not yet acknowledged, oldest first: those of
    /// earlier calls (and of [`Agent::join`] and [`Agent::leave`]) and the
    /// new ones. They are in the journal of the agent's database before
    /// they are returned and stay there until [`Agent::acknowledge`] or
    /// [`Agent::acknowledge_in`] with the [`Receipt`], so a caller that
    /// crashes before storing them gets them again (the module
    /// `journal`). Each server Message is handled in one transaction: the
    /// MLS secrets it consumes, its events in the journal and that it was
    /// handled commit together, or none of them does and it is handled
    /// again. [`Agent::poll`] acknowledges at once.
    ///
    /// # Errors
    ///
    /// The errors of reaching the server, and [`AgentError::Database`] if
    /// the database cannot be written; what the failed transaction did is
    /// rolled back, and the agent reads its state and groups again from
    /// the database. An item that cannot be handled is an
    /// [`Event::Problem`], not an error.
    ///
    /// [`LEAVE_COMMIT_STAGGER`]: crate::LEAVE_COMMIT_STAGGER
    pub async fn receive(&mut self) -> Result<(Vec<Event>, Receipt), AgentError> {
        let (events, receipt, more) = self.receive_inner(None).await?;
        debug_assert!(!more, "an unbounded receive left fetched messages");
        Ok((events, receipt))
    }

    /// [`Agent::receive`] of at most `max_deliveries` of the Messages one
    /// fetch brought, or `max_octets` of their bodies, whichever comes
    /// first; a single Message larger than `max_octets` is still handled
    /// whole. The third result says whether fetched Messages are still
    /// waiting: call again for the next batch, or use [`Agent::receive`]
    /// to take them all.
    ///
    /// The store uses this to bound the transaction that writes a
    /// catch-up round's records and acknowledges them
    /// (docs/design/multi-user-agent.md §5.2): each call returns the
    /// journal as it is then, with the receipt for it, so the caller can
    /// commit one batch's records with its acknowledgement before the
    /// next. A crash loses only what is in memory; the position is not
    /// advanced until the whole fetch is handled, so the rest comes again.
    ///
    /// `max_deliveries` and `max_octets` are raised to at least one.
    ///
    /// # Errors
    ///
    /// Those of [`Agent::receive`].
    pub async fn receive_bounded(
        &mut self,
        max_deliveries: usize,
        max_octets: usize,
    ) -> Result<(Vec<Event>, Receipt, bool), AgentError> {
        self.receive_inner(Some((max_deliveries.max(1), max_octets.max(1))))
            .await
    }

    /// [`Agent::receive`], or one bounded batch of it. `None` takes every
    /// Message of the fetch; `Some((deliveries, octets))` takes at most
    /// that many and leaves the rest in [`Agent::pending`].
    #[tracing::instrument(
        level = "debug",
        name = "agent_receive",
        skip_all,
        fields(fetched = tracing::field::Empty)
    )]
    async fn receive_inner(
        &mut self,
        limit: Option<(usize, usize)>,
    ) -> Result<(Vec<Event>, Receipt, bool), AgentError> {
        let _whole = crate::latency::ROUND_TRIP_RECEIVE.start();
        // What a crash or a lost answer left in the outbox goes first, so
        // a Commit of this device is merged before later Messages need its
        // epoch.
        let timed = crate::latency::ROUND_TRIP_FINISH_OUTBOX.start();
        let finished = self
            .finish_outbox()
            .instrument(tracing::debug_span!("finish_outbox"))
            .await;
        drop(timed);
        let mut held = match finished {
            Ok(held) => held,
            Err(error) => {
                // An accepted invite may already owe its grant even when
                // another entry could not be finished (decision
                // mimid-1wgh.369).
                Box::pin(self.flush_reciprocal_grants()).await;
                return Err(error);
            }
        };
        // Accepted invite Commits left their reciprocal grants ready in
        // their outbox transactions; this sends them now, outside any
        // transaction, and retries earlier ones whose answers were lost.
        Box::pin(self.flush_reciprocal_grants()).await;
        let recheck = self.recheck_certificates();
        if !recheck.is_empty() {
            self.deliver(recheck);
            self.save_now().await?;
        }
        // One fetch at a time: a bounded batch leaves the rest here, and
        // the next call handles it before fetching anything newer.
        let mut fetched = None;
        if self.pending.is_empty() {
            let since = self.state.message_state.clone();
            // A device that has never received and whose key nothing names
            // yet starts at the account's current position: what is stored
            // before it is the account's other devices' and rooms', which it
            // cannot open (`fromNow`, binary-live-stream.md §6.2; bead
            // mimid-1wgh.177.1.38).
            let from_now = self.state.is_fresh();
            // The fetch and the handling below are separate spans for the
            // same reason as the send's two halves: one is the provider's
            // answer, the other this agent's decryption and writes (bead
            // mimid-604m).
            let timed = crate::latency::ROUND_TRIP_FETCH.start();
            let fetched_now = self
                .provider
                .messages_since(since.as_deref(), &self.state.last_handled, from_now)
                .instrument(tracing::debug_span!("provider_fetch"))
                .await;
            drop(timed);
            let (state, messages) = fetched_now?;
            tracing::Span::current().record("fetched", messages.len());
            self.messages_fetched = self
                .messages_fetched
                .saturating_add(u64::try_from(messages.len()).unwrap_or(u64::MAX));
            fetched = Some((state, messages));
        }
        self.save_hello().await?;
        if let Some((state, messages)) = fetched {
            if messages
                .iter()
                .any(|message| !self.chat_rooms.contains_key(&message.chat))
            {
                self.read_chat_rooms(&messages).await?;
            }
            self.pending = messages.into();
            self.pending_state = Some(state);
        }
        let take = match limit {
            None => self.pending.len(),
            Some((max_deliveries, max_octets)) => {
                bounded_take(&self.pending, max_deliveries, max_octets)
            }
        };
        let messages: Vec<Fetched> = self.pending.iter().take(take).cloned().collect();
        // The Messages are handled in batches under the write gate
        // (`Agent::handle_fetched`), which stops before anything that
        // awaits: a leave Commit goes to the server between two
        // transactions, never inside one, and under no turn.
        let mut deferred = false;
        let mut next = 0;
        let mut resume = None;
        loop {
            // Each batch waits for its turn without blocking the thread.
            let turn = self.turn().await;
            match self.handle_fetched(
                turn,
                &messages,
                &mut next,
                resume.take(),
                &held,
                &mut deferred,
            )? {
                Fetching::Done => break,
                Fetching::Again => {}
                Fetching::Paused(room, handled) => {
                    let mut events = Vec::new();
                    self.maybe_commit_waiting(&room, &mut events).await;
                    // The room's Commit may have been left in the outbox
                    // by a lost answer. The held set was made before the
                    // batch, so add it now: later Messages of this fetch
                    // may need the epoch that Commit makes (bead
                    // mimid-hehk.272).
                    let queued = outbox::all(self.db())
                        .map_err(|e| self.dir.database_error("reading the outbox", e))?
                        .iter()
                        .any(|entry| entry.room == room);
                    if queued {
                        held.insert(room);
                    }
                    self.deliver(events);
                    self.save_now().await?;
                    resume = Some(handled);
                }
            }
        }
        // A leave stored outside a proposal bundle (a join's replay).
        if let Some(room) = self.deferred_commit.take() {
            let mut events = Vec::new();
            self.maybe_commit_waiting(&room, &mut events).await;
            self.deliver(events);
        }
        // Proposals the member ranked before this one has not committed
        // (decision mimid-1wgh.214).
        let mut events = Vec::new();
        self.commit_overdue(&mut events).await;
        if !events.is_empty() {
            self.deliver(events);
            self.save_now().await?;
        }
        self.send_unbinds().await?;
        self.fetch_trees().await?;
        self.recover_gaps().await?;
        // A room whose accepted Commit could not be merged tries to
        // resync itself once its backoff has run out (bead
        // mimid-hehk.272).
        self.resync_out_of_sync().await?;
        // With Messages left for a held room, the position stays before
        // them; those handled meanwhile are skipped when they come again
        // (`State::handled`, `State::last_handled`). A bounded batch also
        // leaves the position before the Messages still in `pending`.
        let finishing = take == self.pending.len();
        if !deferred && finishing {
            if let Some(state) = self.pending_state.take() {
                self.state.message_state = Some(state);
            }
            self.state.handled.clear();
        }
        let _turn = self.turn().await;
        self.remember_sent()?;
        let (events, receipt) = journal::read(self.db())
            .map_err(|e| self.dir.database_error("reading the journal", e))?;
        self.pending.drain(..take);
        if self.pending.is_empty() {
            self.pending_state = None;
        }
        Ok((events, receipt, !self.pending.is_empty()))
    }

    /// Reads the `roomId` of every Chat of the account into
    /// [`Agent::chat_rooms`], and records the Chats of `messages` that
    /// have none.
    async fn read_chat_rooms(&mut self, messages: &[Fetched]) -> Result<(), AgentError> {
        let chats = self.provider.handle().chats().await?;
        for chat in chats.all() {
            self.chat_rooms
                .insert(chat.id.clone(), Some(chat.room.clone()));
        }
        for message in messages {
            self.chat_rooms.entry(message.chat.clone()).or_insert(None);
        }
        Ok(())
    }

    /// Handles `messages` from `*next` on, the first of them from its
    /// FanoutMessage number `resume` if given, each one whole delivery,
    /// one batch of them to a transaction (module `write_gate`; bead
    /// mimid-vc8m.9), under `turn`, the write gate's turn the caller
    /// waited for. The batch is committed and the turn let go when
    /// [`write_gate::MAX_BATCH_DELIVERIES`] or
    /// [`write_gate::MAX_BATCH_OCTETS`] is reached, or when another
    /// writer waits for the gate (after the delivery under way, so only
    /// whole deliveries commit), and it returns [`Fetching::Again`]: the
    /// caller waits for a new turn, behind that writer, and calls again.
    /// It stops, the batch committed, at the end of `messages`
    /// ([`Fetching::Done`]), and where a Message's proposals may make
    /// this agent commit them: it returns that room and how many
    /// FanoutMessages of `messages[*next]` are handled
    /// ([`Fetching::Paused`]), for the caller to commit them, with no
    /// turn held and no transaction open, then call again.
    ///
    /// Each delivery is a savepoint within the batch: one that fails is
    /// rolled back alone, as a transaction of its own was before batches,
    /// the ones before it commit, and the error is returned. The
    /// Messages of a room in `held` are skipped, and `*deferred` set
    /// (decision mimid-1wgh.349).
    fn handle_fetched(
        &mut self,
        turn: write_gate::Turn,
        messages: &[Fetched],
        next: &mut usize,
        mut resume: Option<usize>,
        held: &std::collections::BTreeSet<String>,
        deferred: &mut bool,
    ) -> Result<Fetching, AgentError> {
        let mut turn = Some(turn);
        let mut batch: Option<Batch> = None;
        while let Some(Fetched { id, chat, body }) = messages.get(*next) {
            let from = resume.take();
            // Handled already: in this round, or in a Chat whose Messages
            // up to a later id are (Message ids sort in the order they
            // were stored, findings log F2), as when Messages come again
            // after cannotCalculateChanges (F12).
            if from.is_none()
                && (self.state.was_handled(chat, id)
                    || self
                        .state
                        .last_handled
                        .get(chat)
                        .is_some_and(|last| id <= last))
            {
                *next += 1;
                continue;
            }
            // The room of an outbox entry that could not be sent: its
            // Messages may need the epoch that entry's Commit makes, so
            // they wait for it, and this call's position is not kept, so
            // that a later call reads them again (decision
            // mimid-1wgh.349).
            if self
                .chat_rooms
                .get(chat)
                .and_then(Option::as_deref)
                .is_some_and(|room| held.contains(room))
            {
                *deferred = true;
                *next += 1;
                continue;
            }
            let from = from.unwrap_or(match &self.state.in_progress {
                Some((message, handled)) if message == id => *handled,
                _ => 0,
            });
            let mut open = match (batch.take(), turn.take()) {
                (Some(open), _) => open,
                (None, Some(turn)) => self.begin_batch(turn)?,
                // One batch to a call: the turn went with the first.
                (None, None) => return Ok(Fetching::Again),
            };
            #[cfg(feature = "fail-points")]
            if self.fail_point == Some(FailPoint::BatchCrash(open.deliveries)) {
                self.fail_point = None;
                // Nothing of the batch commits, as when the process dies.
                self.roll_back();
                return Err(AgentError::Invalid(format!(
                    "fail point: a crash after {} deliveries of a batch",
                    open.deliveries
                )));
            }
            // Scoped to the delivery, not the batch: a span entered across
            // the next delivery would time both.
            let handling = tracing::debug_span!("handle_message", message = %id);
            let handled = handling.in_scope(|| {
                let _timed = crate::latency::MLS_HANDLE.start();
                self.batch_step(|agent| {
                    #[cfg(feature = "fail-points")]
                    if agent.fail_point == Some(FailPoint::BatchFailure(open.deliveries)) {
                        agent.fail_point = None;
                        return Err(AgentError::Invalid(format!(
                            "fail point: delivery {} of a batch",
                            open.deliveries + 1
                        )));
                    }
                    agent.handle_message(id, chat, body, from)
                })
            });
            match handled {
                Err(error) => {
                    // The deliveries before this one stand.
                    self.end_batch(open)?;
                    return Err(error);
                }
                Ok(Some((room, handled))) => {
                    self.end_batch(open)?;
                    return Ok(Fetching::Paused(room, handled));
                }
                Ok(None) => {
                    *next += 1;
                    open.deliveries += 1;
                    open.octets = open.octets.saturating_add(body.len());
                    #[cfg(feature = "fail-points")]
                    {
                        self.deliveries += 1;
                        if let Some(hook) = self.delivery_hook.as_mut() {
                            hook(self.deliveries);
                        }
                    }
                    if open.deliveries >= write_gate::MAX_BATCH_DELIVERIES
                        || open.octets >= write_gate::MAX_BATCH_OCTETS
                        || self.gate.others_waiting()
                    {
                        self.end_batch(open)?;
                        if *next < messages.len() {
                            return Ok(Fetching::Again);
                        }
                    } else {
                        batch = Some(open);
                    }
                }
            }
        }
        if let Some(open) = batch {
            self.end_batch(open)?;
        }
        Ok(Fetching::Done)
    }

    /// Opens a batch's transaction under `turn`, as
    /// [`Agent::in_transaction`] opens one, its pre-save included.
    fn begin_batch(&mut self, turn: write_gate::Turn) -> Result<Batch, AgentError> {
        if !self.undelivered.is_empty() || !crate::state::is_saved(self.db(), &self.state) {
            self.save()?;
        }
        if !self.connection().is_autocommit() {
            // Left open by a step that panicked.
            self.roll_back();
        }
        self.connection()
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| self.dir.database_error("beginning a transaction", e))?;
        Ok(Batch {
            _turn: turn,
            deliveries: 0,
            octets: 0,
        })
    }

    /// Runs one delivery's `step` in a savepoint of the open batch, with
    /// a save after it. On an error the savepoint is rolled back and the
    /// state and groups are read again, as of the delivery before.
    fn batch_step<R>(
        &mut self,
        step: impl FnOnce(&mut Self) -> Result<R, AgentError>,
    ) -> Result<R, AgentError> {
        self.connection()
            .execute_batch("SAVEPOINT delivery")
            .map_err(|e| self.dir.database_error("beginning a delivery", e))?;
        let done = step(self).and_then(|value| {
            self.save()?;
            self.connection()
                .execute_batch("RELEASE delivery")
                .map_err(|e| self.dir.database_error("ending a delivery", e))?;
            Ok(value)
        });
        if done.is_err() {
            // A rollback that fails leaves the savepoint open and the
            // next write in a transaction it did not start, so it is
            // worth an event even though the caller already has the
            // error that got us here (bead mimid-hehk.224).
            if let Err(error) = self
                .connection()
                .execute_batch("ROLLBACK TO delivery; RELEASE delivery")
            {
                tracing::warn!(
                    name: "agent_delivery_rollback_failed",
                    error = &error as &dyn std::error::Error,
                    "a delivery could not be rolled back"
                );
            }
            self.reread();
        }
        done
    }

    /// Commits a batch's transaction, then lets the turn go; on a failure
    /// everything is rolled back and read again.
    fn end_batch(&mut self, batch: Batch) -> Result<(), AgentError> {
        let committed = self
            .connection()
            .execute_batch("COMMIT")
            .map_err(|e| self.dir.database_error("committing", e));
        if committed.is_err() {
            self.roll_back();
        }
        drop(batch);
        committed
    }

    /// Handles server Message `id` (`body`) from its FanoutMessage number
    /// `from` on, inside the caller's transaction: its events are
    /// delivered and it is marked handled, for [`Agent::batch_step`]'s
    /// save after it to write with the journal, once per delivery. When
    /// proposals may make this agent commit them, it stops there: the
    /// events so far are delivered, the position is kept in the state,
    /// and it returns the room and how many FanoutMessages are handled.
    fn handle_message(
        &mut self,
        id: &str,
        chat: &str,
        body: &[u8],
        from: usize,
    ) -> Result<Option<(String, usize)>, AgentError> {
        let mut events = Vec::new();
        // This device's own message or handshake: by the id the provider
        // named when it accepted it (findings log F18), in the Chat bound
        // to the room it was sent to (binary-live-stream.md §6.7), else by
        // digest.
        let chat_room = self.chat_rooms.get(chat).cloned().flatten();
        let own = self.state.is_own_id(chat_room.as_deref(), id) || self.provider.is_own(body);
        if !own {
            match FanoutMessage::decode_all(body) {
                Ok(fanouts) if !fanouts.is_empty() => {
                    for (i, fanout) in fanouts.into_iter().enumerate().skip(from) {
                        if let Some(room) = self.incoming(fanout, chat_room.clone(), &mut events)? {
                            self.deliver(events);
                            self.state.in_progress = Some((id.to_owned(), i + 1));
                            return Ok(Some((room, i + 1)));
                        }
                    }
                }
                _ => events.push(Event::Problem {
                    room: None,
                    description: format!(
                        "a stored Message of {} octets is not a FanoutMessage",
                        body.len()
                    ),
                }),
            }
        }
        #[cfg(feature = "fail-points")]
        if self.fail_point == Some(FailPoint::BeforeJournal) {
            self.fail_point = None;
            return Err(AgentError::Invalid(
                "fail point: after handling a Message, before its journal entries".to_owned(),
            ));
        }
        // Its events and that it was handled: by its Chat's last handled
        // id, which `handle_fetched` skips anything at or below, so a
        // catch-up does not grow a list of every Message it handled
        // (bead mimid-hehk.7). Only a Message of no Chat goes in
        // `handled`.
        // ponytail: a provider that names no Chat for its Messages (none
        // does that keeps to binary-live-stream.md §6.1, where `chatId`
        // names one) still grows `handled` by one per Message until the
        // end of the receive, so its catch-up stays quadratic; the
        // upgrade is a table row per handled id.
        self.deliver(events);
        if chat.is_empty() {
            self.state.mark_handled(chat, id);
        } else if self
            .state
            .last_handled
            .get(chat)
            .is_none_or(|last| id > last.as_str())
        {
            self.state
                .last_handled
                .insert(chat.to_owned(), id.to_owned());
        }
        self.state.in_progress = None;
        Ok(None)
    }

    /// Drops the events `receipt` delivered from the journal: the caller
    /// has stored them. Events found since stay.
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`] if the journal cannot be written; the
    /// events then come again.
    pub async fn acknowledge(&mut self, receipt: Receipt) -> Result<(), AgentError> {
        let _turn = self.turn().await;
        journal::remove(self.db(), &receipt)
            .map_err(|e| self.dir.database_error("acknowledging", e))
    }

    /// [`Agent::acknowledge`] inside `transaction`, which the caller has
    /// open on a connection of its own to the agent's database
    /// ([`Agent::database_path`]): the events leave the journal in the
    /// commit that stores them, and stay to come again if it rolls back.
    ///
    /// # Errors
    ///
    /// [`AgentError::Invalid`] if `transaction` is not on the agent's
    /// database, and [`AgentError::Database`] if the journal cannot be
    /// written.
    pub fn acknowledge_in(
        &mut self,
        receipt: Receipt,
        transaction: &rusqlite::Transaction<'_>,
    ) -> Result<(), AgentError> {
        if transaction.path().is_none() || transaction.path() != self.connection().path() {
            return Err(AgentError::Invalid(format!(
                "acknowledging in a transaction on {:?}, not on the agent's database",
                transaction.path()
            )));
        }
        // Only a receipt that names journal entries: a round that
        // delivered nothing, as when a sync runs before the live stream
        // has brought the message a test sent, has nothing to lose.
        #[cfg(feature = "fail-points")]
        if self.fail_point == Some(FailPoint::Acknowledge) && receipt.through > 0 {
            if self.acknowledge_pass > 0 {
                self.acknowledge_pass -= 1;
            } else {
                self.fail_point = None;
                return Err(AgentError::Invalid(
                    "fail point: acknowledging in the caller's transaction".to_owned(),
                ));
            }
        }
        journal::remove(self.tenant.on(transaction), &receipt)
            .map_err(|e| self.dir.database_error("acknowledging", e))
    }

    /// [`Agent::receive`] and [`Agent::acknowledge`] together, for a
    /// caller that keeps nothing it could lose: a crash after this returns
    /// loses the events.
    ///
    /// # Errors
    ///
    /// Those of [`Agent::receive`] and [`Agent::acknowledge`].
    pub async fn poll(&mut self) -> Result<Vec<Event>, AgentError> {
        let (events, receipt) = self.receive().await?;
        self.acknowledge(receipt).await?;
        Ok(events)
    }

    /// Sends again, with the same bytes, every outbox entry an earlier
    /// attempt left (a crash, or no answer), oldest first, and ends each
    /// as its answer says (module outbox). The provider answers a request
    /// its hub already accepted with the earlier answer (findings log F11).
    ///
    /// An entry that cannot finish now (no answer, or `serverFail`,
    /// `serverUnavailable`, `rateLimited` or `unauthorized`:
    /// [`RequestOutcome::Unknown`] and [`RequestOutcome::RetryLater`])
    /// stays, and holds back only its own room's later entries: order
    /// matters within a room, whose epochs they follow, and not across
    /// rooms (decision mimid-1wgh.349). One answered `serverFail`,
    /// `serverUnavailable` or `unauthorized` is sent again once its
    /// per-room backoff has passed ([`outbox::RETRY`]); one whose answer
    /// was lost is sent again at the next sync, and one answered
    /// `rateLimited` is held by its `retryAfter` as below. A room whose
    /// entry was answered `rateLimited`
    /// with a `retryAfter` the stream did not wait out is not sent to
    /// until that has passed ([`Agent::hold_for_retry_after`]): its
    /// entries are skipped, and it is held back as well. An entry
    /// other than a Room/create that is older than the provider's
    /// retention is given up instead ([`Agent::expire_outbox`]). A
    /// Room/create is retried until it is taken up or refused, and is
    /// never removed by the local creating timer while its outbox entry
    /// exists (bead mimid-hehk.269).
    /// Returns the rooms held back so. A Room/update the hub accepted
    /// that the agent cannot end is given
    /// up and its room marked out of sync
    /// ([`Agent::accepted_unfinished`]; bead mimid-hehk.130), and the
    /// rest goes on. For a Commit of this device's, the room then
    /// resyncs itself after a backoff, with no Problem unless that fails
    /// (bead mimid-hehk.272).
    ///
    /// # Errors
    ///
    /// [`AgentError::Database`], and the agent's own errors in ending a
    /// message, or in ending a Room/update other than those above.
    async fn finish_outbox(&mut self) -> Result<BTreeSet<String>, AgentError> {
        let pending =
            outbox::all(self.db()).map_err(|e| self.dir.database_error("reading the outbox", e))?;
        let mut held = BTreeSet::new();
        // A not-before that has passed, or whose room has no entry left,
        // is done with.
        let now = self.now();
        // The outbox's times are on the wall clock, so they survive a
        // restart; an entry past the provider's retention is given up
        // below rather than sent again (module outbox).
        let now_ms = self.wall_now_ms();
        let retention = outbox::retention(self.provider.message_retention());
        let rooms: BTreeSet<&str> = pending.iter().map(|entry| entry.room.as_str()).collect();
        self.outbox_not_before
            .retain(|room, not_before| *not_before > now && rooms.contains(room.as_str()));
        self.publish_not_before();
        {
            let ids: BTreeSet<i64> = pending.iter().map(|entry| entry.id).collect();
            let mut published = crate::backlog::lock(&self.published);
            published.sent_again.retain(|id, _| ids.contains(id));
        }
        for entry in pending {
            // A room this device has left keeps nothing to send: its
            // group and its outbox entries went with it
            // (`Agent::finish_leaving`). An entry left by an earlier
            // version, or written after it, is dropped without being
            // sent (bead mimid-hehk.272).
            if self
                .state
                .rooms
                .get(&entry.room)
                .is_some_and(|room| room.status == RoomStatus::Left)
            {
                let id = entry.id;
                self.transaction(|agent| {
                    agent.settle_reciprocal_after_outbox_loss(&entry);
                    agent.drop_outbox(id)
                })
                .await?;
                continue;
            }
            // Past the provider's retention a repeat is no longer
            // answered from its record: the entry is given up, and the
            // room marked out of sync, instead of being sent into a hub
            // that may have applied it (module outbox; bead
            // mimid-hehk.286). A Room/create is not aged out here: the
            // hub's RoomExists makes a late repeat unable to create a
            // second room, and the server answers one whose accepted
            // row is gone from the room it stored (bead mimid-hehk.269).
            // It is retried until it is taken up or refused; only a legacy
            // creating record whose entry is gone can expire locally.
            if entry.kind != outbox::Kind::CreateRoom
                && outbox::expired(entry.queued_at, now_ms, retention)
            {
                self.transaction(|agent| agent.expire_outbox(&entry))
                    .await?;
                held.insert(entry.room);
                continue;
            }
            // An earlier entry of this room is still waiting (decision
            // mimid-1wgh.349).
            if held.contains(&entry.room) {
                continue;
            }
            // A retryable failure held this room's entries until the
            // per-room backoff has passed (module outbox; bead
            // mimid-hehk.286). The time is kept with the entry, so a
            // restart does not start it again.
            if entry.retry_at > now_ms {
                tracing::debug!(
                    room_id = entry.room,
                    retry_at = entry.retry_at,
                    "the room's outbox entry waits for its backoff"
                );
                held.insert(entry.room);
                continue;
            }
            // The provider asked for this room's requests no sooner
            // (binary-live-stream.md §5.6; bead mimid-xqh1).
            if self.outbox_not_before.contains_key(&entry.room) {
                tracing::debug!(
                    room_id = entry.room,
                    "the room's outbox entries wait for the provider's retryAfter"
                );
                held.insert(entry.room);
                continue;
            }
            let id = entry.id;
            {
                let mut published = crate::backlog::lock(&self.published);
                let count = published.sent_again.entry(id).or_insert(0);
                *count = count.saturating_add(1);
            }
            let kept = match entry.kind {
                outbox::Kind::Message => {
                    // A message made behind an earlier entry of its
                    // room was not encrypted then: an accepted Commit
                    // among those entries makes the epoch it must use.
                    // Encrypt it now, at its turn, and keep the bytes:
                    // they were never sent, so this cannot use a ratchet
                    // generation twice (bead mimid-hehk.185).
                    let message = if entry.is_deferred() {
                        if entry.content.is_none() {
                            self.transaction(|agent| {
                                agent.give_up_deferred(&entry, "it has no plaintext")
                            })
                            .await?;
                            continue;
                        }
                        match self
                            .transaction(|agent| agent.encrypt_deferred(&entry))
                            .await
                        {
                            Ok(message) => message,
                            // Its room is gone, or its kept plaintext is
                            // not the content this agent encoded: sending
                            // it again cannot help.
                            Err(AgentError::NoSuchRoom(_)) => {
                                self.transaction(|agent| {
                                    agent.give_up_deferred(&entry, "its room is gone")
                                })
                                .await?;
                                continue;
                            }
                            Err(AgentError::Encoding { .. } | AgentError::Invalid(_)) => {
                                self.transaction(|agent| {
                                    agent.give_up_deferred(&entry, "it cannot be encrypted")
                                })
                                .await?;
                                continue;
                            }
                            // The group cannot encrypt now, as with
                            // proposals of this device still waiting to
                            // be committed: keep the entry, and hold its
                            // room, for a later sync. The message may
                            // still go, in the epoch that Commit makes.
                            Err(AgentError::Mls { .. }) => {
                                tracing::warn!(
                                    name: "agent_outbox_held",
                                    room_id = entry.room,
                                    "a queued message cannot be encrypted yet; it and the room's \
                                     later ones wait for the next sync"
                                );
                                held.insert(entry.room.clone());
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    } else {
                        let Ok(message) = MLSMessage::tls_deserialize_exact(&entry.wire[..]) else {
                            self.transaction(|agent| {
                                agent.give_up(id, &entry.room, "it does not decode")
                            })
                            .await?;
                            continue;
                        };
                        message
                    };
                    let silent = outbox::is_silent(self.db(), id)
                        .map_err(|e| self.dir.database_error("reading the outbox", e))?;
                    self.transaction(|agent| {
                        outbox::mark_sent(agent.db(), id)
                            .map_err(|e| agent.dir.database_error("writing the outbox", e))
                    })
                    .await?;
                    let timed = crate::latency::ROUND_TRIP_SUBMIT.start();
                    let sent = self.provider.send(&entry.room, &message, silent).await;
                    drop(timed);
                    match sent {
                        Ok(accepted) => {
                            let content = entry.content.clone().unwrap_or_default();
                            self.transaction(|agent| {
                                agent.message_accepted(id, &entry.room, &content, &accepted)
                            })
                            .await?;
                            None
                        }
                        // The hub's refusal, or the provider's: not
                        // applied, and final (decision mimid-1wgh.349).
                        Err(e) if e.request_outcome() == RequestOutcome::Refused => {
                            let why = match e {
                                AgentError::Refused {
                                    code, description, ..
                                } => match description {
                                    Some(text) => {
                                        format!("the hub refused it: {code}: {text}")
                                    }
                                    None => format!("the hub refused it: {code}"),
                                },
                                e => format!("the provider refused it: {e}"),
                            };
                            let content = entry.content.clone().unwrap_or_default();
                            self.transaction(|agent| {
                                // A caller that recorded it as queued
                                // learns it will not be sent (bead
                                // mimid-7n7n.19).
                                if let Ok(message) = received(&content, &agent.me, &entry.room, 0) {
                                    agent.deliver(vec![Event::Unsent {
                                        room: entry.room.clone(),
                                        message_id: message.message_id,
                                    }]);
                                }
                                agent.give_up(id, &entry.room, &why)
                            })
                            .await?;
                            None
                        }
                        Err(e) => {
                            self.hold_for_retry_after(&entry.room, &e);
                            self.back_off_outbox(&entry, &e).await;
                            Some(e)
                        }
                    }
                }
                outbox::Kind::Commit | outbox::Kind::Proposals | outbox::Kind::ExternalCommit => {
                    match self.send_update(&entry, "a Room/update", true).await {
                        Ok(()) => None,
                        Err(AgentError::UpdateQueued { cause, .. }) => Some(*cause),
                        // Accepted, but ending it failed in the agent
                        // (only update_accepted returns these): the room
                        // goes out of sync, the rest of the sync goes on
                        // (bead mimid-hehk.130; decision mimid-1wgh.349).
                        Err(
                            error @ (AgentError::Mls { .. }
                            | AgentError::NoSuchRoom(_)
                            | AgentError::Invalid(_)
                            | AgentError::Encoding { .. }),
                        ) => {
                            self.transaction(|agent| agent.accepted_unfinished(&entry, &error))
                                .await?;
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                outbox::Kind::CreateRoom => self.send_create_room(&entry, true).await.err(),
            };
            if let Some(error) = kept {
                tracing::warn!(
                    name: "agent_outbox_held",
                    room_id = entry.room,
                    error = &error as &dyn std::error::Error,
                    "an outbox entry left by an earlier attempt could not be \
                     sent again; it and the room's later ones wait for the next sync"
                );
                held.insert(entry.room);
                continue;
            }
            tracing::info!(
                name: "agent_outbox_finished",
                room_id = entry.room,
                "an outbox entry left by an earlier attempt was sent again"
            );
        }
        Ok(held)
    }

    /// Whether an answer to an outbox entry is one the room backs off
    /// for: `serverFail` (which may have had an effect), and the
    /// `RetryLater` errors `serverUnavailable` and `unauthorized`. Other
    /// `Unknown` errors (a lost answer) are not: the next sync is how the
    /// agent learns what happened to such a request. A `rateLimited`
    /// keeps its own `retryAfter` handling.
    fn backs_off(error: &AgentError) -> bool {
        matches!(
            error,
            AgentError::Method { kind, .. }
                if matches!(
                    kind.as_str(),
                    mimid_live::code::SERVER_FAIL
                        | mimid_live::code::SERVER_UNAVAILABLE
                        | mimid_live::code::UNAUTHORIZED
                )
        )
    }

    /// Records the next attempt of the room of outbox entry `entry`,
    /// answered by `error`: the room's backoff, one more failure
    /// ([`outbox::RETRY`]). Entries that answer otherwise keep no
    /// schedule of their own; a `rateLimited` is held by
    /// [`Agent::hold_for_retry_after`].
    pub(super) async fn back_off_outbox(&mut self, entry: &outbox::Pending, error: &AgentError) {
        if !Self::backs_off(error) {
            return;
        }
        let failures = entry.failures.saturating_add(1);
        let wait = outbox::RETRY.delay(failures, None);
        let retry_at = self
            .wall_now_ms()
            .saturating_add(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX));
        // A write of the agent's database goes under the write gate's
        // turn: a direct statement is rolled back in a debug build.
        let written = self
            .transaction(|agent| {
                outbox::schedule_retry(agent.db(), entry.id, failures, retry_at)
                    .map_err(|e| agent.dir.database_error("writing the outbox retry", e))
            })
            .await;
        if let Err(error) = written {
            tracing::warn!(
                name: "agent_outbox_backoff_not_saved",
                room_id = entry.room,
                error = &error as &dyn std::error::Error,
                "the outbox entry's retry time could not be written; it is tried at the next sync"
            );
        }
    }

    /// [`Agent::back_off_outbox`] for an entry only its number names
    /// (a message sent straight from [`Agent::send_text`]).
    pub(super) async fn back_off_outbox_id(&mut self, entry: i64, error: &AgentError) {
        if !Self::backs_off(error) {
            return;
        }
        match outbox::get(self.db(), entry) {
            Ok(Some(entry)) => self.back_off_outbox(&entry, error).await,
            Ok(None) => {}
            Err(error) => tracing::warn!(
                name: "agent_outbox_backoff_unreadable",
                error = &error as &dyn std::error::Error,
                "the outbox entry's retry time could not be read; it is tried at the next sync"
            ),
        }
    }

    /// Holds back `room`'s outbox entries for the `retryAfter` of `error`,
    /// when it is a `rateLimited` that carries one: the stream waits out a
    /// short one itself and gives up on a longer one, or after three, and
    /// a later sync must still not send before it (docs/design/binary-live-stream.md
    /// §5.6: "at least `retryAfter` seconds"; bead mimid-xqh1). The wait
    /// is [`crate::provider::held_wait`], from [`Agent::now`].
    pub(super) fn hold_for_retry_after(&mut self, room: &str, error: &AgentError) {
        let AgentError::Method {
            kind,
            retry_after: Some(retry_after),
            ..
        } = error
        else {
            return;
        };
        if kind != mimid_live::code::RATE_LIMITED {
            return;
        }
        let not_before = self.now() + crate::provider::held_wait(*retry_after);
        self.outbox_not_before.insert(room.to_owned(), not_before);
        self.publish_not_before();
    }

    /// Copies [`Agent::outbox_not_before`]'s times into what a
    /// [`crate::backlog::BacklogReader`] reads, moved from the agent's
    /// clock ([`Agent::now`]) to the runtime's.
    fn publish_not_before(&self) {
        let ahead = self.now() - tokio::time::Instant::now();
        let times = self
            .outbox_not_before
            .iter()
            .map(|(room, at)| (room.clone(), *at - ahead))
            .collect();
        crate::backlog::lock(&self.published).not_before = times;
    }

    /// Inside a transaction: the hub accepted outbox entry `entry`, the
    /// message with mimi-content `content` in `room`. Its plaintext goes to
    /// the journal as this user's own message, the ids of its stored copies
    /// are kept (findings log F18), and the entry leaves the outbox.
    pub(super) fn message_accepted(
        &mut self,
        entry: i64,
        room: &str,
        content: &[u8],
        accepted: &Accepted,
    ) -> Result<(), AgentError> {
        match received(content, &self.me, room, accepted.accepted_at) {
            Ok(message) => self.deliver(vec![Event::Sent(Box::new(message))]),
            Err(why) => self.deliver(vec![Event::Problem {
                room: Some(room.to_owned()),
                description: format!("a message this device sent cannot be read back: {why}"),
            }]),
        }
        self.remember_ids(room, &accepted.message_ids);
        self.drop_outbox(entry)
    }

    /// Inside a transaction: the hub accepted the Commit of outbox entry
    /// `entry`, whose stored copies have `ids`. It is merged, its events
    /// journaled, and the entry leaves the outbox. `again` is for an entry
    /// an earlier attempt left: no caller is there to report the new
    /// membership, so a [`Event::MembersChanged`] is journaled too.
    ///
    /// A Commit already merged ([`merged_already`]) only leaves the
    /// outbox. One neither pending nor merged is an error: the group
    /// holds no Commit to merge, and success would leave the device in
    /// the old epoch (bead mimid-hehk.90).
    pub(super) fn commit_accepted(
        &mut self,
        entry: i64,
        ids: &[String],
        again: bool,
        accepted_at: u64,
    ) -> Result<(), AgentError> {
        let pending = outbox::get(self.db(), entry)
            .map_err(|e| self.dir.database_error("reading the outbox", e))?
            .ok_or_else(|| AgentError::Invalid(format!("outbox entry {entry} is gone")))?;
        // The hub accepted the invite: the reciprocal grant is owed.
        // This is in the same transaction as the Commit's merge and the
        // outbox removal (decision mimid-1wgh.369).
        self.mark_reciprocal_ready(entry);
        let room = pending.room.as_str();
        let member = self
            .members
            .get_mut(room)
            .ok_or_else(|| AgentError::NoSuchRoom(room.to_owned()))?;
        if merged_already(
            member.has_pending_commit(),
            member.epoch(),
            commit_epoch(&pending.wire),
        ) {
            // Its stored copy, not recognised as this device's, went
            // through `Member::process`, which merged it and journaled
            // its events (bead mimid-hehk.90).
            tracing::info!(
                name: "agent_commit_merged_already",
                room_id = room,
                "the hub accepted a Commit of this device's that its stored copy had merged"
            );
            self.remember_ids(room, ids);
            return self.drop_outbox(entry);
        }
        let metadata = member.component(ROOM_METADATA).map(<[u8]>::to_vec);
        let access = room_access(member);
        member
            .merge_pending_commit(&self.identity)
            .map_err(|e| AgentError::mls("merging this device's Commit", e))?;
        let epoch = member.epoch();
        // As in `incoming_mls`: the secret of the epoch this Commit
        // ended is of no further use (`crate::media`).
        if self
            .media_secrets
            .get(room)
            .is_some_and(|held| held.epoch() != epoch)
        {
            self.media_secrets.remove(room);
        }
        let mut events = removed_events(room, pending.removed, epoch);
        if again {
            events.push(Event::MembersChanged {
                room: room.to_owned(),
                epoch,
                participants: participants(member)?,
                committer: Some(self.me.clone()),
            });
        }
        if member.component(ROOM_METADATA) != metadata.as_deref() {
            events.push(Event::RoomMetadataChanged {
                room: room.to_owned(),
                committer: Some(self.me.clone()),
                accepted_at,
            });
        }
        let (discoverable, open_join) = room_access(member);
        if (discoverable, open_join) != access {
            events.push(Event::RoomAccessChanged {
                room: room.to_owned(),
                discoverable,
                open_join,
                by: Some(self.me.clone()),
                accepted_at,
            });
        }
        self.deliver(events);
        self.remember_ids(room, ids);
        self.drop_outbox(entry)
    }

    /// Inside a transaction: the hub accepted the Room/update of outbox
    /// entry `entry`, whose stored copies have `ids`. A Commit is merged
    /// ([`Agent::commit_accepted`]); after a leave's proposals the room is
    /// being left, or left at once if the user was its last participant;
    /// after an external Commit the room is joined
    /// ([`Agent::joined_externally`]). The entry leaves the outbox.
    /// `accepted_at` is the hub's `accepted_timestamp` (protocol-07 §5.3).
    pub(super) fn update_accepted(
        &mut self,
        entry: &outbox::Pending,
        ids: &[String],
        again: bool,
        accepted_at: u64,
    ) -> Result<(), AgentError> {
        let room = entry.room.as_str();
        match (entry.kind, &entry.finish) {
            (outbox::Kind::Commit, _) => {
                return self.commit_accepted(entry.id, ids, again, accepted_at);
            }
            (
                outbox::Kind::Proposals,
                Some(
                    finish @ (outbox::Finish::Leave { .. }
                    | outbox::Finish::RemoveOwnClients
                    | outbox::Finish::RemoveThisClient),
                ),
            ) => {
                // A removal of this user's clients needs another user's
                // client to commit it, as a leave by a user who is not
                // the last participant does.
                let alone = matches!(finish, outbox::Finish::Leave { alone: true });
                if let Some(r) = self.state.rooms.get_mut(room)
                    && r.status == RoomStatus::Active
                {
                    r.status = RoomStatus::Leaving;
                    // The user stays in the room on the device that
                    // accepted it, so its record stands (bead
                    // mimid-1wgh.138.25).
                    if *finish != outbox::Finish::RemoveThisClient {
                        self.withdraw(room);
                    }
                    // Bead mimid-1wgh.138.17: what Agent::rejoin_unplugged
                    // asks for.
                    // A declined room is not one to plug back in.
                    if *finish == outbox::Finish::RemoveOwnClients
                        && !self.is_declining(room)
                        && !self.state.unplugged.iter().any(|r| r == room)
                    {
                        self.state.unplugged.push(room.to_owned());
                    }
                    self.commit_waits.remove(room);
                    // The leave is real now, not when a member commits it
                    // (bead mimid-1wgh.198): this device forgets what
                    // would let it follow the group into a later epoch, in
                    // this transaction. It keeps what processing the
                    // Commit that removes it needs (Member::
                    // forget_later_epochs). Not before the hub's answer: a
                    // refused leave leaves the room active, and a device
                    // that had forgotten could no longer follow it. No
                    // Commit of this device's can be pending (OpenMLS
                    // refuses proposals while one is), so the outbox
                    // holds nothing that needs the next epoch.
                    if !alone && let Some(member) = self.members.get_mut(room) {
                        member
                            .forget_later_epochs(&self.identity)
                            .map_err(|e| AgentError::mls("forgetting the later epochs", e))?;
                    }
                    if alone {
                        self.finish_leaving(room)?;
                        // binary-live-stream.md Section 8.1: no member is
                        // left to commit the Remove, so no Commit will
                        // ever show that the account left. Its group is
                        // over for it, and this device unbinds the Chat
                        // after the transaction (bead mimid-1wgh.177.1.20).
                        if !self.state.unbind.iter().any(|r| r == room) {
                            self.state.unbind.push(room.to_owned());
                        }
                        self.deliver(vec![Event::Left {
                            room: room.to_owned(),
                        }]);
                    }
                }
            }
            (
                outbox::Kind::ExternalCommit,
                Some(outbox::Finish::Join {
                    group_id,
                    requested,
                }),
            ) => {
                self.joined_externally(room, group_id)?;
                if *requested {
                    self.deliver(vec![Event::JoinOpenAccepted {
                        room: room.to_owned(),
                    }]);
                }
            }
            // A credential Update proposal: nothing more to record.
            (outbox::Kind::Proposals, _) => {}
            (kind, finish) => {
                return Err(AgentError::Invalid(format!(
                    "outbox entry {} is {kind:?} with {finish:?}",
                    entry.id
                )));
            }
        }
        self.remember_ids(room, ids);
        self.drop_outbox(entry.id)
    }

    /// Inside a transaction: the hub refused the Room/update of outbox
    /// entry `entry`, or it cannot be sent, for `reason`. A Commit is
    /// cleared from its group, and the group an external Commit made is
    /// deleted; the proposals of a refused proposals entry that this
    /// device stored for it are removed from the group, except those
    /// another outbox entry still waits on (bead mimid-hehk.167). No other
    /// member has them, so no Commit would ever cover them, and OpenMLS
    /// refuses to send while one is stored. The entry leaves the outbox.
    /// That group is the one the join made: the external join refuses a
    /// group ID the MLS store holds, and a rejoin deletes its room's old
    /// group first (bead mimid-hehk.122).
    ///
    /// The external Commit of a rejoin ([`Agent::resync`],
    /// [`Agent::recover_gaps`]) replaced the room's old group when it was
    /// queued, so the room is left with none: it is marked out of sync,
    /// and a later rejoin is made from the room's GroupInfo as it is then
    /// (bead mimid-1wgh.138.23; decision mimid-1wgh.368). A refusal that
    /// `lost_race` (`wrongEpoch`: another Commit took the epoch) of a room
    /// behind a gap keeps the gap, and the next sync rejoins it; any other
    /// waits for [`Agent::resync`], with an [`Event::Problem`] saying so,
    /// and the messages the gap lost are reported now. Returns whether the
    /// entry was such a rejoin, whose refusal has been reported here.
    pub(super) fn update_refused(
        &mut self,
        entry: &outbox::Pending,
        lost_race: bool,
        reason: &str,
    ) -> Result<bool, AgentError> {
        // A wrongEpoch after a lost answer is ambiguous: the hub may
        // have accepted the invite, so its reciprocal grant stays and is
        // retried. Any other refusal was not applied, so its obligation
        // ends with the outbox entry (decision mimid-1wgh.369).
        if lost_race {
            self.mark_reciprocal_ready(entry.id);
        } else {
            self.drop_reciprocal(entry.id);
        }
        let mut rejoin = false;
        match (entry.kind, &entry.finish) {
            (outbox::Kind::Commit, _) => {
                if let Some(member) = self.members.get_mut(&entry.room)
                    && let Err(error) = member.clear_pending_commit(&self.identity)
                {
                    // The group keeps a Commit that will never be sent:
                    // the next one is refused until it is cleared, so
                    // the room stops moving and the log is the only
                    // sign of why (bead mimid-hehk.224).
                    tracing::warn!(
                        name: "agent_pending_commit_not_cleared",
                        room_id = entry.room.as_str(),
                        error = &error as &dyn std::error::Error,
                        "an abandoned Commit was left pending on the group"
                    );
                }
            }
            (outbox::Kind::ExternalCommit, Some(outbox::Finish::Join { group_id, .. })) => {
                // ExternalJoin::member is in the new epoch already.
                let mut epoch = None;
                if let Ok(id) = hex::decode(group_id)
                    && let Ok(member) = Member::load(&self.identity, &id)
                {
                    epoch = Some(member.epoch().saturating_sub(1));
                    forget_group(&self.identity, member, &self.me, Some(&entry.room));
                }
                // Only a rejoin is of a room this device is in: the other
                // joins are of a room it has not joined or has left.
                if self.state.rooms.get(&entry.room).map(|r| r.status) == Some(RoomStatus::Active) {
                    rejoin = true;
                    self.rejoin_refused(&entry.room, epoch, lost_race, reason);
                }
            }
            // A declined invite's room whose leave was refused: this
            // device stops following it, its leaf left in the group
            // (decision mimid-1wgh.358).
            (
                outbox::Kind::Proposals,
                Some(
                    outbox::Finish::Leave { .. }
                    | outbox::Finish::RemoveOwnClients
                    | outbox::Finish::RemoveThisClient,
                ),
            ) if self.is_declining(&entry.room) => {
                self.finish_leaving(&entry.room)?;
            }
            (outbox::Kind::Proposals, _) => {
                self.discard_refused_proposals(entry);
            }
            _ => {}
        }
        self.drop_outbox(entry.id)?;
        Ok(rejoin)
    }

    /// Removes this device's stored proposals of the refused proposals
    /// entry `entry` from its room's group, so that they do not stop the
    /// user's next message (bead mimid-hehk.167; [`Member::
    /// discard_own_proposals`]). A proposal another outbox entry of the
    /// room still carries is left for that entry. Best effort: the
    /// refusal already ends the entry, and a group that cannot be
    /// written is not made to hold up the outbox.
    fn discard_refused_proposals(&mut self, entry: &outbox::Pending) {
        let room = entry.room.as_str();
        let Some(sent) = proposal_wires(entry) else {
            tracing::warn!(
                name: "agent_refused_proposals_unreadable",
                room_id = room,
                "the refused proposals cannot be read; their stored copies are kept"
            );
            return;
        };
        let mut still_pending = Vec::new();
        let entries = match outbox::all(self.db()) {
            Ok(entries) => entries,
            Err(e) => {
                tracing::warn!(
                    name: "agent_refused_proposals_unknown",
                    room_id = room,
                    error = &e as &dyn std::error::Error,
                    "the outbox cannot be read; the refused proposals' stored copies are kept"
                );
                return;
            }
        };
        for other in entries
            .iter()
            .filter(|other| other.id != entry.id && other.room == entry.room)
        {
            if other.kind != outbox::Kind::Proposals {
                continue;
            }
            let Some(wires) = proposal_wires(other) else {
                tracing::warn!(
                    name: "agent_refused_proposals_unreadable",
                    room_id = room,
                    "another outbox entry's proposals cannot be read; the refused proposals' \
                     stored copies are kept"
                );
                return;
            };
            still_pending.extend(wires);
        }
        let Some(member) = self.members.get_mut(room) else {
            return;
        };
        let sent: Vec<&[u8]> = sent.iter().map(Vec::as_slice).collect();
        let still_pending: Vec<&[u8]> = still_pending.iter().map(Vec::as_slice).collect();
        match member.discard_own_proposals(&self.identity, &sent, &still_pending) {
            Ok(0) => {}
            Ok(removed) => tracing::debug!(
                room_id = room,
                count = removed,
                "this device's refused proposals were removed from the group"
            ),
            Err(e) => tracing::warn!(
                name: "agent_refused_proposals_kept",
                room_id = room,
                error = &e as &dyn std::error::Error,
                "this device's refused proposals could not be removed from the group"
            ),
        }
    }

    /// Inside a transaction: the external Commit of a rejoin of `room`,
    /// made from the GroupInfo of `epoch`, was refused for `reason`
    /// ([`Agent::update_refused`]). Its old group was replaced when the
    /// Commit was queued and the new one is deleted, so the room has no
    /// group: it stays active and is marked out of sync, and nothing of
    /// it is read until a rejoin. Never left for this: whether this
    /// device may come back is asked again of the room's GroupInfo by
    /// that rejoin, which leaves the room if the hub refuses it or its
    /// tree no longer holds this device (decision mimid-1wgh.364).
    fn rejoin_refused(&mut self, room: &str, epoch: Option<u64>, lost_race: bool, reason: &str) {
        let retried = lost_race && self.state.gaps.contains_key(room);
        tracing::warn!(
            name: "room_rejoin_refused",
            room_id = room,
            reason,
            retried,
            "the external Commit of a rejoin was refused; the room is out of sync"
        );
        if let Some(member) = self.members.remove(room) {
            forget_group(&self.identity, member, &self.me, Some(room));
        }
        self.media_secrets.remove(room);
        self.leaf_cache.remove(room);
        if let Some(held) = self.state.rooms.get_mut(room) {
            let epoch = epoch
                .or(held.out_of_sync.as_ref().map(|(epoch, _)| *epoch))
                .unwrap_or_default();
            held.out_of_sync = Some((epoch, format!("its rejoin was refused: {reason}")));
            // The refusal is reported here; an automatic retry would be
            // another one, and the room has no group to retry with.
            held.auto_resync = false;
        }
        // A lost race is tried again from the next GroupInfo by the next
        // sync's Agent::recover_gaps, which reports the gap then.
        if retried {
            return;
        }
        let mut events = Vec::new();
        if let Some(gap) = self.state.gaps.remove(room) {
            events.push(Event::MessagesLost {
                room: room.to_owned(),
                from: gap.from,
                to: gap.to,
            });
        }
        events.push(Event::Problem {
            room: Some(room.to_owned()),
            description: format!(
                "this device's rejoin of the room was refused ({reason}); the room is out of \
                 sync, with no group, until resync rejoins it"
            ),
        });
        self.deliver(events);
    }

    /// Inside a transaction: the hub accepted outbox entry `entry`, sent
    /// again by [`Agent::finish_outbox`], and ending it failed with
    /// `error`, rolled back: the group refuses to merge the Commit (it is
    /// out of sync), the room's group is gone (left meanwhile), or the
    /// group an external Commit made does not load. Kept, that entry
    /// would fail every later sync at its first step, every room's
    /// (bead mimid-hehk.130). The entry is given up and the room's group,
    /// kept as it is, is marked out of sync if it is not already
    /// (AGENTS.md: mark the group out of sync and wait).
    ///
    /// A Commit of this device's is the case the room can recover from by
    /// itself: it is dropped without an [`Event::Problem`] and the room is
    /// scheduled for an automatic [`Agent::resync`] ([`RESYNC_RETRY`]);
    /// only a resync that keeps failing is reported (bead
    /// mimid-hehk.272; Mark 2026-12-12). Any other entry is given up with
    /// a Problem. A rejoin's external Commit ends as a refused one
    /// ([`Agent::update_refused`]): its room has no group to mark, and is
    /// marked out of sync with none.
    pub(super) fn accepted_unfinished(
        &mut self,
        entry: &outbox::Pending,
        error: &AgentError,
    ) -> Result<(), AgentError> {
        // The hub accepted it: even though this device cannot apply it,
        // the reciprocal grant it earned is still owed (decision
        // mimid-1wgh.369).
        self.mark_reciprocal_ready(entry.id);
        let why = format!(
            "the hub accepted it, but this device cannot apply it: {}",
            with_causes(error)
        );
        if entry.kind == outbox::Kind::ExternalCommit {
            if self.update_refused(entry, false, &why)? {
                return Ok(());
            }
        } else if let Some(member) = self.members.get_mut(&entry.room) {
            let epoch = member.epoch();
            if member.out_of_sync().is_none() {
                member.restore_out_of_sync(OutOfSync::new(epoch, why.clone()));
            }
            let mut marked = member
                .out_of_sync()
                .map(|out| (out.epoch, out.reason.clone()));
            if let Some(room) = self.state.rooms.get_mut(&entry.room) {
                if room.out_of_sync.is_none() {
                    room.out_of_sync = Some((epoch, why.clone()));
                }
                if entry.kind == outbox::Kind::Commit {
                    room.auto_resync = true;
                }
                marked = room.out_of_sync.clone();
            }
            if entry.kind == outbox::Kind::Commit
                && let Some((epoch, reason)) = marked
            {
                self.schedule_resync(&entry.room, epoch, reason);
                tracing::warn!(
                    name: "agent_accepted_commit_unfinished",
                    room_id = entry.room,
                    reason = why,
                    "an accepted Commit could not be merged; the room resyncs itself"
                );
                return self.drop_outbox(entry.id);
            }
        }
        self.give_up(entry.id, &entry.room, &why)
    }

    /// Inside a transaction: outbox entry `entry`, other than a
    /// Room/create, is older than the provider's retention, so sending
    /// it again could reach the hub as a new request rather than be
    /// answered from the provider's record (module outbox; bead
    /// mimid-hehk.286). It is given up: a message's
    /// caller is told [`Event::Unsent`] as for a refusal, every entry
    /// gets an [`Event::Problem`], and the room's group is marked out of
    /// sync (AGENTS.md), since whether the hub took it is not known.
    /// The mark waits for the user's resync rather than retrying by
    /// itself: the entry is gone, and an automatic rejoin would hide
    /// that the room's state is not known.
    fn expire_outbox(&mut self, entry: &outbox::Pending) -> Result<(), AgentError> {
        // A sent entry is ambiguous, so its reciprocal grant stays
        // ready; one that was never sent, held behind another entry, is
        // dropped with it (decision mimid-1wgh.369).
        self.settle_reciprocal_after_outbox_loss(entry);
        let what = match entry.kind {
            outbox::Kind::Message => "a message",
            outbox::Kind::Commit => "a Commit",
            outbox::Kind::Proposals => "proposals",
            outbox::Kind::ExternalCommit => "an external Commit",
            outbox::Kind::CreateRoom => "a Room/create",
        };
        let reason = format!(
            "{what} this device queued is older than the provider's retention; \
             sending it again may not be answered from the provider's record"
        );
        tracing::warn!(
            name: "agent_outbox_expired",
            room_id = entry.room,
            kind = ?entry.kind,
            queued_at = entry.queued_at,
            "an outbox entry is past the provider's retention; it is given up and its room \
             marked out of sync"
        );
        if entry.kind == outbox::Kind::Message
            && let Some(content) = &entry.content
            && let Ok(message) = received(content, &self.me, &entry.room, 0)
        {
            self.deliver(vec![Event::Unsent {
                room: entry.room.clone(),
                message_id: message.message_id,
            }]);
        }
        let mut epoch = None;
        if let Some(member) = self.members.get_mut(&entry.room) {
            let at = member.epoch();
            if let Some(stuck) = member.out_of_sync() {
                epoch = Some(stuck.epoch);
            } else {
                member.restore_out_of_sync(OutOfSync::new(at, reason.clone()));
                epoch = Some(at);
            }
        }
        if let Some(room) = self.state.rooms.get_mut(&entry.room) {
            if room.out_of_sync.is_none() {
                room.out_of_sync = Some((
                    epoch.or(room.joined_epoch).unwrap_or_default(),
                    reason.clone(),
                ));
            }
            // The user's resync is the recovery: an automatic one would
            // make a fresh group without saying the entry was lost.
            room.auto_resync = false;
        }
        self.deliver(vec![Event::Problem {
            room: Some(entry.room.clone()),
            description: format!("{reason}; the room is marked out of sync"),
        }]);
        self.drop_outbox(entry.id)
    }

    /// Inside a transaction: outbox entry `entry` of `room` is given up,
    /// with an [`Event::Problem`] saying `why`.
    pub(super) fn give_up(&mut self, entry: i64, room: &str, why: &str) -> Result<(), AgentError> {
        tracing::warn!(
            name: "agent_outbox_given_up",
            room_id = room,
            reason = why,
            "a message or Commit left by an earlier attempt is given up"
        );
        self.deliver(vec![Event::Problem {
            room: Some(room.to_owned()),
            description: format!("a message or Commit this device sent is given up: {why}"),
        }]);
        self.drop_outbox(entry)
    }

    /// Inside a transaction: gives up a message that was queued behind
    /// an earlier entry (bead mimid-hehk.185), first telling a caller
    /// that recorded it as queued that it will not be sent. The message
    /// ID is computed from the plaintext kept with the entry, as
    /// [`Agent::finish_outbox`] does for one the hub refused.
    fn give_up_deferred(&mut self, entry: &outbox::Pending, why: &str) -> Result<(), AgentError> {
        if let Some(content) = &entry.content
            && let Ok(message) = received(content, &self.me, &entry.room, 0)
        {
            self.deliver(vec![Event::Unsent {
                room: entry.room.clone(),
                message_id: message.message_id,
            }]);
        }
        self.give_up(entry.id, &entry.room, why)
    }

    /// Removes outbox entry `entry`.
    pub(super) fn drop_outbox(&mut self, entry: i64) -> Result<(), AgentError> {
        outbox::remove(self.db(), entry)
            .map_err(|e| self.dir.database_error("writing the outbox", e))
    }

    /// Keeps the digests of the MLSMessages `request` carries, which this
    /// agent is about to send.
    pub(super) fn remember_request(&self, request: &UpdateRequest) {
        match &request.bundle {
            HandshakeBundle::Commit {
                proposal_or_commit, ..
            } => self.provider.remember_sent(proposal_or_commit),
            HandshakeBundle::Proposal {
                proposal_or_commit,
                more_proposals,
            } => {
                self.provider.remember_sent(proposal_or_commit);
                for proposal in more_proposals {
                    self.provider.remember_sent(proposal);
                }
            }
        }
    }

    /// Keeps `ids`, the Messages the provider stored for something this
    /// device sent to `room` (findings log F18), so that receiving skips
    /// them in the Chat bound to `room`; the newest
    /// [`MAX_SENT`](crate::provider::MAX_SENT) are kept.
    fn remember_ids(&mut self, room: &str, ids: &[String]) {
        self.state.remember_own_ids(room, ids);
    }

    /// Fails once at `point` if [`Agent::fail_next`] asked for it.
    #[cfg(feature = "fail-points")]
    pub(super) fn fail_at(&mut self, point: FailPoint) -> Result<(), AgentError> {
        if self.fail_point == Some(point) {
            self.fail_point = None;
            return Err(AgentError::Invalid(format!("fail point: {point:?}")));
        }
        Ok(())
    }

    pub(super) fn finish_leaving(&mut self, room: &str) -> Result<(), AgentError> {
        // Nothing queued for a room this device leaves can be sent: its
        // group is going away with it. In particular, a Commit left queued
        // by receive's paused path must not be answered after the removal
        // Commit that ends the room (bead mimid-hehk.272). A grant already
        // made is an ordinary Consent record and is not revoked here
        // (decision mimid-1wgh.369). For one still owed, an entry that
        // was sent is ambiguous and stays ready; one never sent takes
        // its obligation with it.
        let entries =
            outbox::all(self.db()).map_err(|e| self.dir.database_error("reading the outbox", e))?;
        for entry in entries.iter().filter(|entry| entry.room == room) {
            self.settle_reciprocal_after_outbox_loss(entry);
        }
        self.state.reciprocal_grants.retain(|_, grant| {
            grant.room != room || grant.state == ReciprocalGrantState::ReadyToGrant
        });
        outbox::remove_room(self.db(), room)
            .map_err(|e| self.dir.database_error("dropping a left room's outbox", e))?;
        self.outbox_not_before.remove(room);
        // The group state is of no more use, and OpenMLS refuses a Welcome
        // back into a group it holds.
        if let Some(member) = self.members.remove(room) {
            forget_group(&self.identity, member, &self.me, Some(room));
        }
        self.media_secrets.remove(room);
        self.leaf_cache.remove(room);
        if let Some(r) = self.state.rooms.get_mut(room) {
            r.status = RoomStatus::Left;
            // No group is left to be out of sync.
            r.out_of_sync = None;
            r.auto_resync = false;
        }
        // A declined room's record of the user's acceptance, if any, is
        // another device's, which is still in it (bead mimid-1wgh.138.25).
        if !self.is_declining(room) {
            self.withdraw(room);
        }
        Ok(())
    }

    /// Handles one FanoutMessage, stored in a Chat bound to `chat_room`
    /// if the server named one. Returns the room whose stored proposals
    /// this agent may have to commit, after a Proposal fanout
    /// ([`Agent::maybe_commit_waiting`]): the caller sends that Commit
    /// outside its transaction.
    fn incoming(
        &mut self,
        fanout: FanoutMessage,
        chat_room: Option<String>,
        events: &mut Vec<Event>,
    ) -> Result<Option<String>, AgentError> {
        match fanout.event {
            FanoutEvent::Application { message, frank } => {
                self.incoming_mls(&message, fanout.timestamp, frank.as_ref(), events)?;
            }
            FanoutEvent::Commit { message, .. } => {
                self.incoming_mls(&message, fanout.timestamp, None, events)?;
            }
            FanoutEvent::Proposal {
                message,
                more_proposals,
            } => {
                self.incoming_mls(&message, fanout.timestamp, None, events)?;
                for proposal in &more_proposals {
                    self.incoming_mls(proposal, fanout.timestamp, None, events)?;
                }
                return Ok(self.deferred_commit.take());
            }
            FanoutEvent::Welcome {
                message,
                ratchet_tree_option,
            } => match encode(&message) {
                // Decision mimid-1wgh.81: the tree is fetched from the hub
                // (Agent::fetch_trees) before the invite is made.
                Ok(welcome)
                    if ratchet_tree_option.representation()
                        == RatchetTreeRepresentation::DistributionService =>
                {
                    self.await_tree(welcome, chat_room, events);
                }
                Ok(welcome) => self.add_invite(
                    welcome,
                    ratchet_tree_option.ratchet_tree().map(<[u8]>::to_vec),
                    chat_room,
                    events,
                ),
                Err(e) => events.push(Event::Problem {
                    room: None,
                    description: format!("a Welcome: {}", with_causes(&e)),
                }),
            },
        }
        Ok(None)
    }

    /// Keeps `welcome`, which came without its ratchet tree, and the
    /// `roomId` of its Chat, for [`Agent::fetch_trees`], unless it is known
    /// already.
    fn await_tree(&mut self, welcome: Vec<u8>, chat_room: Option<String>, events: &mut Vec<Event>) {
        if self
            .state
            .knows_welcome(&crate::state::welcome_digest(&welcome))
        {
            return;
        }
        let evicted = if self.state.invites_full() {
            let Some(evicted) = self.evict_invite(events) else {
                events.push(invites_full_problem(chat_room));
                return;
            };
            Some(evicted)
        } else {
            None
        };
        let group = self.welcome_group_hex(&welcome);
        let key_package_not_after = self.welcome_key_package_not_after(&welcome);
        self.state.await_tree(welcome, chat_room, group);
        if let Some(awaiting) = self.state.awaiting.last_mut() {
            awaiting.key_package_not_after = key_package_not_after;
        }
        if let Some(evicted) = evicted {
            self.drop_held_of_welcome(evicted.as_deref());
        }
    }

    /// The last second at which the KeyPackage `welcome` (an MLSMessage)
    /// names for this device may be added (RFC 9420 §7.2), from the
    /// KeyPackages the identity holds. A Welcome names the KeyPackages
    /// of all its recipients; this device's is the one whose reference is
    /// among the Welcome's `new_member` refs. The greatest `not_after`
    /// is used when more than one is this device's, so no valid one is
    /// dropped early. `None` if the Welcome does not decode or no such
    /// KeyPackage is held any more.
    fn welcome_key_package_not_after(&self, welcome: &[u8]) -> Option<u64> {
        let bare = welcome.strip_prefix(&WELCOME_HEADER)?;
        let welcome = Welcome::tls_deserialize_exact(bare).ok()?;
        let refs = welcome.new_member_refs();
        self.identity
            .store()
            .key_packages()
            .ok()?
            .iter()
            .filter(|held| refs.contains(&held.reference))
            .map(|held| held.not_after)
            .max()
    }

    /// With [`MAX_PENDING_INVITES`] kept, makes room for a new Welcome:
    /// the oldest Welcome waiting for its tree, else the oldest pending
    /// invite whose inviter is not a contact, is no longer kept, its
    /// Welcome is not taken again, and an [`Event::Problem`] in `events`
    /// says which (Mark 2026-12-12 on bead mimid-hehk.274; bead
    /// mimid-hehk.318). Returns its Welcome (`Some(None)` when it could
    /// not be read from its row), whose held messages the
    /// caller drops ([`Agent::drop_held_of_welcome`]) once the new
    /// Welcome is kept, so that one for the same group keeps them; all of
    /// it lands in the caller's save. `None` when every pending invite is
    /// a contact's: a contact's invite is never evicted, and the new one
    /// is refused instead.
    ///
    /// A contact is anyone the user has ever shared a room with (Mark
    /// 2026-12-13, bead mimid-hehk.324): a user in the participant list
    /// of a room this device is in, the user included, or one given to
    /// [`Agent::set_contacts`], as the Welcome's verified signer names
    /// them ([`Member::welcome_details`]). An inviter that cannot be read
    /// (a Welcome that does not stage) is no contact.
    ///
    /// [`MAX_PENDING_INVITES`]: crate::state::MAX_PENDING_INVITES
    // ponytail: a Welcome waiting for its tree goes first, since its
    // inviter cannot be read until the tree comes, and one still waiting
    // is one whose hub has not answered; a contact's tree-less Welcome
    // in the same delivery can go that way. Naming its inviter needs the
    // tree. Reading the inviters stages each pending Welcome once, kept
    // for `invite_details`.
    fn evict_invite(&mut self, events: &mut Vec<Event>) -> Option<Option<Vec<u8>>> {
        if let Some(oldest) = self.state.awaiting.first() {
            let welcome = crate::state::awaiting_welcome(self.db(), oldest)
                .ok()
                .flatten();
            let evicted = self.state.awaiting.remove(0);
            self.report_eviction(
                "a Welcome waiting for its ratchet tree".to_owned(),
                evicted.room,
                events,
            );
            self.state.consume_welcome(evicted.digest);
            return Some(welcome);
        }
        let mut contacts: BTreeSet<String> = self
            .state
            .rooms
            .keys()
            .filter(|room| !self.is_declining(room))
            .filter_map(|room| self.participants(room).ok())
            .flatten()
            .map(|user| normalized_uri(&user).into_owned())
            .collect();
        contacts.extend(self.contacts.iter().cloned());
        let mut numbers: Vec<u64> = self.state.invites.iter().map(|i| i.number).collect();
        numbers.sort_unstable();
        let (number, inviter) = numbers.into_iter().find_map(|number| {
            let inviter = self.staged_inviter(number);
            let contact = inviter
                .as_deref()
                .is_some_and(|user| contacts.contains(normalized_uri(user).as_ref()));
            (!contact).then_some((number, inviter))
        })?;
        let index = self.state.invites.iter().position(|i| i.number == number)?;
        let welcome = self
            .invite_material(number)
            .ok()
            .map(|(welcome, _)| welcome);
        let evicted = self.state.invites.remove(index);
        self.staged_invites.remove(&number);
        let from = inviter.map_or_else(String::new, |user| format!(" from {user}"));
        self.report_eviction(format!("invite {number}{from}"), evicted.room, events);
        self.state.consume_welcome(evicted.digest);
        Some(welcome)
    }

    /// Logs and puts in `events` the [`Event::Problem`] of `what`, evicted
    /// by [`Agent::evict_invite`], in `room`, its Chat.
    fn report_eviction(&self, what: String, room: Option<String>, events: &mut Vec<Event>) {
        tracing::warn!(
            name: "agent_invite_evicted",
            limit = crate::state::MAX_PENDING_INVITES,
            evicted = %what,
            "a pending invite from a non-contact was dropped to keep a new one"
        );
        events.push(Event::Problem {
            room,
            description: format!(
                "{what} was dropped to make room for a new invite: {} pending invites are \
                 kept at most, and it was the oldest from someone you have shared no room with",
                crate::state::MAX_PENDING_INVITES
            ),
        });
    }

    /// The inviter of pending invite `number`, as [`Agent::invite_details`]
    /// reads it, from its kept staging or from one done here and kept;
    /// `None` if the Welcome does not stage.
    fn staged_inviter(&mut self, number: u64) -> Option<String> {
        let has_ratchet_tree = self
            .state
            .invites
            .iter()
            .find(|i| i.number == number)?
            .ratchet_tree
            .is_some();
        let cached = self
            .staged_invites
            .get(&number)
            .filter(|staged| staged.has_ratchet_tree == has_ratchet_tree);
        let details = match cached {
            Some(staged) => staged.details.clone(),
            None => {
                let (welcome, tree) = self.invite_material(number).ok()?;
                let details =
                    Member::welcome_details(&self.identity, &welcome, tree.as_deref()).ok()?;
                self.staged_invites.insert(
                    number,
                    StagedInvite {
                        has_ratchet_tree,
                        details: details.clone(),
                    },
                );
                details
            }
        };
        Some(String::from_utf8_lossy(&details.sender).into_owned())
    }

    /// For each Welcome that came with the RatchetTreeOption
    /// `distributionService` (decision mimid-1wgh.81): fetches the room's
    /// GroupInfo and ratchet tree from its hub with a groupInfo request
    /// signed with this device's leaf key, which the hub answers because
    /// the Commit that made the leaf is merged (`group_info.rs` step 4 of
    /// mimid-server's hub), and makes the Welcome an invite with that tree,
    /// with an [`Event::InviteArrived`]. A Welcome whose fetch may pass
    /// later (no answer, or one whose [`AgentError::request_outcome`] is
    /// not [`RequestOutcome::Refused`]) waits for a later
    /// [`Agent::receive`], backed off per Welcome ([`TREE_FETCH_RETRY`]);
    /// one that cannot be used becomes an [`Event::Problem`] and is
    /// dropped. Once the KeyPackage it was encrypted to is past its
    /// `not_after` it is dropped the same way, so it cannot hold a
    /// pending-invite slot for good (bead mimid-hehk.286).
    async fn fetch_trees(&mut self) -> Result<(), AgentError> {
        let waiting = self.state.awaiting.clone();
        for awaiting in waiting {
            let chat_room = awaiting.room.clone();
            let welcome = crate::state::awaiting_welcome(self.db(), &awaiting).map_err(|e| {
                self.dir
                    .database_error("reading a Welcome waiting for its tree", e)
            })?;
            let now_ms = self.wall_now_ms();
            // A state saved before bead mimid-hehk.286 has no expiry:
            // learn it while the KeyPackage is still held.
            let mut key_package_not_after = awaiting.key_package_not_after;
            if key_package_not_after.is_none()
                && let Some(welcome) = &welcome
            {
                key_package_not_after = self.welcome_key_package_not_after(welcome);
                if key_package_not_after.is_some()
                    && let Some(kept) = self
                        .state
                        .awaiting
                        .iter_mut()
                        .find(|a| a.number == awaiting.number)
                {
                    kept.key_package_not_after = key_package_not_after;
                    self.save_now().await?;
                }
            }
            // RFC 9420 §7.2: the lifetime includes its not_after second.
            if let Some(not_after) = key_package_not_after
                && now_ms / 1000 > not_after
            {
                tracing::warn!(
                    name: "agent_tree_fetch_expired",
                    user = %self.me,
                    room_id = chat_room.as_deref(),
                    not_after,
                    "the KeyPackage a Welcome waiting for its ratchet tree used is past \
                     not_after; the Welcome is dropped"
                );
                let events = vec![Event::Problem {
                    room: chat_room.clone(),
                    description: format!(
                        "a Welcome waiting for its ratchet tree was dropped: its KeyPackage's \
                         not_after ({not_after}) has passed"
                    ),
                }];
                self.state.awaiting.retain(|a| a.number != awaiting.number);
                self.state.consume_welcome(awaiting.digest);
                if !self
                    .state
                    .invites
                    .iter()
                    .any(|i| i.digest == awaiting.digest)
                {
                    self.drop_held_of_welcome(welcome.as_deref());
                }
                self.deliver(events);
                self.save_now().await?;
                continue;
            }
            // A failure backs the fetch off; the next try is kept in the
            // state, so a restart does not begin it again.
            if awaiting.retry_at > now_ms {
                tracing::debug!(
                    room_id = chat_room.as_deref(),
                    retry_at = awaiting.retry_at,
                    "a Welcome's ratchet tree is fetched after its backoff"
                );
                continue;
            }
            let fetched = match &welcome {
                Some(welcome) => self.fetch_tree(welcome, chat_room.as_deref()).await,
                None => Err((
                    AgentError::Invalid("a stored Welcome is not in its row".to_owned()),
                    false,
                )),
            };
            let mut events = Vec::new();
            match (fetched, &welcome) {
                (Ok(tree), Some(welcome)) => {
                    let number = self.state.push_invite(
                        welcome.clone(),
                        Some(tree.to_vec()),
                        chat_room,
                        awaiting.group.clone(),
                    );
                    events.push(Event::InviteArrived { number });
                }
                (Ok(_), None) => unreachable!("no tree is fetched without a Welcome"),
                (Err((error, true)), _) => {
                    let failures = awaiting.failures.saturating_add(1);
                    let wait = TREE_FETCH_RETRY.delay(failures, None);
                    let retry_at = self
                        .wall_now_ms()
                        .saturating_add(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX));
                    if let Some(kept) = self
                        .state
                        .awaiting
                        .iter_mut()
                        .find(|a| a.number == awaiting.number)
                    {
                        kept.failures = failures;
                        kept.retry_at = retry_at;
                    }
                    tracing::info!(
                        name: "agent_tree_fetch_deferred",
                        user = %self.me,
                        room_id = chat_room.as_deref(),
                        error = &error as &dyn std::error::Error,
                        failures,
                        retry_in_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                        "the ratchet tree of a Welcome could not be fetched; trying again later"
                    );
                    self.save_now().await?;
                    continue;
                }
                (Err((error, false)), _) => {
                    tracing::warn!(
                        name: "agent_tree_fetch_failed",
                        user = %self.me,
                        room_id = chat_room.as_deref(),
                        error = &error as &dyn std::error::Error,
                        "the ratchet tree of a Welcome could not be fetched; the Welcome is dropped"
                    );
                    events.push(Event::Problem {
                        room: None,
                        description: format!(
                            "a Welcome came without its ratchet tree, and the tree \
                             could not be fetched from the room's hub: {}",
                            with_causes(&error)
                        ),
                    });
                }
            }
            self.state.awaiting.retain(|a| a.number != awaiting.number);
            if !self
                .state
                .invites
                .iter()
                .any(|i| i.digest == awaiting.digest)
            {
                self.drop_held_of_welcome(welcome.as_deref());
            }
            self.deliver(events);
            self.save_now().await?;
        }
        Ok(())
    }

    /// The ratchet tree for `welcome` (decision mimid-1wgh.81), stored in
    /// a Chat bound to `chat_room` if the server named one, or the error
    /// and whether it may pass if asked again ([`Agent::fetch_trees`]).
    ///
    /// `&mut self`, though it changes nothing: the agent is not `Sync`, so
    /// only a unique borrow may be held across the request's await.
    async fn fetch_tree(
        &mut self,
        welcome: &[u8],
        chat_room: Option<&str>,
    ) -> Result<Vec<u8>, (AgentError, bool)> {
        let never = |e: AgentError| (e, false);
        let group = Member::welcome_group(&self.identity, welcome)
            .map_err(|e| never(AgentError::mls("reading the Welcome", e)))?;
        let room = room_of_group(
            &group.group_id,
            group.components.get(&ROOM_METADATA).map(Vec::as_slice),
            chat_room,
        )
        .ok_or_else(|| never(AgentError::Invalid("the group has no room URI".to_owned())))?;
        // Signed with the identity's key, which is the new leaf's: that is
        // what entitles this device to the tree.
        let Opened { tbe, .. } = self
            .fetch_group_info(&room, RequestKey::Identity)
            .await
            .map_err(|failure| match failure {
                // Only a definite refusal drops the Welcome here: no
                // answer, `serverFail`, `serverUnavailable`,
                // `rateLimited` and `unauthorized` may pass later
                // (decision mimid-1wgh.349; bead mimid-hehk.116). They
                // are backed off per Welcome, and past the KeyPackage's
                // not_after the Welcome is dropped (bead
                // mimid-hehk.286).
                FetchFailure::Provider(e) => {
                    let passing = e.request_outcome() != RequestOutcome::Refused;
                    (e, passing)
                }
                other => never(other.into_error()),
            })?;
        // The tree must be the one of the Welcome's group and epoch; the
        // join checks it against the Welcome's tree hash in any case.
        let group_info = encode(&tbe.group_info).map_err(never)?;
        if group_info_group_id(&group_info).map_err(never)? != group.group_id {
            return Err(never(AgentError::malformed(
                "GroupInfo/fetch",
                "the GroupInfo is for another group",
            )));
        }
        let epoch = group_info_epoch(&group_info).map_err(never)?;
        if epoch != group.epoch {
            return Err(never(AgentError::Invalid(format!(
                "{room} is at epoch {epoch}, past the Welcome's epoch {}; \
                 the Welcome cannot be used, and an invite has to be sent again",
                group.epoch
            ))));
        }
        tbe.ratchet_tree_option
            .ratchet_tree()
            .map(<[u8]>::to_vec)
            .ok_or_else(|| {
                never(AgentError::malformed(
                    "GroupInfo/fetch",
                    "the response does not carry the full ratchet tree",
                ))
            })
    }

    /// Asks `room`'s hub for its GroupInfo and ratchet tree (protocol-07
    /// §5.6), through this agent's provider, with a fresh HPKE key and the
    /// request signed with `key`, and checks the answer
    /// ([`crate::lookup`]): what [`Agent::join_external`],
    /// [`Agent::fetch_tree`] and [`Agent::room_details`] share. The
    /// failure says where it failed, for each caller to judge.
    ///
    /// `&mut self`, though it changes nothing: the agent is not `Sync`, so
    /// only a unique borrow may be held across the request's await.
    pub(super) async fn fetch_group_info(
        &mut self,
        room: &str,
        key: RequestKey,
    ) -> Result<Opened, FetchFailure> {
        let (hpke_key, hpke_public) = mimi_mls::label::HpkePrivateKey::generate()
            .map_err(|e| FetchFailure::Request(AgentError::mls("the groupInfoPublicKey", e)))?;
        let request = match key {
            RequestKey::Fresh => {
                let pair = mimi_mls::label::SignatureKeyPair::generate()
                    .map_err(|e| FetchFailure::Request(AgentError::mls("the request key", e)))?;
                group_info_request(&self.me, &hpke_public, &pair)
            }
            RequestKey::Identity => group_info_request(&self.me, &hpke_public, &self.identity),
        }
        .map_err(FetchFailure::Request)?;
        let response = self
            .provider
            .group_info(room, &request)
            .await
            .map_err(FetchFailure::Provider)?;
        crate::lookup::open_response(room, &hpke_key, &response)
    }

    /// Looks `room` up without joining it (docs/design/room-catalogue.md
    /// §5; bead mimid-7n7n.41.5): asks its hub for the GroupInfo and
    /// ratchet tree (protocol-07 §5.6) as a join would, with a fresh
    /// signature key, and reads what they say of the room once they are
    /// verified ([`crate::lookup`]). Nothing is joined or kept, and no
    /// group state is made.
    ///
    /// The request tells this user's provider and the room's hub that
    /// this user asked about the room (the note's §5.2), so it is for an
    /// explicit request of the user's, naming this one room, and nothing
    /// else (decision mimid-1wgh.314).
    ///
    /// # Errors
    ///
    /// [`AgentError::NotReached`] without the provider; the provider's
    /// errors, other than the refusals [`RoomLookup::Refused`] reports;
    /// and [`AgentError::Malformed`], [`AgentError::Mls`] or
    /// [`AgentError::Encoding`] for an answer that fails a check (a
    /// hostile or broken hub).
    #[tracing::instrument(
        level = "debug",
        name = "agent_room_details",
        skip_all,
        fields(room_id = room)
    )]
    pub async fn room_details(&mut self, room: &str) -> Result<RoomLookup, AgentError> {
        self.require_provider("looking a room up")?;
        let opened = match self.fetch_group_info(room, RequestKey::Fresh).await {
            Ok(opened) => opened,
            Err(failure) => {
                return match crate::lookup::refusal(&failure) {
                    Some(refusal) => Ok(RoomLookup::Refused(refusal)),
                    None => Err(failure.into_error()),
                };
            }
        };
        crate::lookup::details_of(room, &opened).map(|details| RoomLookup::Room(Box::new(details)))
    }

    /// The MLS group ID (hex) `welcome` names, unverified
    /// ([`Member::welcome_group`]), for [`crate::state::Invite::group`];
    /// `None` if this device cannot open it.
    fn welcome_group_hex(&self, welcome: &[u8]) -> Option<String> {
        Member::welcome_group(&self.identity, welcome)
            .ok()
            .map(|group| hex::encode(group.group_id))
    }

    /// Reads [`crate::state::Invite::group`] for each pending invite and
    /// Welcome waiting for its tree a state saved before bead
    /// mimid-hehk.325 keeps without it, or whose Welcome could not be
    /// opened before, so that [`crate::state::State::trim_held`] gives
    /// its group a share.
    pub(super) fn learn_welcome_groups(&mut self) {
        for index in 0..self.state.invites.len() {
            let invite = &self.state.invites[index];
            if invite.group.is_none()
                && let Ok((welcome, _)) = self.invite_material(invite.number)
            {
                self.state.invites[index].group = self.welcome_group_hex(&welcome);
            }
        }
        for index in 0..self.state.awaiting.len() {
            let awaiting = &self.state.awaiting[index];
            if awaiting.group.is_none()
                && let Ok(Some(welcome)) = crate::state::awaiting_welcome(self.db(), awaiting)
            {
                self.state.awaiting[index].group = self.welcome_group_hex(&welcome);
            }
        }
    }

    fn add_invite(
        &mut self,
        welcome: Vec<u8>,
        tree: Option<Vec<u8>>,
        chat_room: Option<String>,
        events: &mut Vec<Event>,
    ) {
        let digest = crate::state::welcome_digest(&welcome);
        if let Some(existing) = self.state.invites.iter_mut().find(|i| i.digest == digest) {
            if existing.ratchet_tree.is_none() {
                existing.ratchet_tree = tree.map(crate::state::Octets::Unsaved);
            }
            if existing.room.is_none() {
                existing.room = chat_room;
            }
            return;
        }
        if self.state.knows_welcome(&digest) {
            return;
        }
        let evicted = if self.state.invites_full() {
            let Some(evicted) = self.evict_invite(events) else {
                events.push(invites_full_problem(chat_room));
                return;
            };
            Some(evicted)
        } else {
            None
        };
        let group = self.welcome_group_hex(&welcome);
        let number = self.state.push_invite(welcome, tree, chat_room, group);
        events.push(Event::InviteArrived { number });
        if let Some(evicted) = evicted {
            self.drop_held_of_welcome(evicted.as_deref());
        }
    }

    pub(super) fn incoming_mls(
        &mut self,
        message: &MLSMessage,
        accepted_at: u64,
        frank: Option<&Frank>,
        events: &mut Vec<Event>,
    ) -> Result<(), AgentError> {
        // The room of the group; for a group not known yet whose ID is not a
        // room URI (a Room/create room still to be joined), `group:<hex>`,
        // so the message is held and replayed at the join.
        let Some(room) = message.group_id().map(|g| self.state.held_room(g)) else {
            events.push(Event::Problem {
                room: None,
                description: "an MLS message that is not for a group".to_owned(),
            });
            return Ok(());
        };
        let bytes = match encode(message) {
            Ok(b) => b,
            Err(e) => {
                events.push(Event::Problem {
                    room: Some(room),
                    description: with_causes(&e),
                });
                return Ok(());
            }
        };
        match self.state.rooms.get(&room).map(|r| r.status) {
            None => {
                let frank = match frank.map(encode).transpose() {
                    Ok(frank) => frank,
                    Err(e) => {
                        events.push(Event::Problem {
                            room: Some(room),
                            description: with_causes(&e),
                        });
                        return Ok(());
                    }
                };
                self.state.hold(Held::new(room, accepted_at, bytes, frank));
                return Ok(());
            }
            Some(RoomStatus::Left) => return Ok(()),
            Some(_) => {}
        }
        // Decision mimid-1wgh.61 item 6: from before this device joined,
        // by external Commit or by Welcome (decision mimid-1wgh.181).
        if let (Some(joined), Some(epoch)) = (
            self.state.rooms.get(&room).and_then(|r| r.joined_epoch),
            message.epoch(),
        ) && epoch < joined
        {
            tracing::debug!(
                epoch,
                joined,
                "skipping a message from before this device joined the room"
            );
            return Ok(());
        }
        let Some(member) = self.members.get_mut(&room) else {
            return Ok(());
        };
        // Decision mimid-1wgh.83: a message of a later epoch than the
        // group's means Commits were missed, deleted at the provider; the
        // room waits for a rejoin (Agent::recover_gaps), and nothing of it
        // is taken in until then. A group out of sync waits as it is
        // (decision mimid-1wgh.4.61): its Commit is there but failed.
        let behind = message.epoch().is_some_and(|epoch| epoch > member.epoch())
            && member.out_of_sync().is_none();
        if behind || self.state.gaps.contains_key(&room) {
            let from = self.state.last_seen.get(&room).copied();
            let gap = self
                .state
                .gaps
                .entry(room.clone())
                .or_insert(crate::state::Gap {
                    from,
                    to: accepted_at,
                });
            gap.to = gap.to.max(accepted_at);
            log_room_gap(&self.me, &room, message.epoch());
            return Ok(());
        }
        self.state.last_seen.insert(room.clone(), accepted_at);
        // The leaves before a Commit, to name the clients it removes, and
        // its room metadata, to tell whether it changed.
        // And its access (decision mimid-1wgh.328).
        let (before, metadata_before, access_before) =
            if message.content_type() == Some(ContentType::Commit) {
                (
                    leaf_users(member),
                    member.component(ROOM_METADATA).map(<[u8]>::to_vec),
                    room_access(member),
                )
            } else {
                (Vec::new(), None, (false, false))
            };
        let own_leaf = member.own_leaf_index();
        let result = member.process(&self.identity, &bytes, apply_commit_op);
        let out_of_sync = member.out_of_sync().map(|o| (o.epoch, o.reason.clone()));
        if let Some(r) = self.state.rooms.get_mut(&room) {
            r.out_of_sync = out_of_sync;
        }
        // A Commit moves the epoch, and leaves a secret of an epoch that
        // is over (`crate::media`). The current epoch's is kept:
        // mls-extensions-11 §4.4 cannot be asked for it twice.
        let epoch_now = member.epoch();
        if self
            .media_secrets
            .get(&room)
            .is_some_and(|held| held.epoch() != epoch_now)
        {
            self.media_secrets.remove(&room);
        }
        match result {
            Ok(Incoming::Application {
                sender: sender_leaf,
                sender_identity,
                data,
                safe_aad,
                ..
            }) => {
                let sender = String::from_utf8_lossy(&sender_identity).into_owned();
                // The sending leaf in the epoch the message was decrypted
                // in: an application message moves no epoch, and the
                // group decrypts none of an earlier one.
                let (sender_key, sender_binding) = self
                    .sender_of(&room, sender_leaf)
                    .map_or((Vec::new(), None), |(key, binding)| (key, Some(binding)));
                // docs/design/peer-posture.md §4; decision mimid-1wgh.371.
                let domain = frank::uri_domain(&sender)
                    .map(str::to_ascii_lowercase)
                    .unwrap_or_default();
                let posture = self.peers.unfranked(&domain);
                let allow_unfranked = posture.accepted;
                let Some(member) = self.members.get(&room) else {
                    return Ok(());
                };
                let franked_room = frank::requires_frank(member);
                let checked =
                    received(&data, &sender, &room, accepted_at).and_then(|mut message| {
                        message.sender_key = sender_key;
                        message.sender_binding = sender_binding;
                        // protocol-07 §5.4.1.3; mimi-protocol#159 (bead
                        // mimid-1wgh.13.6).
                        message.frank = frank::check(&frank::Received {
                            member,
                            room: &room,
                            sender: &sender,
                            data: &data,
                            content: &message.content,
                            safe_aad: &safe_aad,
                            frank,
                            accepted_at,
                            allow_unfranked,
                        })?;
                        Ok(message)
                    });
                let unfranked = match &checked {
                    Ok(message) => franked_room && message.frank.is_none(),
                    Err(description) => description == frank::NO_FRANK,
                };
                if !domain.is_empty() {
                    let connection = self.identity.store().connection();
                    if checked
                        .as_ref()
                        .is_ok_and(|message| message.frank.is_some())
                    {
                        self.peers.pin(connection, &domain);
                    }
                    if unfranked {
                        self.peers.observe(
                            connection,
                            &domain,
                            mimid_telemetry::peer_deviation::Kind::UnfrankedInFrankedRoom,
                            posture.class,
                            &room,
                        );
                    }
                }
                match checked {
                    Ok(message) => events.push(Event::Message(Box::new(message))),
                    Err(description) => events.push(Event::Problem {
                        room: Some(room),
                        description,
                    }),
                }
            }
            Ok(Incoming::Proposal { sender }) => {
                let name = self.leaf_user(&room, sender);
                events.push(Event::Proposal {
                    room: room.clone(),
                    sender: name,
                });
                if matches!(sender, Sender::Member(_) | Sender::External(_)) {
                    // The proposals a member sends here are a §3.5 leave
                    // (its Removes and participant-list update) or an
                    // Update carrying a new did_webvh credential it could
                    // not commit (bead mimid-1wgh.4.81.28); the hub's are
                    // an operator's removal or room-policy-04 §5's cascade
                    // (decision mimid-1wgh.111). Either way the first
                    // eligible member commits them, once the
                    // FanoutMessage's proposals are all stored or at the
                    // end of the poll (decision mimid-1wgh.214).
                    self.deferred_commit = Some(room);
                }
            }
            Ok(Incoming::Commit(summary)) => {
                // Bead mimid-4lp4.4: other clients removed for lacking
                // AppDataUpdate; this device's own removal is Event::Left.
                let removed: Vec<u32> = summary
                    .removed_without_app_data_update
                    .iter()
                    .copied()
                    .filter(|leaf| *leaf != own_leaf)
                    .collect();
                events.extend(removed_events(
                    &room,
                    users_of(&before, &removed),
                    summary.epoch,
                ));
                // binary-live-stream.md Section 8.1: the Commit removed
                // the last of the account's clients, so this device
                // unbinds the account's Chat, after the transaction.
                if !account_remains(&self.me, &before, &summary)
                    && !self.state.unbind.contains(&room)
                {
                    self.state.unbind.push(room.clone());
                }
                if summary.self_removed {
                    self.finish_leaving(&room)?;
                    events.push(Event::Left { room });
                } else {
                    let participants = self
                        .members
                        .get(&room)
                        .map(participants)
                        .transpose()
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                    let alerts = self.check_contacts(&room);
                    let committer = summary
                        .committer_identity
                        .filter(|identity| !identity.is_empty())
                        .map(|identity| String::from_utf8_lossy(&identity).into_owned());
                    let metadata_changed = self
                        .members
                        .get(&room)
                        .is_some_and(|m| m.component(ROOM_METADATA) != metadata_before.as_deref());
                    let access = self
                        .members
                        .get(&room)
                        .map(room_access)
                        .filter(|access| *access != access_before);
                    events.push(Event::MembersChanged {
                        room: room.clone(),
                        epoch: summary.epoch,
                        participants,
                        committer: committer.clone(),
                    });
                    if metadata_changed {
                        events.push(Event::RoomMetadataChanged {
                            room: room.clone(),
                            committer: committer.clone(),
                            accepted_at,
                        });
                    }
                    if let Some((discoverable, open_join)) = access {
                        events.push(Event::RoomAccessChanged {
                            room,
                            discoverable,
                            open_join,
                            by: committer,
                            accepted_at,
                        });
                    }
                    events.extend(alerts);
                }
            }
            Ok(_) => {}
            Err(e) => events.push(Event::Problem {
                room: Some(room),
                description: format!("cannot process a message: {}", with_causes(&e)),
            }),
        }
        Ok(())
    }

    fn leaf_user(&self, room: &str, sender: Sender) -> Option<String> {
        let Sender::Member(leaf) = sender else {
            return None;
        };
        self.members.get(room).and_then(|m| {
            m.members()
                .into_iter()
                .find(|(l, _)| *l == leaf)
                .map(|(_, id)| String::from_utf8_lossy(&id).into_owned())
        })
    }

    /// Commits `room`'s stored proposals from another member or the hub at
    /// once if this device is the first eligible committer
    /// ([`commit_rank`]); a later one waits for [`Agent::commit_overdue`]
    /// (decision mimid-1wgh.214).
    async fn maybe_commit_waiting(&mut self, room: &str, events: &mut Vec<Event>) {
        if let Some((0, eligible)) = self.waiting_rank(room) {
            self.commit_waiting(room, eligible, events).await;
        }
    }

    /// Commits the stored proposals of each room whose turn has come for
    /// this device: the proposals have waited its rank times
    /// [`LEAVE_COMMIT_STAGGER`] since it first saw them in this epoch, and
    /// nobody has committed them (decision mimid-1wgh.214). The wait is
    /// kept in memory and starts again after a restart.
    ///
    /// [`LEAVE_COMMIT_STAGGER`]: crate::LEAVE_COMMIT_STAGGER
    async fn commit_overdue(&mut self, events: &mut Vec<Event>) {
        let rooms: Vec<String> = self.members.keys().cloned().collect();
        let now = std::time::Instant::now();
        for room in rooms {
            let (Some((rank, eligible)), Some(epoch)) = (
                self.waiting_rank(&room),
                self.members.get(&room).map(Member::epoch),
            ) else {
                self.commit_waits.remove(&room);
                continue;
            };
            let stagger = self.leave_commit_stagger;
            let wait = self
                .commit_waits
                .entry(room.clone())
                .and_modify(|wait| {
                    if wait.epoch != epoch {
                        *wait = CommitWait::new(epoch, now, stagger, rank);
                    }
                })
                .or_insert_with(|| CommitWait::new(epoch, now, stagger, rank));
            if now >= wait.due {
                self.commit_waiting(&room, eligible, events).await;
            }
        }
        let members = &self.members;
        self.commit_waits
            .retain(|room, _| members.contains_key(room));
    }

    /// This device's rank among the eligible committers of `room`'s stored
    /// proposals and how many there are ([`commit_rank`]); `None` when it
    /// is not to commit them: no proposals, not eligible, the room not
    /// active (a member whose leave is accepted never commits again; bead
    /// mimid-1wgh.198), the group out of sync, or an update of this
    /// device's for the room still in the outbox.
    fn waiting_rank(&self, room: &str) -> Option<(usize, usize)> {
        if self.state.rooms.get(room).map(|r| r.status) != Some(RoomStatus::Active) {
            return None;
        }
        let member = self.members.get(room)?;
        if member.out_of_sync().is_some() {
            return None;
        }
        let rank = commit_rank(member)?;
        let queued = outbox::all(self.db())
            .map(|entries| entries.iter().any(|entry| entry.room == room))
            .unwrap_or(true);
        (!queued).then_some(rank)
    }

    /// Commits `room`'s stored proposals by reference, adding nothing of
    /// its own (a hub may count a change of the committer's as a second
    /// change). After a failure this device waits a full round, `eligible`
    /// times the stagger, before it tries again.
    async fn commit_waiting(&mut self, room: &str, eligible: usize, events: &mut Vec<Event>) {
        let epoch = self.members.get(room).map_or(0, Member::epoch);
        match self.commit(room, &[], &[], &[], "leave").await {
            Ok(()) => {
                self.commit_waits.remove(room);
                let participants = self
                    .members
                    .get(room)
                    .map(participants)
                    .transpose()
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let epoch = self.members.get(room).map_or(0, Member::epoch);
                events.push(Event::MembersChanged {
                    room: room.to_owned(),
                    epoch,
                    participants,
                    committer: Some(self.me.clone()),
                });
            }
            Err(e) => {
                self.commit_waits.insert(
                    room.to_owned(),
                    CommitWait::new(
                        epoch,
                        std::time::Instant::now(),
                        self.leave_commit_stagger,
                        eligible,
                    ),
                );
                // A refusal is what a member back from away gets when one
                // ranked after it committed first, and the Commit that did
                // is among the Messages it has yet to read: nothing for
                // the user.
                if matches!(e, AgentError::Refused { .. }) {
                    tracing::info!(
                        name: "leave_commit_refused",
                        room_id = room,
                        error = &e as &dyn std::error::Error,
                        "the hub refused a Commit of waiting proposals; trying again later"
                    );
                } else {
                    events.push(Event::Problem {
                        room: Some(room.to_owned()),
                        description: format!("committing a leave: {}", with_causes(&e)),
                    });
                }
            }
        }
    }
}
