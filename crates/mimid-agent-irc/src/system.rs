//! The system Chat on IRC (bead mimid-7n7n.28, step 2; Mark,
//! 2026-12-03, 1A): the store's account-level notices
//! ([`mimid_agent_store::record::SystemChat`]) are NOTICEs from the
//! `*mimid` service nick, `*mimid!mimid@<server>`, to the user's own nick,
//! the query window a client opens for the service.
//!
//! - Live: a notice stored while a connection is open is sent to it at
//!   once.
//! - At connect: the notices stored since this login's last session are
//!   sent after the burst, oldest first, each with `msgid` and, with
//!   server-time, its `time` (decision mimid-1wgh.217). A login is the
//!   credential it used (`credential:<id>`, ids never reused). For each,
//!   the name store
//!   ([`crate::name_store`]: in process the store's own
//!   `ext["irc"]["systemShown"]`, out of process a table of
//!   `irc.sqlite`) keeps the highest [`Message::seq`] of a notice of the
//!   system Chat that one of its sessions was shown, live or at connect;
//!   the mark moves only once the connection's flush has written the
//!   lines (bead mimid-hehk.200). A login never seen is shown every
//!   notice the system Chat holds.
//!   INVENTED, NOT FROM SPEC.
//! - `CHATHISTORY` with target `*mimid` reads the system Chat's history
//!   as it would a query's ([`crate::history`]), and `TARGETS` lists
//!   `*mimid` while it holds a notice.
//!
//! # Limitations
//!
//! - A mark moves only after its lines were written to the connection.
//!   In process it is saved with the store's next save, so a crash
//!   before then shows the same notices again at the next connect: each
//!   is shown at least once, never lost. Out of process each mark is
//!   written once it moves.
//! - A revoked credential's mark stays in the store: one small entry per
//!   credential ever used.
//! - A notice deleted from the system Chat over JMAP before a login's
//!   next session is not shown to it.

use mimid_agent_store::record::Message;

use crate::conn::{Session, Wire};

impl Session {
    /// The source of the service's lines: `*mimid!mimid@<server>`
    /// (decision mimid-1wgh.224).
    pub(crate) fn service_mask(&self) -> String {
        crate::names::service_mask(&self.shared.server)
    }

    /// Whether `record` is a notice of the system Chat.
    pub(crate) fn is_system_notice(&self, record: &Message) -> bool {
        self.shared.store.state().in_system_chat(record)
    }

    /// The name this connection's login has in the marks, if it logged in
    /// at all (decision mimid-1wgh.217).
    fn system_login(&self) -> Option<String> {
        self.login
            .as_ref()
            .map(|login| format!("credential:{}", login.id))
    }

    /// The highest `seq` of a system notice this login was shown.
    fn system_shown(&self) -> u64 {
        let Some(login) = self.system_login() else {
            return 0;
        };
        // The state, then the names (crate::locks).
        let state = self.shared.store.state();
        self.shared.names().system_shown(&state, &login)
    }

    /// Notes that this login was shown the system notice of `seq`.
    pub(crate) fn note_system_shown(&self, seq: u64) {
        let Some(login) = self.system_login() else {
            return;
        };
        let mut state = self.shared.store.state();
        self.shared
            .names()
            .note_system_shown(&mut state, &login, seq);
    }

    /// Remembers that the system notice of `seq` has its lines queued in
    /// `out`, to be noted once a flush writes them.
    pub(crate) fn queue_system_shown(&mut self, seq: u64) {
        let queued = self.system_notice_queued.get_or_insert(seq);
        *queued = (*queued).max(seq);
    }

    /// Moves this login's mark to the highest system notice whose lines
    /// a successful flush wrote. Called where `read_delivered` runs
    /// (crate::conn), never while the lines are only queued.
    pub(crate) fn note_queued_system_shown(&mut self) {
        if let Some(seq) = self.system_notice_queued.take() {
            self.note_system_shown(seq);
        }
    }

    /// Sends the notices of the system Chat stored since this login's
    /// last session, oldest first, and queues its mark to move once the
    /// lines are written (module documentation).
    pub(crate) fn replay_system_notices(&mut self) {
        let since = self.system_shown();
        let notices: Vec<Message> = self
            .shared
            .store
            .state()
            .system_messages()
            .into_iter()
            .filter(|m| m.seq > since && m.deleted.is_none())
            .cloned()
            .collect();
        let Some(last) = notices.last().map(|m| m.seq) else {
            return;
        };
        for record in notices {
            let key = record.key.clone();
            if self.shown.contains_key(&key) {
                continue;
            }
            let Some(m) = self.shown_record(record) else {
                continue;
            };
            self.shown.insert(key, crate::render::shown_now(&m.record));
            for out in self.message_lines(&m, &[]) {
                self.send(&out);
            }
        }
        self.queue_system_shown(last);
    }
}
