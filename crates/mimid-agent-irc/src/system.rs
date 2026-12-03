//! The system Chat on IRC (bead mimid-7n7n.28, step 2; Mark,
//! 2026-12-03, 1A): the store's account-level notices
//! ([`mimid_agent_store::record::SystemChat`]) are NOTICEs from the
//! `mimid` service nick, `mimid!mimid@<server>`, to the user's own nick,
//! the query window a client opens for the service.
//!
//! - Live: a notice stored while a connection is open is sent to it at
//!   once.
//! - At connect: the notices stored since this login's last session are
//!   sent after the burst, oldest first, each with `msgid` and, with
//!   server-time, its `time` (decision mimid-1wgh.217). A login is the
//!   credential it used (`credential:<id>`, ids never reused) or, for a
//!   connection let in by its tailnet node alone, that node
//!   (`tailnet:<node>`). For each, the store keeps in its own
//!   `ext["irc"]["systemShown"]` the highest [`Message::seq`] of a
//!   notice of the system Chat that one of its sessions was shown, live
//!   or at connect; a login never seen is shown every notice the system
//!   Chat holds. INVENTED, NOT FROM SPEC.
//! - `CHATHISTORY` with target `mimid` reads the system Chat's history as
//!   it would a query's ([`crate::history`]), and `TARGETS` lists `mimid`
//!   while it holds a notice.
//!
//! # Limitations
//!
//! - The marks are saved with the store's next save, so a crash before it
//!   shows the same notices again at the next connect: each is shown at
//!   least once, never lost.
//! - A revoked credential's mark stays in the store: one small entry per
//!   credential ever used.
//! - A notice deleted from the system Chat over JMAP before a login's
//!   next session is not shown to it.

use mimid_agent_store::record::Message;
use serde_json::{Map, Value, json};

use crate::conn::Session;
use crate::names::SERVICE_NICK;

/// Where the marks are kept: `ext[EXT_KEY][SHOWN]` of the store.
const EXT_KEY: &str = "irc";
const SHOWN: &str = "systemShown";

impl Session {
    /// The source of the service's lines: `mimid!mimid@<server>`.
    pub(crate) fn service_mask(&self) -> String {
        format!("{SERVICE_NICK}!{SERVICE_NICK}@{}", self.shared.server)
    }

    /// Whether `record` is a notice of the system Chat.
    pub(crate) fn is_system_notice(&self, record: &Message) -> bool {
        self.shared.store.state().in_system_chat(record)
    }

    /// The name this connection's login has in the marks, if it logged in
    /// at all (decision mimid-1wgh.217).
    fn system_login(&self) -> Option<String> {
        match (&self.login, &self.tailnet) {
            (Some(login), _) => Some(format!("credential:{}", login.id)),
            (None, Some(node)) => Some(format!("tailnet:{}", node.node)),
            (None, None) => None,
        }
    }

    /// The highest `seq` of a system notice this login was shown.
    fn system_shown(&self) -> u64 {
        let Some(login) = self.system_login() else {
            return 0;
        };
        self.shared
            .store
            .state()
            .ext
            .get(EXT_KEY)
            .and_then(|irc| irc.get(SHOWN))
            .and_then(|shown| shown.get(&login))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    }

    /// Notes that this login was shown the system notice of `seq`.
    pub(crate) fn note_system_shown(&self, seq: u64) {
        let Some(login) = self.system_login() else {
            return;
        };
        let mut state = self.shared.store.state();
        let irc = state
            .ext
            .entry(EXT_KEY.to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if !irc.is_object() {
            *irc = Value::Object(Map::new());
        }
        let shown = &mut irc[SHOWN];
        if !shown.is_object() {
            *shown = Value::Object(Map::new());
        }
        let before = shown.get(&login).and_then(Value::as_u64).unwrap_or(0);
        if seq > before {
            shown[login.as_str()] = json!(seq);
        }
    }

    /// Sends the notices of the system Chat stored since this login's
    /// last session, oldest first, and moves its mark (module
    /// documentation).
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
        self.note_system_shown(last);
    }
}
