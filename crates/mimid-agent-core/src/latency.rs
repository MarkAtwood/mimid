//! How long the agent's operations take, in two halves that are never
//! summed (bead mimid-604m.11): [`MLS`], this agent's own MLS work, and
//! [`ROUND_TRIP`], the provider's answers and the user-visible wholes.
//!
//! A round trip is somebody else's machine; the MLS work is this agent's
//! cost and grows with the room. Kept apart, a slow network does not read
//! as an expensive room (bead mimid-604m.11.2).
//!
//! Each instrument is a [`mimid_telemetry::latency::Instrument`]: a
//! count and p50/p95/p99 over the last 1, 5 and 15 minutes in the
//! process, which the IRC front end's `STATS a` prints with no collector
//! configured, and an OpenTelemetry histogram of the same name once
//! [`install`] has run.
//!
//! Where each is timed, in agent.rs:
//!
//! | Instrument | Code |
//! |---|---|
//! | `mimid.agent.mls.encrypt` | `send_content_with`'s `mls_encrypt_and_stage` transaction: the encryption, the digest and the outbox entry |
//! | `mimid.agent.mls.handle` | each `handle_message` transaction of `receive`: decryption, or a Commit's processing, and the writes |
//! | `mimid.agent.mls.create_group` | `host_room`'s transaction: the group, its first Commit and the merge |
//! | `mimid.agent.mls.commit` | `build_commit`: every later Commit (invite, remove, kick, ban, a role, a subject, rekey, a leave's Commit, a credential's) and its outbox entry |
//! | `mimid.agent.mls.external_join` | `join_external`'s transaction: the external Commit and its outbox entry |
//! | `mimid.agent.mls.welcome` | `join_now`'s `Member::join_welcome`: the Welcome's processing |
//! | `mimid.agent.round_trip.submit` | `send_content_with`'s `provider_submit`, and each message `finish_outbox` sends again: Room/send until the hub answered |
//! | `mimid.agent.round_trip.update` | `send_update`'s Room/update: a Commit, proposals or an external Commit until the hub answered |
//! | `mimid.agent.round_trip.fetch` | `receive`'s `provider_fetch` (`messages_since`) |
//! | `mimid.agent.round_trip.finish_outbox` | `receive`'s `finish_outbox`: the backlog a crash or a lost answer left |
//! | `mimid.agent.round_trip.send` | `send_content_with` whole (`agent_send_content`) |
//! | `mimid.agent.round_trip.receive` | `receive` whole (`agent_receive`) |
//!
//! Every path out of an operation is timed, an error's included: a
//! refused send is still a round trip.
//!
//! # Limitations
//!
//! - The wholes start when the agent's method is called, so they leave
//!   out the wait for the agent itself: a send that waited behind a sync
//!   for the front end's lock on the agent waited outside these numbers.
//! - The instruments are process-global: two agents in one process, as
//!   in a test, count into the same ones.
//! - `finish_outbox` holds the `update` or `submit` round trips it
//!   makes; `send` and `receive` hold their halves. Each is one
//!   operation's number, and none is a sum of the others.

use mimid_telemetry::latency::Instrument;

/// This agent's encryption of a message it sends.
pub static MLS_ENCRYPT: Instrument = Instrument::new(
    "mimid.agent.mls.encrypt",
    "Encrypting and staging one outgoing message",
);
/// This agent's handling of one received message.
pub static MLS_HANDLE: Instrument = Instrument::new(
    "mimid.agent.mls.handle",
    "Decrypting or processing one received message, with its writes",
);
/// A new group and its first Commit.
pub static MLS_CREATE_GROUP: Instrument = Instrument::new(
    "mimid.agent.mls.create_group",
    "Creating a group with its first Commit",
);
/// Building any later Commit.
pub static MLS_COMMIT: Instrument = Instrument::new(
    "mimid.agent.mls.commit",
    "Building one Commit and staging it",
);
/// Building an external Commit.
pub static MLS_EXTERNAL_JOIN: Instrument = Instrument::new(
    "mimid.agent.mls.external_join",
    "Building one external Commit and staging it",
);
/// Processing a Welcome.
pub static MLS_WELCOME: Instrument =
    Instrument::new("mimid.agent.mls.welcome", "Joining a group from a Welcome");

/// Room/send until the hub accepted.
pub static ROUND_TRIP_SUBMIT: Instrument = Instrument::new(
    "mimid.agent.round_trip.submit",
    "One message sent until the hub's answer",
);
/// Room/update until the hub answered.
pub static ROUND_TRIP_UPDATE: Instrument = Instrument::new(
    "mimid.agent.round_trip.update",
    "One Commit or set of proposals sent until the hub's answer",
);
/// The provider's answer to a fetch.
pub static ROUND_TRIP_FETCH: Instrument = Instrument::new(
    "mimid.agent.round_trip.fetch",
    "Fetching the messages since the last sync",
);
/// Sending again what the outbox kept.
pub static ROUND_TRIP_FINISH_OUTBOX: Instrument = Instrument::new(
    "mimid.agent.round_trip.finish_outbox",
    "Sending again what the outbox kept, before a sync",
);
/// A send, whole.
pub static ROUND_TRIP_SEND: Instrument = Instrument::new(
    "mimid.agent.round_trip.send",
    "One message sent, from encryption to the hub's answer",
);
/// A receive, whole.
pub static ROUND_TRIP_RECEIVE: Instrument = Instrument::new(
    "mimid.agent.round_trip.receive",
    "One sync's receive, from the outbox to the last message handled",
);

/// This agent's own MLS work (bead mimid-604m.11.1).
pub static MLS: [&Instrument; 6] = [
    &MLS_ENCRYPT,
    &MLS_HANDLE,
    &MLS_CREATE_GROUP,
    &MLS_COMMIT,
    &MLS_EXTERNAL_JOIN,
    &MLS_WELCOME,
];

/// The round trips (bead mimid-604m.11.2).
pub static ROUND_TRIP: [&Instrument; 6] = [
    &ROUND_TRIP_SUBMIT,
    &ROUND_TRIP_UPDATE,
    &ROUND_TRIP_FETCH,
    &ROUND_TRIP_FINISH_OUTBOX,
    &ROUND_TRIP_SEND,
    &ROUND_TRIP_RECEIVE,
];

/// Every instrument, the MLS half first.
pub fn all() -> impl Iterator<Item = &'static Instrument> {
    MLS.iter().chain(ROUND_TRIP.iter()).copied()
}

/// Registers every instrument's OpenTelemetry histogram. Call it after
/// the global meter provider is set (`mimid_telemetry::Telemetry::new`
/// with metrics on), or the histograms are no-ops.
pub fn install() {
    for instrument in all() {
        instrument.install();
    }
}

/// One line per instrument: its name and its report.
#[must_use]
pub fn report_lines() -> Vec<String> {
    all()
        .map(|instrument| format!("{}: {}", instrument.name(), instrument.report()))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// The halves share no instrument and every name is distinct and in
    /// its half's namespace.
    #[test]
    fn the_halves_are_separate() {
        let names: BTreeSet<&str> = all().map(Instrument::name).collect();
        assert_eq!(names.len(), MLS.len() + ROUND_TRIP.len());
        for instrument in MLS {
            assert!(instrument.name().starts_with("mimid.agent.mls."));
        }
        for instrument in ROUND_TRIP {
            assert!(instrument.name().starts_with("mimid.agent.round_trip."));
        }
    }
}
