//! What a front end shows of a contact's identity, and of the user's own,
//! computed from the records alone (docs/design/identity-trust.md §6.2;
//! bead mimid-7n7n.10.9): the comparison code in its display form and
//! whose identity it covers, the devices that are now leaves of a room
//! the user is in, each with its fingerprint and its trust now, and
//! whether the user's verification of the person still holds.
//!
//! A front end's projection runs in the store's save, where it may not
//! take the agent ([`crate::Frontend::before_save`]), so the agent's
//! identity facts it needs (the user's own SCID and Client key, each
//! contact's pinned and presented SCID) are copied into the records as
//! [`Identities`]: by every sync, and by every identity action before it
//! records its changes (`Store::refresh_identities`). A person
//! whose facts move is a [`Change::PersonChanged`]; all of them when the
//! user's own SCID moves, since it is half of every code.
//!
//! The display form is the one draft-atwood-mls-didwebvh-credential-01
//! §Comparing Identities defines for its codes and fingerprints: decimal
//! digits in groups of five separated by single spaces ([`grouped`]).
//!
//! # Limitations
//!
//! - [`Identities`] is not saved: until the first sync of a process it is
//!   empty, and a view computed then has no codes. The first sync fills
//!   it and changes every person it gives a code.
//! - A half costs [`mimid_agent_core::fingerprint::ITERATIONS`] SHA-512
//!   rounds the first time it is computed in a process; the process-wide
//!   cache of mimid-agent-core's `fingerprint` serves it after that.

use std::collections::BTreeMap;

use mimid_agent_core::Agent;
use mimid_agent_core::fingerprint::{GROUP_DIGITS, comparison_code, user_half};
use mimid_agent_core::uri::normalized_uri;

use crate::change::Change;
use crate::record::{Key, Person};
use crate::service::identity::{DeviceShown, devices_of};
use crate::state::State;
use crate::store::Store;

/// The agent's identity facts a view needs, as last read from it.
/// INVENTED, NOT FROM SPEC.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Identities {
    /// The SCID of this device's own `did_webvh` credential
    /// (`Agent::did_webvh_scid`).
    pub own_scid: Option<String>,
    /// This device's own Client key, the `clientId` of its signature key.
    pub own_client: Option<Key>,
    /// Each person's SCIDs, by user URI in RFC 3986 normal form; a person
    /// with neither has no entry.
    pub people: BTreeMap<String, Scids>,
}

/// A contact's SCIDs as the agent holds them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Scids {
    /// Their pinned SCID (`Agent::pinned_scid`).
    pub pinned: Option<String>,
    /// The SCID they presented against the pin and the user has not
    /// accepted (`Agent::presented_scid`).
    pub presented: Option<String>,
}

impl Scids {
    /// The SCID a comparison code is over: the presented one if there is
    /// one, which verifying would accept, else the pin.
    #[must_use]
    pub fn current(&self) -> Option<&str> {
        self.presented.as_deref().or(self.pinned.as_deref())
    }
}

/// Whose identity a [`Code`] covers (draft-atwood-jmap-chat-00
/// §ChatContact `comparisonCodeCovers`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Covers {
    /// Both have did:webvh: the 60 digits.
    Both,
    /// Only the contact has: their half.
    Contact,
    /// Only the user has: the user's half, for the contact to verify the
    /// user; it verifies nothing about the contact.
    Owner,
}

/// A comparison code as a front end shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Code {
    /// The digits in their display form ([`grouped`]).
    pub display: String,
    /// Whose identity it covers.
    pub covers: Covers,
    /// The contact's SCID it is over, when it covers the contact.
    pub scid: Option<String>,
    /// Whether [`Code::scid`] is one the contact presented against their
    /// pin: verifying it accepts it.
    pub presented: bool,
}

/// One device of a view.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Device {
    /// The device's record and its trust now.
    pub shown: DeviceShown,
    /// Its fingerprint in display form, if it has one.
    pub fingerprint: Option<String>,
    /// Whether the user verified this device by its fingerprint.
    pub verified: bool,
    /// Whether it is this device, which only the user's own can be.
    pub this_device: bool,
}

/// What a front end shows of a contact's identity.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct View {
    /// The comparison code, if either side has an identity a code covers.
    pub code: Option<Code>,
    /// The devices now a leaf of a room the user is in, oldest first;
    /// `None` when the store has seen no device of the contact and holds
    /// no SCID for them, so it has no end-to-end view of them (decision
    /// mimid-1wgh.283).
    pub devices: Option<Vec<Device>>,
    /// Whether the user compared the code over the contact's pinned SCID
    /// and confirmed it, and that is still their pin
    /// ([`Person::verified_scid`]); still `true` while they present
    /// another SCID not yet accepted (decision mimid-1wgh.283).
    pub verified: bool,
}

/// What a front end shows of the user's own identity: their half of a
/// code, and their devices now a leaf of a room they are in.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct OwnView {
    /// The user's own half in display form, when they have did:webvh.
    pub code: Option<String>,
    /// Their devices, each with [`Device::this_device`].
    pub devices: Vec<Device>,
}

/// `digits` in groups of [`GROUP_DIGITS`] separated by single spaces
/// (draft-atwood-mls-didwebvh-credential-01 §Comparing Identities).
#[must_use]
pub fn grouped(digits: &str) -> String {
    let mut out = String::with_capacity(digits.len() + digits.len() / GROUP_DIGITS);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && i % GROUP_DIGITS == 0 {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// The current devices of `user` (normalized) among `state`'s Clients,
/// as views.
fn current_devices(state: &State, person: Option<&Person>, user: &str) -> Vec<Device> {
    let own_client = state.identities.own_client.as_deref();
    devices_of(
        state.clients().values().filter(|c| c.left_at.is_none()),
        person,
        user,
    )
    .into_iter()
    .map(|shown| Device {
        fingerprint: shown.client.fingerprint.as_deref().map(grouped),
        verified: shown.client.verified_at.is_some(),
        this_device: Some(shown.client.key.as_str()) == own_client,
        shown,
    })
    .collect()
}

/// The half over `scid` and `uri`, if the fingerprint module takes them.
fn half(scid: &str, uri: &str) -> Option<mimid_agent_core::fingerprint::Half> {
    user_half(scid, uri).ok()
}

/// The view of contact `user` in `state` (see the module).
#[must_use]
pub fn view(state: &State, user: &str) -> View {
    let contact = normalized_uri(user).into_owned();
    let me = normalized_uri(&state.user).into_owned();
    let person = state
        .person_of_user(user)
        .and_then(|key| state.people().get(key))
        .or_else(|| {
            state
                .people()
                .values()
                .find(|p| normalized_uri(&p.user) == contact)
        });
    let scids = state.identities.people.get(&contact);
    let theirs_scid = scids.and_then(Scids::current);
    let theirs = theirs_scid.and_then(|scid| half(scid, &contact));
    let own = state
        .identities
        .own_scid
        .as_deref()
        .and_then(|scid| half(scid, &me));
    let presented = scids.is_some_and(|s| s.presented.is_some());
    let code = match (own, theirs) {
        (Some(own), Some(theirs)) => Some(Code {
            display: comparison_code(&own, &theirs).to_string(),
            covers: Covers::Both,
            scid: theirs_scid.map(str::to_owned),
            presented,
        }),
        (None, Some(theirs)) => Some(Code {
            display: theirs.to_string(),
            covers: Covers::Contact,
            scid: theirs_scid.map(str::to_owned),
            presented,
        }),
        (Some(own), None) => Some(Code {
            display: own.to_string(),
            covers: Covers::Owner,
            scid: None,
            presented: false,
        }),
        (None, None) => None,
    };
    let seen = scids.is_some() || state.clients().values().any(|c| c.user == contact);
    let devices = seen.then(|| current_devices(state, person, &contact));
    let pinned = scids.and_then(|s| s.pinned.as_deref());
    let verified = person
        .and_then(|p| p.verified_scid.as_deref())
        .is_some_and(|v| Some(v) == pinned)
        && code
            .as_ref()
            .is_some_and(|c| matches!(c.covers, Covers::Both | Covers::Contact));
    View {
        code,
        devices,
        verified,
    }
}

/// The view of the user's own identity in `state`.
#[must_use]
pub fn own_view(state: &State) -> OwnView {
    let me = normalized_uri(&state.user).into_owned();
    let code = state
        .identities
        .own_scid
        .as_deref()
        .and_then(|scid| half(scid, &me))
        .map(|h| h.to_string());
    OwnView {
        code,
        devices: current_devices(state, None, &me),
    }
}

impl Store {
    /// Reads the agent's identity facts into [`State::identities`],
    /// recording a [`Change::PersonChanged`] for each person whose facts
    /// moved, and for every person when the user's own SCID moved (see
    /// the module). Cheap: a few map lookups a person.
    pub(crate) fn refresh_identities(&self, agent: &Agent, changes: &mut Vec<Change>) {
        let own_scid = agent.did_webvh_scid().map(str::to_owned);
        let own_client = Some(
            mimid_agent_core::fingerprint::client_id(agent.signature_public_key()).to_string(),
        );
        let mut state = self.state();
        let mut people = BTreeMap::new();
        let mut moved = Vec::new();
        for person in state.people().values() {
            let user = normalized_uri(&person.user).into_owned();
            let scids = Scids {
                pinned: agent.pinned_scid(&user).map(str::to_owned),
                presented: agent.presented_scid(&user).map(str::to_owned),
            };
            if state.identities.people.get(&user) != Some(&scids)
                && (scids.pinned.is_some()
                    || scids.presented.is_some()
                    || state.identities.people.contains_key(&user))
            {
                moved.push(person.key.clone());
            }
            if scids.pinned.is_some() || scids.presented.is_some() {
                people.insert(user, scids);
            }
        }
        if state.identities.own_scid != own_scid {
            moved = state.people().keys().cloned().collect();
        }
        state.identities = Identities {
            own_scid,
            own_client,
            people,
        };
        drop(state);
        changes.extend(moved.into_iter().map(Change::PersonChanged));
    }
}

#[cfg(test)]
mod tests {
    use super::grouped;

    #[test]
    fn grouped_is_fives_separated_by_one_space() {
        assert_eq!(grouped(""), "");
        assert_eq!(grouped("12345"), "12345");
        assert_eq!(grouped("123456"), "12345 6");
        assert_eq!(
            grouped("123456789012345678901234567890"),
            "12345 67890 12345 67890 12345 67890"
        );
    }
}
