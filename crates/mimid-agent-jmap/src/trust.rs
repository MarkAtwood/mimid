//! The identity-trust properties of draft-atwood-jmap-chat-00 (bead
//! mimid-7n7n.10.9; docs/design/identity-trust.md §6.2): a ChatContact's
//! `comparisonCode`, `comparisonCodeCovers`, `trust`, `verified` and
//! `devices` (§ChatContact, §ChatContactDevice), a Message's
//! `senderDeviceId` and `senderTrust` (§Message), and the account's
//! `ownIdentity` (§OwnIdentity), each rendered from the store's records
//! ([`mimid_agent_store::identity_view`]) with nothing computed here but
//! the mapping onto the draft's five Trust values and the contact's
//! summary.
//!
//! # The mapping
//!
//! mimid's seven sender-trust values (docs/design/identity-trust.md
//! §2.3) onto the draft's five (§Trust), as the step-8 draft text set it
//! out and Mark approved it (2026-12-04):
//!
//! | mimid `SenderTrust` | `Trust` | Why |
//! |---|---|---|
//! | `changed` | `changed` | contradicts the pinned identity |
//! | `certificateUnverified` | `invalid` | the credential fails the checks its spec requires |
//! | `verified` | `verified` | |
//! | `unverified` | `unverified` | the owner checked this person and this device is not covered |
//! | `pinned` | `unverified` | a comparable identity of the contact's own, not compared |
//! | `certified` | `providerVouched` | an issuer acting for the provider vouches, nothing compared |
//! | `provider` | `providerVouched` | the provider's word only |
//!
//! # Limitations
//!
//! - A Message made before this mapping existed keeps the object it was
//!   made with, without `senderDeviceId` or `senderTrust`, until a
//!   change of its content rewrites them with the rest
//!   (the projection, `project`).
//! - The draft calls `senderDeviceId` and `senderTrust` immutable, and
//!   an edit or retraction from another device moves both, as the
//!   record's pair moves (bead mimid-hehk.270;
//!   docs/design/identity-trust.md §6.2, Uncertainties 10). A Reaction
//!   carries no trust: the draft has no property for it.
//! - `ownIdentity` is computed when the Session is: with no sync yet in
//!   the process, it has no code and no devices.
//! - A ChatContact's rendering walks every Client record for its
//!   person's devices, and a save renders every person
//!   (`crate::persist`), so a save costs people × devices record reads.

use jmap_chat_types::{ComparisonCodeCovers, Trust};
use mimid_agent_store::State;
use mimid_agent_store::identity_view::{self, Covers, Device};
use mimid_agent_store::record::{self, SenderTrust};
use serde_json::{Map, Value, json};

/// The draft's Trust value for mimid's sender trust `trust` (see the
/// module's table).
#[must_use]
pub fn trust_of(trust: SenderTrust) -> Trust {
    match trust {
        SenderTrust::Changed => Trust::Changed,
        SenderTrust::CertificateUnverified => Trust::Invalid,
        SenderTrust::Verified => Trust::Verified,
        SenderTrust::Unverified | SenderTrust::Pinned => Trust::Unverified,
        SenderTrust::Certified | SenderTrust::Provider => Trust::ProviderVouched,
        // SenderTrust is #[non_exhaustive]; a value this version does not
        // know asserts nothing was verified (§Trust: a client treats an
        // unknown value as "unverified").
        _ => Trust::Unverified,
    }
}

/// A contact's `trust` (draft-atwood-jmap-chat-00 §ChatContact), the
/// first rule that applies over its devices' Trust values `devices`
/// (`None`: no end-to-end view of them), whether its code covers the
/// contact (`covers_contact`), whether there is a code at all, and
/// whether the owner verified the contact (`verified`):
///
/// 1. `invalid` when any device is;
/// 2. `changed` when any device is;
/// 3. `verified` when every device is, and there is one, or the owner
///    verified the contact (decision mimid-1wgh.282);
/// 4. `unverified` when some device is `verified`, or the code covers
///    the contact;
/// 5. `providerVouched` when there is a device and every one is (Mark's
///    question 6: the provider vouches and the owner compared nothing);
/// 6. `unverified` otherwise.
///
/// Absent when there is no end-to-end view of the devices and no code.
#[must_use]
pub fn summary(
    devices: Option<&[Trust]>,
    has_code: bool,
    covers_contact: bool,
    verified: bool,
) -> Option<Trust> {
    if devices.is_none() && !has_code {
        return None;
    }
    let devices = devices.unwrap_or_default();
    let any = |t: Trust| devices.contains(&t);
    Some(if any(Trust::Invalid) {
        Trust::Invalid
    } else if any(Trust::Changed) {
        Trust::Changed
    } else if devices.iter().all(|t| *t == Trust::Verified) && (!devices.is_empty() || verified) {
        Trust::Verified
    } else if any(Trust::Verified) || covers_contact {
        Trust::Unverified
    } else if !devices.is_empty() && devices.iter().all(|t| *t == Trust::ProviderVouched) {
        Trust::ProviderVouched
    } else {
        Trust::Unverified
    })
}

/// A ChatContactDevice (§ChatContactDevice) for `device`; `own` adds
/// `isThisDevice`, which only the owner's devices carry, and keeps
/// `verified` `false` (§OwnIdentity `devices`: "nothing here sets it").
fn device_json(device: &Device, own: bool) -> Value {
    let mut map = Map::new();
    if let Some(fingerprint) = &device.fingerprint {
        map.insert("fingerprint".to_owned(), json!(fingerprint));
    }
    map.insert("trust".to_owned(), json!(trust_of(device.shown.trust)));
    map.insert("verified".to_owned(), json!(device.verified && !own));
    if own {
        map.insert("isThisDevice".to_owned(), json!(device.this_device));
    }
    Value::Object(map)
}

/// The identity properties of `person`'s ChatContact, null for each one
/// absent: `comparisonCode`, `comparisonCodeCovers`, `trust`, `verified`
/// and `devices`.
#[must_use]
pub fn contact_props(state: &State, person: &record::Person) -> Map<String, Value> {
    let view = identity_view::view(state, &person.user);
    let devices: Option<Map<String, Value>> = view.devices.as_ref().map(|devices| {
        devices
            .iter()
            .map(|d| (d.shown.client.key.clone(), device_json(d, false)))
            .collect()
    });
    let trusts: Option<Vec<Trust>> = view
        .devices
        .as_ref()
        .map(|devices| devices.iter().map(|d| trust_of(d.shown.trust)).collect());
    let covers = view.code.as_ref().map(|c| c.covers);
    let trust = summary(
        trusts.as_deref(),
        view.code.is_some(),
        matches!(covers, Some(Covers::Both | Covers::Contact)),
        view.verified,
    );
    let mut props = Map::new();
    props.insert(
        "comparisonCode".to_owned(),
        view.code.as_ref().map_or(Value::Null, |c| json!(c.display)),
    );
    props.insert(
        "comparisonCodeCovers".to_owned(),
        covers.map_or(Value::Null, |c| json!(covers_of(c))),
    );
    props.insert("trust".to_owned(), trust.map_or(Value::Null, |t| json!(t)));
    props.insert("verified".to_owned(), json!(view.verified));
    props.insert(
        "devices".to_owned(),
        devices.map_or(Value::Null, Value::Object),
    );
    props
}

/// The draft's value of `covers`.
fn covers_of(covers: Covers) -> ComparisonCodeCovers {
    match covers {
        Covers::Both => ComparisonCodeCovers::Both,
        Covers::Contact => ComparisonCodeCovers::Contact,
        // Covers is #[non_exhaustive]; only the owner's is left.
        _ => ComparisonCodeCovers::Owner,
    }
}

/// The account's `ownIdentity` (§OwnIdentity), as JSON for crate-jmap's
/// `OwnIdentity`.
#[must_use]
pub fn own_identity(state: &State) -> Value {
    let view = identity_view::own_view(state);
    let devices: Map<String, Value> = view
        .devices
        .iter()
        .map(|d| (d.shown.client.key.clone(), device_json(d, true)))
        .collect();
    let mut map = Map::new();
    if let Some(code) = view.code {
        map.insert("comparisonCode".to_owned(), json!(code));
    }
    map.insert("devices".to_owned(), Value::Object(devices));
    Value::Object(map)
}

/// A Message's `senderDeviceId` and `senderTrust` (§Message), from the
/// snapshot its record took at arrival, or at the edit or retraction
/// that moved it (docs/design/identity-trust.md §5.3); null for each
/// one absent.
#[must_use]
pub fn sender_props(message: &record::Message) -> Map<String, Value> {
    let mut props = Map::new();
    let device = message.sender_client.as_ref();
    props.insert(
        "senderDeviceId".to_owned(),
        device.map_or(Value::Null, |d| json!(d)),
    );
    // §Message `senderTrust`: "Absent when senderDeviceId is."
    let trust = device.and(message.sender_trust).map(trust_of);
    props.insert(
        "senderTrust".to_owned(),
        trust.map_or(Value::Null, |t| json!(t)),
    );
    props
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mapping table of the module, one case per mimid value, each
    /// expected value written out as the draft's wire string
    /// (draft-atwood-jmap-chat-00 §Trust).
    #[test]
    fn every_sender_trust_maps_as_the_table_says() {
        let wire = |t: SenderTrust| serde_json::to_value(trust_of(t)).unwrap();
        assert_eq!(wire(SenderTrust::Changed), json!("changed"));
        assert_eq!(wire(SenderTrust::CertificateUnverified), json!("invalid"));
        assert_eq!(wire(SenderTrust::Verified), json!("verified"));
        assert_eq!(wire(SenderTrust::Unverified), json!("unverified"));
        assert_eq!(wire(SenderTrust::Pinned), json!("unverified"));
        assert_eq!(wire(SenderTrust::Certified), json!("providerVouched"));
        assert_eq!(wire(SenderTrust::Provider), json!("providerVouched"));
    }

    /// The summary's rules of §ChatContact `trust`, each where it is the
    /// first that applies.
    #[test]
    fn the_summary_takes_the_first_rule_that_applies() {
        use Trust::{Changed, Invalid, ProviderVouched as Pv, Unverified, Verified};
        let s = |d: &[Trust], code: bool, covers: bool, verified: bool| {
            summary(Some(d), code, covers, verified)
        };
        assert_eq!(
            s(&[Verified, Changed, Invalid], true, true, true),
            Some(Invalid)
        );
        assert_eq!(s(&[Verified, Changed], true, true, true), Some(Changed));
        assert_eq!(s(&[Verified, Verified], true, true, false), Some(Verified));
        assert_eq!(s(&[], true, true, true), Some(Verified));
        assert_eq!(s(&[Verified, Pv], false, false, false), Some(Unverified));
        assert_eq!(s(&[Unverified], true, true, false), Some(Unverified));
        assert_eq!(s(&[], true, true, false), Some(Unverified));
        assert_eq!(s(&[Pv, Pv], false, false, false), Some(Pv));
        assert_eq!(s(&[Pv, Pv], true, false, false), Some(Pv));
        assert_eq!(s(&[Pv, Unverified], true, false, false), Some(Unverified));
        // No end-to-end view and no code: absent.
        assert_eq!(summary(None, false, false, false), None);
        // A code covering only the owner, and no device seen.
        assert_eq!(summary(None, true, false, false), Some(Unverified));
        assert_eq!(s(&[], true, false, false), Some(Unverified));
    }
}
