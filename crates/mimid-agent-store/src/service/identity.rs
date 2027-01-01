//! The identity commands of the service (docs/design/identity-trust.md
//! §6.1; bead mimid-7n7n.10.7), on every front end that takes them
//! ([`super`]). INVENTED, NOT FROM SPEC, all of it (decisions
//! mimid-1wgh.207, mimid-1wgh.208, mimid-1wgh.210).
//!
//! | Command | Does |
//! |---|---|
//! | `identity <user>` | the user's DID, the `did:key` names its log publishes in `alsoKnownAs` (display only, no MLS authority), the comparison code (three rows of four groups), the contact's half alone with the one-sided label, or the line that there is nothing per-user to verify; then each device: fingerprint, credential, trust, first seen |
//! | `identity <yourself>` | your own half of a code, for a contact to read, when you have did:webvh |
//! | `devices` | your own devices, each with its fingerprint |
//! | `devices <user>` | that user's devices, as `identity` lists them |
//! | `verify <user> code <check>` | verifies the person (`Store::verify_person`): `<check>` is the five digits `identity` printed in the line to type |
//! | `verify <user> <digits>` | verifies the device whose fingerprint starts with `<digits>`, five or more, spaces allowed (`Store::verify_client`) |
//! | `unverify <user> [<digits>]` | the reverse of either |
//! | `accept <user> <scid>` | accepts the SCID the contact presented (`Store::accept_identity`) |
//! | `accept <user> basic` | warns, and does nothing else |
//! | `accept <user> basic confirm` | the downgrade: removes the pin |
//!
//! `<user>` in a line the answer asks the user to type is what the front
//! end calls the user ([`Caller::handle`]): a nick on IRC.
//!
//! # Verifying what was shown
//!
//! `Store::verify_person` takes the SCID the code was computed over, so
//! that a code computed over one SCID cannot confirm another
//! (`ActionError::ComparedOther`). The SCID is not typed: the line
//! `identity` prints to confirm with is `verify <user> code <check>`,
//! `<check>` being the first group of the contact's own half (the 30
//! digits over their SCID and user URI, identity-trust.md §3.1).
//! `verify` computes the code again and refuses unless the check
//! matches, so:
//!
//! - `verify <user>` alone does nothing but say to compare first: there
//!   is no form that verifies digits the user has not been shown;
//! - if the contact's SCID moved between `identity` and `verify`, their
//!   half moved with it, the check fails (one chance in 100000 that it
//!   does not, and then `Store::verify_person` still holds the SCID the
//!   verify computed, which is the one the new `identity` would show),
//!   and the user is told to look again.
//!
//! The check is the contact's half and not the start of the 60-digit
//! code, because the code puts the lesser half first, which may be the
//! user's own and stays the same when the contact's identity changes.
//!
//! `accept` takes the SCID itself, which the identity-changed notice
//! prints in the exact line to type, for the same reason; the downgrade
//! takes a confirm word after its warning instead (decision
//! mimid-1wgh.210, "allowed with a warning").
//!
//! `verify`, `unverify` and `accept` save the store once the store
//! has done what they asked ([`Store::save`]): the notice each stores
//! and the records it changed are published then, so a front end shows
//! the notice right after the answer instead of with the next sync's
//! save, which nothing may start soon (bead mimid-hehk.327).
//!
//! # Limitations
//!
//! - `devices` with no user lists the clients the provider binds to the
//!   account (`Store::devices`), which says nothing of trust: the user's
//!   own devices are not verified by the user.

use mimid_agent_core::SenderBinding;
use mimid_agent_core::fingerprint::{GROUP_DIGITS, HALF_DIGITS, device_fingerprint, user_half};
use mimid_agent_core::uri::normalized_uri;
use mimid_agent_core::with_causes;

use super::{Caller, one_line_data, shown_time as server_time};
use crate::action::{Code, Comparison};
use crate::record::{Client, Person, SenderTrust};
use crate::{ActionError, Store};

/// What `identity` and `devices` call `trust`.
fn trust_words(trust: SenderTrust) -> &'static str {
    match trust {
        SenderTrust::Changed => "CHANGED identity",
        SenderTrust::CertificateUnverified => "certificate does NOT validate",
        SenderTrust::Verified => "verified",
        SenderTrust::Unverified => "NOT covered by your verification",
        SenderTrust::Pinned => "pinned, not compared",
        SenderTrust::Certified => "certificate valid, not compared",
        SenderTrust::Provider => "their provider's word only",
    }
}

/// What credential `binding` is, in words.
fn credential(binding: &SenderBinding) -> String {
    match binding {
        SenderBinding::Basic => "basic".to_owned(),
        SenderBinding::DidWebvh { .. } => "did:webvh".to_owned(),
        SenderBinding::DidWebvhChanged {
            scid: Some(scid), ..
        } => format!("did:webvh of another SCID {}", one_line_data(scid)),
        SenderBinding::DidWebvhChanged { scid: None, .. } => {
            "no did:webvh, though one is pinned".to_owned()
        }
        SenderBinding::X509 { .. } => "x509".to_owned(),
        SenderBinding::X509Unverified { problem, .. } => {
            format!("x509 ({})", one_line_data(problem))
        }
        _ => "a credential this version does not know".to_owned(),
    }
}

/// `digits` in groups of five separated by spaces.
fn grouped(digits: &str) -> String {
    let mut out = String::with_capacity(digits.len() + digits.len() / GROUP_DIGITS);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && i % GROUP_DIGITS == 0 {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// A contact's device as `identity` and `devices` list it, and its trust
/// now (not a message's snapshot).
#[derive(Debug, Clone)]
pub struct DeviceShown {
    /// The device's record.
    pub client: Client,
    /// Its trust now.
    pub trust: SenderTrust,
}

/// The devices of contact `user` (normalized) in `clients`, oldest first,
/// each with its trust now from its binding and `person`'s
/// verifications (identity-trust.md §2.3).
pub fn devices_of<'a>(
    clients: impl Iterator<Item = &'a Client>,
    person: Option<&Person>,
    user: &str,
) -> Vec<DeviceShown> {
    let mine: Vec<&Client> = clients.filter(|c| c.user == user).collect();
    let any_verified = mine.iter().any(|c| c.verified_at.is_some());
    let verified_scid = person.and_then(|p| p.verified_scid.as_deref());
    let mut shown: Vec<DeviceShown> = mine
        .into_iter()
        .map(|client| DeviceShown {
            trust: SenderTrust::of(
                &client.binding,
                client.verified_at.is_some(),
                verified_scid,
                any_verified,
            ),
            client: client.clone(),
        })
        .collect();
    shown.sort_by(|a, b| {
        (a.client.first_seen, &a.client.key).cmp(&(b.client.first_seen, &b.client.key))
    });
    shown
}

/// One line of a device list.
fn device_line(device: &DeviceShown) -> String {
    let fingerprint = device
        .client
        .fingerprint
        .as_deref()
        .map_or_else(|| "(no fingerprint)".to_owned(), grouped);
    format!(
        "    {fingerprint}  {}  {}  first seen {}",
        credential(&device.client.binding),
        trust_words(device.trust),
        server_time(device.client.first_seen)
    )
}

/// The per-user part of `identity`: the comparison code, as
/// [`identity_command`] reads it from the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shown {
    /// Both sides have did:webvh: the code's three rows.
    Both {
        /// The code's rows.
        rows: [String; 3],
        /// The check `verify` takes.
        check: String,
        /// The SCID the code is over.
        scid: String,
        /// Whether that SCID is not the pinned one.
        changed: bool,
    },
    /// Only the contact has: their half, grouped, and the label.
    TheirsOnly {
        /// Their half, grouped.
        half: String,
        /// The one-sided label.
        label: String,
        /// The check `verify` takes.
        check: String,
        /// The SCID the half is over.
        scid: String,
        /// Whether that SCID is not the pinned one.
        changed: bool,
    },
    /// The contact has no did:webvh identity.
    NoIdentity,
}

impl Shown {
    /// `comparison` as `identity` shows it; `None` for the user's own,
    /// which `identity` shows apart.
    #[must_use]
    pub fn of(comparison: &Comparison) -> Option<Self> {
        let check = check_of(comparison)?;
        let scid = comparison.scid.clone();
        let changed = comparison.changed;
        match &comparison.code {
            Code::Both(code) => Some(Self::Both {
                rows: code.rows(),
                check,
                scid,
                changed,
            }),
            Code::TheirsOnly { half, label } => Some(Self::TheirsOnly {
                half: half.to_string(),
                label: label.clone(),
                check,
                scid,
                changed,
            }),
            _ => None,
        }
    }
}

/// The check `verify <user> code <check>` takes for `comparison`: the
/// first group of the contact's half (module documentation, "Verifying
/// what was shown"); `None` for the user's own half, which is not to be
/// verified, and for an SCID or URI the fingerprint module refuses.
#[must_use]
pub fn check_of(comparison: &Comparison) -> Option<String> {
    match &comparison.code {
        Code::TheirsOnly { half, .. } => Some(half.first_group().to_owned()),
        Code::Both(_) => user_half(&comparison.scid, &comparison.user)
            .ok()
            .map(|half| half.first_group().to_owned()),
        _ => None,
    }
}

/// The lines of `identity <nick>` for a contact: the person (if known),
/// the code, the devices. `pinned` is the SCID they are pinned to when
/// `shown` is over another (`changed`).
#[must_use]
pub fn identity_lines(
    user: &str,
    nick: &str,
    person: Option<&Person>,
    shown: &Shown,
    pinned: Option<&str>,
    devices: &[DeviceShown],
) -> Vec<String> {
    let mut lines = vec![format!("{user} ({nick}):")];
    if let Some(person) = person {
        if let Some(name) = &person.display_name {
            lines.push(format!("  name you gave them: {}", one_line_data(name)));
        }
        if let Some(did) = &person.did {
            lines.push(format!("  did:webvh: {}", one_line_data(did)));
            lines.push(match person.did_changed_at {
                Some(at) => format!("  that DID last changed at {}", server_time(at)),
                None => "  that DID has not changed since first seen".to_owned(),
            });
            // Decision mimid-1wgh.97: the same log's did:key names,
            // shown as names and not as credentials: they carry no MLS
            // authority.
            for key in &person.did_keys {
                lines.push(format!("  also known as: {}", one_line_data(key)));
            }
        }
    }
    match shown {
        Shown::Both {
            rows,
            check,
            scid,
            changed,
        } => {
            changed_lines(&mut lines, nick, scid, pinned, *changed);
            verified_line(&mut lines, person, scid);
            lines.push(format!(
                "  comparison code; read it with {nick} in person or on a call you trust:"
            ));
            lines.extend(rows.iter().map(|row| format!("    {row}")));
            lines.push(format!(
                "  if it matches theirs exactly: verify {nick} code {check}"
            ));
        }
        Shown::TheirsOnly {
            half,
            label,
            check,
            scid,
            changed,
        } => {
            changed_lines(&mut lines, nick, scid, pinned, *changed);
            verified_line(&mut lines, person, scid);
            lines.push(format!(
                "  {nick}'s half of a comparison code; {nick} reads it with identity on themselves:"
            ));
            lines.push(format!("    {half}"));
            lines.push(format!("  {}", one_line_data(label)));
            lines.push(format!(
                "  if it matches theirs exactly: verify {nick} code {check}"
            ));
        }
        Shown::NoIdentity => {
            let by = if devices.iter().any(|d| {
                matches!(
                    d.client.binding,
                    SenderBinding::X509 { .. } | SenderBinding::X509Unverified { .. }
                )
            }) {
                "its certificate"
            } else {
                "their provider"
            };
            lines.push(format!(
                "  no per-user identity to verify: each device below is vouched for only by {by}"
            ));
        }
    }
    if devices.iter().any(|d| {
        matches!(
            d.client.binding,
            SenderBinding::DidWebvhChanged { scid: None, .. }
        )
    }) {
        lines.push(format!(
            "  a device presents no did:webvh, though {nick} has one pinned: their provider can \
             do that without them. To accept it anyway: accept {nick} basic"
        ));
    }
    device_lines(&mut lines, nick, devices);
    if let Some(person) = person {
        lines.push(format!(
            "  first seen at {}",
            server_time(person.first_seen)
        ));
    }
    lines
}

/// The line saying the code is over a presented SCID, not the pin.
fn changed_lines(lines: &mut Vec<String>, nick: &str, scid: &str, pinned: Option<&str>, on: bool) {
    if !on {
        return;
    }
    let scid = one_line_data(scid);
    let was = pinned.map_or_else(String::new, |p| format!(", not the one pinned ({p})"));
    lines.push(format!(
        "  CHANGED: {nick} now presents SCID {scid}{was}. Accept it unverified with: \
         accept {nick} {scid}"
    ));
    lines.push("  or compare the code below: verifying it accepts it too".to_owned());
}

/// Whether, and when, the user verified `scid` for the person.
fn verified_line(lines: &mut Vec<String>, person: Option<&Person>, scid: &str) {
    let verified = person.and_then(|p| Some((p.verified_scid.as_deref()?, p.verified_at)));
    lines.push(match verified {
        Some((verified, Some(at))) if verified == scid => {
            format!("  verified by you at {}", server_time(at))
        }
        Some((verified, _)) if verified == scid => "  verified by you".to_owned(),
        Some(_) => "  NOT verified: what you verified before was another identity".to_owned(),
        None => "  not verified".to_owned(),
    });
}

/// The device list and the line to verify one.
fn device_lines(lines: &mut Vec<String>, nick: &str, devices: &[DeviceShown]) {
    if devices.is_empty() {
        lines.push("  no devices seen yet: share a room with them first".to_owned());
        return;
    }
    lines.push(format!(
        "  devices ({}): fingerprint, credential, trust",
        devices.len()
    ));
    lines.extend(devices.iter().map(device_line));
    let first = devices
        .iter()
        .find_map(|d| d.client.fingerprint.as_deref())
        .and_then(|f| f.get(..GROUP_DIGITS))
        .unwrap_or("<digits>");
    lines.push(format!(
        "  if a device's fingerprint matches what {nick} reads from it: verify {nick} {first}"
    ));
}

/// What [`device_by_prefix`] found.
#[derive(Debug)]
pub enum DeviceMatch<'a> {
    /// Exactly this device.
    One(&'a Client),
    /// No device's fingerprint starts so.
    Nothing,
    /// Several do: more digits are needed.
    Ambiguous(usize),
    /// Fewer than [`GROUP_DIGITS`] digits, more than [`HALF_DIGITS`], or
    /// something not a digit.
    Malformed,
}

/// The one device in `devices` whose fingerprint starts with `words`
/// joined, which must be digits, at least one group of five
/// (identity-trust.md §3.3: a device is named by its fingerprint's first
/// group, or more groups if that is ambiguous). Fewer would let a user
/// verify a device by a digit or two they never compared.
#[must_use]
pub fn device_by_prefix<'a>(devices: &'a [DeviceShown], words: &[&str]) -> DeviceMatch<'a> {
    let digits: String = words.concat();
    if digits.len() < GROUP_DIGITS
        || digits.len() > HALF_DIGITS
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return DeviceMatch::Malformed;
    }
    let found: Vec<&Client> = devices
        .iter()
        .map(|d| &d.client)
        .filter(|c| {
            c.fingerprint
                .as_deref()
                .is_some_and(|f| f.starts_with(&digits))
        })
        .collect();
    match found.as_slice() {
        [] => DeviceMatch::Nothing,
        [one] => DeviceMatch::One(one),
        many => DeviceMatch::Ambiguous(many.len()),
    }
}

/// The warning `accept <nick> basic` gives before anything is done.
fn downgrade_warning(nick: &str) -> [String; 3] {
    [
        format!(
            "WARNING: this accepts {nick} without their did:webvh identity. Their provider could \
             then add devices for {nick} that this agent will not report as a change: that is \
             exactly what the pinned identity guards against."
        ),
        format!(
            "Do it only if {nick} told you, in person or on a call you trust, that they gave up \
             did:webvh."
        ),
        format!("To go ahead: accept {nick} basic confirm"),
    ]
}

/// The person record and the devices of `user`, normalized.
fn person_and_devices(store: &Store, user: &str) -> (Option<Person>, Vec<DeviceShown>) {
    let state = store.state();
    let person = state
        .people()
        .values()
        .find(|p| normalized_uri(&p.user) == user)
        .cloned();
    let devices = devices_of(state.clients().values(), person.as_ref(), user);
    (person, devices)
}

/// `identity <name>`.
pub async fn identity_command<C: Caller + Send>(caller: &mut C, name: &str) {
    let Some(user) = caller.user(name) else {
        return;
    };
    let store = caller.store();
    let contact = normalized_uri(&user).into_owned();
    if contact == normalized_uri(store.user()) {
        caller.say(&format!("{user} is you"));
        // Own did:key names are not on a Person record (the user is not
        // their own contact); they are read from the user's own leaves
        // with `State::own_did` at each sync. Display only, as for a
        // contact (decision mimid-1wgh.97).
        let own_did_keys = store.state().own_did_keys.clone();
        for key in &own_did_keys {
            caller.say(&format!("  also known as: {}", one_line_data(key)));
        }
        match store.comparison_code(&user).await {
            Ok(Comparison {
                code: Code::Own(half),
                ..
            }) => {
                caller.say(
                    "  your half of a comparison code, for a contact to read when they \
                     verify you:",
                );
                caller.say(&format!("    {half}"));
                caller.say("  your own devices and their fingerprints: devices");
            }
            _ => caller.say(
                "  no did:webvh identity: a contact can verify only your devices, by the \
                 fingerprints devices shows",
            ),
        }
        return;
    }
    let comparison = store.comparison_code(&user).await;
    let (person, devices) = person_and_devices(&store, &contact);
    let shown = match &comparison {
        Ok(comparison) => match Shown::of(comparison) {
            Some(shown) => shown,
            None => {
                caller.say(&format!("{user}: no comparison code can be computed"));
                return;
            }
        },
        Err(ActionError::NoUserIdentity(_)) => Shown::NoIdentity,
        Err(error) => {
            caller.say(&format!("identity {user} failed: {}", with_causes(&error)));
            return;
        }
    };
    if person.is_none() && devices.is_empty() && shown == Shown::NoIdentity {
        caller.say(&format!("{user}: nobody of that name is known here yet"));
        return;
    }
    let pinned = match &comparison {
        Ok(c) if c.changed => devices.iter().find_map(|d| match &d.client.binding {
            SenderBinding::DidWebvhChanged { pinned, .. } => Some(pinned.clone()),
            _ => None,
        }),
        _ => None,
    };
    let nick = caller.handle(&user);
    for line in identity_lines(
        &user,
        &nick,
        person.as_ref(),
        &shown,
        pinned.as_deref(),
        &devices,
    ) {
        caller.say(&line);
    }
}

/// `devices [<name>]`.
pub async fn devices_command<C: Caller + Send>(caller: &mut C, name: Option<&str>) {
    let store = caller.store();
    let me = store.user().to_owned();
    let user = match name {
        Some(name) => match caller.user(name) {
            Some(user) => Some(user),
            None => return,
        },
        None => None,
    };
    if let Some(user) = user.filter(|u| normalized_uri(u) != normalized_uri(&me)) {
        let contact = normalized_uri(&user).into_owned();
        let (_, devices) = person_and_devices(&store, &contact);
        let nick = caller.handle(&user);
        let mut lines = vec![format!("{user} ({nick}):")];
        device_lines(&mut lines, &nick, &devices);
        for line in lines {
            caller.say(&line);
        }
        return;
    }
    match store.devices().await {
        Ok(devices) if devices.is_empty() => caller.say("no devices"),
        Ok(devices) => {
            for device in devices {
                let this = if device.this_device {
                    " (this device)"
                } else {
                    ""
                };
                let fingerprint = device_fingerprint(&device.signature_key, &me)
                    .map_or_else(|_| "(no fingerprint)".to_owned(), |h| h.to_string());
                caller.say(&format!(
                    "device {} fingerprint {fingerprint}{this}",
                    device.id
                ));
            }
        }
        Err(error) => caller.say(&format!("devices failed: {}", with_causes(&error))),
    }
}

/// The device of `user` (normalized) named by `words`, or the line
/// saying why there is none.
fn device_named<C: Caller>(
    caller: &mut C,
    store: &Store,
    user: &str,
    nick: &str,
    words: &[&str],
) -> Option<Client> {
    let (_, devices) = person_and_devices(store, user);
    let answer = match device_by_prefix(&devices, words) {
        DeviceMatch::One(client) => return Some(client.clone()),
        DeviceMatch::Nothing => format!(
            "no device of {nick} has a fingerprint starting {}; see devices {nick}",
            words.concat()
        ),
        DeviceMatch::Ambiguous(n) => format!(
            "{n} devices of {nick} have fingerprints starting {}: give more digits",
            words.concat()
        ),
        DeviceMatch::Malformed => format!(
            "give at least the first {GROUP_DIGITS} digits of the device's fingerprint, as \
             devices {nick} shows it"
        ),
    };
    caller.say(&answer);
    None
}

/// `verify <name> code <check>` or `verify <name> <digits>`.
pub async fn verify_command<C: Caller + Send>(caller: &mut C, name: &str, rest: &[&str]) {
    let Some(user) = caller.user(name) else {
        return;
    };
    let store = caller.store();
    let contact = normalized_uri(&user).into_owned();
    let nick = caller.handle(&user);
    match rest {
        [] => caller.say(&format!(
            "compare first: identity {nick} shows the code, or each device's fingerprint, \
             and the exact verify line to type once they match"
        )),
        ["code"] => caller.say(&format!(
            "usage: verify {nick} code <check>, the line identity {nick} printed"
        )),
        ["code", check, ..] => {
            if contact == normalized_uri(store.user()) {
                caller.say("your own identity is not yours to verify");
                return;
            }
            let comparison = match store.comparison_code(&user).await {
                Ok(comparison) => comparison,
                Err(error) => {
                    caller.say(&format!("verify {nick} failed: {}", with_causes(&error)));
                    return;
                }
            };
            if check_of(&comparison).as_deref() != Some(*check) {
                caller.say(&format!(
                    "{check} is not the check of the code shown now: {nick}'s identity may \
                     have changed since you looked. Nothing was verified; run identity \
                     {nick} and compare again."
                ));
                return;
            }
            let verified = store.verify_person(&user, &comparison.scid).await;
            save(caller, &store).await;
            match verified {
                Ok(changed) => {
                    let what = if changed {
                        "verified"
                    } else {
                        "already verified"
                    };
                    caller.say(&format!(
                        "{what} {nick}'s identity (SCID {}), the code:",
                        one_line_data(&comparison.scid)
                    ));
                    let rows = match Shown::of(&comparison) {
                        Some(Shown::Both { rows, .. }) => rows.to_vec(),
                        Some(Shown::TheirsOnly { half, .. }) => vec![half],
                        _ => Vec::new(),
                    };
                    for row in rows {
                        caller.say(&format!("    {row}"));
                    }
                    if comparison.changed {
                        caller.say(&format!(
                            "  that was a new identity of {nick}'s: it is accepted now"
                        ));
                    }
                }
                Err(ActionError::ComparedOther { .. }) => caller.say(&format!(
                    "{nick}'s identity changed while you verified it. Nothing was \
                     verified; run identity {nick} and compare again."
                )),
                Err(error) => caller.say(&format!("verify {nick} failed: {}", with_causes(&error))),
            }
        }
        digits => {
            let Some(client) = device_named(caller, &store, &contact, &nick, digits) else {
                return;
            };
            let group = client
                .fingerprint
                .as_deref()
                .and_then(|f| f.get(..GROUP_DIGITS))
                .unwrap_or_default()
                .to_owned();
            let verified = store.verify_client(&client.key).await;
            save(caller, &store).await;
            match verified {
                Ok(true) => caller.say(&format!(
                    "verified the device of {nick} with fingerprint {}",
                    client.fingerprint.as_deref().map_or(group, grouped)
                )),
                Ok(false) => caller.say(&format!(
                    "the device of {nick} with fingerprint {group} ... was verified already"
                )),
                Err(error) => caller.say(&format!("verify {nick} failed: {}", with_causes(&error))),
            }
        }
    }
}

/// `unverify <name> [<digits>]`.
pub async fn unverify_command<C: Caller + Send>(caller: &mut C, name: &str, rest: &[&str]) {
    let Some(user) = caller.user(name) else {
        return;
    };
    let store = caller.store();
    let contact = normalized_uri(&user).into_owned();
    let nick = caller.handle(&user);
    if rest.is_empty() {
        let unverified = store.unverify_person(&user).await;
        save(caller, &store).await;
        if unverified {
            caller.say(&format!("{nick}'s identity is no longer verified"));
        } else {
            caller.say(&format!(
                "{nick}'s identity was not verified; to unverify a device: unverify {nick} \
                 <digits>"
            ));
        }
        return;
    }
    let Some(client) = device_named(caller, &store, &contact, &nick, rest) else {
        return;
    };
    let unverified = store.unverify_client(&client.key).await;
    save(caller, &store).await;
    match unverified {
        Ok(true) => caller.say(&format!(
            "the device of {nick} with fingerprint {} ... is no longer verified",
            rest.concat()
        )),
        Ok(false) => caller.say(&format!(
            "the device of {nick} with fingerprint {} ... was not verified",
            rest.concat()
        )),
        Err(error) => caller.say(&format!("unverify {nick} failed: {}", with_causes(&error))),
    }
}

/// Saves the store after one of the commands here changed it, saying so
/// if it fails.
async fn save<C: Caller + Send>(caller: &mut C, store: &Store) {
    if let Err(error) = store.save().await {
        caller.say(&format!("  saving failed: {}", with_causes(&error)));
    }
}

/// `accept <name> <scid>`, `accept <name> basic [confirm]`.
pub async fn accept_identity<C: Caller + Send>(caller: &mut C, name: &str, rest: &[&str]) {
    let Some(user) = caller.user(name) else {
        return;
    };
    let store = caller.store();
    let nick = caller.handle(&user);
    let scid = match rest {
        [] => {
            let presented = match store.comparison_code(&user).await {
                Ok(c) if c.changed => Some(c.scid),
                _ => None,
            };
            match presented {
                Some(scid) => caller.say(&format!(
                    "{nick} presents SCID {0}. To accept it unverified: accept {nick} {0}",
                    one_line_data(&scid)
                )),
                None => caller.say(&format!(
                    "{nick} presents no other did:webvh identity to accept; identity {nick} \
                     shows what they present"
                )),
            }
            return;
        }
        ["basic"] => {
            for line in downgrade_warning(&nick) {
                caller.say(&line);
            }
            return;
        }
        ["basic", "confirm", ..] => None,
        [scid, ..] => Some(*scid),
    };
    let accepted = store.accept_identity(&user, scid).await;
    save(caller, &store).await;
    match accepted {
        Ok(accepted) if accepted.is_downgrade() => {
            caller.say(&format!(
                "accepted {nick} without a did:webvh identity: the pin is removed"
            ));
            caller.say(&format!(
                "  verify each of their devices by its fingerprint: devices {nick}"
            ));
        }
        Ok(accepted) => {
            let scid = accepted.accepted.as_deref().unwrap_or_default();
            caller.say(&format!(
                "accepted {nick}'s did:webvh identity SCID {}; accepting is not \
                 verifying: identity {nick} shows the code to compare",
                one_line_data(scid)
            ));
        }
        Err(error) => caller.say(&format!("accept {nick} failed: {}", with_causes(&error))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOB: &str = "mimi://a.example/u/bob";
    const SCID: &str = "QmTestScidQmTestScidQmTestScidQmTestScidQmTest";

    fn client(key: &str, fingerprint: &str, binding: SenderBinding, verified: bool) -> Client {
        serde_json::from_value(serde_json::json!({
            "key": key,
            "user": BOB,
            "signatureKey": "00",
            "fingerprint": fingerprint,
            "binding": binding,
            "firstSeen": 1_700_000_000_000_u64,
            "lastSeen": 1_700_000_000_000_u64,
            "verifiedAt": verified.then_some(1_700_000_100_000_u64),
        }))
        .unwrap()
    }

    fn person(did: Option<&str>, verified_scid: Option<&str>) -> Person {
        serde_json::from_value(serde_json::json!({
            "key": "p1",
            "user": BOB,
            "did": did,
            "verifiedScid": verified_scid,
            "verifiedAt": verified_scid.map(|_| 1_700_000_200_000_u64),
            "firstSeen": 1_700_000_000_000_u64,
        }))
        .unwrap()
    }

    fn shown(devices: Vec<Client>, person: Option<&Person>) -> Vec<DeviceShown> {
        devices_of(devices.iter(), person, BOB)
    }

    /// Oracle: identity-trust.md §3.3 (three rows of four groups) and
    /// §6.1 (the code, whether verified, the devices); the line to type
    /// carries the check.
    #[test]
    fn identity_of_a_did_webvh_contact_shows_the_code_and_the_line_to_type() {
        let p = person(Some("did:webvh:QmX:a.example:bob"), None);
        let devices = shown(
            vec![client(
                "c1",
                "123456789012345678901234567890",
                SenderBinding::DidWebvh {
                    scid: SCID.to_owned(),
                    did: None,
                },
                false,
            )],
            Some(&p),
        );
        let rows = [
            "11111 22222 33333 44444".to_owned(),
            "55555 66666 77777 88888".to_owned(),
            "99999 00000 11111 22222".to_owned(),
        ];
        let lines = identity_lines(
            BOB,
            "bob-a",
            Some(&p),
            &Shown::Both {
                rows: rows.clone(),
                check: "54321".to_owned(),
                scid: SCID.to_owned(),
                changed: false,
            },
            None,
            &devices,
        );
        let text = lines.join("\n");
        for row in &rows {
            assert!(lines.contains(&format!("    {row}")), "{text}");
        }
        assert!(lines.contains(&"  not verified".to_owned()), "{text}");
        assert!(
            lines.contains(&"  if it matches theirs exactly: verify bob-a code 54321".to_owned()),
            "{text}"
        );
        assert!(
            text.contains("12345 67890 12345 67890 12345 67890  did:webvh  pinned, not compared"),
            "{text}"
        );
        assert!(!text.contains("no per-user identity"), "{text}");
        assert!(!text.contains("CHANGED"), "{text}");
    }

    /// Oracle: decision mimid-1wgh.97: the log's did:key names are shown
    /// as names, in its order, on one line each; they never stand in for
    /// the DID or the comparison code.
    #[test]
    fn identity_shows_the_did_key_names_of_the_same_log() {
        let mut p = person(Some("did:webvh:QmX:a.example:bob"), None);
        p.did_keys = vec![
            "did:key:z6MkFirst".to_owned(),
            "did:key:z6MkSecond".to_owned(),
        ];
        let lines = identity_lines(BOB, "bob-a", Some(&p), &Shown::NoIdentity, None, &[]);
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.contains("also known as"))
                .cloned()
                .collect::<Vec<_>>(),
            [
                "  also known as: did:key:z6MkFirst".to_owned(),
                "  also known as: did:key:z6MkSecond".to_owned(),
            ],
            "{lines:#?}"
        );

        // A peer-written name cannot start another line.
        p.did_keys = vec!["did:key:z6Mk\r\nPRIVMSG #x :hi\0".to_owned()];
        let lines = identity_lines(BOB, "bob-a", Some(&p), &Shown::NoIdentity, None, &[]);
        assert!(
            lines.iter().all(|line| !line.contains(['\r', '\n', '\0'])),
            "{lines:#?}"
        );
        assert!(
            lines.contains(&"  also known as: did:key:z6Mk  PRIVMSG #x :hi\u{2400}".to_owned()),
            "{lines:#?}"
        );
    }

    /// Oracle: decision mimid-1wgh.207's label, as the store words it,
    /// passed through; the half as six groups.
    #[test]
    fn identity_of_a_contact_when_only_they_have_did_webvh_is_their_half_labelled() {
        let p = person(Some("did:webvh:QmX:a.example:bob"), Some(SCID));
        let label = crate::notice::one_sided_label("bob-a");
        let lines = identity_lines(
            BOB,
            "bob-a",
            Some(&p),
            &Shown::TheirsOnly {
                half: "12345 12345 12345 12345 12345 12345".to_owned(),
                label: label.clone(),
                check: "12345".to_owned(),
                scid: SCID.to_owned(),
                changed: false,
            },
            None,
            &[],
        );
        let text = lines.join("\n");
        assert!(
            text.contains("    12345 12345 12345 12345 12345 12345"),
            "{text}"
        );
        assert!(lines.contains(&format!("  {label}")), "{text}");
        assert!(
            label.starts_with("Verifies bob-a only. bob-a can't verify you"),
            "{label}"
        );
        assert!(text.contains("  verified by you at "), "{text}");
        assert!(text.contains("verify bob-a code 12345"), "{text}");
    }

    /// Oracle: identity-trust.md §6.1's line for every contact without
    /// did:webvh, "vouched for only by {provider / its certificate}".
    #[test]
    fn identity_of_basic_and_x509_contacts_has_nothing_per_user_to_verify() {
        let basic = shown(
            vec![client(
                "c1",
                "111112222233333444445555566666",
                SenderBinding::Basic,
                false,
            )],
            None,
        );
        let lines = identity_lines(BOB, "bob-a", None, &Shown::NoIdentity, None, &basic);
        let text = lines.join("\n");
        assert!(
            lines.contains(
                &"  no per-user identity to verify: each device below is vouched for only by \
                  their provider"
                    .to_owned()
            ),
            "{text}"
        );
        assert!(!text.contains("code"), "no code to verify: {text}");
        assert!(text.contains("their provider's word only"), "{text}");
        assert!(text.contains("verify bob-a 11111"), "{text}");

        let x509 = shown(
            vec![client(
                "c2",
                "999998888877777666665555544444",
                SenderBinding::X509Unverified {
                    certificate: "ab".to_owned(),
                    expired: true,
                    problem: "expired\r\nPRIVMSG #x :hi".to_owned(),
                },
                false,
            )],
            None,
        );
        let lines = identity_lines(BOB, "bob-a", None, &Shown::NoIdentity, None, &x509);
        let text = lines.join("\n");
        assert!(
            text.contains("vouched for only by its certificate"),
            "{text}"
        );
        assert!(text.contains("certificate does NOT validate"), "{text}");
        assert!(
            lines.iter().all(|l| !l.contains(['\r', '\n'])),
            "a peer's problem text stays on its line: {lines:?}"
        );
    }

    /// Oracle: decision mimid-1wgh.210; the presented SCID and the exact
    /// accept line; a device presenting no did:webvh names the downgrade.
    #[test]
    fn identity_of_a_changed_contact_names_the_accept_lines() {
        let presented = "QmOtherScidQmOtherScidQmOtherScidQmOtherScidQm";
        let devices = shown(
            vec![
                client(
                    "c1",
                    "111112222233333444445555566666",
                    SenderBinding::DidWebvhChanged {
                        scid: Some(presented.to_owned()),
                        pinned: SCID.to_owned(),
                    },
                    false,
                ),
                client(
                    "c2",
                    "211112222233333444445555566666",
                    SenderBinding::DidWebvhChanged {
                        scid: None,
                        pinned: SCID.to_owned(),
                    },
                    false,
                ),
            ],
            None,
        );
        let lines = identity_lines(
            BOB,
            "bob-a",
            None,
            &Shown::Both {
                rows: [String::new(), String::new(), String::new()],
                check: "00000".to_owned(),
                scid: presented.to_owned(),
                changed: true,
            },
            Some(SCID),
            &devices,
        );
        let text = lines.join("\n");
        assert!(
            text.contains(&format!("accept bob-a {presented}")),
            "{text}"
        );
        assert!(
            text.contains(&format!("not the one pinned ({SCID})")),
            "{text}"
        );
        assert!(text.contains("accept bob-a basic"), "{text}");
        assert!(text.contains("CHANGED identity"), "{text}");
    }

    /// Oracle: identity-trust.md §3.3: a device is named by its first
    /// group, or more if ambiguous; fewer than a group is refused.
    #[test]
    fn a_device_is_named_by_a_fingerprint_prefix_and_an_ambiguous_one_is_refused() {
        let devices = shown(
            vec![
                client(
                    "c1",
                    "123451111122222333334444455555",
                    SenderBinding::Basic,
                    false,
                ),
                client(
                    "c2",
                    "123459999988888777776666655555",
                    SenderBinding::Basic,
                    false,
                ),
                client(
                    "c3",
                    "543211111122222333334444455555",
                    SenderBinding::Basic,
                    false,
                ),
            ],
            None,
        );
        assert!(matches!(
            device_by_prefix(&devices, &["54321"]),
            DeviceMatch::One(c) if c.key == "c3"
        ));
        assert!(matches!(
            device_by_prefix(&devices, &["12345"]),
            DeviceMatch::Ambiguous(2)
        ));
        // More groups settle it, typed with or without the space.
        assert!(matches!(
            device_by_prefix(&devices, &["12345", "99999"]),
            DeviceMatch::One(c) if c.key == "c2"
        ));
        assert!(matches!(
            device_by_prefix(&devices, &["1234511111"]),
            DeviceMatch::One(c) if c.key == "c1"
        ));
        assert!(matches!(
            device_by_prefix(&devices, &["00000"]),
            DeviceMatch::Nothing
        ));
        for bad in [
            &["5432"][..],
            &["54a21"],
            &["1"],
            &[&"1".repeat(31) as &str],
        ] {
            assert!(
                matches!(device_by_prefix(&devices, bad), DeviceMatch::Malformed),
                "{bad:?}"
            );
        }
    }

    /// Oracle: identity-trust.md §2.3: a verified device is verified, and
    /// once one is, another of that person's is not covered.
    #[test]
    fn device_trust_is_live_from_the_records() {
        let devices = shown(
            vec![
                client(
                    "c1",
                    "111112222233333444445555566666",
                    SenderBinding::Basic,
                    true,
                ),
                client(
                    "c2",
                    "211112222233333444445555566666",
                    SenderBinding::Basic,
                    false,
                ),
            ],
            None,
        );
        let trust: Vec<SenderTrust> = devices.iter().map(|d| d.trust).collect();
        assert_eq!(trust, [SenderTrust::Verified, SenderTrust::Unverified]);
    }

    /// The warning comes before the downgrade, and names the confirm word.
    #[test]
    fn the_downgrade_warns_and_names_the_confirm_word() {
        let lines = downgrade_warning("bob-a");
        assert!(lines[0].starts_with("WARNING"));
        assert_eq!(lines[2], "To go ahead: accept bob-a basic confirm");
    }
}
