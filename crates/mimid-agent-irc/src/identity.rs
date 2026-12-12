//! What a message line says of its sender's device on IRC, and the line
//! an identity notice gains there (docs/design/identity-trust.md §6.1;
//! bead mimid-7n7n.10.7). INVENTED, NOT FROM SPEC, all of it (decisions
//! mimid-1wgh.207, mimid-1wgh.208, mimid-1wgh.210).
//!
//! The identity commands themselves (`identity`, `devices`, `verify`,
//! `unverify`, `accept`) are mimid-agent-store's
//! ([`mimid_agent_store::service::identity`], bead mimid-7n7n.31), which
//! the service nick runs with a user's nick as the name to type back.
//!
//! # Marked messages
//!
//! A message whose `senderTrust` is `changed`, `certificateUnverified` or
//! `unverified` ([`SenderTrust::is_marked`]) gets [`trust_prefix`] on its
//! first line, because a stock client shows nothing else. With
//! `message-tags`, every received message that carries a trust also
//! carries it as the server tag [`TRUST_TAG`]. So do an edit's line, a
//! retraction's, a reaction's and a Web Push body (the prefix only),
//! each with the trust of the device that sent it (bead mimid-hehk.126).
//!
//! # Limitations
//!
//! - The prefix and the tag are the message's snapshot (decision
//!   mimid-1wgh.208): a line replayed by chathistory after the user
//!   verified the device still carries the trust it arrived with. The
//!   device's trust now is what `identity` and `devices` show.
//! - A take-back of a reaction carries no mark: the reaction's record,
//!   which held its trust, is gone when it is shown.
//! - A message keeps one trust, not one per version: once an edit marked
//!   it, a later edit from a verified device is still marked
//!   (mimid-agent-store `action::identity::changed_by`).

use mimid_agent_store::record::{NoticeKind, SenderTrust};

use crate::render::one_line_data;

/// The message tag carrying a received message's sender trust, under
/// the vendor namespace of a domain Mark holds (Mark's Q5 on bead
/// mimid-7n7n.10): ~/PROJECT/IETF/specs/ircv3-message-tags.md,
/// `<key> ::= [ <client_prefix> ] [ <vendor> '/' ] <key_name>`, with
/// `<vendor>` a host and `<key_name>` letters, digits and hyphens. No
/// `+`: the agent sets it, no client sent it, and a server tag is what a
/// client may trust as the server's own word.
pub(crate) const TRUST_TAG: &str = "reviewcommit.com/trust";

/// The text before the first line of a message whose sender's device
/// contradicts something (docs/design/identity-trust.md §6.1): empty for
/// every trust not marked, and for none.
pub(crate) fn trust_prefix(trust: Option<SenderTrust>) -> &'static str {
    match trust {
        Some(SenderTrust::Changed) => "[changed identity] ",
        Some(SenderTrust::CertificateUnverified) => "[certificate unverified] ",
        Some(SenderTrust::Unverified) => "[unverified device] ",
        _ => "",
    }
}

/// The value of [`TRUST_TAG`] for `trust`: the store's own name for it,
/// as the record serializes it (`changed`, `certificateUnverified`,
/// `verified`, `unverified`, `pinned`, `certified`, `provider`), so the
/// IRC and JMAP vocabularies stay one.
pub(crate) fn trust_value(trust: SenderTrust) -> Option<String> {
    match serde_json::to_value(trust) {
        Ok(serde_json::Value::String(value)) => Some(value),
        _ => None,
    }
}

/// [`TRUST_TAG`] with the value of `trust`, if there is one.
pub(crate) fn trust_tag(trust: Option<SenderTrust>) -> Option<(String, String)> {
    trust
        .and_then(trust_value)
        .map(|value| (TRUST_TAG.to_owned(), value))
}

/// The line an agent notice about `kind` gains on IRC: the exact service
/// command that acts on it (bead mimid-7n7n.10.7), `nick` being the
/// contact's nick here. `None` for any other notice.
pub(crate) fn notice_hint(kind: &NoticeKind, nick: &str) -> Option<String> {
    match kind {
        NoticeKind::IdentityChanged {
            presented: Some(scid),
            ..
        } => Some(format!(
            "To accept it unverified: /msg *mimid accept {nick} {}  To compare codes, which \
             accepts it once they match: /msg *mimid identity {nick}",
            one_line_data(scid)
        )),
        NoticeKind::IdentityChanged {
            presented: None, ..
        } => Some(format!(
            "To see their devices: /msg *mimid identity {nick}  To accept this anyway: /msg \
             *mimid accept {nick} basic"
        )),
        NoticeKind::IdentityAccepted { scid: Some(_), .. } => {
            Some(format!("To compare the code: /msg *mimid identity {nick}"))
        }
        NoticeKind::IdentityAccepted { scid: None, .. } => Some(format!(
            "To verify each device by its fingerprint: /msg *mimid devices {nick}"
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOB: &str = "mimi://a.example/u/bob";
    const SCID: &str = "QmTestScidQmTestScidQmTestScidQmTestScidQmTest";

    /// Oracle: identity-trust.md §2.3, the precedence table; the prefix
    /// words of §6.1 and of the bead; exactly the three marked values
    /// get one.
    #[test]
    fn only_marked_messages_get_a_prefix() {
        let all = [
            (SenderTrust::Changed, "[changed identity] "),
            (
                SenderTrust::CertificateUnverified,
                "[certificate unverified] ",
            ),
            (SenderTrust::Unverified, "[unverified device] "),
            (SenderTrust::Verified, ""),
            (SenderTrust::Pinned, ""),
            (SenderTrust::Certified, ""),
            (SenderTrust::Provider, ""),
        ];
        for (trust, prefix) in all {
            assert_eq!(trust_prefix(Some(trust)), prefix, "{trust:?}");
            assert_eq!(!prefix.is_empty(), trust.is_marked(), "{trust:?}");
        }
        assert_eq!(trust_prefix(None), "", "a message with no trust");
    }

    /// Oracle: ircv3-message-tags.md's `<key_name>` (letters, digits,
    /// hyphens) and `<vendor>` (a host); the record's serialized names.
    #[test]
    fn the_trust_tag_is_a_vendor_server_tag_with_the_records_names() {
        let (vendor, name) = TRUST_TAG.split_once('/').unwrap();
        assert!(!TRUST_TAG.starts_with('+'), "a server tag, not client-only");
        assert!(
            vendor.contains('.') && vendor.bytes().all(|b| b.is_ascii_lowercase() || b == b'.')
        );
        assert!(name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        assert_eq!(
            trust_value(SenderTrust::CertificateUnverified).as_deref(),
            Some("certificateUnverified")
        );
        assert_eq!(
            trust_value(SenderTrust::Provider).as_deref(),
            Some("provider")
        );
    }

    /// Oracle: the bead: identity notices name the command that acts.
    #[test]
    fn identity_notices_name_the_command_to_type() {
        let changed: NoticeKind = serde_json::from_value(serde_json::json!({
            "identityChanged": {"user": BOB, "pinned": SCID, "presented": "QmNew"}
        }))
        .unwrap();
        let hint = notice_hint(&changed, "bob-a").unwrap();
        assert!(hint.contains("/msg *mimid accept bob-a QmNew"), "{hint}");
        assert!(hint.contains("/msg *mimid identity bob-a"), "{hint}");
        let to_basic: NoticeKind = serde_json::from_value(serde_json::json!({
            "identityChanged": {"user": BOB, "pinned": SCID, "presented": null}
        }))
        .unwrap();
        assert!(
            notice_hint(&to_basic, "bob-a")
                .unwrap()
                .contains("/msg *mimid accept bob-a basic")
        );
    }

    /// Bead mimid-7n7n.33: the JMAP rendering names the system Chat's
    /// line; IRC keeps `/msg *mimid`, with the nick, for every identity
    /// notice it adds a line to.
    #[test]
    fn identity_notices_keep_the_msg_line_on_irc() {
        let kinds = [
            serde_json::json!({"identityChanged": {"user": BOB, "pinned": SCID, "presented": "QmNew"}}),
            serde_json::json!({"identityChanged": {"user": BOB, "pinned": SCID, "presented": null}}),
            serde_json::json!({"identityAccepted": {"user": BOB, "previous": SCID, "scid": "QmNew"}}),
            serde_json::json!({"identityAccepted": {"user": BOB, "previous": SCID}}),
        ];
        for kind in kinds {
            let kind: NoticeKind = serde_json::from_value(kind).unwrap();
            let hint = notice_hint(&kind, "bob-a").unwrap();
            assert!(hint.contains("/msg *mimid "), "{kind:?}: {hint}");
            assert!(hint.contains(" bob-a"), "{kind:?}: {hint}");
            assert!(!hint.contains("system Chat"), "{kind:?}: {hint}");
        }
    }
}
