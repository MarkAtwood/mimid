//! The provider's hello as the agent keeps it between runs (bead
//! mimid-7n7n.18; decision mimid-1wgh.211), so that it can open with its
//! provider down: [`SavedHello`], in the `agent_state` row
//! ([`crate::state::State::provider_hello`]).
//!
//! What is kept is what the agent reads from a `ProviderHello`, and no
//! more: the user URI it names, the room ID prefix, the hub's
//! ExternalSender and the capabilities the agent acts on. Nothing of the
//! client's is kept, and no token: the hello carries none. Each is the
//! provider's public answer to any client of the account.
//!
//! A saved hello is used only when it is of the server URL configured,
//! of the live stream version this agent speaks, in the format this
//! agent writes, and names the configured user ([`SavedHello::usable`]);
//! otherwise the agent does not start without its provider, and says
//! why.
//!
//! # Limitations
//!
//! - A value the provider changed while it was down (a new hub key, a
//!   capability) is learned at the first connection, not before; the
//!   hello saved then replaces it.

use mimid_live::ProviderHello;
use serde::{Deserialize, Serialize};

use crate::uri::normalized_uri;

/// The format of [`SavedHello`] this agent writes and reads. A saved
/// hello of another is not used. INVENTED, NOT FROM SPEC.
pub(crate) const SAVED_HELLO_FORMAT: u32 = 1;

/// What the agent keeps of its provider's last `ProviderHello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SavedHello {
    /// [`SAVED_HELLO_FORMAT`].
    pub format: u32,
    /// The server URL the hello came from, as configured.
    pub server_url: String,
    /// The live stream version it was negotiated at.
    pub version: u64,
    /// `userUri`.
    pub user_uri: String,
    /// `roomIdPrefix`.
    pub room_id_prefix: String,
    /// `hubSender`, hex of its TLS encoding.
    pub hub_sender: String,
    /// `credentialTypes`.
    pub credential_types: Option<Vec<u16>>,
    /// `storesAssets`.
    pub stores_assets: bool,
    /// `assetLifetime`, seconds.
    pub asset_lifetime: Option<u64>,
    /// `fetchesAssets`.
    pub fetches_assets: bool,
    /// `acceptedRooms`.
    pub accepted_rooms: bool,
}

/// A server URL without the trailing slashes that do not change it.
fn trimmed(url: &str) -> &str {
    url.trim_end_matches('/')
}

impl SavedHello {
    /// What the agent keeps of `hello`, which came from `server_url`.
    pub fn of(server_url: &str, hello: &ProviderHello) -> Self {
        Self {
            format: SAVED_HELLO_FORMAT,
            server_url: trimmed(server_url).to_owned(),
            version: hello.version,
            user_uri: hello.user_uri.clone(),
            room_id_prefix: hello.room_id_prefix.clone(),
            hub_sender: hex::encode(&hello.hub_sender),
            credential_types: hello.credential_types.clone(),
            stores_assets: hello.stores_assets,
            asset_lifetime: hello.asset_lifetime,
            fetches_assets: hello.fetches_assets,
            accepted_rooms: hello.accepted_rooms,
        }
    }

    /// The saved hello in the state, `saved`, if the agent may open from
    /// it for `user_uri` at `server_url`; otherwise why not, in words for
    /// the error that follows "the agent cannot start without its
    /// provider".
    pub fn usable(
        saved: Option<&serde_json::Value>,
        server_url: &str,
        user_uri: &str,
    ) -> Result<Self, String> {
        let Some(saved) = saved else {
            return Err("this is its first start, so it has no saved ProviderHello".to_owned());
        };
        let saved = Self::deserialize(saved).map_err(|e| {
            format!("the saved ProviderHello is not in the format this agent reads: {e}")
        })?;
        if saved.format != SAVED_HELLO_FORMAT {
            return Err(format!(
                "the saved ProviderHello is of format {}; this agent reads format \
                 {SAVED_HELLO_FORMAT}",
                saved.format
            ));
        }
        if saved.version != mimid_live::VERSION {
            return Err(format!(
                "the saved ProviderHello is of live stream version {}; this agent speaks \
                 version {}",
                saved.version,
                mimid_live::VERSION
            ));
        }
        if saved.server_url != trimmed(server_url) {
            return Err(format!(
                "the saved ProviderHello is from {}, not from {}",
                saved.server_url,
                trimmed(server_url)
            ));
        }
        if normalized_uri(&saved.user_uri) != normalized_uri(user_uri) {
            return Err(format!(
                "the saved ProviderHello names {}, not {user_uri}",
                saved.user_uri
            ));
        }
        if hex::decode(&saved.hub_sender).is_err() {
            return Err("the saved ProviderHello's hubSender is not hex".to_owned());
        }
        Ok(saved)
    }

    /// A `ProviderHello` that says what this one kept, and nothing of
    /// what it did not: no cipher suites, no limits, no keepalive pair
    /// (each connection's own hello gives that), which the agent does not
    /// read.
    pub fn to_hello(&self) -> ProviderHello {
        ProviderHello {
            version: self.version,
            user_uri: self.user_uri.clone(),
            room_id_prefix: self.room_id_prefix.clone(),
            hub_sender: hex::decode(&self.hub_sender).unwrap_or_default(),
            cipher_suites: Vec::new(),
            credential_types: self.credential_types.clone(),
            max_key_packages: 0,
            max_key_package_lifetime: None,
            max_clients: None,
            max_message_bytes: 0,
            max_request_bytes: 0,
            max_mls_object_size: None,
            stores_assets: self.stores_assets,
            asset_lifetime: self.asset_lifetime,
            message_retention: None,
            fetches_assets: self.fetches_assets,
            accepted_rooms: self.accepted_rooms,
            keepalive: None,
            extra: Vec::new(),
        }
    }

    /// As JSON for the state row.
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "http://provider.example";
    const ALICE: &str = "mimi://a.example/u/alice";

    fn hello() -> ProviderHello {
        ProviderHello {
            version: mimid_live::VERSION,
            user_uri: ALICE.to_owned(),
            room_id_prefix: "mimi://a.example/r/".to_owned(),
            hub_sender: vec![1, 2, 3],
            cipher_suites: vec![1],
            credential_types: Some(vec![1]),
            max_key_packages: 10,
            max_key_package_lifetime: None,
            max_clients: None,
            max_message_bytes: 1,
            max_request_bytes: 1,
            max_mls_object_size: None,
            stores_assets: true,
            asset_lifetime: Some(60),
            message_retention: None,
            fetches_assets: true,
            accepted_rooms: true,
            keepalive: None,
            extra: Vec::new(),
        }
    }

    /// What is saved comes back as what the agent reads of the hello.
    #[test]
    fn a_saved_hello_gives_back_what_the_agent_reads() {
        let saved = SavedHello::of(&format!("{URL}/"), &hello());
        let value = saved.to_value();
        let back = SavedHello::usable(Some(&value), URL, ALICE).unwrap();
        assert_eq!(back, saved);
        let again = back.to_hello();
        let original = hello();
        assert_eq!(again.user_uri, original.user_uri);
        assert_eq!(again.room_id_prefix, original.room_id_prefix);
        assert_eq!(again.hub_sender, original.hub_sender);
        assert_eq!(again.credential_types, original.credential_types);
        assert_eq!(again.stores_assets, original.stores_assets);
        assert_eq!(again.asset_lifetime, original.asset_lifetime);
        assert_eq!(again.fetches_assets, original.fetches_assets);
        assert_eq!(again.accepted_rooms, original.accepted_rooms);
    }

    /// None, or one of another URL, user, version or format, is refused
    /// with the reason.
    #[test]
    fn a_saved_hello_that_does_not_fit_is_refused_with_why() {
        let saved = SavedHello::of(URL, &hello());
        assert!(
            SavedHello::usable(None, URL, ALICE)
                .unwrap_err()
                .contains("first start")
        );
        let value = saved.to_value();
        let other = "http://other.example";
        let why = SavedHello::usable(Some(&value), other, ALICE).unwrap_err();
        assert!(why.contains(URL) && why.contains(other), "{why}");
        let why = SavedHello::usable(Some(&value), URL, "mimi://a.example/u/bob").unwrap_err();
        assert!(why.contains(ALICE), "{why}");
        let mut old = saved.clone();
        old.version += 1;
        let why = SavedHello::usable(Some(&old.to_value()), URL, ALICE).unwrap_err();
        assert!(why.contains("version"), "{why}");
        let mut later = saved.clone();
        later.format += 1;
        let why = SavedHello::usable(Some(&later.to_value()), URL, ALICE).unwrap_err();
        assert!(why.contains("format"), "{why}");
        let mut extra = value.clone();
        extra["token"] = serde_json::json!("never kept");
        assert!(SavedHello::usable(Some(&extra), URL, ALICE).is_err());
    }

    /// No token, no ClientHello: the saved members are the hello's only.
    #[test]
    fn a_saved_hello_holds_no_token() {
        let value = SavedHello::of(URL, &hello()).to_value();
        let keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert!(!keys.iter().any(|k| k.contains("token")), "{keys:?}");
    }
}
