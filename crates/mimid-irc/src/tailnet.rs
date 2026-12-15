//! Tailnet identity out of the agent's process (docs/design/
//! frontend-auth.md §4.6; decision mimid-1wgh.270): who a peer is, asked
//! of the agent with `PeerIdentify`, whose `[tailnet]` rules and
//! tailscaled connection decide. The program keeps no rule of its own,
//! so the one check at the IRC boundary stays the agent's (AGENTS.md).

use std::net::SocketAddr;
use std::time::Duration;

use mimid_agent_irc::{PeerIdentity, PeerName};
use mimid_frontend::Op;
use mimid_frontend::result::AnswerResult as _;
use mimid_frontend_client::Client;
use tokio::sync::watch;

/// What `/msg *mimid tailnet deny` answers here: the refused nodes are
/// the agent's (its `tailnet-denied` file), and the protocol carries no
/// request to add one (decision mimid-1wgh.270 keeps the rules at the
/// agent). INVENTED, NOT FROM SPEC (decision mimid-1wgh.303).
pub const DENY_AT_THE_AGENT: &str = "this IRC server runs outside the agent, whose [tailnet] \
     rules decide: remove the node in the tailnet, or deny it from an IRC client of the agent's \
     own [irc]";

/// The agent's answer to who a peer is.
#[derive(Debug)]
pub(crate) struct AgentTailnet {
    client: Client,
    recheck: Duration,
    /// Never ticks: nothing here refuses a node. A node the agent
    /// refuses loses its sessions at the next recheck.
    changes: watch::Sender<u64>,
}

impl AgentTailnet {
    pub(crate) fn new(client: Client, recheck: Duration) -> Self {
        Self {
            client,
            recheck,
            changes: watch::channel(0).0,
        }
    }
}

impl PeerIdentity for AgentTailnet {
    fn identify(
        &self,
        peer: SocketAddr,
    ) -> std::pin::Pin<Box<dyn Future<Output = Option<PeerName>> + Send + '_>> {
        Box::pin(async move {
            let answer = self
                .client
                .request(Op::PeerIdentify {
                    addr: peer.to_string(),
                })
                .await;
            // Any failure is the password rules (§4.6): the agent down,
            // a refusal, an answer that does not read.
            match answer {
                Ok(Some(payload)) => {
                    match mimid_frontend::result::PeerName::from_payload(payload) {
                        Ok(name) => Some(PeerName::new(name.node, name.matched)),
                        Err(error) => {
                            tracing::debug!(
                                peer = %peer,
                                error = &error as &dyn std::error::Error,
                                "the agent's PeerIdentify answer did not read"
                            );
                            None
                        }
                    }
                }
                Ok(None) => None,
                Err(error) => {
                    tracing::debug!(
                        peer = %peer,
                        error = &error as &dyn std::error::Error,
                        "the agent could not say who a peer is"
                    );
                    None
                }
            }
        })
    }

    fn recheck(&self) -> Duration {
        self.recheck
    }

    fn deny(&self, _node: &str) -> mimid_agent_irc::DenyAnswer<'_> {
        Box::pin(std::future::ready(Err(DENY_AT_THE_AGENT.to_owned())))
    }

    fn denied(&self) -> Vec<String> {
        Vec::new()
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }
}
