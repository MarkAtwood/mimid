//! What `mimid`, `mimid-agent` and `mimid-irc` say about themselves: the
//! log's JSON format ([`logging`]), the OpenTelemetry export the server
//! and agent can be configured with ([`Telemetry`]), the refusals whose
//! volume a sender would otherwise decide ([`refusals`]), what peers do
//! that is surprising or wrong ([`peer_deviation`]), and the windowed
//! latency histogram a binary names its operations' instruments with
//! ([`latency`]).
//!
//! `tracing` is the instrumentation API everywhere in mimid. This crate
//! holds no call sites of its own: it decides what becomes of the events
//! the rest of the workspace emits, which is why it is a crate rather
//! than a module of each binary (bead mimid-c90r). Before it, the JSON
//! formatter and the exporters lived in mimid-server, and the agent named
//! its events for a reader that could not show a name.
//!
//! The pieces are independent. A binary installs a subscriber from
//! [`logging`], adds [`Telemetry::layers`] to it when the operator
//! configured a collector, and stops the exporters with
//! [`Telemetry::shutdown`]. A library crate below any of the three
//! binaries reaches only for [`refusals`], which needs no subscriber and
//! no exporter: counting is the metrics API's job, exporting the SDK's,
//! which is why only the latter is behind the `export` feature.
//!
//! All three binaries (`mimid`, `mimid-agent` and `mimid-irc`) keep one
//! event-identity policy: an INFO, WARN or ERROR event has a stable name
//! (`name: "..."` at the call site, lower snake case), and a DEBUG or
//! TRACE event has none. The name is what an operator alerts on and what
//! joins an agent's log to its provider's, and the JSON format is where
//! it can be seen.
//!
//! # Limitations
//!
//! - Nothing here is configured by environment variable except the log
//!   format ([`logging::LOG_FORMAT_VAR`]); a collector is named in the
//!   binary's own configuration file, because an agent on a user's
//!   machine must not export anything the user did not ask for.
//! - The crate holds two instruments, `mimid.refusals` and
//!   `mimid.peer_deviations`, because libraries below the binaries count
//!   them. Everything else a binary measures it names itself, since the
//!   vocabulary is its own: `route` and `peer` mean nothing to an agent.
//!   [`latency`] holds the type of such an instrument and none of its own.
//! - A metric label is never a value an unauthenticated sender chooses,
//!   so `mimid.refusals` is labelled by event and not by reason, and
//!   `mimid.peer_deviations` by peer only where the peer is one the
//!   operator configured ([`peer_deviation::PeerLabel`]).

#![forbid(unsafe_code)]

#[cfg(feature = "export")]
mod export;
pub mod latency;
#[cfg(feature = "export")]
pub mod logging;
pub mod peer_deviation;
pub mod refusals;
#[cfg(any(test, feature = "testing"))]
pub mod timeline;

#[cfg(feature = "export")]
pub use export::{Telemetry, TelemetryConfig, TelemetryError};
