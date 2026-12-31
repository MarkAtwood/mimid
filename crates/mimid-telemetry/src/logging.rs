//! The `tracing` subscriber the three binaries install, and its JSON
//! output (beads mimid-bfzm, mimid-c90r).
//!
//! `RUST_LOG` filters events and spans; all three default it to `info`.
//! [`LOG_FORMAT_VAR`] (`MIMID_LOG_FORMAT`) selects the output on standard
//! output:
//!
//! - unset, empty or `text`: tracing-subscriber's human-readable format;
//! - `json`: one JSON object per line, for `jq` and other tools.
//!
//! A JSON line has this shape (keys absent when there is nothing to put
//! in them):
//!
//! ```json
//! {"timestamp": "2026-11-13T10:00:00.000000Z", "level": "ERROR",
//!  "target": "mimid_server::http", "event": "peer_provider_failed",
//!  "message": "peer provider failed",
//!  "fields": {"error": "peer provider request failed",
//!             "error.sources": ["peer answered 400"], "status": 400},
//!  "spans": [{"name": "protocol_request",
//!             "fields": {"endpoint": "keyMaterial", "peer": "b.example"}}]}
//! ```
//!
//! `event` is the event's stable name. Every INFO, WARN and ERROR event
//! of the three binaries has one (`name: "..."` at the call site, lower
//! snake case). A DEBUG or TRACE event has none, with one exception:
//! the three named sweeps that found nothing to do carry the name of
//! the INFO event they would otherwise have been (`blob_sweep`,
//! `message_sweep`, `client_idle_sweep`), so that one query over the
//! name shows those sweeps and not only the runs that deleted
//! something. An error field holds the error's message, and
//! `<field>.sources` the messages of its source chain, as the text format
//! shows them.
//!
//! # Field names
//!
//! One thing takes one key everywhere, so that a single filter finds it
//! whichever crate wrote it, and spans and events share the taxonomy: an
//! operator's filter must not change with which of the two produced the
//! value (decision mimid-1wgh.398; beads mimid-hehk.211, mimid-hehk.356).
//!
//! | Key | What it holds |
//! |---|---|
//! | `peer` | A peer provider's domain, never an address. draft-ietf-mimi-protocol-07 says "peer providers", and the committed `peer_observation.peer` column already holds a domain. |
//! | `target_domain` | The provider a request names, where that is not the provider at the other end of it. The `identifierQuery` and `requestConsent` spans carry both: the one asked about, and the one asking. |
//! | `remote` | A socket address or IP. |
//! | `room_id` | A room, in spans as well as events. |
//! | `retry_after_s` | The seconds of an HTTP `Retry-After`, sent or received. |
//! | `retry_in_ms` | A local backoff delay in milliseconds: a store retry, a circuit breaker, a reconnect. |
//! | `due_in_ms` | Milliseconds until something falls due that nothing has failed at. |
//! | `credential` | An app password's or agent token's name. |
//! | `credential_id` | Its row in the credential table, where the name is not to hand. |
//! | `cert_source` | Where a TLS certificate came from (`local-ca`, `files`). |
//! | `log_source` | Where a did:webvh log came from (`endpoint`, `log_file`). |
//!
//! `source` is not a field name. It had meant three things, and
//! `<field>.sources` already holds an error's source chain, so a bare
//! `source` beside it reads like part of that.
//!
//! Two keys that look like `peer` are not: `domain` in `server_listening`
//! is this server's own domain, and `hub` in `message_sweep` is a count of
//! rows in the hub's tables.
//!
//! [`log_layer`] builds the writing layer all three binaries install, in
//! either format, together with the [`LogLevel`] that switches its filter
//! to `debug` and back while the process runs (`mimid` and `mimid-agent`
//! do it on SIGUSR2; `mimid-irc` has no such switch; bead
//! mimid-1wgh.196). Only the writing layer's filter changes: the
//! OpenTelemetry layers keep their own.
//!
//! # Limitations
//!
//! - The text format does not show event names; select `json` to see
//!   them.
//! - An event's name is told apart from `tracing`'s default name only by
//!   the absence of a space: the default is `event <file>:<line>`, and a
//!   record from the `log` crate is named `log event`.

use std::ffi::OsString;
use std::fmt;
use std::sync::{Mutex, PoisonError};

use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::fmt::format::{JsonFields, Writer};
use tracing_subscriber::fmt::time::{FormatTime, SystemTime};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormattedFields, MakeWriter};
use tracing_subscriber::registry::{LookupSpan, Registry};
use tracing_subscriber::{EnvFilter, Layer, reload};

/// The environment variable that selects the log output format.
pub const LOG_FORMAT_VAR: &str = "MIMID_LOG_FORMAT";

/// Targets whose TRACE events carry secrets, each capped at DEBUG
/// whatever `RUST_LOG` says ([`cap_secret_bearing`]). tungstenite writes
/// every WebSocket frame's payload at TRACE (`received frame`, `writing
/// frame`), and the live stream's `ClientHello` carries the bearer token
/// (AGENTS.md: secrets never reach logs). Its DEBUG events say only that
/// a handshake ended or a close frame came, with its reason.
pub const SECRET_BEARING_TARGETS: [&str; 2] = ["tungstenite", "tokio_tungstenite"];

/// `directives`, as `RUST_LOG` spells them, with each of
/// [`SECRET_BEARING_TARGETS`] capped at DEBUG. The caps come last, so
/// they replace a directive for the same target the operator gave; a
/// directive naming a more specific target under one of them (such as
/// `tungstenite::protocol=trace`) is not overridden, and is the
/// operator's explicit choice.
///
/// All three binaries apply this to `RUST_LOG` before building the text
/// log, and [`crate::Telemetry::layers`] applies it again to the
/// directives it is given for the exported spans and log records. The second
/// application is what keeps a `span_level` of `trace` from exporting
/// the `ClientHello` frame, so a caller that passes an uncapped `RUST_LOG`
/// cannot bypass it either; applying it twice is harmless, since the
/// later cap is the same one.
#[must_use]
pub fn cap_secret_bearing(directives: &str) -> String {
    let mut capped = directives.trim().trim_end_matches(',').to_owned();
    for target in SECRET_BEARING_TARGETS {
        if !capped.is_empty() {
            capped.push(',');
        }
        capped.push_str(target);
        capped.push_str("=debug");
    }
    capped
}

/// The filter all three binaries keep when `RUST_LOG` is unset or does
/// not parse.
pub const DEFAULT_DIRECTIVES: &str = "info";

/// What `RUST_LOG` comes to: the directives to build the layers' filters
/// from, and the value that had to be rejected to arrive at them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LogDirectives {
    /// `RUST_LOG` when it parses and [`DEFAULT_DIRECTIVES`] otherwise,
    /// in both cases with [`cap_secret_bearing`] applied.
    pub directives: String,
    /// `RUST_LOG`'s value when it was set and did not parse, for the
    /// caller to report; `None` when it was unset or parsed.
    ///
    /// It is handed back rather than logged here because no subscriber
    /// is installed yet at the point the filter is built: an event
    /// emitted here would go nowhere. The caller reports it once the
    /// subscriber is in place (bead mimid-hehk.224).
    pub rejected: Option<String>,
}

/// [`LogDirectives`] for `value`, what `RUST_LOG` holds, or `None` where
/// it is unset.
///
/// A value that `EnvFilter` does not accept is rejected whole, as all
/// three binaries already did: a filter half applied would be a third
/// behaviour for an operator to learn. An empty value is a value, and
/// `EnvFilter` accepts it as "no directives", so it turns off mimid's
/// own events rather than being treated as unset.
#[must_use]
pub fn directives_of(value: Option<&str>) -> LogDirectives {
    match value {
        Some(value) if EnvFilter::try_new(value).is_ok() => LogDirectives {
            directives: cap_secret_bearing(value),
            rejected: None,
        },
        Some(value) => LogDirectives {
            directives: cap_secret_bearing(DEFAULT_DIRECTIVES),
            rejected: Some(value.to_owned()),
        },
        None => LogDirectives {
            directives: cap_secret_bearing(DEFAULT_DIRECTIVES),
            rejected: None,
        },
    }
}

/// [`directives_of`] for this process's `RUST_LOG`.
///
/// A value that is not UTF-8 is a value that cannot parse, and is
/// reported as rejected, with the bytes as [`String::from_utf8_lossy`]
/// writes them.
#[must_use]
pub fn directives_from_env() -> LogDirectives {
    match std::env::var("RUST_LOG") {
        Ok(value) => directives_of(Some(&value)),
        Err(std::env::VarError::NotPresent) => directives_of(None),
        Err(std::env::VarError::NotUnicode(value)) => LogDirectives {
            directives: cap_secret_bearing(DEFAULT_DIRECTIVES),
            rejected: Some(value.to_string_lossy().into_owned()),
        },
    }
}

/// A log output format, chosen by [`LOG_FORMAT_VAR`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum LogFormat {
    /// tracing-subscriber's human-readable format: the default.
    #[default]
    Text,
    /// One JSON object per line (see the module documentation).
    Json,
}

impl LogFormat {
    /// The format [`LOG_FORMAT_VAR`] selects: [`LogFormat::Text`] if it is
    /// unset, empty or `text`, and [`LogFormat::Json`] if it is `json`.
    ///
    /// # Errors
    ///
    /// Returns [`LogFormatError`] for any other value.
    pub fn from_env() -> Result<Self, LogFormatError> {
        match std::env::var_os(LOG_FORMAT_VAR) {
            None => Ok(Self::Text),
            Some(value) => Self::parse(&value),
        }
    }

    /// The format named `value`, as [`LogFormat::from_env`] reads it.
    fn parse(value: &OsString) -> Result<Self, LogFormatError> {
        match value.to_str() {
            Some("" | "text") => Ok(Self::Text),
            Some("json") => Ok(Self::Json),
            _ => Err(LogFormatError {
                value: value.clone(),
            }),
        }
    }
}

/// [`LOG_FORMAT_VAR`] names no log format.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{LOG_FORMAT_VAR} must be \"text\" or \"json\", not {value:?}")]
pub struct LogFormatError {
    value: OsString,
}

/// A subscriber that writes JSON lines (see the module documentation) to
/// `writer`, keeping the events and spans `filter` enables. It is a
/// [`tracing_subscriber::Registry`], so more layers, including ones with
/// their own filters, can be added to it.
///
/// `filter` is the writing layer's own filter, not the subscriber's. A
/// layer added afterwards therefore gets what its own filter asks for and
/// not what this one allows, which is what `[telemetry] span_level` needs:
/// a global filter decides whether a span is created at all, before any
/// layer is consulted (decision mimid-1wgh.46.20.1.2).
pub fn json_subscriber<W>(
    filter: EnvFilter,
    writer: W,
) -> impl Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a> + Send + Sync + 'static
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    use tracing_subscriber::layer::SubscriberExt as _;
    tracing_subscriber::registry().with(
        tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .fmt_fields(JsonFields::new())
            .event_format(JsonEvents)
            .with_filter(filter),
    )
}

/// The layer that writes the log, as the three binaries install it on a
/// [`Registry`]: boxed, because the two [`LogFormat`]s are two types.
pub type LogLayer = Box<dyn Layer<Registry> + Send + Sync + 'static>;

/// The layer that writes the log to `writer` in `format`, keeping what
/// `directives` (as `RUST_LOG` spells them) enable, and the [`LogLevel`]
/// that switches that filter to [`debug_directives`] and back while the
/// process runs (bead mimid-1wgh.196).
///
/// The filter is the layer's own, as in [`json_subscriber`]: a layer
/// added beside it, such as [`crate::Telemetry::layers`], keeps its own
/// filter, so switching the log to `debug` changes nothing that is
/// exported.
pub fn log_layer<W>(format: LogFormat, directives: &str, writer: W) -> (LogLayer, LogLevel)
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let (filter, handle) = reload::Layer::new(EnvFilter::new(directives));
    let layer = match format {
        LogFormat::Json => tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .fmt_fields(JsonFields::new())
            .event_format(JsonEvents)
            .with_filter(filter)
            .boxed(),
        LogFormat::Text => tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .with_filter(filter)
            .boxed(),
    };
    let level = LogLevel {
        handle,
        configured: directives.to_owned(),
        debug: Mutex::new(false),
    };
    (layer, level)
}

/// The level [`LogLevel::toggle`] switches the log to, before the caps
/// of [`cap_secret_bearing`].
pub const DEBUG_DIRECTIVES: &str = "debug";

/// The directives [`LogLevel::toggle`] switches the log to:
/// [`DEBUG_DIRECTIVES`] with [`SECRET_BEARING_TARGETS`] capped as ever.
#[must_use]
pub fn debug_directives() -> String {
    cap_secret_bearing(DEBUG_DIRECTIVES)
}

/// The log's filter, switched between the directives it was started with
/// and [`debug_directives`] (bead mimid-1wgh.196). Made by [`log_layer`].
pub struct LogLevel {
    handle: reload::Handle<EnvFilter, Registry>,
    configured: String,
    /// Whether [`debug_directives`] are in effect. A mutex rather than an
    /// atomic, so that two toggles cannot interleave their reloads.
    debug: Mutex<bool>,
}

impl fmt::Debug for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogLevel")
            .field("configured", &self.configured)
            .field("debug", &self.is_debug())
            .finish_non_exhaustive()
    }
}

/// What [`LogLevel::toggle`] switched the log to.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LevelChange {
    /// Whether the log is now at [`debug_directives`]; `false` is the
    /// configured directives.
    pub debug: bool,
    /// The directives now in effect, as `RUST_LOG` spells them.
    pub directives: String,
}

/// [`LogLevel::toggle`] could not change the filter: the subscriber it
/// belongs to is gone.
#[derive(Debug, thiserror::Error)]
#[error("cannot change the log's filter")]
pub struct LogLevelError(#[source] reload::Error);

impl LogLevel {
    /// The directives the log was started with.
    #[must_use]
    pub fn configured(&self) -> &str {
        &self.configured
    }

    /// Whether [`debug_directives`] are in effect.
    #[must_use]
    pub fn is_debug(&self) -> bool {
        *self.debug.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Switches the log from the configured directives to
    /// [`debug_directives`], or back, and returns what is now in effect.
    ///
    /// `announce` is called with the change while the debug directives
    /// are in effect: after the switch to them, and before the switch
    /// back. An INFO event it logs is then written whatever the
    /// configured directives are, `warn` included. This crate holds no
    /// call site, so the event is the caller's.
    ///
    /// # Errors
    ///
    /// [`LogLevelError`] if the subscriber the filter belongs to has been
    /// dropped. On the way back, `announce` has been called by then.
    pub fn toggle(
        &self,
        announce: impl FnOnce(&LevelChange),
    ) -> Result<LevelChange, LogLevelError> {
        let mut debug = self.debug.lock().unwrap_or_else(PoisonError::into_inner);
        let change = if *debug {
            let change = LevelChange {
                debug: false,
                directives: self.configured.clone(),
            };
            announce(&change);
            self.handle
                .reload(EnvFilter::new(&self.configured))
                .map_err(LogLevelError)?;
            change
        } else {
            let change = LevelChange {
                debug: true,
                directives: debug_directives(),
            };
            self.handle
                .reload(EnvFilter::new(&change.directives))
                .map_err(LogLevelError)?;
            announce(&change);
            change
        };
        *debug = change.debug;
        Ok(change)
    }
}

/// Formats each event as one JSON line (see the module documentation).
/// Span fields come from [`JsonFields`], so the subscriber must use it.
#[derive(Debug, Clone, Copy, Default)]
pub struct JsonEvents;

impl<S> FormatEvent<S, JsonFields> for JsonEvents
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, JsonFields>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let metadata = event.metadata();
        let mut line = Map::new();
        let mut timestamp = String::new();
        if SystemTime
            .format_time(&mut Writer::new(&mut timestamp))
            .is_ok()
        {
            line.insert("timestamp".into(), timestamp.into());
        }
        line.insert("level".into(), metadata.level().as_str().into());
        line.insert("target".into(), metadata.target().into());
        if !metadata.name().contains(' ') {
            line.insert("event".into(), metadata.name().into());
        }
        let mut fields = FieldMap::default();
        event.record(&mut fields);
        if let Some(message) = fields.message {
            line.insert("message".into(), message.into());
        }
        if !fields.fields.is_empty() {
            line.insert("fields".into(), fields.fields.into());
        }
        let spans: Vec<Value> = ctx
            .event_scope()
            .into_iter()
            .flat_map(|scope| scope.from_root())
            .map(|span| {
                let mut entry = Map::new();
                entry.insert("name".into(), span.name().into());
                let extensions = span.extensions();
                // JsonFields stores a span's fields as a JSON object.
                if let Some(Ok(Value::Object(fields))) = extensions
                    .get::<FormattedFields<JsonFields>>()
                    .map(|fields| serde_json::from_str::<Value>(fields))
                    && !fields.is_empty()
                {
                    entry.insert("fields".into(), fields.into());
                }
                entry.into()
            })
            .collect();
        if !spans.is_empty() {
            line.insert("spans".into(), spans.into());
        }
        // Serializing a map of strings, numbers and arrays cannot fail.
        let text = serde_json::to_string(&line).map_err(|_| fmt::Error)?;
        writeln!(writer, "{text}")
    }
}

/// An event's fields as JSON values, with `message` kept apart.
#[derive(Default)]
struct FieldMap {
    message: Option<String>,
    fields: Map<String, Value>,
}

impl FieldMap {
    fn insert(&mut self, field: &Field, value: Value) {
        if field.name() == "message" {
            self.message = Some(match value {
                Value::String(text) => text,
                other => other.to_string(),
            });
        } else {
            self.fields.insert(field.name().into(), value);
        }
    }
}

impl Visit for FieldMap {
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.insert(field, value.into());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.insert(field, value.into());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.insert(field, value.into());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.insert(field, value.into());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert(field, value.into());
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.insert(field, value.to_string().into());
        let sources: Vec<Value> = std::iter::successors(value.source(), |source| source.source())
            .map(|source| source.to_string().into())
            .collect();
        if !sources.is_empty() {
            self.fields
                .insert(format!("{}.sources", field.name()), sources.into());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.insert(field, format!("{value:?}").into());
    }
}

/// A JSON capture of events, for the unit tests of this crate and, with
/// the `testing` feature, of a crate that depends on it.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use std::io::Write;
    use std::sync::{Arc, Mutex, Once};

    use serde_json::Value;
    use tracing::level_filters::LevelFilter;
    use tracing::span::{Attributes, Id, Record};
    use tracing::subscriber::Interest;
    use tracing::{Event, Metadata, Subscriber};
    use tracing_subscriber::EnvFilter;

    use super::json_subscriber;

    /// The global subscriber of the unit tests: it records nothing, but
    /// answers every callsite "sometimes", so `tracing` asks the current
    /// thread's dispatcher about each event. Without it, a callsite first
    /// reached on another test's thread, while no capture is registered,
    /// can cache "never" and hide its events from a later capture.
    struct Undecided;

    impl Subscriber for Undecided {
        fn register_callsite(&self, _: &'static Metadata<'static>) -> Interest {
            Interest::sometimes()
        }

        fn max_level_hint(&self) -> Option<LevelFilter> {
            Some(LevelFilter::TRACE)
        }

        fn enabled(&self, _: &Metadata<'_>) -> bool {
            false
        }

        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }

        fn record(&self, _: &Id, _: &Record<'_>) {}

        fn record_follows_from(&self, _: &Id, _: &Id) {}

        fn event(&self, _: &Event<'_>) {}

        fn enter(&self, _: &Id) {}

        fn exit(&self, _: &Id) {}
    }

    /// Sets `Undecided` (above) as the global subscriber, once per process.
    pub fn undecided_global() {
        static GLOBAL: Once = Once::new();
        GLOBAL.call_once(|| {
            tracing::subscriber::set_global_default(Undecided)
                .expect("no other global subscriber in the unit tests");
        });
    }

    #[derive(Clone, Default)]
    pub struct Buffer(pub Arc<Mutex<Vec<u8>>>);

    impl Write for Buffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The JSON lines of every event `emit` produces on this thread, at
    /// every level, with each line's timestamp removed after checking
    /// that it is a string.
    pub fn lines(emit: impl FnOnce()) -> Vec<Value> {
        undecided_global();
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = json_subscriber(EnvFilter::new("trace"), move || writer.clone());
        tracing::subscriber::with_default(subscriber, emit);
        let text = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        text.lines()
            .map(|line| {
                let mut value: Value = serde_json::from_str(line).unwrap();
                let removed = value.as_object_mut().unwrap().remove("timestamp");
                assert!(matches!(removed, Some(Value::String(_))), "{line}");
                value
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::testing::lines;
    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("outer failed")]
    struct Outer(#[source] Inner);

    #[derive(Debug, thiserror::Error)]
    #[error("inner failed")]
    struct Inner;

    /// A named event inside a span becomes one line with its name, its
    /// message, its fields (an error with its source chain, a string with
    /// a newline kept as data, a number, an absent `Option` left out) and
    /// the span with its fields.
    #[test]
    fn json_line_carries_name_fields_error_chain_and_spans() {
        let got = lines(|| {
            let span = tracing::info_span!("protocol_request", endpoint = "update", peer = 7_u64);
            let _entered = span.enter();
            let error = Outer(Inner);
            let absent: Option<u16> = None;
            tracing::error!(
                name: "sample_failed",
                error = &error as &dyn std::error::Error,
                text = "two\nlines",
                status = 400_u64,
                absent,
                "sample failed"
            );
        });
        assert_eq!(
            got,
            [json!({
                "level": "ERROR",
                "target": "mimid_telemetry::logging::tests",
                "event": "sample_failed",
                "message": "sample failed",
                "fields": {
                    "error": "outer failed",
                    "error.sources": ["inner failed"],
                    "text": "two\nlines",
                    "status": 400,
                },
                "spans": [{
                    "name": "protocol_request",
                    "fields": {"endpoint": "update", "peer": 7},
                }],
            })]
        );
    }

    /// A TRACE frame of the WebSocket layer, which carries the bearer
    /// token of a `ClientHello`, is not written even under `RUST_LOG=trace`
    /// once the directives are capped; mimid's own TRACE events are, and
    /// so is the layer's DEBUG.
    #[test]
    fn secret_bearing_targets_are_capped_at_debug() {
        assert_eq!(
            cap_secret_bearing("trace"),
            "trace,tungstenite=debug,tokio_tungstenite=debug"
        );
        assert_eq!(
            cap_secret_bearing(""),
            "tungstenite=debug,tokio_tungstenite=debug"
        );
        for directives in ["trace", "tungstenite=trace", "info,tungstenite=trace,"] {
            let capped = cap_secret_bearing(directives);
            let buffer = testing::Buffer::default();
            let writer = buffer.clone();
            let subscriber = json_subscriber(EnvFilter::new(&capped), move || writer.clone());
            tracing::subscriber::with_default(subscriber, || {
                tracing::trace!(target: "tungstenite::protocol::frame", "received frame SECRET");
                tracing::trace!(target: "tokio_tungstenite::compat", "SECRET");
                tracing::debug!(target: "tungstenite::protocol", "Received close frame");
                tracing::trace!(target: "mimid_server::stream", "ours");
            });
            let text = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
            assert!(!text.contains("SECRET"), "{directives}: {text}");
            assert!(
                text.contains("Received close frame"),
                "{directives}: {text}"
            );
            assert_eq!(
                text.contains("ours"),
                directives.starts_with("trace"),
                "{directives}: {text}"
            );
        }
    }

    /// An event without `name:` has no `event` key, and an event outside
    /// any span has no `spans` key.
    #[test]
    fn json_line_of_unnamed_event_has_no_event_key() {
        let got = lines(|| tracing::debug!(count = 3_u64, "counted"));
        assert_eq!(
            got,
            [json!({
                "level": "DEBUG",
                "target": "mimid_telemetry::logging::tests",
                "message": "counted",
                "fields": {"count": 3},
            })]
        );
    }

    /// The text a [`testing::Buffer`] holds.
    fn text_of(buffer: &testing::Buffer) -> String {
        String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap()
    }

    /// The first toggle lets DEBUG events through, the second stops them
    /// again, and the announcement of each is written even when the
    /// configured directives would drop an INFO event. A second layer
    /// with its own filter, as the OpenTelemetry layers are, is not
    /// changed by either (bead mimid-1wgh.196).
    #[test]
    fn toggle_switches_the_log_to_debug_and_back() {
        use tracing_subscriber::layer::SubscriberExt as _;

        testing::undecided_global();
        for (format, configured) in [(LogFormat::Json, "info"), (LogFormat::Text, "warn")] {
            let log = testing::Buffer::default();
            let writer = log.clone();
            let (layer, level) = log_layer(format, configured, move || writer.clone());
            let other = testing::Buffer::default();
            let other_writer = other.clone();
            let subscriber = tracing_subscriber::registry().with(layer).with(
                tracing_subscriber::fmt::layer()
                    .with_writer(move || other_writer.clone())
                    .with_filter(EnvFilter::new("info")),
            );
            let announce = |change: &LevelChange| {
                tracing::info!(
                    name: "announced",
                    debug = change.debug,
                    directives = change.directives,
                    "ANNOUNCED"
                );
            };
            let mut changes = Vec::new();
            tracing::subscriber::with_default(subscriber, || {
                tracing::debug!("BEFORE");
                changes.push(level.toggle(announce).unwrap());
                assert!(level.is_debug());
                tracing::debug!("DURING");
                changes.push(level.toggle(announce).unwrap());
                assert!(!level.is_debug());
                tracing::debug!("AFTER");
            });
            assert_eq!(level.configured(), configured);
            assert_eq!(
                changes,
                [
                    LevelChange {
                        debug: true,
                        directives: "debug,tungstenite=debug,tokio_tungstenite=debug".into(),
                    },
                    LevelChange {
                        debug: false,
                        directives: configured.into(),
                    },
                ]
            );
            let text = text_of(&log);
            assert!(!text.contains("BEFORE"), "{format:?}: {text}");
            assert!(text.contains("DURING"), "{format:?}: {text}");
            assert!(!text.contains("AFTER"), "{format:?}: {text}");
            assert_eq!(text.matches("ANNOUNCED").count(), 2, "{format:?}: {text}");
            let other = text_of(&other);
            assert!(!other.contains("DURING"), "{format:?}: {other}");
        }
    }

    /// With the subscriber gone there is no filter to change, and the
    /// toggle says so rather than claiming a level.
    #[test]
    fn toggle_without_its_subscriber_fails() {
        let (layer, level) = log_layer(LogFormat::Json, "info", std::io::sink);
        drop(layer);
        let mut announced = false;
        assert!(level.toggle(|_| announced = true).is_err());
        assert!(!announced);
        assert!(!level.is_debug());
    }

    #[test]
    fn log_format_values() {
        for (value, format) in [
            ("", LogFormat::Text),
            ("text", LogFormat::Text),
            ("json", LogFormat::Json),
        ] {
            assert_eq!(LogFormat::parse(&value.into()), Ok(format), "{value:?}");
        }
        for value in ["JSON", "Text", " json", "yaml"] {
            assert!(LogFormat::parse(&value.into()).is_err(), "{value:?}");
        }
    }

    /// Bead mimid-hehk.224: a `RUST_LOG` that does not parse is rejected
    /// whole and handed back, so the binary can say so; the filter that
    /// takes its place is the default, capped as every filter is.
    #[test]
    fn an_unparsable_rust_log_is_reported_and_the_default_takes_over() {
        let default = cap_secret_bearing(DEFAULT_DIRECTIVES);

        // Unset: the default, nothing to report.
        assert_eq!(
            directives_of(None),
            LogDirectives {
                directives: default.clone(),
                rejected: None,
            }
        );

        // Parses: kept, capped, nothing to report.
        let kept = directives_of(Some("mimid_agent=debug"));
        assert_eq!(kept.directives, cap_secret_bearing("mimid_agent=debug"));
        assert_eq!(kept.rejected, None);
        assert!(kept.directives.contains("tungstenite=debug"), "{kept:?}");

        // Does not parse: the default, and the value comes back whole so
        // the operator sees what they typed.
        for value in ["mimid_agent=bogus", "=", "a=b=c", "!"] {
            assert_eq!(
                directives_of(Some(value)),
                LogDirectives {
                    directives: default.clone(),
                    rejected: Some(value.to_owned()),
                },
                "{value:?}"
            );
        }

        // Empty is a value EnvFilter accepts: no directives, and nothing
        // to report. Only the caps remain, so mimid's own events are off.
        let empty = directives_of(Some(""));
        assert_eq!(empty.rejected, None);
        assert_eq!(empty.directives, cap_secret_bearing(""));
    }
}
