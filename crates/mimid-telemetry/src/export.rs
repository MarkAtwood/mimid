//! OpenTelemetry export (beads mimid-ndov, mimid-c90r), for `mimid` and
//! `mimid-agent`; `mimid-irc` has no telemetry configuration.
//!
//! `tracing` stays the instrumentation API (the logging rule: keep the
//! established facility, change exporters, not call sites). When
//! `[telemetry]` is configured, [`Telemetry::new`] builds OTLP/HTTP
//! exporters and [`Telemetry::layers`] adds two layers to the binary's
//! subscriber:
//!
//! - **traces**: `tracing-opentelemetry` turns the existing spans into
//!   OTel spans. mimid-server has them per request (`http_request`,
//!   `protocol_request`, `peer_call` and the handler spans);
//! - **logs**: `opentelemetry-appender-tracing` sends the events that pass
//!   `RUST_LOG` and the exporter deny list as OTel log records: an event's
//!   `name` becomes the record's event name and its fields attributes.
//!
//! Both layers carry their own filter rather than sharing one with the text
//! log, which is what lets `[telemetry] span_level` ask the collector for
//! spans the terminal does not print (decision mimid-1wgh.46.20.1.2). A
//! shared filter cannot do it: span creation is gated before any layer
//! sees the span, so a `debug_span!` is never built at all while the
//! filter says `info`. The log records keep following `RUST_LOG`, because
//! asking for verbose traces is not asking for verbose logs.
//!
//! Both directive sets are capped at DEBUG for the WebSocket layer
//! ([`crate::logging::cap_secret_bearing`]). tungstenite writes whole
//! frames at TRACE, and the live stream's `ClientHello` carries the
//! bearer token, so neither `RUST_LOG` nor `[telemetry] span_level` may
//! turn that back on for the collector. The cap is here, not only in the
//! binaries' `main`, so a caller cannot forget it.
//!
//! **Metrics** are the global meter provider's: [`Telemetry::new`] sets
//! it, so instruments a binary builds are no-ops until telemetry is
//! configured, and a binary that builds none exports no metrics. The one
//! instrument this crate owns, `mimid.refusals`, is registered there
//! ([`crate::refusals`]).
//!
//! Export is OTLP over HTTP with protobuf bodies to `<endpoint>/v1/traces`,
//! `/v1/logs` and `/v1/metrics`, with the blocking reqwest client (the
//! SDK's batch processors and periodic reader run on their own threads).
//!
//! # Limitations
//!
//! - No trace context is propagated to or accepted from peer providers: a
//!   `traceparent` would tell another provider about this one's internal
//!   timing and correlation, so each provider's traces stay its own.
//! - Metrics labels are bounded on purpose: the route, the configured peer,
//!   the authentication mechanism, a fixed refusal reason. Nothing is
//!   labelled by a domain an unauthenticated request names. This binds
//!   every instrument any of the three binaries builds, not only the
//!   ones that existed when the rule was written.
//! - `service.instance.id` says which process this is, so a collector
//!   holding both a provider's and a user's exports can tell them
//!   apart: for mimid-agent that is the user's own URI.

use std::time::Duration;

use opentelemetry::KeyValue;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::logs::SdkLoggerProvider;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::trace::SdkTracerProvider;
use serde::Deserialize;
use tracing::Subscriber;
use tracing_subscriber::filter::{FilterExt, filter_fn};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::{EnvFilter, Layer};

/// `[telemetry]` in the configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    /// The OTLP/HTTP base URL of the collector, for example
    /// `http://127.0.0.1:4318`; the signal paths are appended.
    pub endpoint: String,
    /// `service.name`; `mimid` by default. `service.instance.id` is the
    /// `instance` [`Telemetry::new`] is given.
    #[serde(default = "default_service_name")]
    pub service_name: String,
    /// Export spans.
    #[serde(default = "default_true")]
    pub traces: bool,
    /// Export events as log records.
    #[serde(default = "default_true")]
    pub logs: bool,
    /// Export metrics.
    #[serde(default = "default_true")]
    pub metrics: bool,
    /// The filter the exported spans follow, as `RUST_LOG` directives
    /// (`"debug"`, or `"info,mimid_server=debug"`). Unset means the text
    /// log's own filter, which is what every deployment had before this
    /// setting existed.
    ///
    /// It exists because the two uses of a span's level came apart once
    /// spans could go to a collector instead of to standard output:
    /// `http_request` is at DEBUG to keep the terminal log quiet, and an
    /// operator who configures a collector wants it anyway
    /// (decision mimid-1wgh.46.20.1.2). This asks for the spans without
    /// the log lines.
    ///
    /// The WebSocket layer's targets are capped at DEBUG whatever this
    /// says, as the text log's are: its TRACE frames carry the live
    /// stream's bearer token ([`crate::logging::cap_secret_bearing`]).
    #[serde(default)]
    pub span_level: Option<String>,
    /// How often metrics are exported, in seconds.
    #[serde(default = "default_interval")]
    pub metrics_interval_secs: u64,
}

fn default_service_name() -> String {
    "mimid".to_owned()
}

fn default_true() -> bool {
    true
}

fn default_interval() -> u64 {
    60
}

/// Why telemetry could not start.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TelemetryError {
    /// An exporter could not be built (for example, a bad endpoint).
    #[error("cannot build the OTLP {signal} exporter")]
    Exporter {
        /// `traces`, `logs` or `metrics`.
        signal: &'static str,
        /// What the exporter said.
        #[source]
        source: opentelemetry_otlp::ExporterBuildError,
    },
    /// `[telemetry] span_level` is not a filter.
    #[error("[telemetry] span_level is not a filter: {value:?}")]
    SpanLevel {
        /// What was configured.
        value: String,
        /// What the filter parser said.
        #[source]
        source: tracing_subscriber::filter::ParseError,
    },
}

/// The configured OpenTelemetry providers; all `None` when telemetry is off.
#[derive(Debug, Default)]
pub struct Telemetry {
    tracer: Option<SdkTracerProvider>,
    logger: Option<SdkLoggerProvider>,
    meter: Option<SdkMeterProvider>,
    /// `[telemetry] span_level`, parsed once at startup so a bad value
    /// stops mimid rather than being ignored.
    span_level: Option<String>,
}

impl Telemetry {
    /// Builds the exporters `config` asks for and sets the meter provider
    /// as the global one. `None` is telemetry off.
    ///
    /// `instance` becomes `service.instance.id`: the provider's domain
    /// for mimid-server, the user's URI for mimid-agent.
    ///
    /// # Errors
    ///
    /// [`TelemetryError::Exporter`] if an exporter cannot be built, and
    /// [`TelemetryError::SpanLevel`] if `span_level` is not a filter.
    pub fn new(config: Option<&TelemetryConfig>, instance: &str) -> Result<Self, TelemetryError> {
        let Some(config) = config else {
            return Ok(Self::default());
        };
        // Parsed here and thrown away, so a typo stops startup instead of
        // quietly leaving the collector on the log's filter.
        if let Some(value) = &config.span_level {
            EnvFilter::try_new(value).map_err(|source| TelemetryError::SpanLevel {
                value: value.clone(),
                source,
            })?;
        }
        let resource = Resource::builder()
            .with_service_name(config.service_name.clone())
            .with_attribute(KeyValue::new("service.instance.id", instance.to_owned()))
            .build();
        let url = |path: &str| format!("{}{path}", config.endpoint.trim_end_matches('/'));
        let tracer = if config.traces {
            let exporter = opentelemetry_otlp::SpanExporter::builder()
                .with_http()
                .with_endpoint(url("/v1/traces"))
                .build()
                .map_err(|source| TelemetryError::Exporter {
                    signal: "traces",
                    source,
                })?;
            Some(
                SdkTracerProvider::builder()
                    .with_batch_exporter(exporter)
                    .with_resource(resource.clone())
                    .build(),
            )
        } else {
            None
        };
        let logger = if config.logs {
            let exporter = opentelemetry_otlp::LogExporter::builder()
                .with_http()
                .with_endpoint(url("/v1/logs"))
                .build()
                .map_err(|source| TelemetryError::Exporter {
                    signal: "logs",
                    source,
                })?;
            Some(
                SdkLoggerProvider::builder()
                    .with_batch_exporter(exporter)
                    .with_resource(resource.clone())
                    .build(),
            )
        } else {
            None
        };
        let meter = if config.metrics {
            let exporter = opentelemetry_otlp::MetricExporter::builder()
                .with_http()
                .with_endpoint(url("/v1/metrics"))
                .build()
                .map_err(|source| TelemetryError::Exporter {
                    signal: "metrics",
                    source,
                })?;
            let reader = PeriodicReader::builder(exporter)
                .with_interval(Duration::from_secs(config.metrics_interval_secs.max(1)))
                .build();
            let meter = SdkMeterProvider::builder()
                .with_reader(reader)
                .with_resource(resource)
                .build();
            opentelemetry::global::set_meter_provider(meter.clone());
            Some(meter)
        } else {
            None
        };
        // After the global provider, or the instrument would be a no-op
        // (the same reason `main` starts telemetry before anything else
        // builds one).
        if meter.is_some() {
            crate::refusals::install();
            crate::peer_deviation::install();
        }
        Ok(Self {
            tracer,
            logger,
            meter,
            span_level: config.span_level.clone(),
        })
    }

    /// Providers built from parts, for tests with in-memory exporters.
    #[doc(hidden)]
    pub fn from_providers(
        tracer: Option<SdkTracerProvider>,
        logger: Option<SdkLoggerProvider>,
        meter: Option<SdkMeterProvider>,
    ) -> Self {
        Self {
            tracer,
            logger,
            meter,
            span_level: None,
        }
    }

    /// `[telemetry] span_level`, for tests; [`Telemetry::new`] takes it
    /// from the configuration and validates it.
    #[doc(hidden)]
    #[must_use]
    pub fn with_span_level(mut self, directives: &str) -> Self {
        self.span_level = Some(directives.to_owned());
        self
    }

    /// Whether anything is exported.
    pub fn is_on(&self) -> bool {
        self.tracer.is_some() || self.logger.is_some() || self.meter.is_some()
    }

    /// The tracing layers that export spans and events, for a subscriber
    /// `S`; a no-op layer for each signal that is off.
    ///
    /// `log_directives` is the text log's filter, as `RUST_LOG` spells it.
    /// Each layer carries its own filter built from it, so the subscriber
    /// must not also carry a global one: a global filter decides whether a
    /// span is created at all, and `[telemetry] span_level` can only ask
    /// for a span the log does not print if nothing has already refused
    /// it (decision mimid-1wgh.46.20.1.2).
    ///
    /// The spans follow `span_level` when it is set and `log_directives`
    /// otherwise. The log records follow `log_directives`, and so `RUST_LOG`,
    /// except for the deny list in `exported`: it filters out the HTTP and
    /// OpenTelemetry crate families the exporters use themselves
    /// (`opentelemetry`, `hyper`, `h2`, `reqwest`, `tonic`, `tower`), so
    /// their events cannot make more exports. Events from any other
    /// dependency are exported when `log_directives` enables them.
    ///
    /// Both sets are capped at DEBUG for the WebSocket layer here
    /// ([`crate::logging::cap_secret_bearing`]), so no caller can pass a
    /// `RUST_LOG` or `span_level` that exports its TRACE frames, which
    /// carry the live stream's bearer token.
    pub fn layers<S>(&self, log_directives: &str) -> impl Layer<S> + Send + Sync + 'static
    where
        S: Subscriber + for<'a> LookupSpan<'a> + Send + Sync,
    {
        // Capped here rather than in each binary's `main`, so a caller
        // cannot forget it: the span directives are the collector's copy
        // of the log's, and the OpenTelemetry layer records an event
        // inside an open span as a span event (bead mimid-hehk.173).
        let log_directives = crate::logging::cap_secret_bearing(log_directives);
        let span_directives = match self.span_level.as_deref() {
            Some(span_level) => crate::logging::cap_secret_bearing(span_level),
            None => log_directives.clone(),
        };
        let traces = self.tracer.as_ref().map(|provider| {
            tracing_opentelemetry::layer()
                .with_tracer(provider.tracer("mimid"))
                .with_filter(EnvFilter::new(span_directives))
        });
        let logs = self
            .logger
            .as_ref()
            .map(opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge::new)
            .map(|bridge| {
                bridge.with_filter(EnvFilter::new(log_directives).and(filter_fn(
                    |metadata: &tracing::Metadata<'_>| exported(metadata.target()),
                )))
            });
        Layer::and_then(traces, logs)
    }

    /// Exports what is buffered and stops the exporters. Failures are
    /// returned as text: at shutdown there is nothing else to do with them.
    pub fn shutdown(self) -> Vec<String> {
        let mut failures = Vec::new();
        if let Some(tracer) = self.tracer
            && let Err(error) = tracer.shutdown()
        {
            failures.push(format!("traces: {error}"));
        }
        if let Some(logger) = self.logger
            && let Err(error) = logger.shutdown()
        {
            failures.push(format!("logs: {error}"));
        }
        if let Some(meter) = self.meter
            && let Err(error) = meter.shutdown()
        {
            failures.push(format!("metrics: {error}"));
        }
        failures
    }
}

/// Whether events from `target` go out as log records. The HTTP and
/// OpenTelemetry crates are left out: the exporters use them, so their
/// events would make more exports (the loop the OpenTelemetry Rust docs
/// warn of). They still reach the standard-output log.
fn exported(target: &str) -> bool {
    const HELD_BACK: [&str; 6] = ["opentelemetry", "hyper", "h2", "reqwest", "tonic", "tower"];
    let krate = target.split("::").next().unwrap_or(target);
    !HELD_BACK
        .iter()
        .any(|held| krate == *held || krate.starts_with(&format!("{held}_")))
}

#[cfg(test)]
#[path = "export_tests.rs"]
mod tests;
