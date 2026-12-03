//! An [`Instrument`]'s OpenTelemetry histogram (bead mimid-604m.11),
//! read back through the SDK's in-memory exporter: the bounds are the
//! ring's, in seconds, and every sample recorded after
//! [`Instrument::install`] is in it.
//!
//! Its own test binary: it sets the global meter provider.
//!
//! Oracle: the samples recorded by hand and the bucket each falls in by
//! `BOUNDS_NS`.

#![forbid(unsafe_code)]

use std::time::Duration;

use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};

use mimid_telemetry::latency::{BOUND_COUNT, BOUNDS_NS, Instrument};

static OPERATION: Instrument = Instrument::new("test.operation.duration", "A test operation");

#[test]
fn the_histogram_has_the_rings_bounds_and_every_sample() {
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(exporter.clone()).build())
        .build();
    opentelemetry::global::set_meter_provider(provider.clone());
    OPERATION.install();
    OPERATION.install();

    OPERATION.record(Duration::from_micros(150));
    OPERATION.record(Duration::from_micros(150));
    OPERATION.record(Duration::from_secs(90));

    provider.force_flush().unwrap();
    let mut seen = false;
    for resource in exporter.get_finished_metrics().unwrap() {
        for scope in resource.scope_metrics() {
            for metric in scope
                .metrics()
                .filter(|m| m.name() == "test.operation.duration")
            {
                assert_eq!(metric.unit(), "s");
                let AggregatedMetrics::F64(MetricData::Histogram(histogram)) = metric.data() else {
                    panic!("not an f64 histogram");
                };
                let points: Vec<_> = histogram.data_points().collect();
                assert_eq!(points.len(), 1, "no attributes, one series");
                let point = points[0];
                assert_eq!(point.count(), 3);
                let bounds: Vec<f64> = point.bounds().collect();
                assert_eq!(bounds.len(), BOUND_COUNT);
                assert!((bounds[0] - 0.0001).abs() < 1e-12, "{}", bounds[0]);
                assert!((bounds[BOUND_COUNT - 1] - 60.0).abs() < 1e-9);
                let counts: Vec<u64> = point.bucket_counts().collect();
                // OpenTelemetry's buckets are (lower, upper]; 150 µs is
                // inside a bucket on either convention.
                let fast = BOUNDS_NS.partition_point(|&b| b < 150_000);
                assert_eq!(counts[fast], 2, "{counts:?}");
                assert_eq!(counts[BOUND_COUNT], 1, "past 60 s: {counts:?}");
                seen = true;
            }
        }
    }
    assert!(seen, "the histogram was exported");
    // The ring has them too.
    assert_eq!(OPERATION.report().windows[2].count, 3);
}
