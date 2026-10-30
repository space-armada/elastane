//! Prometheus metrics of the page tools.
//!
//! The histogram is observed around the page service call, so it measures the scan and the link resolution and leaves
//! out HTTP framing. The buckets are set in `serve::install_metrics_listener`. Without a registered recorder the
//! `metrics` macros resolve to the no-op recorder.

use std::time::Instant;

/// How long a `page_get` call took in the page service, by outcome.
pub const PAGE_GET_DURATION_SECONDS: &str = "elastane_page_get_duration_seconds";

/// Bucket boundaries for [`PAGE_GET_DURATION_SECONDS`]. A bucket sits at 2 seconds, since a p95 above it is the point
/// where a stored link index is worth proposing.
pub const PAGE_GET_DURATION_BUCKETS: &[f64] = &[0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0];

/// How long a `page_backlinks` call took in the page service, by outcome.
pub const PAGE_BACKLINKS_DURATION_SECONDS: &str = "elastane_page_backlinks_duration_seconds";

/// Bucket boundaries for [`PAGE_BACKLINKS_DURATION_SECONDS`]. They match the `page_get` buckets, so the two read side by
/// side against the same 2-second boundary.
pub const PAGE_BACKLINKS_DURATION_BUCKETS: &[f64] = PAGE_GET_DURATION_BUCKETS;

/// Bounded values for the `outcome` label.
pub const OUTCOME_OK: &str = "ok";
pub const OUTCOME_ERROR: &str = "error";

/// Observes one `page_get` call that began at `started`.
pub fn record_page_get(started: Instant, ok: bool) {
    let outcome = if ok { OUTCOME_OK } else { OUTCOME_ERROR };
    metrics::histogram!(PAGE_GET_DURATION_SECONDS, "outcome" => outcome).record(started.elapsed().as_secs_f64());
}

/// Observes one `page_backlinks` call that began at `started`.
pub fn record_page_backlinks(started: Instant, ok: bool) {
    let outcome = if ok { OUTCOME_OK } else { OUTCOME_ERROR };
    metrics::histogram!(PAGE_BACKLINKS_DURATION_SECONDS, "outcome" => outcome).record(started.elapsed().as_secs_f64());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_buckets_ascend_and_hold_the_two_second_boundary() {
        for buckets in [PAGE_GET_DURATION_BUCKETS, PAGE_BACKLINKS_DURATION_BUCKETS] {
            assert!(buckets.windows(2).all(|pair| pair[0] < pair[1]));
            assert!(buckets.contains(&2.0));
        }
    }

    #[test]
    fn the_name_follows_the_metric_naming_of_the_other_histograms() {
        assert_eq!(PAGE_GET_DURATION_SECONDS, "elastane_page_get_duration_seconds");
        assert!(PAGE_GET_DURATION_SECONDS.ends_with("_seconds"));
        assert_eq!(
            PAGE_BACKLINKS_DURATION_SECONDS,
            "elastane_page_backlinks_duration_seconds"
        );
    }

    #[test]
    fn recording_without_a_recorder_does_not_panic() {
        record_page_get(Instant::now(), true);
        record_page_get(Instant::now(), false);
        record_page_backlinks(Instant::now(), true);
        record_page_backlinks(Instant::now(), false);
    }
}
