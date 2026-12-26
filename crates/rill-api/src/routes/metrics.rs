//! Render fixed-cardinality process metrics before the registry's EOF marker.
use rill_common::diagnostics::{self as diag, BOUNDS_MS};
use std::fmt::Write as _;

pub(super) fn render(body: &mut String) {
    body.push_str("# HELP rill_stage_seconds Completed operations by stage\n# TYPE rill_stage_seconds histogram\n");
    for (stage, histogram) in [
        ("dns_exchange", &diag::DNS),
        ("routing", &diag::ROUTING),
        ("dial", &diag::DIAL),
        ("tls", &diag::TLS),
        ("first_download", &diag::FIRST_DOWNLOAD),
        ("network_refresh", &diag::NETWORK_REFRESH),
    ] {
        let (counts, sum) = histogram.snapshot();
        for (ms, count) in BOUNDS_MS.iter().zip(counts) {
            let le = *ms as f64 / 1000.0;
            writeln!(
                body,
                "rill_stage_seconds_bucket{{stage=\"{stage}\",le=\"{le}\"}} {count}"
            )
            .unwrap();
        }
        let total = counts[BOUNDS_MS.len()];
        writeln!(
            body,
            "rill_stage_seconds_bucket{{stage=\"{stage}\",le=\"+Inf\"}} {total}"
        )
        .unwrap();
        writeln!(
            body,
            "rill_stage_seconds_count{{stage=\"{stage}\"}} {total}"
        )
        .unwrap();
        writeln!(
            body,
            "rill_stage_seconds_sum{{stage=\"{stage}\"}} {}",
            sum as f64 / 1e6
        )
        .unwrap();
    }
    body.push_str("# HELP rill_events Engine event counts\n# TYPE rill_events counter\n");
    for (kind, count) in diag::events() {
        writeln!(body, "rill_events_total{{kind=\"{kind}\"}} {count}").unwrap();
    }
}
