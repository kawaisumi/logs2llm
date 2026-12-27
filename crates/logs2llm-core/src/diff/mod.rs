//! Compares how often each template occurs in a baseline and an incident log.

use crate::{ranker, Level};
use serde::Serialize;

/// How a template changed from the baseline to the incident.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "lowercase", tag = "change", content = "ratio")]
pub enum Change {
    /// Absent from the baseline.
    New,
    /// More frequent, by this factor, after correcting for log size.
    Surge(f64),
    /// As frequent as before, but with other values. The factor is that of the
    /// average that changed most, 1 when only new values appeared.
    Values(f64),
    /// Regular in the baseline, absent from the incident.
    Gone,
    Unchanged,
}

/// The factor by which ordinary templates grew between the two logs.
///
/// This is the median of the per-template ratios. A total-count ratio would be
/// inflated by the very surge we are looking for.
pub fn size_factor(counts: impl Iterator<Item = (u64, u64)>) -> f64 {
    let mut ratios: Vec<f64> =
        counts.filter(|&(base, inc)| base >= 5 && inc > 0).map(|(base, inc)| inc as f64 / base as f64).collect();
    if ratios.len() < 4 {
        return 1.0;
    }
    ratios.sort_by(f64::total_cmp);
    ratios[ratios.len() / 2]
}

pub fn classify(base: u64, inc: u64, factor: f64) -> Change {
    if base == 0 {
        return if inc > 0 { Change::New } else { Change::Unchanged };
    }
    let expected = base as f64 * factor;
    if inc == 0 {
        return if expected >= 10.0 { Change::Gone } else { Change::Unchanged };
    }
    let ratio = inc as f64 / expected;
    // At least threefold, and more than chance would explain.
    if ratio >= 3.0 && inc >= 5 && inc as f64 - expected > 4.0 * expected.sqrt().max(1.0) {
        Change::Surge(ratio)
    } else {
        Change::Unchanged
    }
}

pub fn score(change: Change, level: Level) -> f64 {
    let severity = ranker::severity(level);
    match change {
        Change::New => severity + 50.0,
        Change::Surge(ratio) => severity + (10.0 * ratio.log2()).min(55.0),
        // Something that takes 20 times as long matters like something new.
        Change::Values(ratio) => severity + 10.0 + (10.0 * ratio.max(1.0 / ratio.max(1e-9)).log2()).min(45.0),
        Change::Gone => 5.0 + severity / 100.0,
        Change::Unchanged => 0.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        assert_eq!(classify(0, 1, 1.0), Change::New);
        assert_eq!(classify(10, 500, 1.0), Change::Surge(50.0));
        assert_eq!(classify(100, 0, 1.0), Change::Gone);
        assert_eq!(classify(100, 120, 1.0), Change::Unchanged);
        assert_eq!(classify(1, 4, 1.0), Change::Unchanged);
        // A log ten times as long is not a surge.
        assert_eq!(classify(100, 1000, 10.0), Change::Unchanged);
    }

    #[test]
    fn factor_ignores_the_outlier() {
        let c = [(100, 200), (50, 100), (10, 20), (10, 5000), (30, 60)];
        assert_eq!(size_factor(c.into_iter()), 2.0);
    }
}
