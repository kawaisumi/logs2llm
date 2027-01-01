//! Compares how often each template occurs in a baseline and an incident log.

mod length;

use crate::{ranker, Level};
pub(crate) use length::silent;
pub use length::{Cover, Far, Length};
use serde::Serialize;

/// How a template changed from the baseline to the incident.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "lowercase", tag = "change", content = "ratio")]
pub enum Change {
    /// Absent from the baseline.
    New,
    /// More frequent, by this factor, after correcting for log size.
    Surge(f64),
    /// Much less frequent, down to this share of what was expected.
    Drop(f64),
    /// As frequent as before, but with other values. The factor is that of the
    /// average that changed most, 1 when only new values appeared.
    Values(f64),
    /// In the baseline, absent from the incident.
    Gone,
    Unchanged,
}

/// How much larger the incident log is than the baseline.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Size {
    /// The factor by which ordinary templates grew: the median of the ratios.
    /// A total-count ratio would be inflated by the very surge we look for.
    pub usual: Option<f64>,
    /// How much longer the incident log covers, when both have times.
    pub time: Option<f64>,
}

pub fn size(counts: impl Iterator<Item = (u64, u64)>, time: Option<f64>) -> Size {
    let mut ratios: Vec<f64> =
        counts.filter(|&(base, inc)| base >= 5 && inc > 0).map(|(base, inc)| inc as f64 / base as f64).collect();
    ratios.sort_by(f64::total_cmp);
    Size { usual: (ratios.len() >= 4).then(|| ratios[ratios.len() / 2]), time }
}

impl Size {
    /// Whether something missing from the incident log says anything: it covers
    /// about as much as the baseline.
    fn covers(&self) -> bool {
        self.time.or(self.usual).is_some_and(|f| f >= 0.8)
    }
}

pub fn classify(base: u64, inc: u64, size: Size) -> Change {
    let factor = size.usual.or(size.time).unwrap_or(1.0);
    if base == 0 {
        return if inc > 0 { Change::New } else { Change::Unchanged };
    }
    let expected = base as f64 * factor;
    if inc == 0 {
        // "backup finished" occurs once in a good night.
        return if expected >= 10.0 || size.covers() { Change::Gone } else { Change::Unchanged };
    }
    let ratio = inc as f64 / expected;
    // At least threefold, and more than chance would explain.
    if ratio >= 3.0 && inc >= 5 && inc as f64 - expected > 4.0 * expected.sqrt().max(1.0) {
        // When the traffic broke down, what kept its pace did not surge.
        if size.time.is_some_and(|t| (inc as f64) < 1.5 * base as f64 * t) {
            return Change::Unchanged;
        }
        Change::Surge(ratio)
    } else if ratio <= 1.0 / 3.0 && (size.usual.is_some() || size.time.is_some()) && unlikely(expected, inc) {
        // The other way round, a busy hour does not make the rest a drop.
        if size.time.is_some_and(|t| inc as f64 > base as f64 * t / 1.5) {
            return Change::Unchanged;
        }
        Change::Drop(ratio)
    } else {
        Change::Unchanged
    }
}

/// Whether so few events are more than chance.
pub fn unlikely(expected: f64, seen: u64) -> bool {
    expected >= 10.0 && expected - seen as f64 > 4.0 * expected.sqrt()
}

/// The number of events per hour in both logs, when it changed at least
/// threefold. Takes the count and the covered milliseconds of each.
pub fn volume(base: (u64, i64), inc: (u64, i64)) -> Option<(f64, f64)> {
    const HOUR: f64 = 3_600_000.0;
    // Short logs say little about a rate.
    if base.1 < 60_000 || inc.1 < 60_000 {
        return None;
    }
    let rate = |(n, ms): (u64, i64)| n as f64 * HOUR / ms as f64;
    let (a, b) = (rate(base), rate(inc));
    let expected = base.0 as f64 * inc.1 as f64 / base.1 as f64;
    let fell = b * 3.0 <= a && unlikely(expected, inc.0);
    let rose = b >= a * 3.0 && inc.0 >= 50;
    (fell || rose).then_some((a, b))
}

/// Messages that say a job was done. Their absence is worth more than others.
fn completes(text: &str) -> bool {
    const WORDS: [&str; 9] = ["finish", "complete", "success", "succeeded", "done", "完成", "成功", "完了", "완료"];
    let lower = text.to_lowercase();
    WORDS.iter().any(|w| lower.contains(w))
}

pub fn score_gone(base: u64, level: Level, text: &str) -> f64 {
    let severity = ranker::severity(level);
    match () {
        // An error that went away is good news.
        _ if level >= Level::Warn => 5.0 + severity / 100.0,
        _ if base >= 50 => severity + 35.0,
        _ if completes(text) => severity + 30.0,
        _ => 5.0 + severity / 100.0,
    }
}

pub fn score(change: Change, level: Level) -> f64 {
    let severity = ranker::severity(level);
    match change {
        Change::New => severity + 50.0,
        Change::Surge(ratio) => severity + (10.0 * ratio.log2()).min(55.0),
        // Something that takes 20 times as long matters like something new.
        Change::Values(ratio) => severity + 10.0 + (10.0 * ratio.max(1.0 / ratio.max(1e-9)).log2()).min(45.0),
        Change::Drop(_) if level >= Level::Warn => 5.0 + severity / 100.0,
        Change::Drop(ratio) => severity + (10.0 * (1.0 / ratio.max(1e-3)).log2()).min(45.0),
        Change::Gone => 5.0 + severity / 100.0,
        Change::Unchanged => 0.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        let same = usual(1.0);
        assert_eq!(classify(0, 1, same), Change::New);
        assert_eq!(classify(10, 500, same), Change::Surge(50.0));
        assert_eq!(classify(100, 0, same), Change::Gone);
        assert_eq!(classify(100, 120, same), Change::Unchanged);
        assert_eq!(classify(1, 4, same), Change::Unchanged);
        // A log ten times as long is not a surge.
        assert_eq!(classify(100, 1000, usual(10.0)), Change::Unchanged);
    }

    fn usual(f: f64) -> Size {
        Size { usual: Some(f), time: None }
    }

    #[test]
    fn drops_need_a_known_size() {
        let timed = |usual, time| Size { usual, time: Some(time) };
        assert_eq!(classify(2000, 100, timed(None, 1.0)), Change::Drop(0.05));
        assert_eq!(classify(2000, 100, usual(1.0)), Change::Drop(0.05));
        // The incident log may simply be shorter.
        assert_eq!(classify(2000, 100, Size { usual: None, time: None }), Change::Unchanged);
        assert_eq!(classify(2000, 100, timed(None, 0.05)), Change::Unchanged);
        assert_eq!(classify(12, 4, timed(None, 1.0)), Change::Unchanged);
        // Everything else fell, this did not.
        assert_eq!(classify(60, 60, timed(Some(0.05), 1.0)), Change::Unchanged);
        // Everything else surged, this did not.
        assert_eq!(classify(600, 600, timed(Some(20.0), 1.0)), Change::Unchanged);
        // Seen once a night, but only when the incident log covers the night.
        assert_eq!(classify(1, 0, timed(None, 1.0)), Change::Gone);
        assert_eq!(classify(1, 0, timed(None, 0.3)), Change::Unchanged);
    }

    #[test]
    fn volume_is_a_rate() {
        const HOUR: i64 = 3_600_000;
        assert_eq!(volume((2000, HOUR), (100, HOUR)), Some((2000.0, 100.0)));
        assert_eq!(volume((2000, HOUR), (100, HOUR / 20)), None);
        assert_eq!(volume((100, HOUR), (110, HOUR)), None);
        assert_eq!(volume((6, HOUR), (1, HOUR)), None);
    }

    #[test]
    fn factor_ignores_the_outlier() {
        let c = [(100, 200), (50, 100), (10, 20), (10, 5000), (30, 60)];
        assert_eq!(size(c.into_iter(), None).usual, Some(2.0));
    }
}
