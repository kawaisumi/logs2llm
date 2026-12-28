//! How much time a log covers.

use std::collections::BTreeMap;

const MAX_BUCKETS: usize = 4096;

/// Counts events by time in a limited number of buckets. The first and the last
/// time alone say little: one line with a wrong clock moves them by hours.
pub struct Length {
    buckets: BTreeMap<i64, u64>,
    /// Milliseconds per bucket.
    width: i64,
    /// The bucket of the last event, which is almost always the one of the next.
    last: (i64, u64),
}

impl Default for Length {
    fn default() -> Self {
        Length { buckets: BTreeMap::new(), width: 1000, last: (0, 0) }
    }
}

impl Length {
    pub fn add(&mut self, ts: i64) {
        let bucket = ts.div_euclid(self.width);
        if bucket != self.last.0 {
            self.store();
            self.last.0 = ts.div_euclid(self.width);
        }
        self.last.1 += 1;
    }

    fn store(&mut self) {
        let (bucket, n) = std::mem::take(&mut self.last);
        if n > 0 {
            *self.buckets.entry(bucket).or_default() += n;
        }
        while self.buckets.len() > MAX_BUCKETS {
            self.width *= 2;
            let mut wide = BTreeMap::new();
            for (bucket, n) in std::mem::take(&mut self.buckets) {
                *wide.entry(bucket.div_euclid(2)).or_default() += n;
            }
            self.buckets = wide;
        }
    }

    /// The milliseconds that the log covers, and the number of events that lie
    /// so far from all others that they do not count: at most 1%, behind a gap
    /// that is long compared with what is on either side of it.
    pub fn measure(mut self) -> (i64, u64) {
        self.store();
        let mut all: Vec<(i64, u64)> = self.buckets.into_iter().collect();
        let total: u64 = all.iter().map(|b| b.1).sum();
        let mut spare = if total >= 20 { (total / 100).max(1) } else { 0 };
        let mut left_out = 0;
        // From the end and from the start, as either can hide the other.
        for _ in 0..4 {
            let (cut, n) = far_tail(&all, spare);
            all.truncate(cut);
            all.reverse();
            all.iter_mut().for_each(|b| b.0 = -b.0);
            spare -= n;
            left_out += n;
        }
        let span = match (all.first(), all.last()) {
            (Some(a), Some(b)) => (b.0 - a.0).saturating_mul(self.width),
            _ => 0,
        };
        (span, left_out)
    }
}

/// Where the distant events at the end begin, and how many there are.
fn far_tail(all: &[(i64, u64)], spare: u64) -> (usize, u64) {
    let mut best = (all.len(), 0);
    let mut n = 0;
    for i in (1..all.len()).rev() {
        n += all[i].1;
        if n > spare {
            break;
        }
        let gap = all[i].0 - all[i - 1].0;
        let (before, after) = (all[i - 1].0 - all[0].0, all[all.len() - 1].0 - all[i].0);
        if gap * 2 >= before && gap >= after && gap > 1 {
            best = (i, n);
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: i64 = 3_600_000;

    fn measure(times: impl Iterator<Item = i64>) -> (i64, u64) {
        let mut l = Length::default();
        times.for_each(|t| l.add(t));
        l.measure()
    }

    #[test]
    fn a_wrong_clock_does_not_make_a_log_longer() {
        let hour = || (0..3600).map(|s| s * 1000);
        let plain = measure(hour());
        assert_eq!(plain, (3_599_000, 0));
        for odd in [4 * HOUR, 24 * HOUR, -5 * HOUR, 9000 * HOUR] {
            assert_eq!(measure(hour().chain([odd])), (3_599_000, 1), "{odd}");
        }
        assert_eq!(measure(hour().chain([-9 * HOUR, 5 * HOUR, 30 * HOUR])), (3_599_000, 3));
    }

    #[test]
    fn a_quiet_log_with_a_burst_keeps_its_length() {
        let steady = || (0..40).map(|i| i * 90_000);
        let burst = (0..5000).map(|i| 3_600_000 + i * 2);
        assert_eq!(measure(steady().chain(burst)), (3_609_000, 0));
        // An hour of silence with a sign of life now and then is an outage.
        let minutes = (0..50).map(|m| 600_000 + m * 60_000);
        assert_eq!(measure((0..600).map(|s| s * 1000).chain(minutes)).1, 0);
    }

    #[test]
    fn memory_is_limited() {
        let mut l = Length::default();
        for i in 0..200_000 {
            l.add(i * 7_000_000);
        }
        assert!(l.buckets.len() <= MAX_BUCKETS);
        assert!((l.measure().0 / (200_000 * 7_000) - 1000).abs() <= 1);
    }
}
