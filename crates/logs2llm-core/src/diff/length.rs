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

    pub fn measure(mut self) -> Cover {
        self.store();
        let mut all: Vec<(i64, u64)> = self.buckets.into_iter().collect();
        let total: u64 = all.iter().map(|b| b.1).sum();
        let mut spare = if total >= 20 { (total / 100).max(1) } else { 0 };
        let mut cover = Cover::default();
        // From the end and from the start, as either can hide the other.
        for turn in 0..4 {
            let (cut, n) = far_tail(&all, spare);
            if n > 0 {
                let far = if turn % 2 == 0 { &mut cover.after } else { &mut cover.before };
                *far = Far { events: far.events + n, gap: (all[cut].0 - all[cut - 1].0).saturating_mul(self.width) };
            }
            all.truncate(cut);
            all.reverse();
            all.iter_mut().for_each(|b| b.0 = -b.0);
            spare -= n;
        }
        if let (Some(a), Some(b)) = (all.first(), all.last()) {
            cover.length = (b.0 - a.0).saturating_mul(self.width);
        }
        let pause = all.windows(2).map(|w| (w[1].0 - w[0].0, w[0].0)).max_by_key(|p| p.0);
        cover.pause = pause.map_or((0, 0), |(gap, at)| (at.saturating_mul(self.width), gap.saturating_mul(self.width)));
        cover
    }
}

/// What the times of a log say about it, in milliseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Cover {
    /// From the first event to the last, without those that are far from the rest.
    pub length: i64,
    /// Events before and after everything else: at most 1%, behind a gap that is
    /// long compared with what is on either side of it. The times cannot tell
    /// whether a clock was wrong or the system was down in between.
    pub before: Far,
    pub after: Far,
    /// The longest time without an event: when it began, and how long it was.
    pub pause: (i64, i64),
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Far {
    pub events: u64,
    /// The time between them and the rest.
    pub gap: i64,
}

impl Cover {
    /// The pause, when nothing like it is in the `baseline`.
    pub fn new_pause(&self, baseline: &Cover) -> Option<(i64, i64)> {
        let (_, gap) = self.pause;
        (gap >= 60_000 && gap * 20 >= self.length && gap >= 3 * baseline.pause.1.max(1000)).then_some(self.pause)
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
        let c = l.measure();
        (c.length, c.before.events + c.after.events)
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
    fn pauses_are_measured() {
        let cover = |times: &mut dyn Iterator<Item = i64>| {
            let mut l = Length::default();
            times.for_each(|t| l.add(t * 1000));
            l.measure()
        };
        let base = cover(&mut (0..3600));
        assert_eq!(base.new_pause(&base), None);
        let down = cover(&mut (0..3600).filter(|s| !(600..1800).contains(s)));
        assert_eq!(down.new_pause(&base), Some((599_000, 1_201_000)));
        let late = cover(&mut (0..300).chain(3500..3503));
        assert_eq!(late.after, Far { events: 3, gap: 3_201_000 });
        let early = cover(&mut (0..1).chain(5000..5300));
        assert_eq!(early.before, Far { events: 1, gap: 5_000_000 });
    }

    #[test]
    fn memory_is_limited() {
        let mut l = Length::default();
        for i in 0..200_000 {
            l.add(i * 7_000_000);
        }
        assert!(l.buckets.len() <= MAX_BUCKETS);
        assert!((l.measure().length / (200_000 * 7_000) - 1000).abs() <= 1);
    }
}
