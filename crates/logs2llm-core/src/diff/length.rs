//! How much time a log covers.

use std::collections::BTreeMap;

const MAX_BUCKETS: usize = 4096;

/// Counts events by time in a limited number of buckets. The first and the last
/// time alone say little: one line with a wrong clock moves them by hours.
pub struct Length {
    /// Events, and how many without a time followed the last of them.
    buckets: BTreeMap<i64, (u64, u64)>,
    /// Milliseconds per bucket.
    width: i64,
    /// The bucket of the last event, which is almost always the one of the next.
    last: (i64, u64),
    /// Events without a time since the last one that had one, and those between the bucket of the
    /// last event and a later one, in a log that begins with the newest line.
    untimed: u64,
    above: u64,
}

impl Default for Length {
    fn default() -> Self {
        Length { buckets: BTreeMap::new(), width: 1000, last: (0, 0), untimed: 0, above: 0 }
    }
}

impl Length {
    /// An event that is not `timed` got the time of the one before. It proves that something was
    /// logged after that.
    pub fn add(&mut self, ts: i64, timed: bool) {
        let bucket = ts.div_euclid(self.width);
        if bucket != self.last.0 {
            // They lie after the earlier of the two times, whichever comes first in the log.
            let back = self.last.1 > 0 && bucket < self.last.0;
            let above = if back { std::mem::take(&mut self.untimed) } else { 0 };
            self.store();
            self.above = above;
            self.last.0 = ts.div_euclid(self.width);
        }
        self.last.1 += 1;
        self.untimed = if timed { 0 } else { self.untimed + 1 };
    }

    fn store(&mut self) {
        let (bucket, n) = std::mem::take(&mut self.last);
        if n > 0 {
            let entry = self.buckets.entry(bucket).or_default();
            *entry = (entry.0 + n, entry.1.max(self.untimed).max(std::mem::take(&mut self.above)));
        }
        while self.buckets.len() > MAX_BUCKETS {
            self.width *= 2;
            let mut wide = BTreeMap::new();
            for (bucket, n) in std::mem::take(&mut self.buckets) {
                let entry: &mut (u64, u64) = wide.entry(bucket.div_euclid(2)).or_default();
                *entry = (entry.0 + n.0, n.1);
            }
            self.buckets = wide;
        }
    }

    pub fn measure(mut self) -> Cover {
        self.store();
        let untimed = std::mem::take(&mut self.buckets);
        let after = |bucket: i64| untimed.get(&bucket).map_or(0, |b| b.1);
        let mut all: Vec<(i64, u64)> = untimed.iter().map(|(at, n)| (*at, n.0)).collect();
        let total: u64 = all.iter().map(|b| b.1).sum();
        let mut cover = Cover { silent: silent(&all, self.width), ..Cover::default() };
        let mut spare = if total >= 20 { (total / 100).max(1) } else { 0 };
        // From the end and from the start, as either can hide the other.
        for turn in 0..4 {
            let (cut, n) = far_tail(&all, spare);
            if n > 0 {
                let far = if turn % 2 == 0 { &mut cover.after } else { &mut cover.before };
                let untimed = after(if turn % 2 == 0 { all[cut - 1].0 } else { -all[cut].0 });
                let gap = (all[cut].0 - all[cut - 1].0).saturating_mul(self.width);
                let at = if turn % 2 == 0 { all[cut - 1].0 } else { -all[cut].0 };
                *far = Far { events: far.events + n, gap, at: at.saturating_mul(self.width), untimed };
            }
            all.truncate(cut);
            all.reverse();
            all.iter_mut().for_each(|b| b.0 = -b.0);
            spare -= n;
        }
        if let (Some(a), Some(b)) = (all.first(), all.last()) {
            cover.length = (b.0 - a.0).saturating_mul(self.width);
        }
        cover.events = total;
        let mut pauses: Vec<(i64, i64)> = all.windows(2).map(|w| (w[0].0, w[1].0 - w[0].0)).collect();
        pauses.sort_unstable_by_key(|p| std::cmp::Reverse(p.1));
        let places = std::iter::once(&mut cover.pause).chain(&mut cover.next_pauses);
        for ((to, lines), (at, gap)) in places.zip(&mut cover.untimed).zip(pauses) {
            *to = (at.saturating_mul(self.width), gap.saturating_mul(self.width));
            *lines = after(at);
        }
        cover
    }
}

/// Times of at least an hour without an event that are longer than all the rest of the log.
/// `all` counts events by steps of `width`.
pub(crate) fn silent(all: &[(i64, u64)], width: i64) -> Vec<(i64, i64)> {
    let mut gaps: Vec<(i64, i64)> = all.windows(2).map(|w| (w[0].0 + 1, w[1].0)).collect();
    gaps.sort_unstable_by_key(|g| std::cmp::Reverse(g.1 - g.0));
    let mut rest = all.first().zip(all.last()).map_or(0, |(a, b)| b.0 - a.0 + 1);
    let mut out = Vec::new();
    for (from, to) in gaps {
        rest -= to - from;
        if to - from <= rest || (to - from).saturating_mul(width) < 3_600_000 {
            break;
        }
        out.push((from.saturating_mul(width), to.saturating_mul(width)));
    }
    out
}

/// What the times of a log say about it, in milliseconds.
#[derive(Clone, Debug, Default, PartialEq)]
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
    /// Those that come after it, by length.
    pub next_pauses: [(i64, i64); 3],
    /// Events without a known time in each of these pauses.
    pub untimed: [u64; 4],
    pub events: u64,
    /// Times without an event that are longer than all the rest.
    pub silent: Vec<(i64, i64)>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Far {
    pub events: u64,
    /// The time between them and the rest, and when it began.
    pub gap: i64,
    pub at: i64,
    /// Events without a known time in the gap.
    pub untimed: u64,
}

impl Cover {
    /// Forgets the gaps, given by their begin and end, that `real` does not confirm.
    pub(crate) fn keep(&mut self, real: impl Fn(i64, i64) -> bool) {
        // The steps in which times are counted can be wide, so look at the middle.
        let inside = |(at, gap): (i64, i64)| gap > 0 && real(at + gap / 3, at + gap - gap / 3);
        let all = [self.pause, self.next_pauses[0], self.next_pauses[1], self.next_pauses[2]];
        let mut kept: Vec<_> = all.into_iter().zip(self.untimed).filter(|(p, _)| inside(*p)).collect();
        // All that is known about the others is that they are no longer than the last of these.
        kept.resize(4, ((0, all[3].1), 0));
        self.pause = kept[0].0;
        self.next_pauses = [kept[1].0, kept[2].0, kept[3].0];
        self.untimed = [kept[0].1, kept[1].1, kept[2].1, kept[3].1];
        for far in [&mut self.before, &mut self.after] {
            if !inside((far.at, far.gap)) {
                *far = Far::default();
            }
        }
    }

    /// The pause, when nothing like it is in the `baseline`.
    pub fn new_pause(&self, baseline: &Cover) -> Option<(i64, i64)> {
        let gap = self.pause.1;
        let times = gap / baseline.pause.1.max(1000);
        // Fifteen minutes are little of a day, but not when a minute was the most before.
        let long = gap * 20 >= self.length && times >= 3 || gap >= 300_000 && times >= 5 || times >= 10;
        (gap >= 60_000 && long).then_some(self.pause)
    }

    /// Up to three pauses that nothing else in the same log comes close to, in
    /// order of time, and the longest of the others.
    pub fn own_pauses(&self) -> (Vec<(i64, i64, u64)>, i64) {
        let [a, b, c] = self.next_pauses;
        let p = [self.pause, a, b, c];
        for n in 1..p.len() {
            let (long, usual) = (p[n - 1].1, p[n].1.max(1000));
            // Several pauses of the same length are a schedule: nights, or a job that runs each hour.
            let schedule = n > 1 && long * 10 >= p[0].1 * 9;
            if self.events >= 50 && long >= 300_000 && long >= 10 * usual && !schedule {
                let mut found: Vec<_> = (0..n).map(|i| (p[i].0, p[i].1, self.untimed[i])).collect();
                found.sort_unstable();
                return (found, usual);
            }
        }
        (Vec::new(), 0)
    }

    /// Whether the few events far from the others say more than that a log is sparse.
    pub fn is_far(&self, far: &Far) -> bool {
        far.events > 0 && self.events >= 100 && far.gap >= 300_000 && far.gap >= 10 * self.pause.1.max(1000)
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
        times.for_each(|t| l.add(t, true));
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
            times.for_each(|t| l.add(t * 1000, true));
            l.measure()
        };
        let base = cover(&mut (0..3600));
        assert_eq!(base.new_pause(&base), None);
        let down = cover(&mut (0..3600).filter(|s| !(600..1800).contains(s)));
        assert_eq!(down.new_pause(&base), Some((599_000, 1_201_000)));
        let late = cover(&mut (0..300).chain(3500..3503));
        assert_eq!(late.after, Far { events: 3, gap: 3_201_000, at: late.after.at, untimed: 0 });
        // Fifteen minutes in a day, when nothing else stops for more than a few seconds.
        let day = cover(&mut (0..86_400).step_by(5));
        let down = cover(&mut (0..86_400).step_by(5).filter(|s| !(40_000..40_900).contains(s)));
        assert!(down.new_pause(&day).is_some_and(|p| (900_000..=950_000).contains(&p.1)), "{down:?}");
        assert_eq!(down.own_pauses().0.len(), 1);
        assert_eq!(day.own_pauses().0, []);
        // Jobs that run each hour, and office hours.
        assert_eq!(cover(&mut (0..4).flat_map(|h| (0..40).map(move |s| h * 3600 + s))).own_pauses().0, []);
        assert_eq!(cover(&mut (0..4).flat_map(|d| (0..9000).map(move |s| d * 86_400 + s * 4))).own_pauses().0, []);
        let early = cover(&mut (0..1).chain(5000..5300));
        assert_eq!(early.before, Far { events: 1, gap: 5_000_000, at: 0, untimed: 0 });
    }

    #[test]
    fn memory_is_limited() {
        let mut l = Length::default();
        for i in 0..200_000 {
            l.add(i * 7_000_000, true);
        }
        assert!(l.buckets.len() <= MAX_BUCKETS);
        assert!((l.measure().length / (200_000 * 7_000) - 1000).abs() <= 1);
    }
}
