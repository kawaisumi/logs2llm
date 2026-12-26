//! Event counts over time in a fixed number of buckets. The bucket width
//! doubles as the time range grows, so memory use does not depend on the log.

pub const BUCKETS: usize = 60;
pub type Hist = [u32; BUCKETS];

#[derive(Clone, Copy, Debug, Default)]
pub struct Scale {
    /// Start of the first bucket, a multiple of `width`.
    pub origin: i64,
    /// Bucket width in milliseconds. 0 until the first event.
    pub width: i64,
}

impl Scale {
    /// The bucket for `ts`, or `None` when the scale has to grow first.
    #[inline]
    pub fn bucket(&self, ts: i64) -> Option<usize> {
        let d = ts.wrapping_sub(self.origin);
        if self.width == 0 || d < 0 {
            return None;
        }
        let b = d / self.width;
        (b < BUCKETS as i64).then_some(b as usize)
    }

    /// Widens the scale to cover `ts` and `[lo, hi]`, moving counts along.
    pub fn grow<'a>(&mut self, ts: i64, lo: i64, hi: i64, hists: impl Iterator<Item = &'a mut Hist>) {
        if self.width == 0 {
            self.width = 1000;
            self.origin = ts.div_euclid(1000) * 1000;
            return;
        }
        let old = *self;
        let (lo, hi) = (lo.min(ts), hi.max(ts));
        while hi.div_euclid(self.width) - lo.div_euclid(self.width) >= BUCKETS as i64 {
            self.width *= 2;
        }
        self.origin = lo.div_euclid(self.width) * self.width;
        for h in hists {
            let mut next = [0u32; BUCKETS];
            for (i, &n) in h.iter().enumerate().filter(|(_, n)| **n > 0) {
                let t = old.origin + i as i64 * old.width;
                let b = (t - self.origin).div_euclid(self.width).clamp(0, BUCKETS as i64 - 1);
                next[b as usize] = next[b as usize].saturating_add(n);
            }
            *h = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_survive_growth_in_both_directions() {
        let mut s = Scale::default();
        let mut h = [0u32; BUCKETS];
        let (mut lo, mut hi) = (i64::MAX, i64::MIN);
        let times = [1_000_000, 1_000_500, 1_030_000, 900_000, 90_000_000, -5_000];
        for t in times {
            let b = match s.bucket(t) {
                Some(b) => b,
                None => {
                    s.grow(t, lo.min(t), hi.max(t), std::iter::once(&mut h));
                    s.bucket(t).unwrap()
                }
            };
            h[b] += 1;
            lo = lo.min(t);
            hi = hi.max(t);
        }
        assert_eq!(h.iter().sum::<u32>() as usize, times.len());
        assert_eq!(h[s.bucket(-5_000).unwrap()], 1);
    }
}
