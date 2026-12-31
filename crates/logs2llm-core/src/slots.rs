//! Tracks what the variable parts of a template contained: which values, how
//! often, in what range, and whether they grew over the course of the log.
//!
//! Values are shown to the reader, so none is stored before the caller's
//! `show` callback has redacted it. A slot whose value was refused once is dead.

use crate::mask::hash_bytes;

/// Slots per template.
pub const MAX_SLOTS: usize = 24;
/// Distinct values remembered per slot.
const MAX_VALUES: usize = 8;
/// After this many unseen values without a clear leader, a slot is an identifier.
const MAX_MISSES: u32 = 64;
const WINDOW: usize = 32;
/// Numbers of a template that are averaged for each value of its other slots.
pub const COLUMNS: usize = 3;

/// Count, mean and variance of some numbers.
#[derive(Clone, Copy, Debug, Default)]
pub struct Sums {
    pub n: u32,
    sum: f64,
    squares: f64,
}

impl Sums {
    #[inline]
    pub fn add(&mut self, v: f64) {
        self.n += 1;
        self.sum += v;
        self.squares += v * v;
    }

    pub fn mean(&self) -> f64 {
        self.sum / self.n.max(1) as f64
    }

    pub fn without(&self, part: &Sums) -> Sums {
        Sums {
            n: self.n.saturating_sub(part.n),
            sum: self.sum - part.sum,
            squares: (self.squares - part.squares).max(0.0),
        }
    }

    /// The same numbers in another unit.
    pub fn scaled(&self, factor: f64) -> Sums {
        Sums { n: self.n, sum: self.sum * factor, squares: self.squares * factor * factor }
    }

    /// Square of the standard error of the mean.
    fn error(&self) -> f64 {
        let n = self.n.max(1) as f64;
        (self.squares / n - self.mean().powi(2)).max(0.0) / n
    }

    /// The factor by which the mean of `now` differs from this one, when it is
    /// large and more than chance. A single outlier does not pass.
    pub fn shift(&self, now: &Sums, factor: f64) -> Option<f64> {
        let (a, b) = (self.mean(), now.mean());
        if self.n < 8 || now.n < 8 || a < 0.0 || b < 0.0 || (b - a).abs() < 5.0 * (self.error() + now.error()).sqrt() {
            return None;
        }
        let floor = a.max(b) / 1000.0;
        let ratio = b.max(floor) / a.max(floor);
        (floor > 0.0 && (ratio >= factor || ratio <= 1.0 / factor)).then_some(ratio)
    }
}

/// Counts values that found no room in their slot, in fixed memory: a
/// count-min sketch. An identifier that keeps coming back is a clue.
pub struct Sketch {
    counts: Vec<u32>,
    n: u64,
}

const SKETCH: usize = 1 << 16;

impl Default for Sketch {
    fn default() -> Self {
        Sketch { counts: vec![0; 2 * SKETCH], n: 0 }
    }
}

impl Sketch {
    /// Counts one more and returns the total for this value when it is well
    /// above what values that share its cells would explain.
    #[inline]
    pub fn add(&mut self, hash: u64) -> Option<u64> {
        let h = hash.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let cells = [(h >> 48) as usize, SKETCH + (h >> 32 & 0xffff) as usize];
        self.n += 1;
        let mut low = u32::MAX;
        for c in cells {
            self.counts[c] = self.counts[c].saturating_add(1);
            low = low.min(self.counts[c]);
        }
        let load = self.n / SKETCH as u64;
        (low as u64 >= 5 + 6 * load).then(|| low as u64 - load)
    }
}

#[derive(Clone, Debug)]
pub struct SlotValue {
    hash: u64,
    pub count: u64,
    pub text: String,
    pub line: u64,
    pub ts: Option<i64>,
    /// Numbers of the same events, one for each column of the template.
    pub columns: [Sums; COLUMNS],
}

#[derive(Clone, Debug)]
pub struct Numbers {
    pub min: f64,
    pub max: f64,
    pub sums: Sums,
    early: (f64, u32),
    late: [f32; WINDOW],
    seen: u64,
}

impl Numbers {
    fn new(v: f64) -> Self {
        let mut n = Numbers { min: v, max: v, sums: Sums::default(), early: (0.0, 0), late: [0.0; WINDOW], seen: 0 };
        n.add(v);
        n
    }

    #[inline]
    fn add(&mut self, v: f64) {
        self.min = self.min.min(v);
        self.max = self.max.max(v);
        self.sums.add(v);
        if self.early.1 < WINDOW as u32 {
            self.early.0 += v;
            self.early.1 += 1;
        }
        self.late[(self.seen % WINDOW as u64) as usize] = v as f32;
        self.seen += 1;
    }

    /// Average of the first and of the last values, when there are enough to
    /// compare and one is at least twice the other.
    pub fn trend(&self) -> Option<(f64, f64)> {
        if self.seen < 2 * WINDOW as u64 {
            return None;
        }
        let first = self.early.0 / self.early.1 as f64;
        let last = self.late.iter().map(|&x| x as f64).sum::<f64>() / WINDOW as f64;
        let (lo, hi) = (first.min(last), first.max(last));
        (lo >= 0.0 && hi >= 2.0 * lo && hi - lo >= 1.0).then_some((first, last))
    }
}

#[derive(Debug)]
pub struct Slot {
    pub id: u64,
    pub name: String,
    pub unit: String,
    /// A place such as a pod or host, rather than a detail of the event.
    pub place: bool,
    /// The name is the word in front, so it only holds while that word stays the same.
    pub borrowed: bool,
    /// From JSON inside the message.
    pub embedded: bool,
    /// Position among the numbers that are averaged for each value.
    pub column: Option<u8>,
    pub seen: u64,
    pub numbers: Option<Numbers>,
    pub values: Vec<SlotValue>,
    /// Values that found no room in `values`.
    pub missed: u32,
    /// The value cannot be shown.
    dead: bool,
    /// Too many distinct values to be worth listing.
    closed: bool,
}

/// One value on its way into a slot.
pub struct Observation<'a> {
    pub raw: &'a [u8],
    pub number: Option<f64>,
    pub line: u64,
    pub ts: Option<i64>,
}

impl Slot {
    pub fn new(id: u64, name: String, unit: String, place: bool) -> Self {
        Slot {
            id,
            name,
            unit,
            place,
            borrowed: false,
            embedded: false,
            column: None,
            seen: 0,
            numbers: None,
            values: Vec::new(),
            missed: 0,
            dead: false,
            closed: false,
        }
    }

    pub fn usable(&self) -> bool {
        !self.dead && self.seen > 0
    }

    /// Adds the value that `count` events had before this slot existed.
    pub fn seed(&mut self, raw: &[u8], text: String, count: u64, line: u64, ts: Option<i64>) {
        self.seen = count;
        self.values.push(SlotValue { hash: hash_bytes(raw), count, text, line, ts, columns: Default::default() });
    }

    /// Every distinct value is in `values`.
    pub fn complete(&self) -> bool {
        self.missed == 0 && !self.closed
    }

    /// Adds a value and returns its position in `values`, or `None` when it
    /// found no room there.
    #[inline]
    pub fn observe(&mut self, o: &Observation, show: impl FnOnce() -> Option<String>) -> Option<usize> {
        if self.dead {
            return None;
        }
        self.seen += 1;
        if self.seen > 1 {
            match (&mut self.numbers, o.number) {
                (Some(n), Some(v)) => n.add(v),
                (n @ Some(_), None) => *n = None,
                _ => {}
            }
        }
        let hash = hash_bytes(o.raw);
        if let Some(p) = self.values.iter().position(|v| v.hash == hash) {
            self.values[p].count += 1;
            return Some(p);
        }
        if self.closed {
            return None;
        }
        let place = if self.values.len() < MAX_VALUES {
            None
        } else {
            self.missed += 1;
            let top = self.values.iter().map(|v| v.count).max().unwrap_or(0);
            if self.missed >= MAX_MISSES && top * 5 < self.seen {
                self.closed = true;
                self.values.truncate(3);
                return None;
            }
            // Make room by forgetting a value seen once.
            match self.values.iter().rposition(|v| v.count == 1) {
                Some(p) if self.missed < 4 * MAX_MISSES => Some(p),
                _ => return None,
            }
        };
        let Some(text) = show() else {
            self.dead = true;
            self.values = Vec::new();
            self.numbers = None;
            return None;
        };
        if self.seen == 1 {
            self.numbers = o.number.map(Numbers::new);
        }
        let v = SlotValue { hash, count: 1, text, line: o.line, ts: o.ts, columns: Default::default() };
        let p = place.unwrap_or(self.values.len());
        match place {
            Some(p) => self.values[p] = v,
            None => self.values.push(v),
        }
        Some(p)
    }

    /// Puts a value on the list that was missed `count` times so far, unless
    /// all the values there are about as frequent.
    pub fn promote(&mut self, o: &Observation, count: u64, show: impl FnOnce() -> Option<String>) {
        if self.dead {
            return;
        }
        let least = self.values.iter().enumerate().min_by_key(|x| x.1.count).map(|(i, v)| (i, v.count));
        let place = match least {
            _ if self.values.len() < MAX_VALUES => self.values.len(),
            Some((i, n)) if n == 1 || count >= 2 * n => i,
            _ => return,
        };
        let Some(text) = show() else { return };
        let columns = Default::default();
        let v = SlotValue { hash: hash_bytes(o.raw), count, text, line: o.line, ts: o.ts, columns };
        if place == self.values.len() {
            self.values.push(v);
        } else {
            self.values[place] = v;
        }
    }

    /// How many of `values`, sorted by count, come back far more often than
    /// the others do.
    pub fn recurring(&self, sorted: &[&SlotValue]) -> usize {
        if self.complete() {
            return 0;
        }
        let usual = sorted.get(3).map_or(1, |v| v.count);
        sorted.iter().take(3).take_while(|v| v.count >= 5 && v.count >= 3 * usual).count()
    }

    pub fn find(&self, v: &SlotValue) -> Option<&SlotValue> {
        self.values.iter().find(|x| x.hash == v.hash)
    }

    /// Share of all observations that had the value of `v`.
    pub fn share_of(&self, v: &SlotValue) -> f64 {
        let n = self.values.iter().find(|x| x.hash == v.hash).map_or(0, |x| x.count);
        n as f64 / self.seen.max(1) as f64
    }
}

/// Finds the slot with this id, looking first where it was last time.
#[inline]
pub fn position(slots: &[Slot], id: u64, hint: usize) -> Option<usize> {
    match slots.get(hint) {
        Some(s) if s.id == id => Some(hint),
        _ => slots.iter().position(|s| s.id == id),
    }
}

/// Parses `12`, `-3` or `4.5`. Longer digit runs are identifiers.
#[inline]
pub fn number(raw: &[u8]) -> Option<f64> {
    let (neg, digits) = match raw {
        [b'-', rest @ ..] => (true, rest),
        _ => (false, raw),
    };
    if digits.is_empty() || digits.len() > 12 || !digits[0].is_ascii_digit() {
        return None;
    }
    let (mut n, mut scale, mut dot) = (0u64, 1u64, false);
    for &b in digits {
        match b {
            b'0'..=b'9' => {
                n = n * 10 + (b - b'0') as u64;
                if dot {
                    scale *= 10;
                }
            }
            b'.' if !dot => dot = true,
            _ => return None,
        }
    }
    let v = n as f64 / scale as f64;
    Some(if neg { -v } else { v })
}

/// Splits `28ms` into 28 and "ms". A number without a unit has an empty one.
#[inline]
pub fn measure(raw: &[u8]) -> Option<(f64, &'static str)> {
    if !matches!(raw.first(), Some(b'0'..=b'9' | b'-')) {
        return None;
    }
    let n = raw.iter().take(24).take_while(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-')).count();
    const UNITS: [&str; 18] =
        ["", "ms", "s", "us", "µs", "ns", "m", "h", "%", "b", "B", "KB", "MB", "GB", "kB", "KiB", "MiB", "GiB"];
    let unit = UNITS.iter().find(|u| u.as_bytes() == &raw[n..])?;
    Some((number(&raw[..n])?, unit))
}

/// Factor from one unit of time to another.
pub fn convert(from: &str, to: &str) -> Option<f64> {
    if from == to {
        return Some(1.0);
    }
    let seconds = |u: &str| match u {
        "s" => Some(1.0),
        "ms" => Some(1e-3),
        "us" | "µs" => Some(1e-6),
        "ns" => Some(1e-9),
        _ => None,
    };
    Some(seconds(from)? / seconds(to)?)
}

/// `12`, `0.5`, `1234.6`: no more digits than a reader needs.
pub fn show_number(v: f64) -> String {
    if v.fract() == 0.0 || v.abs() >= 1000.0 {
        format!("{v:.0}")
    } else {
        let s = if v.abs() >= 10.0 { format!("{v:.2}") } else { format!("{v:.3}") };
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(slot: &mut Slot, raw: &str) {
        let o = Observation { raw: raw.as_bytes(), number: number(raw.as_bytes()), line: 1, ts: None };
        slot.observe(&o, || Some(raw.into()));
    }

    fn slot() -> Slot {
        Slot::new(1, "x".into(), String::new(), false)
    }

    #[test]
    fn numbers() {
        assert_eq!(number(b"12"), Some(12.0));
        assert_eq!(number(b"-1.5"), Some(-1.5));
        for bad in ["", "-", "1.2.3", "a", "4111111111111111", "1e5"] {
            assert_eq!(number(bad.as_bytes()), None, "{bad}");
        }
        assert_eq!(show_number(0.123456), "0.123");
        assert_eq!(show_number(60.0), "60");
    }

    #[test]
    fn units() {
        assert_eq!(measure(b"28ms"), Some((28.0, "ms")));
        assert_eq!(measure(b"0.5s"), Some((0.5, "s")));
        assert_eq!(measure(b"7"), Some((7.0, "")));
        assert_eq!(measure(b"98%"), Some((98.0, "%")));
        for bad in ["t-104", "ms", "10.0.0.1:80", "5e3", "12abc"] {
            assert_eq!(measure(bad.as_bytes()), None, "{bad}");
        }
        assert_eq!(convert("s", "ms"), Some(1000.0));
        assert_eq!(convert("s", "MB"), None);
    }

    #[test]
    fn shifts_need_more_than_an_outlier() {
        let sums = |v: &[f64]| {
            let mut s = Sums::default();
            v.iter().for_each(|&x| s.add(x));
            s
        };
        let base = sums(&(0..100).map(|i| 40.0 + (i % 9) as f64).collect::<Vec<_>>());
        let slow = sums(&(0..100).map(|i| 900.0 + (i % 90) as f64).collect::<Vec<_>>());
        assert!(base.shift(&slow, 2.0).unwrap() > 20.0);
        assert!(slow.shift(&base, 2.0).unwrap() < 0.1);
        let mut one = vec![42.0; 99];
        one.push(1e6);
        assert_eq!(base.shift(&sums(&one), 2.0), None);
        assert_eq!(base.shift(&base, 2.0), None);
        assert_eq!(base.shift(&sums(&[900.0; 3]), 2.0), None);
    }

    #[test]
    fn a_recurring_identifier_is_found_among_thousands() {
        let mut s = slot();
        let mut sketch = Sketch::default();
        for i in 0..20_000 {
            let raw = if i % 1000 == 500 { "poison".to_string() } else { format!("id-{i}") };
            let o = Observation { raw: raw.as_bytes(), number: None, line: i, ts: None };
            if s.observe(&o, || Some(raw.clone())).is_none() {
                if let Some(n) = sketch.add(hash_bytes(raw.as_bytes())) {
                    s.promote(&o, n, || Some(raw.clone()));
                }
            }
        }
        let mut sorted: Vec<_> = s.values.iter().collect();
        sorted.sort_by_key(|v| std::cmp::Reverse(v.count));
        assert_eq!((s.recurring(&sorted), &sorted[0].text[..], sorted[0].count), (1, "poison", 20));
    }

    #[test]
    fn range_and_trend() {
        let mut s = slot();
        (0..1000).for_each(|i| feed(&mut s, &(20 + i).to_string()));
        let n = s.numbers.as_ref().unwrap();
        assert_eq!((n.min, n.max), (20.0, 1019.0));
        let (a, b) = n.trend().unwrap();
        assert!(a < 60.0 && b > 990.0);
        let mut s = slot();
        (0..1000).for_each(|i| feed(&mut s, &(20 + i * 7919 % 50).to_string()));
        assert!(s.numbers.unwrap().trend().is_none());
    }

    #[test]
    fn a_late_leader_is_found_and_identifiers_are_dropped() {
        let mut s = slot();
        (0..20).for_each(|i| feed(&mut s, &format!("one-off-{i}")));
        (0..500).for_each(|_| feed(&mut s, "leader"));
        let top = s.values.iter().max_by_key(|v| v.count).unwrap();
        assert_eq!(top.text, "leader");
        assert!(s.share_of(top) > 0.9);
        let mut s = slot();
        (0..500).for_each(|i| feed(&mut s, &format!("id-{i}")));
        // A few examples stay, but nothing claims that they are all.
        assert!(s.values.len() <= 3 && !s.complete());
    }

    #[test]
    fn a_refused_value_kills_the_slot() {
        let mut s = slot();
        feed(&mut s, "1");
        s.observe(&Observation { raw: b"2", number: Some(2.0), line: 1, ts: None }, || None);
        feed(&mut s, "3");
        assert!(!s.usable() && s.values.is_empty() && s.numbers.is_none());
    }
}
