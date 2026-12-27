//! Tracks what the variable parts of a template contained: which values, how
//! often, in what range, and whether they grew over the course of the log.
//!
//! Values are shown to the reader, so none is stored before the caller's
//! `show` callback has redacted it. A slot whose value was refused once is dead.

use crate::mask::hash_bytes;

/// Slots per template.
pub const MAX_SLOTS: usize = 12;
/// Distinct values remembered per slot.
const MAX_VALUES: usize = 8;
/// After this many unseen values without a clear leader, a slot is an identifier.
const MAX_MISSES: u32 = 64;
const WINDOW: usize = 32;

#[derive(Clone, Debug)]
pub struct SlotValue {
    hash: u64,
    pub count: u64,
    pub text: String,
    pub line: u64,
    pub ts: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct Numbers {
    pub min: f64,
    pub max: f64,
    early: (f64, u32),
    late: [f32; WINDOW],
    seen: u64,
}

impl Numbers {
    fn new(v: f64) -> Self {
        let mut n = Numbers { min: v, max: v, early: (0.0, 0), late: [0.0; WINDOW], seen: 0 };
        n.add(v);
        n
    }

    #[inline]
    fn add(&mut self, v: f64) {
        self.min = self.min.min(v);
        self.max = self.max.max(v);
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

    /// Every distinct value is in `values`.
    pub fn complete(&self) -> bool {
        self.missed == 0 && !self.closed
    }

    #[inline]
    pub fn observe(&mut self, o: &Observation, show: impl FnOnce() -> Option<String>) {
        if self.dead {
            return;
        }
        self.seen += 1;
        if self.seen > 1 {
            match (&mut self.numbers, o.number) {
                (Some(n), Some(v)) => n.add(v),
                (n @ Some(_), None) => *n = None,
                _ => {}
            }
        }
        if self.closed {
            return;
        }
        let hash = hash_bytes(o.raw);
        if let Some(v) = self.values.iter_mut().find(|v| v.hash == hash) {
            v.count += 1;
            return;
        }
        let place = if self.values.len() < MAX_VALUES {
            None
        } else {
            self.missed += 1;
            let top = self.values.iter().map(|v| v.count).max().unwrap_or(0);
            if self.missed >= MAX_MISSES && top * 5 < self.seen {
                self.closed = true;
                self.values = Vec::new();
                return;
            }
            // Make room by forgetting a value seen once.
            match self.values.iter().rposition(|v| v.count == 1) {
                Some(p) if self.missed < 4 * MAX_MISSES => Some(p),
                _ => return,
            }
        };
        let Some(text) = show() else {
            self.dead = true;
            self.values = Vec::new();
            self.numbers = None;
            return;
        };
        if self.seen == 1 {
            self.numbers = o.number.map(Numbers::new);
        }
        let v = SlotValue { hash, count: 1, text, line: o.line, ts: o.ts };
        match place {
            Some(p) => self.values[p] = v,
            None => self.values.push(v),
        }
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
        assert!(s.values.is_empty() && !s.complete());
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
