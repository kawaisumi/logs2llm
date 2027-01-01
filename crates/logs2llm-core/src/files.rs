//! What is known about each input when there are several, and which of them
//! began to fail at the same time.

use crate::{Level, Zone};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const MINUTE: i64 = 60_000;
/// Times without a year are given one before this.
const YEAR_2001: i64 = 978_307_200_000;
/// Starts at most this many minutes apart belong together.
const NEAR: i64 = 3;
const DAY: i64 = 1440;
/// Days with events that are remembered for one input.
const MAX_DAYS: usize = 4096;
/// Minutes with errors that are remembered, for one input and for all.
const MAX_MINUTES: usize = 50_000;
const MAX_ALL_MINUTES: usize = 1_000_000;
/// Pairs of template and input that are remembered.
pub const MAX_PAIRS: usize = 500_000;
/// Episodes of one input. What fails more often than this has no moment of its own.
const MAX_EPISODES: usize = 500;
/// Moments that are examined, those with the most inputs first.
const MAX_MOMENTS: usize = 200;
/// A coincidence this unlikely is worth reporting as more than that.
const CHANCE: f64 = 0.01;

/// One of several inputs, as shown in the report.
#[derive(Clone, Debug)]
pub struct FileReport {
    /// As passed to `feed_named`, made safe to display.
    pub name: String,
    pub events: u64,
    /// Events at level error or fatal.
    pub errors: u64,
    /// Most events state no level that is known.
    pub unknown_levels: bool,
    /// Milliseconds since the Unix epoch.
    pub time_range: Option<(i64, i64)>,
    pub zone: Zone,
    /// The times do not name the year.
    pub no_year: bool,
    /// Start and error count of the minute with the most errors.
    pub worst_minute: Option<(i64, u32)>,
    /// The minutes of some errors were not remembered.
    pub partial: bool,
    /// Events whose template is known for this input. Less than `events` after
    /// a filter, or when the limit for such pairs was reached.
    pub counted: u64,
    /// Index of another input that holds the same errors, as when one log collects all output and a
    /// second one only errors. These errors are counted there and nowhere else.
    pub repeats: Option<usize>,
    /// It holds the same warnings, too.
    pub repeats_warnings: bool,
}

/// How many events of a template came from an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileCount {
    /// Index into [`Report::files`](crate::Report::files).
    pub file: usize,
    pub count: u64,
}

/// A moment when several inputs began to fail.
#[derive(Clone, Debug)]
pub struct Incident {
    /// Minutes, in milliseconds since the Unix epoch. `end` is the last minute with unusually many errors.
    pub start: i64,
    pub end: i64,
    pub members: Vec<Member>,
    /// More than chance would explain.
    pub certain: bool,
    /// Errors that occurred only then, and in at least two of the inputs: indices into `Report::templates`.
    pub shared: Vec<usize>,
    /// The same inputs failed together this many times, the last time at `last`.
    pub times: usize,
    pub last: i64,
    /// Distance between two times, when it is always the same.
    pub every: Option<i64>,
    /// When it happened, if that is a few times without a schedule.
    pub at: Vec<i64>,
}

#[derive(Clone, Copy, Debug)]
pub struct Member {
    /// Index into [`Report::files`](crate::Report::files).
    pub file: usize,
    /// Its first minute with unusually many errors.
    pub start: i64,
    /// Errors in such minutes around then.
    pub errors: u64,
    /// At how many of the [`Incident::times`] it failed.
    pub times: usize,
}

/// Collected while an input is read.
pub(crate) struct FileStats {
    pub name: String,
    pub events: u64,
    pub errors: u64,
    pub warnings: u64,
    pub unknown: u64,
    pub range: (i64, i64),
    /// Times without and with an offset from UTC.
    pub zones: [u64; 2],
    pub counted: u64,
    /// Events with a time before 2001.
    early: u64,
    /// Minute, number of errors, and a hash of their texts and seconds that does not depend on the order.
    minutes: Vec<(i32, u32, u32)>,
    /// Minute and number of warnings.
    warned: Vec<(i32, u32)>,
    /// A sample of the errors, of the warnings and of everything else.
    marks: [Marks; 3],
    /// The errors again, with all digits of their times.
    exact: Marks,
    /// Another input with the same errors, and whether the warnings are the same, too.
    pub repeats: Option<usize>,
    pub repeats_warnings: bool,
    partial: bool,
    days: BTreeSet<i32>,
    /// Minutes that say how often errors are, without long times in which nothing was logged.
    active: Option<i64>,
}

impl FileStats {
    pub fn new(name: &str) -> Self {
        FileStats {
            name: name.to_string(),
            events: 0,
            errors: 0,
            warnings: 0,
            unknown: 0,
            range: (i64::MAX, i64::MIN),
            zones: [0; 2],
            counted: 0,
            early: 0,
            minutes: Vec::new(),
            warned: Vec::new(),
            marks: Default::default(),
            exact: Marks::default(),
            repeats: None,
            repeats_warnings: false,
            partial: false,
            days: BTreeSet::new(),
            active: None,
        }
    }

    /// `head` is the message. `all` counts the minutes of all inputs.
    #[inline]
    pub fn add(&mut self, level: Level, ts: Option<i64>, head: &[u8], all: &mut usize) {
        self.events += 1;
        self.unknown += u64::from(level == Level::Unknown);
        if let Some(ts) = ts {
            self.early += u64::from(ts < YEAR_2001);
            let day = ts.div_euclid(DAY * MINUTE) as i32;
            // Almost always the day of the last event.
            if self.days.last() != Some(&day) && self.days.len() < MAX_DAYS {
                self.days.insert(day);
            }
            self.range = (self.range.0.min(ts), self.range.1.max(ts));
        }
        let mix = |x: u64| (x ^ x >> 32).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let text = || crate::mask::hash_bytes(&head[..head.len().min(256)]);
        if level < Level::Warn {
            // The second alone decides what is kept, so most texts are never read.
            let second = ts.map(|ts| mix(mix(ts.div_euclid(1000) as u64)) & !0xff_ffff);
            if let Some(second) = second.filter(|s| self.marks[2].limit.is_none_or(|l| *s < l)) {
                self.marks[2].add(second | mix(text()) >> 40);
            }
            return;
        }
        let mut look = 0;
        if let Some(ts) = ts {
            let text = text();
            let second = ts.div_euclid(1000);
            if level >= Level::Error {
                self.exact.add(mix(mix(text.wrapping_add(ts as u64))));
            }
            self.marks[usize::from(level == Level::Warn)].add(mix(mix(text.wrapping_add(second as u64))));
            look = (mix(text.wrapping_add(second.rem_euclid(60) as u64)) >> 32) as u32;
        }
        if level < Level::Error {
            self.warnings += 1;
            let Some(minute) = ts.map(|ts| ts.div_euclid(MINUTE) as i32) else { return };
            let at = match self.warned.last() {
                Some(l) if l.0 == minute => Ok(self.warned.len() - 1),
                Some(l) if l.0 > minute => self.warned.binary_search_by_key(&minute, |m| m.0),
                _ => Err(self.warned.len()),
            };
            match at {
                Ok(i) => self.warned[i].1 = self.warned[i].1.saturating_add(1),
                Err(_) if self.warned.len() >= MAX_MINUTES || *all >= MAX_ALL_MINUTES => {}
                Err(i) => {
                    self.warned.insert(i, (minute, 1));
                    *all += 1;
                }
            }
            return;
        }
        self.errors += 1;
        let Some(ts) = ts else { return };
        let minute = ts.div_euclid(MINUTE) as i32;
        let at = match self.minutes.last() {
            Some(l) if l.0 == minute => Ok(self.minutes.len() - 1),
            Some(l) if l.0 > minute => self.minutes.binary_search_by_key(&minute, |m| m.0),
            _ => Err(self.minutes.len()),
        };
        match at {
            Ok(i) => {
                let m = &mut self.minutes[i];
                (m.1, m.2) = (m.1.saturating_add(1), m.2.wrapping_add(look));
            }
            Err(_) if self.minutes.len() >= MAX_MINUTES || *all >= MAX_ALL_MINUTES => self.partial = true,
            Err(i) => {
                self.minutes.insert(i, (minute, 1, look));
                *all += 1;
            }
        }
    }

    pub fn zone(&self) -> Zone {
        match self.zones {
            [0, _] => Zone::Utc,
            [_, 0] => Zone::AsWritten,
            _ => Zone::Mixed,
        }
    }

    /// Syslog and Android write no year. A few early times among others are those of a clock that was not set.
    pub fn no_year(&self) -> bool {
        let timed: u64 = self.zones.iter().sum();
        self.zones[1] == 0 && self.range.0 < YEAR_2001 && self.early * 2 > timed
    }

    /// Takes the times in which nothing happened out of the length. One line with a wrong clock would
    /// otherwise make a log of a day years long, all errors in it rare, and each coincidence a wonder.
    /// `silent` are such times of all inputs together, from [`diff::silent`](crate::diff::silent).
    pub fn measure(&mut self, silent: &[(i64, i64)]) {
        let (first, last) = self.range;
        if first > last {
            return;
        }
        let mut gaps: Vec<(i64, i64)> =
            silent.iter().map(|g| (g.0.max(first), g.1.min(last))).filter(|g| g.0 < g.1).collect();
        if self.days.len() < MAX_DAYS {
            // For this input alone only long ones: one that logs nothing but errors is often silent.
            let days: Vec<(i64, u64)> = self.days.iter().map(|d| (*d as i64, 1)).collect();
            let long = crate::diff::silent(&days, DAY * MINUTE).into_iter().filter(|g| g.1 - g.0 >= 30 * DAY * MINUTE);
            gaps.extend(long);
        }
        gaps.sort_unstable();
        let (mut out, mut end) = (0, i64::MIN);
        for (from, to) in gaps {
            out += (to - from.max(end)).max(0);
            end = end.max(to);
        }
        if out > 0 {
            let all = self.span();
            self.active = Some((all - out / MINUTE).max(all.min(60)));
        }
    }

    /// How many errors or warnings can be in both inputs: in each minute no more than either has.
    pub fn in_both(&self, other: &FileStats, warnings: bool) -> u64 {
        let of = |f: &FileStats| -> (Vec<(i32, u32)>, u64) {
            let (minutes, all) = match warnings {
                true => (f.warned.clone(), f.warnings),
                false => (f.minutes.iter().map(|m| (m.0, m.1)).collect(), f.errors),
            };
            let timed: u64 = minutes.iter().map(|m| m.1 as u64).sum();
            (minutes, all.saturating_sub(timed))
        };
        let ((mine, rest), (theirs, others)) = (of(self), of(other));
        let same = |m: &(i32, u32)| theirs.binary_search_by_key(&m.0, |t| t.0).map_or(0, |i| theirs[i].1.min(m.1));
        // Those without a time, or whose minute was not remembered.
        mine.iter().map(|m| same(m) as u64).sum::<u64>() + rest.min(others)
    }

    fn minutes_between(&self, from: i64, to: i64) -> impl Iterator<Item = (i64, u32)> + '_ {
        let at = self.minutes.partition_point(|m| (m.0 as i64 + 1) * MINUTE <= from);
        self.minutes[at..].iter().map(|m| (m.0 as i64 * MINUTE, m.1)).take_while(move |m| m.0 < to)
    }

    /// The minute with the most errors, and their number.
    pub fn worst_between(&self, from: i64, to: i64) -> Option<(i64, u32)> {
        self.minutes_between(from, to).max_by_key(|m| m.1)
    }

    /// The first minute with at least `n` errors.
    pub fn first_between(&self, from: i64, to: i64, n: u32) -> Option<i64> {
        self.minutes_between(from, to).find(|m| m.1 >= n).map(|m| m.0)
    }

    /// Events below error that are not in `other`.
    fn own(&self, other: &FileStats) -> u64 {
        let plain = self.events - self.errors - self.warnings;
        let own = |part: usize, n: u64| if self.marks[part].within(&other.marks[part]) { 0 } else { n };
        own(1, self.warnings) + own(2, plain)
    }

    /// Whether events of this input lie on both sides.
    pub fn spans(&self, from: i64, to: i64) -> bool {
        self.range.0 <= from && self.range.1 >= to
    }

    /// Minutes from the first event to the last.
    fn span(&self) -> i64 {
        if self.range.0 > self.range.1 {
            return 0;
        }
        if let Some(active) = self.active {
            return active;
        }
        self.range.1.div_euclid(MINUTE) - self.range.0.div_euclid(MINUTE) + 1
    }

    pub fn report(&self) -> FileReport {
        FileReport {
            name: crate::sanitize(&self.name),
            events: self.events,
            errors: self.errors,
            unknown_levels: self.unknown * 2 > self.events,
            time_range: (self.range.0 <= self.range.1).then_some(self.range),
            zone: self.zone(),
            no_year: self.range.0 <= self.range.1 && self.no_year(),
            worst_minute: self.minutes.iter().rev().max_by_key(|m| m.1).map(|m| (m.0 as i64 * MINUTE, m.1)),
            partial: self.partial || self.errors > 0 && self.episodes(self.usual()).len() > MAX_EPISODES,
            counted: self.counted,
            repeats: self.repeats,
            repeats_warnings: self.repeats_warnings,
        }
    }

    /// Errors per minute when nothing special happens. An outage must not count
    /// as usual, even one that fills a good part of the log.
    fn usual(&self) -> f64 {
        let span = self.span().max(1);
        let quiet = span - self.minutes.len() as i64;
        if quiet * 5 >= span {
            // With random errors, the share of minutes without any tells their rate.
            return (span as f64 / quiet as f64).ln();
        }
        let mut n: Vec<u32> = self.minutes.iter().map(|m| m.1).collect();
        n.sort_unstable();
        n[(span / 2 - quiet).clamp(0, n.len() as i64 - 1) as usize] as f64
    }

    /// Whether unusually many errors began at a moment that others have in common.
    fn joins(&self, file: usize, usual: f64, start: i64, of: usize) -> Option<Member> {
        let from = self.minutes.partition_point(|m| (m.0 as i64) < start);
        let near = self.minutes[from..].iter().take_while(|m| m.0 as i64 <= start + NEAR);
        let before = self.minutes[..from].iter().rev().take_while(|m| m.0 as i64 >= start - NEAR - 1);
        let n = near.clone().fold(0u32, |n, m| n.saturating_add(m.1));
        let before = before.fold(0u32, |n, m| n.saturating_add(m.1));
        let first = near.clone().next()?.0 as i64;
        // What was failing already did not begin now.
        let began = before < n / 2;
        (began && unusual((usual * (NEAR + 1) as f64).max(0.01), n, of as f64)).then_some(Member {
            file,
            start: first * MINUTE,
            errors: n as u64,
            times: 1,
        })
    }

    /// Stretches of minutes with more errors than usual.
    fn episodes(&self, usual: f64) -> Vec<Episode> {
        let (usual, span) = (usual.max(0.01), self.span().max(1) as f64);
        let mut out: Vec<Episode> = Vec::new();
        // Devices begin in 1970 or 2000 until their clock is set. That is no moment to compare.
        let unset = self.early * 2 <= self.zones.iter().sum();
        let from = if unset { YEAR_2001 / MINUTE } else { i64::MIN };
        for &(minute, n, _) in self.minutes.iter().filter(|m| m.0 as i64 >= from && unusual(usual, m.1, span)) {
            match out.last_mut() {
                Some(e) if minute as i64 - e.end <= NEAR => {
                    e.end = minute as i64;
                    e.errors += n as u64;
                }
                _ => out.push(Episode { start: minute as i64, end: minute as i64, errors: n as u64 }),
            }
        }
        out
    }
}

/// Whether `n` errors in a minute are more than chance, in any of `span` minutes.
fn unusual(usual: f64, n: u32, span: f64) -> bool {
    if n < 3 || (n as f64) < 2.0 * usual {
        return false;
    }
    if usual > 50.0 || n as f64 > 10.0 * usual + 50.0 {
        return true;
    }
    let mut p = (-usual).exp();
    let mut below = 0.0;
    for i in 0..n {
        below += p;
        p *= usual / (i + 1) as f64;
    }
    (1.0 - below) * span < CHANCE
}

#[derive(Clone, Copy)]
struct Episode {
    start: i64,
    end: i64,
    errors: u64,
}

/// What `incidents` needs to know about a template.
pub(crate) struct Kind<'a> {
    pub error: bool,
    pub seen: Option<(i64, i64)>,
    pub files: &'a [FileCount],
}

/// Events of one input that are remembered to recognize its copies.
const MAX_MARKS: usize = 2048;
/// How many of them are looked up in the other inputs.
const PROBES: usize = 64;

/// A sample of events, each as a hash of its second and its text. All inputs keep those with the
/// smallest hashes, so an event that is kept for one is kept for its copy, too.
#[derive(Default)]
struct Marks {
    kept: Vec<u64>,
    /// Hashes from here on were not all kept.
    limit: Option<u64>,
}

impl Marks {
    fn add(&mut self, hash: u64) {
        if self.limit.is_some_and(|l| hash >= l) {
            return;
        }
        self.kept.push(hash);
        if self.kept.len() >= 2 * MAX_MARKS {
            self.sort();
        }
    }

    fn sort(&mut self) {
        self.kept.sort_unstable();
        self.kept.dedup();
        if self.kept.len() > MAX_MARKS {
            self.limit = Some(self.kept[MAX_MARKS]);
            self.kept.truncate(MAX_MARKS);
        }
    }

    /// Whether at least four of five events are in `other`, too. Both are sorted.
    fn within(&self, other: &Marks) -> bool {
        let known = self.kept.iter().filter(|m| other.limit.is_none_or(|l| **m < l));
        let (mut all, mut same) = (0, 0);
        for m in known {
            all += 1;
            same += usize::from(other.kept.binary_search(m).is_ok());
        }
        same > 0 && same * 5 >= all * 4
    }
}

/// Finds inputs whose errors are all in another input, too, such as `app-error.log` next to `app.log`.
/// Several inputs that failed alike are no copies: their messages or seconds differ.
pub(crate) fn find_repeats(files: &mut [FileStats]) {
    files.iter_mut().flat_map(|f| f.marks.iter_mut().chain([&mut f.exact])).for_each(Marks::sort);
    // Without errors, the warnings decide.
    let part = |f: &FileStats| usize::from(f.errors == 0);
    let mut order: Vec<usize> =
        (0..files.len()).filter(|&i| !files[i].marks[part(&files[i])].kept.is_empty()).collect();
    // The input with more in it is the one to keep.
    order.sort_by_key(|&i| (std::cmp::Reverse((files[i].errors, files[i].warnings, files[i].events)), i));
    let probes = |f: &FileStats| f.marks[part(f)].kept.iter().take(PROBES).copied().collect::<Vec<_>>();
    let mut holders: HashMap<u64, Vec<usize>> = HashMap::new();
    for &i in &order {
        probes(&files[i]).into_iter().for_each(|m| _ = holders.entry(m).or_default());
    }
    for &i in &order {
        for m in files[i].marks[..2].iter().flat_map(|m| &m.kept) {
            if let Some(h) = holders.get_mut(m).filter(|h| h.len() < 8) {
                h.push(i);
            }
        }
    }
    // Those that were looked at before and are no copies.
    let mut kept = vec![false; files.len()];
    for &i in &order {
        kept[i] = true;
        let mut hits: BTreeMap<usize, usize> = BTreeMap::new();
        for m in probes(&files[i]) {
            holders[&m].iter().filter(|f| **f != i && kept[**f]).for_each(|f| *hits.entry(*f).or_default() += 1);
        }
        let mut best: Vec<(usize, usize)> = hits.into_iter().collect();
        best.sort_by_key(|x| std::cmp::Reverse(x.1));
        let (mine, part) = (&files[i].marks, part(&files[i]));
        let copied = best.iter().take(4).map(|x| x.0).find_map(|other| {
            let theirs = &files[other].marks;
            let same = mine[part].within(&theirs[part]) && is_copy(&files[i], &files[other]);
            same.then(|| (other, mine[1].within(&theirs[1])))
        });
        if let Some((other, warnings)) = copied {
            files[i].repeats = Some(other);
            files[i].repeats_warnings = warnings;
            kept[i] = false;
        }
    }
}

/// Whether equal errors at equal seconds prove a copy. A job that fails every hour, or a backend that is missed
/// every second, looks alike in each minute and on each machine.
fn is_copy(f: &FileStats, other: &FileStats) -> bool {
    let sparse = !f.minutes.is_empty() && f.errors <= 6 * f.minutes.len() as u64;
    let stream = match siblings(&f.name, &other.name) {
        Siblings::Streams => return true,
        names => matches!(names, Siblings::Stream),
    };
    // Two services that miss the same backend agree in the seconds, but not in all digits.
    if !f.exact.within(&other.exact) && f.errors > 0 {
        return false;
    }
    // Without such names, a copy has next to nothing of its own. Two machines each have their usual messages.
    // An error log cannot hold the other messages of its copy, so they prove nothing.
    let few = |own: u64, all: u64| own * 20 <= all;
    if !few(f.own(other), f.events) && !(stream && few(other.own(f), other.events)) {
        return false;
    }
    if stream && sparse {
        return true;
    }
    // Minutes with the same texts at the same seconds, equally often, each in another way.
    let equal = |m: &&(i32, u32, u32)| other.minutes.binary_search(m).is_ok();
    f.minutes.iter().filter(equal).map(|m| m.2).collect::<BTreeSet<_>>().len() >= 5
}

enum Siblings {
    /// The names say that one holds the output and one the errors.
    Streams,
    /// One of them is named after a stream, the other after something else.
    Stream,
    No,
}

/// `api-err.log` and `api-out.log`, `app.error.log` and `app.log`: the same but for one word, which is the
/// name of a stream. `api-1.log` and `api-2.log` are two machines.
fn siblings(a: &str, b: &str) -> Siblings {
    const STREAMS: &[&str] = &["out", "err", "error", "errors", "stdout", "stderr", "output", "combined", "all"];
    let words = |s: &str| -> Vec<String> {
        s.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).map(str::to_lowercase).collect()
    };
    let (a, b) = (words(a), words(b));
    let before = a.iter().zip(&b).take_while(|x| x.0 == x.1).count();
    let after = a[before..].iter().rev().zip(b[before..].iter().rev()).take_while(|x| x.0 == x.1).count();
    let (a, b) = (&a[before..a.len() - after], &b[before..b.len() - after]);
    let stream = |w: &[String]| matches!(w, [w] if STREAMS.contains(&&w[..]));
    let word = |w: &[String]| matches!(w, [w] if w.chars().all(char::is_alphabetic));
    match (stream(a), stream(b)) {
        (true, true) => Siblings::Streams,
        (true, false) if b.is_empty() => Siblings::Streams,
        (false, true) if a.is_empty() => Siblings::Streams,
        (true, false) if word(b) => Siblings::Stream,
        (false, true) if word(a) => Siblings::Stream,
        _ => Siblings::No,
    }
}

/// Finds the moments when several inputs began to fail, most telling first.
pub(crate) fn incidents(files: &[FileStats], kinds: &[Kind]) -> Vec<Incident> {
    let mut all = Vec::new();
    let mut starts = Starts::new();
    // Clocks with and without a time zone cannot be compared.
    for (zone, no_year) in [(Zone::Utc, false), (Zone::AsWritten, false), (Zone::AsWritten, true)] {
        let like = |f: &FileStats| f.repeats.is_none() && f.span() > 0 && f.zone() == zone && f.no_year() == no_year;
        let same: Vec<usize> = (0..files.len()).filter(|&i| like(&files[i])).collect();
        if same.len() > 1 {
            together(files, &same, kinds, &mut starts, &mut all);
        }
    }
    let mut all = repeats(all, &starts, files);
    all.sort_by_key(|i| (!i.certain, i.times > 2, std::cmp::Reverse(i.members.len()), i.start));
    all
}

/// The minutes at which each input began to fail.
type Starts = HashMap<usize, Vec<i64>>;

fn together(files: &[FileStats], same: &[usize], kinds: &[Kind], starts: &mut Starts, out: &mut Vec<Incident>) {
    let mut episodes: Vec<(usize, Episode)> = Vec::new();
    // For starts up to so many minutes apart and each number of inputs, the probability that
    // so many begin to fail around one given moment.
    let mut odds: Vec<Vec<f64>> = vec![vec![1.0]; NEAR as usize + 1];
    let usual: Vec<f64> = same.iter().map(|&i| files[i].usual()).collect();
    for (&i, &usual) in same.iter().zip(&usual) {
        let mut found = files[i].episodes(usual);
        let count = found.len();
        if count > MAX_EPISODES {
            // It fails all the time, so only its worst moments can have something in common with others.
            found.sort_by_key(|e| std::cmp::Reverse(e.errors));
            found.truncate(MAX_EPISODES);
        }
        for (apart, odds) in odds.iter_mut().enumerate().filter(|_| !found.is_empty()) {
            let p = ((count * (2 * apart + 1)) as f64 / files[i].span() as f64).min(1.0);
            odds.push(0.0);
            for k in (0..odds.len()).rev() {
                odds[k] = odds[k] * (1.0 - p) + if k > 0 { odds[k - 1] * p } else { 0.0 };
            }
        }
        if count > 0 && count <= MAX_EPISODES {
            starts.insert(i, found.iter().map(|e| e.start).collect());
        }
        episodes.extend(found.into_iter().map(|e| (i, e)));
    }
    episodes.sort_by_key(|(i, e)| (e.start, *i));
    let first = same.iter().map(|&i| files[i].range.0).min().unwrap_or(0);
    let last = same.iter().map(|&i| files[i].range.1).max().unwrap_or(0);
    let all: i64 = same.iter().map(|&i| files[i].span()).sum();
    let minutes = ((last - first) / MINUTE + 1).min(all) as f64;
    // Episodes of one input are further apart than a window is wide, so each counts once.
    let mut end = 0;
    let mut moments: Vec<(usize, usize)> = Vec::new();
    for from in 0..episodes.len() {
        while end < episodes.len() && episodes[end].1.start - episodes[from].1.start <= NEAR {
            end += 1;
        }
        if end - from > 1 {
            moments.push((from, end));
        }
    }
    moments.sort_by_key(|(from, to)| (std::cmp::Reverse(to - from), *from));
    let mut used = vec![false; episodes.len()];
    let mut kept = 0;
    for (from, to) in moments {
        if kept >= MAX_MOMENTS {
            break;
        }
        if used[from..to].contains(&true) {
            continue;
        }
        used[from..to].fill(true);
        kept += 1;
        let part = &episodes[from..to];
        let (start, end) = (part[0].1.start, part.iter().map(|x| x.1.end).max().unwrap_or(0));
        let inside = |at: i64| (start - 1..=end + 1).contains(&at.div_euclid(MINUTE));
        let member = |f: &FileCount| part.iter().any(|x| x.0 == f.file);
        let shared = (0..kinds.len()).filter(|&i| {
            let k = &kinds[i];
            let then = k.seen.is_some_and(|(a, b)| inside(a) && inside(b));
            k.error && then && k.files.iter().filter(|f| member(f)).count() > 1
        });
        let shared: Vec<usize> = shared.take(3).collect();
        // Starts in the same minute say more than starts three minutes apart.
        let chance = |(apart, odds): (usize, &Vec<f64>)| {
            let near = |from: usize| {
                part[from..].iter().take_while(|x| x.1.start - part[from].1.start <= apart as i64).count()
            };
            let most = (0..part.len()).map(near).max().unwrap_or(0);
            let windows = (minutes / (2 * apart + 1) as f64).max(1.0);
            odds[most.min(odds.len())..].iter().sum::<f64>() * windows * (NEAR + 1) as f64
        };
        let chance = odds.iter().enumerate().map(chance).fold(1.0, f64::min);
        let certain = chance < CHANCE || !shared.is_empty();
        let mut members: Vec<Member> = part
            .iter()
            .map(|(file, e)| Member { file: *file, start: e.start * MINUTE, errors: e.errors, times: 1 })
            .collect();
        if certain {
            // Once the moment is known, fewer errors are enough to belong to it.
            let more = same.iter().zip(&usual).filter(|(&i, _)| !part.iter().any(|x| x.0 == i));
            members.extend(more.filter_map(|(&i, &usual)| files[i].joins(i, usual, start, same.len())));
        }
        out.push(Incident {
            start: start * MINUTE,
            end: end * MINUTE,
            members,
            certain,
            shared,
            times: 1,
            last: start * MINUTE,
            every: None,
            at: Vec::new(),
        });
    }
}

/// How many of the starts `a` have one of `b` near them, if `b` is moved by `shift` minutes.
fn meetings(a: &[i64], b: &[i64], shift: i64) -> usize {
    let mut from = 0;
    let near = |at: &&i64| {
        while from < b.len() && b[from] + shift < **at - NEAR {
            from += 1;
        }
        from < b.len() && b[from] + shift <= **at + NEAR
    };
    a.iter().filter(near).count()
}

/// Whether two inputs fail together so often that it is no chance, although one moment alone may be.
fn linked(a: &[i64], b: &[i64], span: i64, pairs: f64) -> bool {
    let (a, b) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let k = meetings(a, b, 0);
    if k < 2 {
        return false;
    }
    // Errors crowd into busy hours, so what counts is how often `b` fails in the hour before and after.
    let hour = |at: &i64| {
        let from = b.partition_point(|x| *x < at - 60);
        let all = b[from..].iter().take_while(|x| **x <= at + 60);
        all.filter(|x| (**x - at).abs() > NEAR).count()
    };
    let width = (2 * NEAR + 1) as f64;
    let local = a.iter().map(hour).sum::<usize>() as f64 * width / (121.0 - width);
    let even = (a.len() * b.len()) as f64 * width / span.max(1) as f64;
    let p = (local.max(even) / a.len() as f64).min(1.0);
    // Probability of k or more of a.len().
    let mut odds = vec![0.0; a.len() + 1];
    odds[0] = 1.0;
    for _ in a {
        for i in (0..odds.len()).rev() {
            odds[i] = odds[i] * (1.0 - p) + if i > 0 { odds[i - 1] * p } else { 0.0 };
        }
    }
    if odds[k..].iter().sum::<f64>() * pairs >= CHANCE {
        return false;
    }
    // Two schedules that happen to run at the same minute meet again after every period.
    let shifts = (2 * NEAR + 2..=200).chain(DAY - NEAR..=DAY + NEAR);
    shifts.flat_map(|s| [s, -s]).all(|s| 2 * meetings(a, b, s) <= k)
}

/// Joins moments with mostly the same inputs, such as a job that fails every hour.
fn repeats(mut all: Vec<Incident>, starts: &Starts, files: &[FileStats]) -> Vec<Incident> {
    all.sort_by_key(|i| (std::cmp::Reverse(i.members.len()), i.start));
    let mut groups: Vec<Vec<Incident>> = Vec::new();
    for i in all {
        let set: HashMap<usize, ()> = i.members.iter().map(|m| (m.file, ())).collect();
        let like = |g: &&mut Vec<Incident>| {
            let common = g[0].members.iter().filter(|m| set.contains_key(&m.file)).count();
            common * 3 >= (g[0].members.len() + set.len() - common) * 2
        };
        match groups.iter_mut().find(like) {
            Some(g) => g.push(i),
            None => groups.push(vec![i]),
        }
    }
    let mut out = Vec::new();
    let pairs = (starts.len() * starts.len().saturating_sub(1) / 2) as f64;
    for mut g in groups {
        let mut seen: HashMap<usize, usize> = HashMap::new();
        g.iter().flat_map(|i| &i.members).for_each(|m| *seen.entry(m.file).or_default() += 1);
        if g.len() > 1 && !g.iter().any(|i| i.certain) {
            let mut often: Vec<(usize, usize)> = seen.iter().map(|(f, n)| (*f, *n)).filter(|x| x.1 > 1).collect();
            often.sort_by_key(|(f, n)| (std::cmp::Reverse(*n), *f));
            often.truncate(4);
            let linked = |a: usize, b: usize| {
                let span = files[a].span().max(files[b].span());
                starts.get(&a).zip(starts.get(&b)).is_some_and(|(a, b)| linked(a, b, span, pairs))
            };
            if (1..often.len()).any(|i| (0..i).any(|j| linked(often[i].0, often[j].0))) {
                g.iter_mut().for_each(|i| i.certain = true);
            }
        }
        // An outage does not become part of a schedule of small failures that it happens to meet.
        let total = |i: &Incident| i.members.iter().map(|m| m.errors).sum::<u64>();
        let mut errors: Vec<u64> = g.iter().map(total).collect();
        errors.sort_unstable();
        let usual = errors[errors.len() / 2];
        if g.len() > 3 {
            let (large, rest) = g.into_iter().partition(|i| total(i) > 5 * usual);
            g = rest;
            out.extend::<Vec<_>>(large);
        }
        if g.len() < 3 {
            out.append(&mut g);
            continue;
        }
        let mut began: Vec<i64> = g.iter().map(|i| i.start).collect();
        began.sort_unstable();
        let steps: Vec<i64> = began.windows(2).map(|w| w[1] - w[0]).collect();
        let mut sorted = steps.clone();
        sorted.sort_unstable();
        let step = sorted[sorted.len() / 2];
        // One missed run does not end a schedule.
        let steady = steps.iter().all(|s| {
            let runs = (s + step / 2) / step;
            runs > 0 && (s - runs * step).abs() <= NEAR * MINUTE
        });
        let certain = g.iter().any(|i| i.certain);
        let (times, last) = (g.len(), began[began.len() - 1]);
        let every = (steady && step > 2 * NEAR * MINUTE).then_some(step);
        // The largest comes first. It stands for all, with the time of the first.
        let first = g.swap_remove(0);
        let shift = began[0] - first.start;
        let member = |m: &Member| Member { start: m.start + shift, times: seen[&m.file], ..*m };
        let mut members: Vec<Member> = first.members.iter().map(member).collect();
        members.sort_by_key(|m| std::cmp::Reverse(m.times));
        out.push(Incident {
            start: began[0],
            end: first.end + shift,
            members,
            certain,
            shared: Vec::new(),
            times,
            last,
            every,
            at: if every.is_none() && times <= 6 { began } else { Vec::new() },
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small generator, so that every run is the same.
    struct Dice(u64);

    impl Dice {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    /// 30 files over a day, with 0, 5, 40 or 400 unrelated errors each.
    fn day(dice: &mut Dice) -> Vec<FileStats> {
        let noise = |i: usize, dice: &mut Dice| {
            let mut f = FileStats::new(&format!("{i}"));
            f.zones = [0, 1];
            let mut times: Vec<i64> =
                (0..[0, 5, 40, 400][i % 4]).map(|_| dice.below(DAY as u64 * 60_000) as i64).collect();
            times.extend([0, DAY * MINUTE - 1]);
            f.add(Level::Info, Some(0), b"", &mut 0);
            f.add(Level::Info, Some(DAY * MINUTE - 1), b"", &mut 0);
            times[2.min(times.len())..].iter().for_each(|t| f.add(Level::Error, Some(*t), b"", &mut 0));
            f
        };
        (0..30).map(|i| noise(i, dice)).collect()
    }

    fn fail(f: &mut FileStats, minute: i64, n: usize, dice: &mut Dice) {
        for _ in 0..n {
            f.add(Level::Error, Some(minute * MINUTE + dice.below(100_000) as i64), b"", &mut 0);
        }
    }

    #[test]
    fn a_common_failure_is_found_and_lone_ones_are_not() {
        let mut dice = Dice(7);
        let (mut found, mut exact) = (0, 0);
        for _ in 0..100 {
            let mut files = day(&mut dice);
            for i in (0..30).step_by(5) {
                let at = dice.below(1430) as i64;
                fail(&mut files[i], at, 30, &mut dice);
            }
            let wrong = incidents(&files, &[]).into_iter().filter(|i| i.certain).count();
            assert_eq!(wrong, 0);
            for (i, n) in [(1, 25), (2, 60), (3, 9), (4, 6)] {
                fail(&mut files[i], 700, n, &mut dice);
            }
            let all = incidents(&files, &[]);
            if let Some(i) = all.iter().find(|i| i.certain) {
                found += 1;
                exact += usize::from([1, 2, 3, 4].iter().all(|f| i.members.iter().any(|m| m.file == *f)));
            }
        }
        assert!(found >= 97 && exact >= 90, "{found} {exact}");
    }

    #[test]
    fn a_failing_schedule_is_one_entry() {
        let mut dice = Dice(3);
        let mut files = day(&mut dice);
        for f in files.iter_mut().take(10) {
            for hour in (0..24).filter(|h| *h != 7) {
                fail(f, hour * 60, 8, &mut dice);
            }
        }
        let all: Vec<_> = incidents(&files, &[]).into_iter().filter(|i| i.certain).collect();
        assert_eq!(all.len(), 1, "{all:?}");
        assert!(all[0].times == 23 && all[0].every.is_some_and(|e| (e / MINUTE - 60).abs() <= 1), "{all:?}");
    }

    #[test]
    fn steady_errors_are_no_episode() {
        let mut dice = Dice(11);
        for per_day in [20, 400, 3000, 100_000, 1_000_000] {
            let mut f = FileStats::new("x");
            f.add(Level::Info, Some(0), b"", &mut 0);
            f.add(Level::Info, Some(DAY * MINUTE - 1), b"", &mut 0);
            (0..per_day).for_each(|_| f.add(Level::Error, Some(dice.below(86_400_000) as i64), b"", &mut 0));
            assert!(f.episodes(f.usual()).is_empty(), "{per_day}");
            fail(&mut f, 600, 3 * per_day / 1440 + 30, &mut dice);
            assert_eq!(f.episodes(f.usual()).len(), 1, "{per_day}");
        }
    }

    #[test]
    fn a_long_outage_is_not_the_usual_state() {
        let mut f = FileStats::new("x");
        f.add(Level::Info, Some(0), b"", &mut 0);
        f.add(Level::Info, Some(60 * MINUTE - 1), b"", &mut 0);
        (25..60).for_each(|m| (0..40).for_each(|_| f.add(Level::Error, Some(m * MINUTE), b"", &mut 0)));
        let e = f.episodes(f.usual());
        assert!(e.len() == 1 && e[0].start == 25 && e[0].end == 59);
    }

    #[test]
    fn clocks_without_a_zone_are_compared_only_with_each_other() {
        let mut dice = Dice(5);
        let mut files = day(&mut dice);
        files.truncate(8);
        for (i, f) in files.iter_mut().enumerate() {
            f.zones = if i < 4 { [1, 0] } else { [0, 1] };
            fail(f, 700, 40, &mut dice);
        }
        let all = incidents(&files, &[]);
        assert!(all.len() == 2 && all.iter().all(|i| i.members.len() == 4), "{all:?}");
    }

    #[test]
    fn a_pair_that_always_fails_together_is_no_chance() {
        let a = [20, 60, 140, 170, 265];
        // Alone once, and up to two minutes later.
        let b = [20, 42, 62, 141, 170, 267];
        assert!(linked(&a, &b, 300, 3.0));
        assert!(!linked(&a[..1], &b, 300, 3.0));
        assert!(!linked(&a, &[22, 100, 150, 220], 300, 3.0));
    }

    #[test]
    fn unrelated_repetition_is_not_linked() {
        // Two schedules at the same minute of the hour.
        let hourly: Vec<i64> = (0..24).map(|h| h * 60 + 5).collect();
        let other: Vec<i64> = (0..24).map(|h| h * 60 + 7).collect();
        let daily: Vec<i64> = (0..14).map(|d| d * DAY + 125).collect();
        assert!(!linked(&hourly, &other, DAY, 1.0) && !linked(&daily, &daily, 14 * DAY, 1.0));
        // Errors of two busy hours a day, in files that have nothing to do with each other.
        let mut dice = Dice(9);
        let mut busy = || {
            let mut all: Vec<i64> =
                (0..10).flat_map(|d| (0..4).map(move |_| d)).map(|d| d * DAY + dice.below(120) as i64).collect();
            all.sort_unstable();
            all.dedup_by(|a, b| *a - *b <= NEAR);
            all
        };
        let wrong = (0..1000).filter(|_| linked(&busy(), &busy(), 10 * DAY, 1.0)).count();
        assert!(wrong <= 10, "{wrong}");
    }
}
