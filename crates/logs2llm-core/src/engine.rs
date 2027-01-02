use crate::console::{ExcerptLine, Keeper};
use crate::diff::{self, Change};
use crate::drain::Drain;
use crate::files::{self, FileCount, FileReport, FileStats, Incident, Kind};
use crate::ingest::multiline::{self, Grouper};
use crate::ingest::{clip_middle, json, lines, text, Event};
use crate::mask::{hash_bytes, Masked, Var};
use crate::redact;
use crate::slots::{self, Observation, Sketch, Slot, COLUMNS};
use crate::timeline::{Hist, Scale, BUCKETS};
use crate::{ranker, stack, Level};
use std::borrow::Cow;
use std::cell::OnceCell;
use std::io::{self, Read};

const MAX_HEAD: usize = 2 * 1024;
const MAX_BODY: usize = 8 * 1024;
/// Templates whose values are tracked. Later ones only appear in floods.
const MAX_TRACKED: usize = 1000;
/// Fields whose distribution over the whole log is known.
const MAX_GLOBALS: usize = 24;
/// The year 2000. Earlier times come from a clock that was not set yet.
const EARLIEST: i64 = 946_684_800_000;
/// The year 2100. Later times are errors or attacks.
const LATEST: i64 = 4_102_444_800_000;
/// Milliseconds between two events that make the time of the second doubtful.
const MAX_JUMP: u64 = 400 * 86_400_000;
/// Marks the slot of a whole word. Values inside a word are numbered from 0.
const WORD: u64 = 0xff;
/// Inputs that were not read and are named.
const MAX_UNREAD: usize = 20;
/// Occurrences whose line is known.
const MAX_LINES: usize = 10;
/// Templates seen a few times in the baseline only that a diff lists.
const MAX_RARE_GONE: usize = 10;
/// Longest value shown in a list.
const MAX_VALUE: usize = 120;

#[derive(Clone, Debug)]
pub struct Config {
    /// Events below this level are counted but not clustered.
    pub min_level: Option<Level>,
    /// Upper limit for templates held in memory.
    pub max_clusters: usize,
    /// Share of equal tokens for a message to join a template (0 to 1).
    pub similarity: f32,
    /// Replace credentials and personal identifiers. Keep this on unless the
    /// report stays on the machine that wrote the log.
    pub redact: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config { min_level: None, max_clusters: 5000, similarity: 0.5, redact: true }
    }
}

/// Which log a reader belongs to. A plain analysis only has an incident.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Baseline = 0,
    Incident = 1,
}

#[derive(Default)]
struct Sample {
    head: String,
    body: String,
    fields: String,
    long_fields: String,
}

struct Stats {
    count: [u64; 2],
    line: u64,
    lines: Vec<u64>,
    /// Input and number of events, in the order they were read.
    files: Vec<(u32, u64)>,
    first: i64,
    last: i64,
    sample: Sample,
    side: Side,
    /// Index into the list of inputs.
    file: u32,
    /// For the baseline and the incident.
    slots: [Vec<Slot>; 2],
    /// The message holds a secret, so its values are not tracked.
    no_values: bool,
}

/// Reads logs and collects templates. Feed it any number of readers.
pub struct Analyzer {
    config: Config,
    drain: Drain,
    stats: Vec<Stats>,
    hists: Vec<Hist>,
    all: Hist,
    errors: Hist,
    scale: Scale,
    range: (i64, i64),
    /// The time that each log covers.
    lengths: [diff::Length; 2],
    last_ts: Option<i64>,
    levels: [u64; 7],
    events: [u64; 2],
    lines: u64,
    bytes: u64,
    masked: Masked,
    globals: Vec<Slot>,
    sketch: Sketch,
    /// Times without and with an offset from UTC.
    zones: [u64; 2],
    files: Vec<FileStats>,
    /// Minutes remembered for all inputs, and pairs of template and input.
    minutes: usize,
    pairs: usize,
    cut: Vec<(String, String)>,
    unread: Vec<(String, String)>,
    more_unread: usize,
    keeper: Keeper,
    /// Events in a row whose time is far from the ones before.
    strays: u32,
}

/// One template with everything known about it. All text is already redacted.
#[derive(Clone, Debug)]
pub struct TemplateReport {
    pub level: Level,
    pub template: String,
    /// Some values that occurred at the `<*>` positions.
    pub examples: Vec<String>,
    pub count: u64,
    pub baseline_count: u64,
    pub change: Option<Change>,
    pub score: f64,
    /// Input of the first occurrence, when there were several.
    pub file: Option<String>,
    /// The inputs it occurred in, when there were several, most events first.
    pub files: Vec<FileCount>,
    /// Line of the first occurrence in its input.
    pub first_line: u64,
    /// Lines of the first few occurrences.
    pub lines: Vec<u64>,
    /// Milliseconds since the Unix epoch.
    pub first_seen: Option<i64>,
    pub last_seen: Option<i64>,
    /// Start and event count of the busiest bucket, for templates that burst.
    pub peak: Option<(i64, u32)>,
    pub sample: String,
    pub stack: String,
    /// Remaining JSON fields of the sample, as `key=value`.
    pub fields: String,
    /// Fields too long for `fields`: the first line of a text, and the names of those left out.
    pub long_fields: String,
    /// What the variable parts contained, most telling first.
    pub values: Vec<FieldReport>,
    /// A likely cause: rare, and seen this many milliseconds before the errors began.
    pub before_onset: Option<i64>,
    /// For a diff: numbers that grew or fell compared with the baseline.
    pub shifts: Vec<Shift>,
    /// For a diff: values the baseline never had.
    pub arrivals: Vec<String>,
    /// For a diff: values that are missing or became rare.
    pub departures: Vec<String>,
    /// Holds everything of its level that came after the limit of templates.
    pub overflow: bool,
    /// Position in the order of discovery.
    pub(crate) id: usize,
}

/// An average that differs between the baseline and the incident.
#[derive(Clone, Debug)]
pub struct Shift {
    pub name: String,
    pub unit: String,
    pub baseline: f64,
    pub incident: f64,
    /// The value it applies to, such as `path=/export`. Empty for all events.
    pub only: String,
}

/// How the times in a report relate to UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Zone {
    /// Every time had an offset and was converted.
    Utc,
    /// No time had an offset. They are shown as written.
    AsWritten,
    Mixed,
}

/// The values of one variable part of a template or of one JSON field.
#[derive(Clone, Debug)]
pub struct FieldReport {
    pub name: String,
    pub unit: String,
    /// A place such as a pod, host or upstream address.
    pub place: bool,
    /// Smallest and largest number.
    pub range: Option<(f64, f64)>,
    /// Average of the first and of the last numbers, if they differ a lot.
    pub trend: Option<(f64, f64)>,
    /// Most frequent values first.
    pub values: Vec<FieldValue>,
    /// `values` holds every value that occurred.
    pub complete: bool,
    /// The share of the first value here, and in the whole log, if it stands out.
    pub concentration: Option<(f64, f64)>,
    /// Further occurrences with other values.
    pub more: u64,
    /// How many of `values` came back far more often than all the others.
    pub recurring: usize,
    /// The value of another field that goes with much larger numbers, with the
    /// average for it and for all other events.
    pub driver: Option<(String, f64, f64)>,
    pub(crate) interest: u8,
}

#[derive(Clone, Debug)]
pub struct FieldValue {
    pub text: String,
    pub count: u64,
    pub first_line: u64,
    pub first_seen: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct Report {
    pub lines: u64,
    pub bytes: u64,
    pub events: u64,
    pub baseline_events: u64,
    /// Events per level, most severe first.
    pub levels: Vec<(Level, u64)>,
    pub time_range: Option<(i64, i64)>,
    pub zone: Zone,
    /// Width of a timeline bucket in milliseconds.
    pub bucket_ms: i64,
    /// Start, all events and error events of each bucket.
    pub timeline: Vec<(i64, u32, u32)>,
    /// The inputs, when there were several.
    pub files: Vec<FileReport>,
    /// Moments when several inputs began to fail, most telling first.
    pub incidents: Vec<Incident>,
    /// Long times that none of the inputs covers: begin, end, and the indices of the file before and after.
    pub between: Vec<(i64, i64, usize, usize)>,
    /// Inputs that ended early, each with the reason.
    pub cut: Vec<(String, String)>,
    /// Inputs that were not read, each with the reason, and the number of further ones.
    pub unread: Vec<(String, String)>,
    pub more_unread: usize,
    /// Sorted by descending score. For a diff, only templates that changed.
    pub templates: Vec<TemplateReport>,
    pub is_diff: bool,
    /// When errors began or jumped, if there was such a moment.
    pub onset: Option<i64>,
    /// For a diff: events per hour in the baseline and in the incident, when they
    /// differ at least threefold.
    pub volume: Option<(f64, f64)>,
    /// For a diff: both logs have times, so their events per hour were compared.
    pub timed: bool,
    /// The time that the baseline and the incident log cover.
    pub cover: [diff::Cover; 2],
    /// For a diff: further templates that occurred fewer than ten times in the
    /// baseline and are absent from the incident.
    pub rare_gone: usize,
    /// Events below some level were left out.
    pub filtered: bool,
    /// The whole input, redacted, when it was small.
    pub original: Option<String>,
    /// The same without the timestamps a log collector added to every line.
    pub original_compact: Option<String>,
    /// For console output: lines around failures, closest first.
    pub excerpt: Vec<ExcerptLine>,
}

impl Analyzer {
    pub fn new(config: Config) -> Self {
        // A filter asks for selected events, not for the text around them.
        let keeper = if config.min_level.is_some() { Keeper::disabled() } else { Keeper::default() };
        Analyzer {
            drain: Drain::new(config.max_clusters, config.similarity),
            config,
            stats: Vec::new(),
            hists: Vec::new(),
            all: [0; BUCKETS],
            errors: [0; BUCKETS],
            scale: Scale::default(),
            range: (i64::MAX, i64::MIN),
            lengths: Default::default(),
            last_ts: None,
            levels: [0; 7],
            events: [0; 2],
            lines: 0,
            bytes: 0,
            masked: Masked::default(),
            globals: Vec::new(),
            sketch: Sketch::default(),
            zones: [0; 2],
            files: Vec::new(),
            minutes: 0,
            pairs: 0,
            cut: Vec::new(),
            unread: Vec::new(),
            more_unread: 0,
            keeper,
            strays: 0,
        }
    }

    pub fn feed(&mut self, reader: impl Read) -> io::Result<()> {
        self.feed_side(reader, Side::Incident)
    }

    pub fn feed_side(&mut self, reader: impl Read, side: Side) -> io::Result<()> {
        self.feed_named(reader, side, "")
    }

    /// Like [`feed_side`](Self::feed_side). The name tells inputs apart in the report.
    pub fn feed_named(&mut self, reader: impl Read, side: Side, name: &str) -> io::Result<()> {
        let mut grouper = Grouper::new(self.config.redact);
        self.files.push(FileStats::new(name));
        let mut keeper = std::mem::take(&mut self.keeper);
        if side == Side::Baseline {
            keeper = Keeper::disabled();
        }
        keeper.start(name);
        let bytes = lines::for_each_line(reader, |line| {
            keeper.push(line);
            grouper.push(line, &mut |e| self.event(e, side));
        });
        self.keeper = keeper;
        // What could be read before a failure still counts.
        self.lines += grouper.lines();
        grouper.finish(&mut |e| self.event(e, side));
        self.last_ts = None;
        self.bytes += bytes?;
        Ok(())
    }

    /// Notes in the report that the input read last ended early.
    pub fn cut(&mut self, reason: &str) {
        if let Some(f) = self.files.last() {
            self.cut.push((crate::sanitize(&f.name), crate::sanitize(reason)));
        }
    }

    /// Notes in the report that an input was not read at all.
    pub fn skip(&mut self, name: &str, reason: &str) {
        if self.unread.len() < MAX_UNREAD {
            self.unread.push((crate::sanitize(name), crate::sanitize(reason)));
        } else {
            self.more_unread += 1;
        }
    }

    fn event(&mut self, mut e: Event, side: Side) {
        e.ts = e.ts.filter(|ts| (EARLIEST..LATEST).contains(ts));
        // One absurd time must not stretch the time line over centuries. A jump
        // counts once several events in a row agree on it.
        let mut stray = false;
        if let (Some(ts), Some(last)) = (e.ts, self.last_ts) {
            if ts.abs_diff(last) > MAX_JUMP && self.strays < 3 {
                self.strays += 1;
                stray = true;
                e.ts = None;
            } else {
                self.strays = 0;
            }
        }
        if side == Side::Incident && e.ts.is_some() {
            self.zones[e.zoned as usize] += 1;
            if let Some(f) = self.files.last_mut() {
                f.zones[e.zoned as usize] += 1;
            }
        }
        // A crash rarely prints a time. The line before it is close enough.
        // One with a time that nobody believes has none.
        let timed = e.ts.is_some();
        self.last_ts = e.ts.or(self.last_ts);
        e.ts = self.last_ts.filter(|_| !stray);
        self.events[side as usize] += 1;
        let mut bucket = None;
        if let Some(ts) = e.ts {
            self.lengths[side as usize].add(ts, timed);
        }
        if side == Side::Incident {
            self.levels[e.level as usize] += 1;
            if let Some(f) = self.files.last_mut() {
                f.add(e.level, e.ts, e.head, &mut self.minutes);
            }
            if let Some(ts) = e.ts {
                self.range = (self.range.0.min(ts), self.range.1.max(ts));
                let b = self.scale.bucket(ts).or_else(|| {
                    let hists = self.hists.iter_mut().chain([&mut self.all, &mut self.errors]);
                    self.scale.grow(ts, self.range.0, self.range.1, hists);
                    self.scale.bucket(ts)
                });
                if let Some(b) = b {
                    self.all[b] = self.all[b].saturating_add(1);
                    if e.level >= Level::Error {
                        self.errors[b] = self.errors[b].saturating_add(1);
                    }
                }
                bucket = b;
            }
        }
        if side == Side::Incident {
            self.observe_places(&e);
        }
        if self.config.min_level.is_some_and(|min| e.level < min) {
            return;
        }

        // Hidden characters would keep equal messages apart.
        let head = lines::strip_invisible(e.head);
        let e = Event { head: &head, ..e };
        // The rest of a private key that begins in the message. It is cut off
        // when the log lost the end, and then nothing in it looks like a key.
        let mut rest = e.body;
        if self.config.redact && multiline::opens_key(&head) {
            while !rest.is_empty() {
                let end = memchr::memchr(b'\n', rest).unwrap_or(rest.len());
                if !multiline::key_line(&rest[..end]) {
                    break;
                }
                rest = &rest[(end + 1).min(rest.len())..];
            }
        }
        let e = Event { body: rest, ..e };
        let body = String::from_utf8_lossy(e.body);
        // Every Python trace starts with the same words. Name it after its exception.
        let python = e.head.starts_with(b"Traceback (most recent");
        let head = match python.then(|| stack::cause(&body)).flatten() {
            Some(cause) => cause.as_bytes(),
            None => e.head,
        };
        // "- value: x" above "name: password"
        let mut joint = Vec::new();
        let list = text::message_start(head);
        if self.config.redact && !e.body.is_empty() && redact::names_value(&head[list..]) {
            let lines: Vec<&[u8]> = [&head[list..]].into_iter().chain(e.body.split(|&b| b == b'\n').take(6)).collect();
            joint = [&head[..list], &redact::redact_lines(&lines)[0]].concat();
        }
        // The fields of the event still point into the text as it was.
        let hidden = !joint.is_empty() && joint != head;
        let head = if joint.is_empty() { head } else { &joint };
        self.masked.run(head);
        let signature = stack::signature(&body);
        let key = Drain::key(e.level, signature, &self.masked);
        let mut secret = hidden;
        // Whether the message is free of secrets, if that is known.
        let mut checked = if hidden { Some(false) } else { None };
        let (id, new) = match self.drain.cached(key) {
            Some(id) => (id, false),
            None => {
                // Whatever the tree stores can reach the report, so redact first.
                if let Cow::Owned(clean) = self.redact_message(head) {
                    self.masked.run(&clean);
                    secret = true;
                } else if !hidden {
                    checked = Some(true);
                }
                self.drain.insert(key, e.level, signature, e.exact, &self.masked)
            }
        };
        let id = id as usize;
        if new {
            self.stats.push(Stats {
                count: [0; 2],
                line: e.line,
                lines: Vec::new(),
                files: Vec::new(),
                first: i64::MAX,
                last: i64::MIN,
                sample: self.sample(&e),
                side,
                file: self.files.len() as u32 - 1,
                slots: Default::default(),
                no_values: false,
            });
            self.hists.push([0; BUCKETS]);
        } else if side == Side::Incident && self.stats[id].side == Side::Baseline {
            // Prefer an example from the incident.
            self.stats[id].sample = self.sample(&e);
            self.stats[id].line = e.line;
            self.stats[id].side = side;
            self.stats[id].file = self.files.len() as u32 - 1;
        }
        self.stats[id].no_values |= secret;
        if id < MAX_TRACKED && !self.drain.templates[id].overflow {
            self.observe_values(id, &e, head, side, checked);
        }
        let s = &mut self.stats[id];
        s.count[side as usize] += 1;
        if side == Side::Incident {
            let file = self.files.len() as u32 - 1;
            let known = s.files.last().is_some_and(|f| f.0 == file);
            if !known && self.pairs < files::MAX_PAIRS {
                self.pairs += 1;
                s.files.push((file, 0));
            }
            if let Some(f) = s.files.last_mut().filter(|f| f.0 == file) {
                f.1 += 1;
                self.files[file as usize].counted += 1;
            }
            if s.lines.len() < MAX_LINES {
                s.lines.push(e.line);
            }
            if let Some(ts) = e.ts {
                s.first = s.first.min(ts);
                s.last = s.last.max(ts);
            }
            if let Some(b) = bucket {
                self.hists[id][b] = self.hists[id][b].saturating_add(1);
            }
        }
    }

    /// Learns how places and other text fields are spread over the whole log.
    fn observe_places(&mut self, e: &Event) {
        let config = &self.config;
        let origin = e.origin.iter().map(|(k, v)| (k.as_bytes(), *v));
        for (hint, (k, raw)) in origin.chain(e.fields.iter().copied()).enumerate() {
            let value = json::unquote(raw);
            if slots::measure(value).is_some() {
                continue;
            }
            let id = hash_bytes(k);
            let at = match slots::position(&self.globals, id, hint) {
                Some(p) => p,
                None if self.globals.len() < MAX_GLOBALS => {
                    self.globals.push(Slot::new(id, String::new(), String::new(), false));
                    self.globals.len() - 1
                }
                None => continue,
            };
            let o = Observation { raw: value, number: None, line: e.line, ts: None };
            // Only counts are read from here, but keep even memory free of secrets.
            self.globals[at].observe(&o, || field_text(config, k, raw).map(|_| String::new()));
        }
    }

    /// Records the values of the variable parts and fields of one event.
    fn observe_values(&mut self, id: usize, e: &Event, head: &[u8], side: Side, checked: Option<bool>) {
        let config = &self.config;
        let s = &mut self.stats[id];
        let earlier = s.count[side as usize];
        let slots = &mut s.slots[side as usize];
        let mut row = Row::new(&mut self.sketch, (id as u64) << 1 | side as u64);
        let mut hint = 0;
        // The same words can hold a secret this time, such as a card number.
        let clean = OnceCell::new();
        if let Some(checked) = checked {
            let _ = clean.set(checked);
        }
        let clean = || *clean.get_or_init(|| !config.redact || matches!(redact::redact_line(head), Cow::Borrowed(_)));
        let origin = e.origin.iter().map(|(k, v)| (k.as_bytes(), *v));
        for (k, raw) in origin.chain(e.fields.iter().copied()) {
            let value = json::unquote(raw);
            let key = hash_bytes(k) | 1 << 63;
            let place = |name: &[u8]| e.origin.is_some_and(|o| o.0.as_bytes() == name) || PLACES.contains(&name);
            let number = slots::measure(value);
            let unit = number.map_or("", |n| n.1);
            let Some(at) = slot(slots, key, hint, || {
                (display(&String::from_utf8_lossy(&redact_with(config, k))), unit.to_string(), place(k))
            }) else {
                continue;
            };
            // "985ms" and "1.2s" can be compared.
            let number = number.and_then(|(v, unit)| Some(v * slots::convert(unit, &slots[at].unit)?));
            let o = Observation { raw: value, number, line: e.line, ts: e.ts };
            row.observe(slots, at, &o, || field_text(config, k, raw).filter(|_| !e.inline || clean()));
            hint = at + 1;
        }
        // A JSON line without a message is shown whole, and its fields are known.
        let whole = e.json.is_some() && head.starts_with(b"{");
        let inside = if whole { None } else { json::embedded(head, |_, _, _| {}) };
        if let Some(inside) = &inside {
            // What is shown must still be there when the message is redacted as a whole.
            let safe = OnceCell::new();
            json::embedded(head, |nth, path, raw| {
                let last = path.rsplit(|b| *b == b'.').next().unwrap_or(path);
                let secret = path.split(|b| *b == b'.').any(redact::is_secret_key);
                if raw == b"null" || text::tracks_one_event(last) || config.redact && secret {
                    return;
                }
                let value = json::unquote(raw);
                let key = hash_bytes(path).rotate_left(9 + nth as u32) | 1 << 63;
                let number = slots::measure(value);
                let unit = number.map_or("", |n| n.1);
                let Some(at) = slot(slots, key, hint, || {
                    let name = display(&String::from_utf8_lossy(&redact_with(config, path)));
                    // A request and its reply can use the same names.
                    (if nth > 0 { format!("{name} (2nd JSON)") } else { name }, unit.to_string(), false)
                }) else {
                    return;
                };
                slots[at].embedded = true;
                let number = number.and_then(|(v, unit)| Some(v * slots::convert(unit, &slots[at].unit)?));
                let o = Observation { raw: value, number, line: e.line, ts: e.ts };
                row.observe(slots, at, &o, || {
                    let known = safe.get_or_init(|| {
                        let mut known = Vec::new();
                        if checked != Some(true) && config.redact {
                            if let Cow::Owned(clean) = redact_message(config, head) {
                                json::embedded(&clean, |n, k, v| known.push((n, k.to_vec(), v.to_vec())));
                                return Some(known);
                            }
                        }
                        None
                    });
                    let safe =
                        known.as_ref().is_none_or(|all| all.iter().any(|(n, k, v)| *n == nth && k == path && v == raw));
                    field_text(config, last, raw).filter(|_| safe)
                });
                hint = at + 1;
            });
            debug_assert!(inside.end <= head.len());
        }
        if s.no_values {
            return row.finish(slots);
        }
        let masked = &self.masked;
        let as_field = |token: &[u8]| {
            let key = if e.inline { text::pair_key(token) } else { None };
            key.is_some_and(|k| text::tracks_one_event(k) || e.fields.iter().any(|f| f.0 == k))
        };
        // Whole words that differ between the messages of this template.
        for (token, first) in &self.drain.templates[id].wild {
            let key = (*token as u64) << 8 | WORD;
            let raw = masked.token(*token as usize);
            if as_field(raw) || inside.is_some() && memchr::memmem::find(raw, b"\":").is_some() {
                continue;
            }
            let known = slots::position(slots, key, hint).is_some();
            let Some(at) = slot(slots, key, hint, || {
                let before = token.checked_sub(1).map_or(&b""[..], |t| masked.token(t as usize));
                let name = String::from_utf8_lossy(before);
                let name = name.trim_matches(|c: char| !c.is_alphanumeric());
                let plain = !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || "_-.".contains(c));
                (if plain { display(&stack::clip(name, 40)) } else { String::new() }, String::new(), false)
            }) else {
                break;
            };
            slots[at].borrowed = true;
            if !known && earlier > 0 {
                let ts = Some(s.first).filter(|t| *t != i64::MAX);
                slots[at].seed(first.as_bytes(), display(&stack::clip(first, MAX_VALUE)), earlier, s.line, ts);
            }
            let o = Observation { raw, number: None, line: e.line, ts: e.ts };
            row.observe(slots, at, &o, || {
                clean().then(|| display(&stack::clip(&String::from_utf8_lossy(raw), MAX_VALUE)))
            });
            hint = at + 1;
        }
        let mut end = 0;
        for v in &masked.vars {
            // "[http-nio-8080-exec-3]" names a thread, which is noise.
            let token = masked.token(v.token as usize);
            // The limit comes first: a crafted word can hold thousands of numbers.
            if v.nth as u64 >= WORD || token.starts_with(b"[") && token.ends_with(b"]") || as_field(token) {
                continue;
            }
            if (v.start as usize) < end || inside.as_ref().is_some_and(|r| r.contains(&(v.start as usize))) {
                continue;
            }
            // The number in "worker-12" is part of a name, not a quantity.
            let name = part_of_name(head, v);
            end = name.as_ref().map_or(0, |n| n.end);
            let key = (v.token as u64) << 8 | v.nth as u64;
            let Some(at) = slot(slots, key, hint, || match name {
                Some(_) => (String::new(), String::new(), false),
                None => {
                    let (name, unit, _) = var_name(masked, v);
                    (display(&name), display(&unit), false)
                }
            }) else {
                continue;
            };
            if slots[at].seen == 0 && name.is_none() {
                slots[at].borrowed = var_name(masked, v).2;
            }
            let number = if name.is_some() { None } else { slots::number(&head[v.start as usize..v.end as usize]) };
            let raw = &head[name.unwrap_or(v.start as usize..v.end as usize)];
            let o = Observation { raw, number, line: e.line, ts: e.ts };
            row.observe(slots, at, &o, || {
                clean().then(|| display(&stack::clip(&String::from_utf8_lossy(raw), MAX_VALUE)))
            });
            hint = at + 1;
        }
        row.finish(slots);
    }

    fn redact<'a>(&self, s: &'a [u8]) -> Cow<'a, [u8]> {
        redact_with(&self.config, s)
    }

    /// Like `redact`, for a message with the lines below it. What follows a logger
    /// is searched first, as if it began the line, and never instead of the whole:
    /// a logger can be called `Token`, and a list can begin behind its name.
    fn redact_message<'a>(&self, s: &'a [u8]) -> Cow<'a, [u8]> {
        redact_message(&self.config, s)
    }

    /// Redacts, then shortens, then makes the text safe to display.
    fn text(&self, s: &[u8], max: usize) -> String {
        let clean = self.redact_message(s);
        display(&String::from_utf8_lossy(clip_middle(&clean, max, &mut Vec::new())))
    }

    fn sample(&self, e: &Event) -> Sample {
        let max_body = if e.level >= Level::Warn || e.level == Level::Unknown { MAX_BODY } else { 512 };
        let mut fields = String::new();
        let mut long_fields = String::new();
        let mut unshown = Unshown::default();
        if let Some(raw) = e.json {
            let complete = json::scan_object(raw, |k, v| {
                let shown = HEADER_FIELDS.contains(&k);
                let empty = matches!(v, b"null" | b"\"\"" | b"{}" | b"[]") || k == b"t" && v[0] == b'{';
                if shown || empty {
                    return;
                }
                let name = || display(&String::from_utf8_lossy(&self.redact(k)));
                let long = v.len() > 240;
                let text = v[0] == b'"' && e.level >= Level::Warn && long_fields.len() < 600;
                if k.len() > 96 || fields.len() > 500 || long && !text {
                    unshown.add(|| if k.len() > 96 { String::new() } else { name() });
                    return;
                }
                let secret = self.config.redact && redact::is_value(k) && redact::names_secret(raw);
                let value = match long {
                    _ if secret => None,
                    true => first_line(&self.config, k, v),
                    false => field_text(&self.config, k, v),
                };
                let value = value.unwrap_or_else(|| "<REDACTED>".into());
                // The same trace under a second name.
                let text = value.trim_end_matches(['…', ' ']).as_bytes();
                if long && [e.head, e.body].iter().any(|s| memchr::memmem::find(s, text).is_some()) {
                    return unshown.add(name);
                }
                let to = if long { &mut long_fields } else { &mut fields };
                if !to.is_empty() {
                    to.push(' ');
                }
                to.push_str(&name());
                to.push('=');
                to.push_str(&value);
            });
            if !complete {
                unshown.add(|| "what was cut from the line".into());
            }
            unshown.finish(&mut long_fields);
        } else if !e.inline {
            for (k, v) in e.fields {
                let value = field_text(&self.config, k, v).unwrap_or_else(|| "<REDACTED>".into());
                let sep = if fields.is_empty() { "" } else { " " };
                fields.push_str(&format!("{sep}{}={value}", display(&String::from_utf8_lossy(&self.redact(k)))));
            }
        }
        // The line has more than the named details. Nothing is left out silently.
        if let Some(line) = e.access {
            let clean = self.redact(line);
            if let Some(rest) = text::access_rest(&clean) {
                let client = e.fields.first().filter(|f| f.0 == b"client");
                let client = client.and_then(|f| field_text(&self.config, f.0, f.1));
                let client = client.map_or(String::new(), |c| format!("client={c} "));
                fields = format!("{client}{}", shorten_quoted(&display(&String::from_utf8_lossy(rest))));
            }
        }
        if let Some((k, v)) = e.origin {
            let sep = if fields.is_empty() { "" } else { " " };
            let value = field_text(&self.config, k.as_bytes(), v).unwrap_or_else(|| "<REDACTED>".into());
            fields = format!("{k}={value}{sep}{fields}");
        }
        if e.body.is_empty() {
            return Sample { head: self.text(e.head, MAX_HEAD), body: String::new(), fields, long_fields };
        }
        // Together, because a name at the end of the message can belong to a value below.
        let joint = [e.head, b"\n", e.body].concat();
        let clean = self.redact_message(&joint);
        let split = memchr::memchr(b'\n', &clean).unwrap_or(clean.len());
        let show = |s: &[u8], max| display(&String::from_utf8_lossy(clip_middle(s, max, &mut Vec::new())));
        let body = clean.get(split + 1..).unwrap_or_default();
        Sample { head: show(&clean[..split], MAX_HEAD), body: show(body, max_body), fields, long_fields }
    }

    pub fn finish(self) -> Report {
        let is_diff = self.events[Side::Baseline as usize] > 0;
        self.report(is_diff)
    }

    /// Like [`finish`](Self::finish), but always reports changes against the
    /// baseline, even when the baseline was empty.
    pub fn finish_diff(self) -> Report {
        self.report(true)
    }

    /// Warnings and errors that were there from the start and kept their pace.
    fn background(&self, id: usize, active: usize) -> bool {
        let (hist, count) = (&self.hists[id][..active.min(BUCKETS)], self.stats[id].count[1]);
        if self.drain.templates[id].level < Level::Warn || active < 10 || count < 20 {
            return false;
        }
        let sum = |h: &[u32]| h.iter().map(|&n| n as u64).sum::<u64>();
        let third = hist.len() / 3;
        let (first, last) = (sum(&hist[..third]), sum(&hist[hist.len() - third..]));
        let busy = hist.iter().filter(|n| **n > 0).count();
        first > 0
            && last > 0
            && first.max(last) * 2 <= first.min(last) * 5
            && busy * 2 >= hist.len().min(count as usize)
    }

    /// The first minute of a bucket with a good part of its errors. Buckets can be half an hour wide.
    fn first_errors(&self, bucket: usize) -> i64 {
        let from = self.scale.origin + bucket as i64 * self.scale.width;
        let minutes = || self.files.iter().filter_map(|f| f.worst_between(from, from + self.scale.width));
        let most = minutes().map(|m| m.1).max().unwrap_or(0);
        let near = self.files.iter().filter_map(|f| f.first_between(from, from + self.scale.width, most.div_ceil(4)));
        near.min().unwrap_or(from).max(from)
    }

    /// Finds the moment when errors started or jumped, apart from background noise.
    /// `common` is the largest failure that several inputs have in common: its start and its errors.
    fn onset(&self, active: usize, background: &[bool], common: Option<(i64, u64)>) -> Option<i64> {
        if active < 6 {
            return None;
        }
        let errors = || {
            let all = self.stats.iter().zip(&self.drain.templates).zip(&self.hists).zip(background);
            all.filter(|(((_, t), _), noise)| t.level >= Level::Error && !**noise).map(|(((s, _), hist), _)| (s, hist))
        };
        // A kind of error that is common, but only from some point on.
        let late = self.range.0 + 2 * self.scale.width;
        let total: u64 = errors().map(|(s, _)| s.count[1]).sum();
        // One or two errors hours before all others are not when it began.
        let start = |s: &Stats, hist: &Hist| {
            let (mut early, mut last) = (0u64, None);
            for (i, &n) in hist.iter().enumerate().take(active).filter(|x| *x.1 > 0) {
                let apart = last.is_some_and(|l| i - l > 3);
                if early * 10 > s.count[1] {
                    break;
                }
                if apart {
                    return self.first_errors(i).max(s.first);
                }
                (early, last) = (early + n as u64, Some(i));
            }
            s.first
        };
        let begin = errors()
            .filter(|(s, _)| s.count[1] >= 5 && s.count[1] * 5 >= total)
            .filter(|(s, _)| s.first > late && s.first <= s.last)
            .max_by_key(|(s, _)| s.count[1])
            .map(|(s, hist)| (start(s, hist), s.count[1]));
        // What failed everywhere at once says more than an error that is merely new, unless it began then, too.
        let common = common.filter(|c| c.0 > self.range.0 + 60_000);
        if let Some((first, n)) = begin {
            let other = common.filter(|c| first.abs_diff(c.0) > 5 * 60_000 && c.1 * 2 >= n);
            return Some(other.map_or(first, |c| c.0));
        }
        let mut sums = [0u64; BUCKETS];
        errors().for_each(|(_, hist)| sums.iter_mut().zip(hist).for_each(|(a, &b)| *a += b as u64));
        // Buckets are wide when one early event stretches the time line.
        let first = errors().filter(|(s, _)| s.first <= s.last).map(|(s, _)| s.first).min().unwrap_or(i64::MIN);
        let mut before = 0u64;
        let (mut most, mut jump): (u64, Option<(usize, u64)>) = (0, None);
        for (i, &n) in sums.iter().enumerate().take(active) {
            // What comes back every few hours is no change, and a small burst is not the outage that follows it.
            let higher = n >= 2 * most && jump.is_none_or(|(_, j)| n >= 4 * j);
            if i >= 3 && n * i as u64 > 4 * before && n >= 10 && higher {
                let climbs = jump.filter(|j| j.0 + 1 == i).map(|j| j.0);
                jump = Some((climbs.unwrap_or(i), n));
            }
            before += n;
            most = most.max(n);
        }
        if let Some(c) = common.filter(|c| jump.is_none_or(|j| c.1 * 4 >= j.1)) {
            return Some(c.0);
        }
        if let Some((i, _)) = jump {
            return Some(self.first_errors(i).max(first));
        }
        // A single fatal event is a moment, too.
        let fatal =
            self.stats.iter().zip(&self.drain.templates).filter(|(s, t)| t.level == Level::Fatal && s.first <= s.last);
        fatal.map(|(s, _)| s.first).min().filter(|&at| at > late)
    }

    /// Long times that no file covers, in order, with the file that ends before and the one that begins after.
    fn between(&self, cover: &diff::Cover) -> Vec<(i64, i64, usize, usize)> {
        let far = [cover.before, cover.after].into_iter().filter(|f| cover.is_far(f)).map(|f| (f.at, f.gap));
        let mut gaps: Vec<_> = cover.own_pauses().0.iter().map(|p| (p.0, p.1)).chain(far).collect();
        gaps.sort_unstable();
        let named = gaps.into_iter().filter_map(|(at, gap)| {
            // The steps in which times are counted can be wide, so look at the middle.
            let (from, to) = (at + gap / 3, at + gap - gap / 3);
            let files = || self.files.iter().enumerate().filter(|(_, f)| f.range.0 <= f.range.1);
            if files().any(|(_, f)| f.spans(from, to)) {
                return None;
            }
            let (a, before) = files().filter(|(_, f)| f.range.1 <= from).max_by_key(|(_, f)| f.range.1)?;
            let (b, after) = files().filter(|(_, f)| f.range.0 >= to).min_by_key(|(_, f)| f.range.0)?;
            // Without a year, or in different zones, the distance means nothing.
            let alike = before.no_year() == after.no_year() && before.zone() == after.zone();
            alike.then_some((before.range.1, after.range.0, a, b))
        });
        named.take(3).collect()
    }

    /// Takes errors and warnings that another input holds, too, out of all counts. Returns the share of each template that is left.
    fn drop_repeats(&mut self) -> Vec<f64> {
        files::find_repeats(&mut self.files);
        let repeats: Vec<_> = self.files.iter().map(|f| (f.repeats, f.repeats_warnings)).collect();
        let mut left = vec![1.0; self.stats.len()];
        if repeats.iter().all(|r| r.0.is_none()) {
            return left;
        }
        // Events of a template that both inputs have.
        let common = |all: &[(u32, u64)], i: usize, error: bool| {
            let count = |file: usize| all.binary_search_by_key(&(file as u32), |f| f.0).map_or(0, |i| all[i].1);
            let (of, warnings) = repeats[all[i].0 as usize];
            of.filter(|_| error || warnings).map_or(0, |other| all[i].1.min(count(other)))
        };
        // The same text at another time is another event, so the minutes set a limit for all templates together.
        // For errors and warnings of each input: the limit, the events to share it, those so far, what they took.
        let mut shares = vec![[(0u64, 0u64, 0u64, 0u64); 2]; self.files.len()];
        for (i, r) in repeats.iter().enumerate() {
            if let Some(other) = r.0 {
                let limit = |warnings| self.files[i].in_both(&self.files[other], warnings);
                (shares[i][0].0, shares[i][1].0) = (limit(false), limit(true));
            }
        }
        for (s, t) in self.stats.iter().zip(&self.drain.templates).filter(|x| x.1.level >= Level::Warn) {
            let error = t.level >= Level::Error;
            for (i, f) in s.files.iter().enumerate() {
                shares[f.0 as usize][usize::from(!error)].1 += common(&s.files, i, error);
            }
        }
        for (id, (s, t)) in self.stats.iter_mut().zip(&self.drain.templates).enumerate() {
            let error = t.level >= Level::Error;
            if t.level < Level::Warn {
                continue;
            }
            let all = s.files.clone();
            let mut twice = 0;
            for (i, f) in s.files.iter_mut().enumerate() {
                // An error that only the copy has still counts.
                let mut same = common(&all, i, error);
                let (limit, sum, seen, took) = &mut shares[f.0 as usize][usize::from(!error)];
                if *sum > *limit {
                    *seen += same;
                    same = (*seen as u128 * *limit as u128 / *sum as u128) as u64 - *took;
                    *took += same;
                }
                f.1 -= same;
                twice += same;
            }
            if twice == 0 {
                continue;
            }
            s.files.retain(|f| f.1 > 0);
            let old = s.count[1];
            s.count[1] -= twice;
            left[id] = s.count[1] as f64 / old as f64;
            self.levels[t.level as usize] -= twice;
            self.events[1] -= twice;
            // Where the other copy of each one is in time is not known, so all buckets shrink alike.
            let (mut read, mut kept) = (0u64, 0u64);
            for (b, n) in self.hists[id].iter_mut().enumerate() {
                read += *n as u64;
                let now = (read as u128 * s.count[1] as u128 / old as u128) as u64;
                let gone = *n - (now - kept) as u32;
                *n -= gone;
                kept = now;
                self.all[b] = self.all[b].saturating_sub(gone);
                self.errors[b] = self.errors[b].saturating_sub(if error { gone } else { 0 });
            }
        }
        left
    }

    fn report(mut self, is_diff: bool) -> Report {
        let mut cover = std::mem::take(&mut self.lengths).map(diff::Length::measure);
        // Without names, inputs are parts of one log.
        let several = self.files.iter().filter(|f| !f.name.is_empty()).count() > 1;
        let mut between = Vec::new();
        if several && !is_diff {
            for f in &mut self.files {
                f.measure(&cover[1].silent);
            }
            between = self.between(&cover[1]);
            // The time between two files is no pause of either.
            cover[1].keep(|from, to| self.files.iter().any(|f| f.spans(from, to)));
        }
        let left = match several && !is_diff {
            true => self.drop_repeats(),
            false => vec![1.0; self.stats.len()],
        };
        let total = self.events[1];
        let (before, now) = (cover[0].length, cover[1].length);
        // A few seconds say nothing about how long a log is.
        let timed = is_diff && before >= 60_000 && now >= 1000;
        let time = timed.then_some(now as f64 / before as f64);
        let size = diff::size(self.stats.iter().map(|s| (s.count[0], s.count[1])), time);
        let volume = if timed { diff::volume((self.events[0], before), (total, now)) } else { None };
        let mut rare_gone = 0;
        let active = match self.scale.width {
            0 => 0,
            w => (1 + (self.range.1 - self.scale.origin) / w) as usize,
        };
        let background: Vec<bool> = (0..self.stats.len()).map(|i| self.background(i, active)).collect();
        let (mut files, mut incidents) = (Vec::new(), Vec::new());
        if several && !is_diff {
            let count = |&(file, count): &(u32, u64)| FileCount { file: file as usize, count };
            let from: Vec<Vec<FileCount>> = self.stats.iter().map(|s| s.files.iter().map(count).collect()).collect();
            let kinds = self.stats.iter().zip(&self.drain.templates).zip(&from).map(|((s, t), files)| Kind {
                error: t.level >= Level::Error && !t.overflow,
                seen: (s.first <= s.last).then_some((s.first, s.last)),
                files,
            });
            incidents = files::incidents(&self.files, &kinds.collect::<Vec<_>>());
            files = self.files.iter().map(FileStats::report).collect();
        }
        let size_of = |i: &Incident| i.members.iter().map(|m| m.errors).sum::<u64>();
        let outage =
            incidents.iter().filter(|i| i.certain && i.times == 1 && size_of(i) >= 10).max_by_key(|i| size_of(i));
        let onset = self.onset(active, &background, outage.map(|i| (i.start, size_of(i))));
        // The buckets of that failure, if they are only a part of the log.
        let outage = outage.and_then(|i| {
            let at =
                |ts: i64| ((ts - self.scale.origin) / self.scale.width.max(1)).clamp(0, BUCKETS as i64 - 1) as usize;
            let part = at(i.start)..=at(i.end + 60_000);
            (part.clone().count() * 4 <= active).then_some(part)
        });
        let onset_bucket = onset.and_then(|t| self.scale.bucket(t));
        let kept = self.keeper.finish(self.config.redact, display);
        let mut templates: Vec<TemplateReport> = Vec::new();
        for (id, (((t, s), hist), noise)) in
            self.drain.templates.iter().zip(self.stats).zip(&self.hists).zip(background).enumerate()
        {
            let burst = ranker::burst(hist, active);
            let change = is_diff.then(|| diff::classify(s.count[0], s.count[1], size));
            let varies = |token: usize| t.varies(token);
            let (shifts, arrivals, departures) = match change {
                Some(Change::Unchanged | Change::Surge(_) | Change::Drop(_)) => compare(&s.slots, &t.text(), varies),
                _ => Default::default(),
            };
            let change = change.map(|c| match c {
                Change::Unchanged if !shifts.is_empty() || !arrivals.is_empty() || !departures.is_empty() => {
                    let ratio = |s: &Shift| s.incident.max(1e-9) / s.baseline.max(1e-9);
                    Change::Values(
                        shifts
                            .iter()
                            .map(ratio)
                            .max_by(|a, b| a.ln().abs().total_cmp(&b.ln().abs()))
                            .unwrap_or(if departures.is_empty() { 1.0 } else { 8.0 }),
                    )
                }
                c => c,
            });
            if change == Some(Change::Unchanged) {
                continue;
            }
            let base = ranker::score(
                t.level,
                s.count[1],
                total,
                self.levels[t.level as usize],
                burst,
                !s.sample.body.is_empty(),
            );
            let text = t.text();
            // Something rare that happened just before the errors is a likely cause.
            // A change to the system can take a while to do harm.
            let just = || onset_bucket.is_some_and(|b| hist[b.saturating_sub(1)..=b].iter().any(|&n| n > 0));
            let rare = t.level < Level::Error && s.count[1] <= (total / 1000).max(20).max(2 * s.files.len() as u64);
            // A change can be reported by each of several processes that log into files of their own.
            let once = s.count[1] <= 5.max(2 * s.files.len() as u64);
            let cause = rare && (just() || once && ranker::is_change(&text));
            let before_onset = onset.filter(|&at| cause && s.first <= at).map(|at| match s.last {
                last if last <= at => at - last,
                _ if just() => 0,
                _ => at - s.first,
            });
            let base = base + if before_onset.is_some() { 50.0 } else { 0.0 };
            // Noise that was there all along says little once something else broke.
            let base = base - if noise && onset.is_some() { 30.0 } else { 0.0 };
            let mut values = field_reports(&s.slots[1], &self.globals, varies);
            // The template already shows a value that never changed.
            values.retain(|v| !matches!(&v.values[..], [only] if v.complete && text.contains(&only.text)));
            let mut seen: Vec<(String, String)> = Vec::new();
            values.retain(|v| {
                let [only] = &v.values[..] else { return true };
                let new = (v.name.clone(), only.text.clone());
                let known = seen.contains(&new);
                seen.push(new);
                !known
            });
            if left[id] < 1.0 {
                let rest = |n: u64| ((n as f64 * left[id]).round() as u64).max(1);
                for v in &mut values {
                    v.more = if v.more > 0 { rest(v.more) } else { 0 };
                    v.values.iter_mut().for_each(|x| x.count = rest(x.count));
                }
            }
            // What several inputs failed with at the same time.
            let then = outage.clone().map_or(0, |part| hist[part].iter().map(|&n| n as u64).sum::<u64>());
            let base = base + if t.level >= Level::Error && then * 2 > s.count[1] { 25.0 } else { 0.0 };
            // One job that comes back again and again.
            let base = base + if values.iter().any(|v| v.recurring > 0) { 20.0 } else { 0.0 };
            let score = match change {
                // The plain score only breaks ties.
                Some(Change::Gone) => diff::score_gone(s.count[0], t.level, &text) + base / 1000.0,
                Some(c) => diff::score(c, t.level) + base / 1000.0,
                None => base,
            };
            let peak = (burst > 0.4).then(|| {
                let (i, &n) = hist.iter().enumerate().rev().max_by_key(|x| x.1).unwrap_or((0, &0));
                (self.scale.origin + i as i64 * self.scale.width, n)
            });
            let seen = s.first <= s.last;
            let mut from: Vec<FileCount> = match several && !is_diff {
                true => s.files.iter().map(|&(file, count)| FileCount { file: file as usize, count }).collect(),
                false => Vec::new(),
            };
            from.sort_by_key(|f| std::cmp::Reverse(f.count));
            templates.push(TemplateReport {
                level: t.level,
                template: display(&text),
                examples: t.examples.iter().map(|e| display(e)).collect(),
                count: s.count[1],
                baseline_count: s.count[0],
                change,
                score,
                file: (several && !is_diff).then(|| crate::sanitize(&self.files[s.file as usize].name)),
                files: from,
                first_line: s.line,
                lines: s.lines,
                first_seen: seen.then_some(s.first),
                last_seen: seen.then_some(s.last),
                peak,
                sample: s.sample.head,
                stack: s.sample.body,
                fields: s.sample.fields,
                long_fields: s.sample.long_fields,
                values,
                before_onset,
                shifts,
                arrivals,
                departures,
                overflow: t.overflow,
                id,
            });
        }
        // Most lines that occur once or twice are missing by chance.
        let mut kept_gone = 0;
        templates.sort_by(|a, b| b.score.total_cmp(&a.score).then(a.first_line.cmp(&b.first_line)));
        templates.retain(|t| {
            if t.change != Some(Change::Gone) || t.baseline_count >= 10 {
                return true;
            }
            kept_gone += 1;
            rare_gone += usize::from(kept_gone > MAX_RARE_GONE);
            kept_gone <= MAX_RARE_GONE
        });
        // The likely cause comes right after the failure it may explain.
        let worst = templates.iter().filter(|t| t.level >= Level::Error).map(|t| t.score).fold(0.0, f64::max);
        for t in templates.iter_mut().filter(|t| t.before_onset.is_some() && worst > 0.0) {
            t.score = t.score.min(worst - 0.01);
        }
        templates.sort_by(|a, b| b.score.total_cmp(&a.score).then(a.first_line.cmp(&b.first_line)));
        let mut place = std::collections::HashMap::new();
        templates.iter().enumerate().for_each(|(i, t)| _ = place.insert(t.id, i));
        incidents.iter_mut().for_each(|i| i.shared = i.shared.iter().filter_map(|t| place.get(t).copied()).collect());
        Report {
            lines: self.lines,
            bytes: self.bytes,
            events: total,
            baseline_events: self.events[0],
            levels: Level::ALL.iter().map(|&l| (l, self.levels[l as usize])).filter(|x| x.1 > 0).collect(),
            time_range: (self.range.0 <= self.range.1).then_some(self.range),
            zone: match self.zones {
                [0, _] => Zone::Utc,
                [_, 0] => Zone::AsWritten,
                _ => Zone::Mixed,
            },
            bucket_ms: self.scale.width,
            timeline: (0..active.min(BUCKETS))
                .map(|i| (self.scale.origin + i as i64 * self.scale.width, self.all[i], self.errors[i]))
                .collect(),
            files,
            incidents,
            between,
            cut: self.cut,
            unread: self.unread,
            more_unread: self.more_unread,
            templates,
            is_diff,
            onset,
            volume,
            timed,
            cover,
            rare_gone,
            filtered: self.config.min_level.is_some(),
            original: kept.original.as_ref().filter(|_| !is_diff).map(|o| o.0.clone()),
            original_compact: kept.original.filter(|_| !is_diff).and_then(|o| o.1),
            excerpt: if is_diff { Vec::new() } else { kept.excerpt },
        }
    }
}

/// Fields that say where something happened.
const PLACES: &[&[u8]] = &[
    b"host",
    b"hostname",
    b"pod",
    b"node",
    b"instance",
    b"container",
    b"zone",
    b"region",
    b"server",
    b"upstream",
    b"upstream_addr",
    b"ua",
    b"client",
    b"cluster",
    b"shard",
    b"worker",
    b"k8s.pod.name",
    b"host.name",
];

/// Members that are already part of the message, the level or the time.
const HEADER_FIELDS: &[&[u8]] = &[
    b"level",
    b"msg",
    b"message",
    b"time",
    b"timestamp",
    b"ts",
    b"@timestamp",
    b"stack",
    b"stack_trace",
    b"stacktrace",
    b"exc_info",
    b"err",
    b"error",
    b"exception",
    b"severity",
    b"pid",
    b"status",
    b"statusCode",
    b"status_code",
    b"v",
];

fn redact_with<'a>(config: &Config, s: &'a [u8]) -> Cow<'a, [u8]> {
    if config.redact {
        redact::redact_line(s)
    } else {
        Cow::Borrowed(s)
    }
}

fn redact_message<'a>(config: &Config, s: &'a [u8]) -> Cow<'a, [u8]> {
    let start = text::message_start(s);
    match redact_with(config, &s[start..]) {
        Cow::Owned(clean) if start > 0 => {
            let whole = [&s[..start], &clean].concat();
            Cow::Owned(redact_with(config, &whole).into_owned())
        }
        Cow::Borrowed(_) if start > 0 => redact_with(config, s),
        clean => clean,
    }
}

/// The value of a field as it may be shown, or `None` when it is secret.
fn field_text(config: &Config, key: &[u8], raw: &[u8]) -> Option<String> {
    if config.redact && redact::is_secret_key(key) {
        return None;
    }
    let decoded = json::decode(raw);
    let clean = if config.redact { redact::redact_line(&decoded) } else { Cow::Borrowed(&decoded[..]) };
    let text = display(&String::from_utf8_lossy(&clean)).replace(['\n', '\t'], " ");
    Some(stack::clip(&text, 2 * MAX_VALUE))
}

/// The first line of a long field. For a stack trace that is the message, or the
/// last line where Python wrote it. The whole value is redacted before it is cut.
fn first_line(config: &Config, key: &[u8], raw: &[u8]) -> Option<String> {
    if config.redact && redact::is_secret_key(key) {
        return None;
    }
    let decoded = json::decode(raw);
    let clean = if config.redact { redact::redact_line(&decoded) } else { Cow::Borrowed(&decoded[..]) };
    let clean = clean.trim_ascii();
    let mut lines = clean.split(|&b| b == b'\n');
    let mut line = lines.next().unwrap_or_default();
    let mut more = lines.next().is_some();
    if line.starts_with(b"Traceback (") {
        line = clean.rsplit(|&b| b == b'\n').find(|l| l.first().is_some_and(|b| *b > b' ')).unwrap_or(line);
        more = true;
    }
    let text = display(&String::from_utf8_lossy(line)).replace(['\n', '\t'], " ");
    let short = stack::clip(text.trim_end(), 200);
    Some(if more && short.len() == text.trim_end().len() { short + " …" } else { short })
}

/// Names of fields that a sample leaves out.
#[derive(Default)]
struct Unshown {
    names: Vec<String>,
    more: usize,
}

impl Unshown {
    fn add(&mut self, name: impl FnOnce() -> String) {
        if self.names.len() < 10 {
            let name = name();
            if !name.is_empty() {
                return self.names.push(name);
            }
        }
        self.more += 1;
    }

    fn finish(self, to: &mut String) {
        if self.names.is_empty() && self.more == 0 {
            return;
        }
        let sep = if to.is_empty() { "" } else { " | " };
        let more = match (self.more, self.names.is_empty()) {
            (0, _) => String::new(),
            (n, true) => format!("{n} fields"),
            (n, false) => format!(" and {n} more"),
        };
        to.push_str(&format!("{sep}not shown: {}{more}", self.names.join(", ")));
    }
}

/// Shortens the long quoted parts of an access log entry, which name browsers
/// and referring pages, so that they do not push out what follows.
fn shorten_quoted(s: &str) -> String {
    let parts: Vec<String> =
        s.split('"').enumerate().map(|(i, p)| if i % 2 == 1 { stack::clip(p, 60) } else { p.to_string() }).collect();
    parts.join("\"")
}

/// Finds a slot, or adds one described by `describe`.
fn slot(
    slots: &mut Vec<Slot>,
    id: u64,
    hint: usize,
    describe: impl FnOnce() -> (String, String, bool),
) -> Option<usize> {
    slots::position(slots, id, hint).or_else(|| {
        (slots.len() < slots::MAX_SLOTS).then(|| {
            let (name, unit, place) = describe();
            slots.push(Slot::new(id, name, unit, place));
            slots.len() - 1
        })
    })
}

/// Collects what one event has to say about each slot.
struct Row<'a> {
    sketch: &'a mut Sketch,
    /// Keeps equal values of different templates apart.
    seed: u64,
    numbers: [Option<f64>; COLUMNS],
    /// Slot and position of each value on a short list.
    listed: [(u8, u8); slots::MAX_SLOTS],
    n: usize,
}

impl<'a> Row<'a> {
    fn new(sketch: &'a mut Sketch, seed: u64) -> Self {
        Row { sketch, seed, numbers: [None; COLUMNS], listed: [(0, 0); slots::MAX_SLOTS], n: 0 }
    }

    #[inline]
    fn observe(&mut self, slots: &mut [Slot], at: usize, o: &Observation, show: impl Fn() -> Option<String>) {
        if slots[at].seen == 0 && o.number.is_some() {
            let s = &slots[at];
            let quantity = !(s.name.is_empty() && s.unit.is_empty()) && !names_identifier(&s.name);
            let used = slots.iter().filter(|s| s.column.is_some()).count();
            slots[at].column = (quantity && used < COLUMNS).then_some(used as u8);
        }
        let s = &mut slots[at];
        let position = s.observe(o, &show);
        if let Some(c) = s.column {
            self.numbers[c as usize] = o.number;
            return;
        }
        match position {
            Some(p) if s.missed == 0 && self.n < self.listed.len() => {
                self.listed[self.n] = (at as u8, p as u8);
                self.n += 1;
            }
            None if o.number.is_none() || o.raw.len() >= 6 => {
                let hash = hash_bytes(o.raw) ^ (s.id.rotate_left(17) ^ self.seed).wrapping_mul(0x517c_c1b7_2722_0a95);
                if let Some(count) = self.sketch.add(hash) {
                    s.promote(o, count, show);
                }
            }
            _ => {}
        }
    }

    /// Credits the numbers of this event to its other values.
    fn finish(self, slots: &mut [Slot]) {
        if self.numbers.iter().all(Option::is_none) {
            return;
        }
        for &(at, p) in &self.listed[..self.n] {
            let v = &mut slots[at as usize].values[p as usize];
            for (sums, x) in v.columns.iter_mut().zip(self.numbers) {
                if let Some(x) = x {
                    sums.add(x);
                }
            }
        }
    }
}

/// Numbers with such a name are labels. Their size means nothing.
fn names_identifier(name: &str) -> bool {
    const ENDINGS: [&str; 18] = [
        "user",
        "order",
        "account",
        "customer",
        "id",
        "port",
        "line",
        "offset",
        "partition",
        "revision",
        "version",
        "number",
        "epoch",
        "seq",
        "index",
        "code",
        "build",
        "job",
    ];
    let lower = name.to_ascii_lowercase();
    ENDINGS.iter().any(|e| lower.ends_with(e))
}

/// The word around a number that belongs to a name: `worker-12`, `#1204`, `1.4.2-rc1`.
fn part_of_name(head: &[u8], v: &Var) -> Option<std::ops::Range<usize>> {
    let (start, end) = (v.start as usize, v.end as usize);
    if head[..start].ends_with(b"#") {
        return Some(start - 1..end);
    }
    let wordy = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
    let from = start - head[..start].iter().rev().take(64).take_while(|b| wordy(b)).count();
    let to = end + head[end..].iter().take(64).take_while(|b| wordy(b)).count();
    let word = &head[from..to];
    let word = &word[..word.len() - word.iter().rev().take_while(|b| !b.is_ascii_alphanumeric()).count()];
    let to = (from + word.len()).max(end);
    let joined = matches!(head[..start], [.., a, b'-' | b'_'] if a.is_ascii_alphanumeric());
    let version = word.iter().filter(|b| matches!(b, b'.' | b'-')).count() >= 2;
    let named = joined && word.iter().any(u8::is_ascii_alphabetic);
    (named || version && from < to).then_some(from..to)
}

/// Whether the word in front of this one varies, so that it is no name for it.
fn nameless(s: &Slot, varies: impl Fn(usize) -> bool) -> bool {
    s.borrowed && (s.id >> 8).checked_sub(1).is_some_and(|t| varies(t as usize))
}

/// `path=/export`, or only the value when it has no name.
fn label(s: &Slot, text: &str, varies: impl Fn(usize) -> bool) -> String {
    let text = stack::clip(text, 60);
    if s.name.is_empty() || nameless(s, varies) {
        text
    } else {
        // The word before in "GET /cart", the key in "path=/cart".
        format!("{}{}{text}", s.name, if s.borrowed { ' ' } else { '=' })
    }
}

/// Averages that moved, new values, and values that are missing.
type Changes = (Vec<Shift>, Vec<String>, Vec<String>);

/// "1 days" and "41 days": the number, and what follows it.
fn leading_number(s: &str) -> Option<(f64, &str)> {
    let n = s.bytes().take_while(|b| b.is_ascii_digit() || *b == b'.').count();
    Some((slots::number(&s.as_bytes()[..n])?, &s[n..]))
}

/// A setting that is written once at the start: "db pool size=50" became 5.
fn setting(b: &Slot, n: &Slot, label: impl Fn(&str) -> String) -> Option<String> {
    let ([old], [new]) = (&b.values[..], &n.values[..]) else { return None };
    if b.name.is_empty() || names_identifier(&b.name) || b.seen.max(n.seen) > 3 || !b.complete() || !n.complete() {
        return None;
    }
    let ((x, unit), (y, other)) = (leading_number(&old.text)?, leading_number(&new.text)?);
    let unit = if unit.is_empty() { &b.unit } else { unit };
    // How long something took differs every time.
    let factor = if slots::convert(unit, "s").is_some() || unit == "m" { 10.0 } else { 2.0 };
    let far = x.max(y) >= factor * x.min(y) && x != y && unit == if other.is_empty() { &n.unit } else { other };
    far.then(|| format!("{} (was {})", label(&new.text), stack::clip(&old.text, 60)))
}

/// Compares the values of a template in the baseline and in the incident:
/// averages that moved, and values that are new.
fn compare(slots: &[Vec<Slot>; 2], text: &str, varies: impl Fn(usize) -> bool + Copy) -> Changes {
    const FACTOR: f64 = 2.0;
    let [base, now] = slots;
    let pairs = || {
        now.iter().filter_map(|n| Some((base.iter().find(|b| b.id == n.id && b.usable())?, n))).filter(|p| p.1.usable())
    };
    let mut shifts = Vec::new();
    for (b, n) in pairs() {
        let (Some(from), Some(to), Some(bn), Some(nn)) = (b.column, n.column, &b.numbers, &n.numbers) else { continue };
        let Some(scale) = slots::convert(&n.unit, &b.unit) else { continue };
        let shift = |only: String, a: &slots::Sums, b_: &slots::Sums| {
            let b_ = b_.scaled(scale);
            let ratio = a.shift(&b_, FACTOR)?;
            let (name, unit) = (b.name.clone(), b.unit.clone());
            Some((ratio.ln().abs(), Shift { name, unit, baseline: a.mean(), incident: b_.mean(), only }))
        };
        let overall = shift(String::new(), &bn.sums, &nn.sums);
        // The slot whose values explain the change best.
        let mut best: Vec<(f64, Shift)> = Vec::new();
        let mut spared = false;
        for (bc, nc) in pairs().filter(|p| p.1.column.is_none()) {
            let mut found: Vec<(f64, Shift)> = Vec::new();
            let mut unmoved = false;
            for v in &nc.values {
                let Some(old) = bc.find(v).map(|o| &o.columns[from as usize]) else { continue };
                let new = &v.columns[to as usize];
                match shift(label(nc, &v.text, varies), old, new) {
                    Some(s) => found.push(s),
                    None => unmoved |= old.n >= 8 && new.n >= 8,
                }
            }
            found.sort_by(|a, b| b.0.total_cmp(&a.0));
            if found.first().map_or(0.0, |f| f.0) > best.first().map_or(0.0, |f| f.0) {
                (best, spared) = (found, unmoved);
            }
        }
        best.truncate(3);
        match overall {
            // It hit all of them alike.
            Some(o) if best.is_empty() || !spared && o.0 >= 0.7 * best[0].0 => shifts.push(o.1),
            _ => shifts.extend(best.into_iter().map(|b| b.1)),
        }
    }
    let mut arrivals = Vec::new();
    // "starting build 1.4.3", where the baseline had 1.4.2.
    let release = ranker::is_change(text) || ["build", "start"].iter().any(|w| text.contains(w));
    for (b, n) in
        pairs().filter(|(b, n)| release && !n.place && b.complete() && n.complete() && b.seen.max(n.seen) <= 20)
    {
        for v in n.values.iter().filter(|v| b.find(v).is_none()) {
            let old = b.values.first().map_or("", |v| &v.text);
            arrivals.push(format!("{} (was {})", label(n, &v.text, varies), stack::clip(old, 60)));
        }
    }
    arrivals.extend(pairs().filter(|_| !release).filter_map(|(b, n)| setting(b, n, |v| label(n, v, varies))));
    // A rollout replaces every pod. A new one among the old ones is worth a line.
    let steady = |b: &Slot, n: &Slot| !n.place || n.values.iter().any(|v| b.find(v).is_some());
    for (b, n) in pairs().filter(|(b, n)| steady(b, n) && b.complete() && b.seen >= 50 && n.numbers.is_none()) {
        for v in n.values.iter().filter(|v| v.count >= 5 && v.count * 20 >= n.seen && b.find(v).is_none()) {
            arrivals.push(format!("{} x{}", label(n, &v.text, varies), v.count));
        }
    }
    arrivals.truncate(4);
    let mut departures: Vec<(f64, String)> = Vec::new();
    for (b, n) in pairs().filter(|(b, n)| steady(b, n) && b.complete() && b.values.len() > 1 && b.numbers.is_none()) {
        // Every value may be gone because the new ones replaced them.
        if !n.complete() {
            continue;
        }
        for v in &b.values {
            let expected = b.share_of(v) * n.seen as f64;
            let now = n.find(v).map_or(0, |x| x.count);
            if now as f64 * 5.0 <= expected && diff::unlikely(expected, now) {
                let name = label(b, &v.text, varies);
                let now = if now == 0 { "gone".to_string() } else { format!("only x{now}") };
                departures.push((expected, format!("{name} {now} (was x{} of {})", v.count, b.seen)));
            }
        }
    }
    departures.sort_by(|a, b| b.0.total_cmp(&a.0));
    departures.truncate(4);
    (shifts, arrivals, departures.into_iter().map(|d| d.1).collect())
}

/// Names a value after the words next to it: `took <NUM>ms` is ("took", "ms").
/// Also tells whether the name comes from the word before.
fn var_name(m: &Masked, v: &Var) -> (String, String, bool) {
    let t = m.tokens[v.token as usize];
    let word = |s: &[u8]| {
        let s = String::from_utf8_lossy(s);
        let s = s.trim_matches(|c: char| !c.is_alphanumeric());
        let start = s
            .rfind(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.')))
            .map_or(0, |p| p + s[p..].chars().next().map_or(1, char::len_utf8));
        s[start..].to_string()
    };
    let before = &m.text[t.start as usize..v.at as usize];
    let mut name = if before.contains(&b'<') { String::new() } else { word(before) };
    let borrowed = name.is_empty() && v.token > 0;
    if borrowed {
        let previous = m.token(v.token as usize - 1);
        if !previous.contains(&b'<') {
            name = word(previous);
        }
    }
    let after = &m.text[(v.at + v.len) as usize..t.end as usize];
    let unit: String =
        String::from_utf8_lossy(after).chars().take_while(|c| c.is_alphabetic() || *c == '%').take(4).collect();
    (stack::clip(&name, 40), unit, borrowed)
}

/// Turns raw observations into the few statements worth reading.
fn field_reports(slots: &[Slot], globals: &[Slot], varies: impl Fn(usize) -> bool + Copy) -> Vec<FieldReport> {
    let mut out: Vec<FieldReport> = Vec::new();
    for s in slots.iter().filter(|s| s.usable() && s.seen > 1) {
        let field = s.id >> 63 == 1;
        // The token itself varies, so its parts have no common meaning.
        let word = !field && s.id & 0xff == WORD;
        if !field && !word && varies((s.id >> 8) as usize) {
            continue;
        }
        let mut values: Vec<_> = s.values.iter().collect();
        values.sort_by(|a, b| b.count.cmp(&a.count).then(a.line.cmp(&b.line)));
        let distinct = values.len();
        let identifier = names_identifier(&s.name);
        let concentration = values.first().filter(|_| field).and_then(|top| {
            let share = s.share_of(top);
            let id = s.id;
            let global = globals.iter().find(|g| g.id | 1 << 63 == id && g.usable())?;
            let overall = global.share_of(top);
            (s.seen >= 5 && share >= 0.6 && share >= 1.5 * overall).then_some((share, overall))
        });
        // `code 0 x76000, 1 x1170`: in a reply, a number with few values is a name.
        let coded = s.embedded && s.complete() && values.first().is_some_and(|v| v.count > 1);
        let few = s.complete() && (coded || distinct <= 5 || s.numbers.is_none());
        // Numbers that never repeat say more as a range.
        let few = few && (s.numbers.is_none() || values[0].count > 1);
        let numbers = s.numbers.as_ref().filter(|n| !identifier && !coded && n.max > n.min);
        // "1..40" without a name or unit means nothing to a reader.
        let numbers = numbers.filter(|_| !(s.name.is_empty() && s.unit.is_empty()));
        let trend = numbers.and_then(|n| n.trend());
        // Short numbers are not counted beyond the list, so nothing is known about the others.
        let counted = values.first().is_some_and(|v| s.numbers.is_none() || v.text.len() >= 6);
        let recurring = if counted && !s.embedded && s.share_of(values[0]) < 0.3 { s.recurring(&values) } else { 0 };
        let driver = numbers.and_then(|n| driver(s, n, slots, varies));
        let unnamed = s.name.is_empty() && s.unit.is_empty() && s.numbers.is_some();
        let interest = match () {
            _ if concentration.is_some() => 6,
            _ if recurring > 0 || driver.is_some() => 6,
            _ if trend.is_some() => 5,
            _ if few && distinct > 1 => 4,
            _ if numbers.is_some() => 2,
            _ if distinct == 1 && unnamed => continue,
            _ if distinct == 1 && !field => 1,
            _ if !s.complete() && values.first().is_some_and(|v| s.share_of(v) >= 0.3) => 3,
            _ if word => 2,
            _ => continue,
        };
        let shown = if few { 8 } else { 5 };
        let listed: u64 = values.iter().take(shown).map(|v| v.count).sum();
        out.push(FieldReport {
            more: s.seen - listed.min(s.seen),
            recurring,
            driver,
            name: if nameless(s, varies) { String::new() } else { s.name.clone() },
            unit: s.unit.clone(),
            place: s.place,
            range: numbers.map(|n| (n.min, n.max)),
            trend,
            values: values
                .into_iter()
                .take(shown)
                .map(|v| FieldValue {
                    text: stack::clip(&v.text, MAX_VALUE),
                    count: v.count,
                    first_line: v.line,
                    first_seen: v.ts,
                })
                .collect(),
            complete: few,
            concentration,
            interest,
        });
    }
    out.sort_by_key(|f| std::cmp::Reverse(f.interest));
    out
}

/// Finds the value that comes with far larger numbers than all others.
fn driver(
    s: &Slot,
    numbers: &slots::Numbers,
    slots: &[Slot],
    varies: impl Fn(usize) -> bool + Copy,
) -> Option<(String, f64, f64)> {
    let column = s.column? as usize;
    let mut found: Vec<(f64, String, f64, f64)> = Vec::new();
    for other in slots.iter().filter(|o| o.usable() && o.column.is_none() && o.values.len() > 1) {
        for v in &other.values {
            let here = &v.columns[column];
            // What most events have in common explains nothing.
            if here.n < 10 || here.n as u64 * 2 > numbers.sums.n as u64 {
                continue;
            }
            let rest = numbers.sums.without(here);
            if let Some(ratio) = rest.shift(here, 3.0).filter(|r| *r > 1.0) {
                found.push((ratio, label(other, &v.text, varies), here.mean(), rest.mean()));
            }
        }
    }
    found.sort_by(|a, b| b.0.total_cmp(&a.0));
    let best = found.first()?;
    // The same events may stand out in two ways, such as by customer and by path.
    let same = found.iter().take(2).filter(|f| f.0 >= 0.95 * best.0);
    let names: Vec<&str> = same.map(|f| &f.1[..]).collect();
    Some((names.join(" "), best.2, best.3))
}

/// Removes characters that could drive a terminal or hide text from a reader.
pub(crate) fn display(s: &str) -> String {
    s.chars().filter(|&c| !lines::invisible(c)).collect()
}
