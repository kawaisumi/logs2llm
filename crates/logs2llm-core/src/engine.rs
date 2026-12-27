use crate::console::{ExcerptLine, Keeper};
use crate::diff::{self, Change};
use crate::drain::Drain;
use crate::ingest::multiline::{self, Grouper};
use crate::ingest::{clip_middle, json, lines, Event};
use crate::mask::{hash_bytes, Masked, Var};
use crate::redact;
use crate::slots::{self, Observation, Slot};
use crate::timeline::{Hist, Scale, BUCKETS};
use crate::{ranker, stack, Level};
use std::borrow::Cow;
use std::io::{self, Read};

const MAX_HEAD: usize = 2 * 1024;
const MAX_BODY: usize = 8 * 1024;
/// Templates whose values are tracked. Later ones only appear in floods.
const MAX_TRACKED: usize = 1000;
/// Fields whose distribution over the whole log is known.
const MAX_GLOBALS: usize = 24;
/// The year 2100. Later times are errors or attacks.
const LATEST: i64 = 4_102_444_800_000;
/// Milliseconds between two events that make the time of the second doubtful.
const MAX_JUMP: u64 = 400 * 86_400_000;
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
}

struct Stats {
    count: [u64; 2],
    line: u64,
    first: i64,
    last: i64,
    sample: Sample,
    side: Side,
    /// Index into the list of inputs.
    file: u32,
    slots: Vec<Slot>,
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
    last_ts: Option<i64>,
    levels: [u64; 7],
    events: [u64; 2],
    lines: u64,
    bytes: u64,
    masked: Masked,
    globals: Vec<Slot>,
    files: Vec<String>,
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
    /// Line of the first occurrence in its input.
    pub first_line: u64,
    /// Milliseconds since the Unix epoch.
    pub first_seen: Option<i64>,
    pub last_seen: Option<i64>,
    /// Start and event count of the busiest bucket, for templates that burst.
    pub peak: Option<(i64, u32)>,
    pub sample: String,
    pub stack: String,
    /// Remaining JSON fields of the sample, as `key=value`.
    pub fields: String,
    /// What the variable parts contained, most telling first.
    pub values: Vec<FieldReport>,
    /// Rare, and seen right before the errors began.
    pub before_onset: bool,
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
    /// Width of a timeline bucket in milliseconds.
    pub bucket_ms: i64,
    /// Start, all events and error events of each bucket.
    pub timeline: Vec<(i64, u32, u32)>,
    /// Sorted by descending score. For a diff, only templates that changed.
    pub templates: Vec<TemplateReport>,
    pub is_diff: bool,
    /// When errors began or jumped, if there was such a moment.
    pub onset: Option<i64>,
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
            last_ts: None,
            levels: [0; 7],
            events: [0; 2],
            lines: 0,
            bytes: 0,
            masked: Masked::default(),
            globals: Vec::new(),
            files: Vec::new(),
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
        self.files.push(name.to_string());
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
        self.bytes += bytes?;
        self.lines += grouper.lines();
        grouper.finish(&mut |e| self.event(e, side));
        self.last_ts = None;
        Ok(())
    }

    fn event(&mut self, mut e: Event, side: Side) {
        e.ts = e.ts.filter(|&ts| ts < LATEST);
        // One absurd time must not stretch the time line over centuries. A jump
        // counts once several events in a row agree on it.
        if let (Some(ts), Some(last)) = (e.ts, self.last_ts) {
            if ts.abs_diff(last) > MAX_JUMP && self.strays < 3 {
                self.strays += 1;
                e.ts = None;
            } else {
                self.strays = 0;
            }
        }
        // A crash rarely prints a time. The line before it is close enough.
        self.last_ts = e.ts.or(self.last_ts);
        e.ts = self.last_ts;
        self.events[side as usize] += 1;
        let mut bucket = None;
        if side == Side::Incident {
            self.levels[e.level as usize] += 1;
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
        self.masked.run(head);
        let signature = stack::signature(&body);
        let key = Drain::key(e.level, signature, &self.masked);
        let mut secret = false;
        let (id, new) = match self.drain.cached(key) {
            Some(id) => (id, false),
            None => {
                // Whatever the tree stores can reach the report, so redact first.
                if let Cow::Owned(clean) = self.redact(head) {
                    self.masked.run(&clean);
                    secret = true;
                }
                self.drain.insert(key, e.level, signature, e.exact, &self.masked)
            }
        };
        let id = id as usize;
        if new {
            self.stats.push(Stats {
                count: [0; 2],
                line: e.line,
                first: i64::MAX,
                last: i64::MIN,
                sample: self.sample(&e),
                side,
                file: self.files.len() as u32 - 1,
                slots: Vec::new(),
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
        if side == Side::Incident && id < MAX_TRACKED && !self.drain.templates[id].overflow {
            self.observe_values(id, &e, head);
        }
        let s = &mut self.stats[id];
        s.count[side as usize] += 1;
        if side == Side::Incident {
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
            if slots::number(value).is_some() {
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
    fn observe_values(&mut self, id: usize, e: &Event, head: &[u8]) {
        let config = &self.config;
        let s = &mut self.stats[id];
        let mut hint = 0;
        let origin = e.origin.iter().map(|(k, v)| (k.as_bytes(), *v));
        for (k, raw) in origin.chain(e.fields.iter().copied()) {
            let value = json::unquote(raw);
            let key = hash_bytes(k) | 1 << 63;
            let place = |name: &[u8]| e.origin.is_some_and(|o| o.0.as_bytes() == name) || PLACES.contains(&name);
            let Some(at) = slot(&mut s.slots, key, hint, || {
                (display(&String::from_utf8_lossy(&redact_with(config, k))), String::new(), place(k))
            }) else {
                continue;
            };
            let o = Observation { raw: value, number: slots::number(value), line: e.line, ts: e.ts };
            s.slots[at].observe(&o, || field_text(config, k, raw));
            hint = at + 1;
        }
        if s.no_values {
            return;
        }
        let masked = &self.masked;
        let mut clean = None;
        for v in &masked.vars {
            // "[http-nio-8080-exec-3]" names a thread, which is noise.
            let token = masked.token(v.token as usize);
            if token.starts_with(b"[") && token.ends_with(b"]") {
                continue;
            }
            let key = (v.token as u64) << 8 | v.nth as u64;
            let Some(at) = slot(&mut s.slots, key, hint, || {
                let (name, unit) = var_name(masked, v);
                (display(&name), display(&unit), false)
            }) else {
                continue;
            };
            let raw = &head[v.start as usize..v.end as usize];
            let o = Observation { raw, number: slots::number(raw), line: e.line, ts: e.ts };
            s.slots[at].observe(&o, || {
                // The same words can hold a secret this time, such as a card number.
                let clean = *clean
                    .get_or_insert_with(|| !config.redact || matches!(redact::redact_line(head), Cow::Borrowed(_)));
                clean.then(|| display(&stack::clip(&String::from_utf8_lossy(raw), MAX_VALUE)))
            });
            hint = at + 1;
        }
    }

    fn redact<'a>(&self, s: &'a [u8]) -> Cow<'a, [u8]> {
        redact_with(&self.config, s)
    }

    /// Redacts, then shortens, then makes the text safe to display.
    fn text(&self, s: &[u8], max: usize) -> String {
        let clean = self.redact(s);
        display(&String::from_utf8_lossy(clip_middle(&clean, max, &mut Vec::new())))
    }

    fn sample(&self, e: &Event) -> Sample {
        let max_body = if e.level >= Level::Warn || e.level == Level::Unknown { MAX_BODY } else { 512 };
        let mut fields = String::new();
        if let Some(raw) = e.json {
            json::scan_object(raw, |k, v| {
                let shown = HEADER_FIELDS.contains(&k);
                let empty = matches!(v, b"null" | b"\"\"" | b"{}" | b"[]");
                if shown || empty || v.len() > 240 || k.len() > 96 || fields.len() > 500 {
                    return;
                }
                let value = field_text(&self.config, k, v).unwrap_or_else(|| "<REDACTED>".into());
                if !fields.is_empty() {
                    fields.push(' ');
                }
                fields.push_str(&display(&String::from_utf8_lossy(&self.redact(k))));
                fields.push('=');
                fields.push_str(&value);
            });
        } else {
            for (k, v) in e.fields {
                let value = field_text(&self.config, k, v).unwrap_or_else(|| "<REDACTED>".into());
                let sep = if fields.is_empty() { "" } else { " " };
                fields.push_str(&format!("{sep}{}={value}", display(&String::from_utf8_lossy(&self.redact(k)))));
            }
        }
        if let Some((k, v)) = e.origin {
            let sep = if fields.is_empty() { "" } else { " " };
            let value = field_text(&self.config, k.as_bytes(), v).unwrap_or_else(|| "<REDACTED>".into());
            fields = format!("{k}={value}{sep}{fields}");
        }
        Sample { head: self.text(e.head, MAX_HEAD), body: self.text(e.body, max_body), fields }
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

    /// Finds the moment when errors started or jumped.
    fn onset(&self, active: usize) -> Option<i64> {
        if active < 6 {
            return None;
        }
        // A kind of error that is common, but only from some point on.
        let late = self.range.0 + 2 * self.scale.width;
        let errors = self.levels[Level::Error as usize] + self.levels[Level::Fatal as usize];
        let begin = self
            .stats
            .iter()
            .zip(&self.drain.templates)
            .filter(|(s, t)| t.level >= Level::Error && s.count[1] >= 5 && s.count[1] * 5 >= errors)
            .filter(|(s, _)| s.first > late && s.first <= s.last)
            .max_by_key(|(s, _)| s.count[1])
            .map(|(s, _)| s.first);
        if begin.is_some() {
            return begin;
        }
        let mut before = 0u64;
        for (i, &n) in self.errors.iter().enumerate().take(active) {
            if i >= 3 && n as u64 * i as u64 > 4 * before && n >= 10 {
                return Some(self.scale.origin + i as i64 * self.scale.width);
            }
            before += n as u64;
        }
        None
    }

    fn report(self, is_diff: bool) -> Report {
        let total = self.events[1];
        let factor = diff::size_factor(self.stats.iter().map(|s| (s.count[0], s.count[1])));
        let active = match self.scale.width {
            0 => 0,
            w => (1 + (self.range.1 - self.scale.origin) / w) as usize,
        };
        let onset = self.onset(active);
        let onset_bucket = onset.and_then(|t| self.scale.bucket(t));
        let several = self.files.iter().filter(|f| !f.is_empty()).count() > 1;
        let kept = self.keeper.finish(self.config.redact, display);
        let mut templates: Vec<TemplateReport> = Vec::new();
        for ((t, s), hist) in self.drain.templates.iter().zip(self.stats).zip(&self.hists) {
            let burst = ranker::burst(hist, active);
            let change = is_diff.then(|| diff::classify(s.count[0], s.count[1], factor));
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
            // Something rare that happened just before the errors is a likely cause.
            let before_onset = t.level < Level::Error
                && s.count[1] <= (total / 1000).max(20)
                && onset_bucket.is_some_and(|b| hist[b.saturating_sub(1)..=b].iter().any(|&n| n > 0))
                && onset.is_some_and(|at| s.first <= at);
            let base = base + if before_onset { 50.0 } else { 0.0 };
            let score = match change {
                // The plain score only breaks ties.
                Some(c) => diff::score(c, t.level) + base / 1000.0,
                None => base,
            };
            let peak = (burst > 0.4).then(|| {
                let (i, &n) = hist.iter().enumerate().rev().max_by_key(|x| x.1).unwrap_or((0, &0));
                (self.scale.origin + i as i64 * self.scale.width, n)
            });
            let seen = s.first <= s.last;
            templates.push(TemplateReport {
                level: t.level,
                template: display(&t.text()),
                examples: t.examples.iter().map(|e| display(e)).collect(),
                count: s.count[1],
                baseline_count: s.count[0],
                change,
                score,
                file: (several && !is_diff).then(|| crate::sanitize(&self.files[s.file as usize])),
                first_line: s.line,
                first_seen: seen.then_some(s.first),
                last_seen: seen.then_some(s.last),
                peak,
                sample: s.sample.head,
                stack: s.sample.body,
                fields: s.sample.fields,
                values: field_reports(&s.slots, &self.globals, |tok| t.varies(tok)),
                before_onset,
            });
        }
        // The likely cause comes right after the failure it may explain.
        let worst = templates.iter().filter(|t| t.level >= Level::Error).map(|t| t.score).fold(0.0, f64::max);
        for t in templates.iter_mut().filter(|t| t.before_onset && worst > 0.0) {
            t.score = t.score.min(worst - 0.01);
        }
        templates.sort_by(|a, b| b.score.total_cmp(&a.score).then(a.first_line.cmp(&b.first_line)));
        Report {
            lines: self.lines,
            bytes: self.bytes,
            events: total,
            baseline_events: self.events[0],
            levels: Level::ALL.iter().map(|&l| (l, self.levels[l as usize])).filter(|x| x.1 > 0).collect(),
            time_range: (self.range.0 <= self.range.1).then_some(self.range),
            bucket_ms: self.scale.width,
            timeline: (0..active.min(BUCKETS))
                .map(|i| (self.scale.origin + i as i64 * self.scale.width, self.all[i], self.errors[i]))
                .collect(),
            templates,
            is_diff,
            onset,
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

/// Names a value after the words next to it: `took <NUM>ms` is ("took", "ms").
fn var_name(m: &Masked, v: &Var) -> (String, String) {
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
    if name.is_empty() && v.token > 0 {
        let previous = m.token(v.token as usize - 1);
        if !previous.contains(&b'<') {
            name = word(previous);
        }
    }
    let after = &m.text[(v.at + v.len) as usize..t.end as usize];
    let unit: String =
        String::from_utf8_lossy(after).chars().take_while(|c| c.is_alphabetic() || *c == '%').take(4).collect();
    (stack::clip(&name, 40), unit)
}

/// Turns raw observations into the few statements worth reading.
fn field_reports(slots: &[Slot], globals: &[Slot], varies: impl Fn(usize) -> bool) -> Vec<FieldReport> {
    let mut out: Vec<FieldReport> = Vec::new();
    for s in slots.iter().filter(|s| s.usable() && s.seen > 1) {
        let field = s.id >> 63 == 1;
        // The token itself varies, so its parts have no common meaning.
        if !field && varies((s.id >> 8) as usize) {
            continue;
        }
        let mut values: Vec<_> = s.values.iter().collect();
        values.sort_by(|a, b| b.count.cmp(&a.count).then(a.line.cmp(&b.line)));
        let distinct = values.len();
        let lower = s.name.to_ascii_lowercase();
        let identifier =
            lower.ends_with("id") || lower.ends_with("pid") || lower.ends_with("port") || lower.ends_with("line");
        let concentration = values.first().filter(|_| field).and_then(|top| {
            let share = s.share_of(top);
            let id = s.id;
            let global = globals.iter().find(|g| g.id | 1 << 63 == id && g.usable())?;
            let overall = global.share_of(top);
            (s.seen >= 5 && share >= 0.6 && share >= 1.5 * overall).then_some((share, overall))
        });
        let few = s.complete() && (distinct <= 5 || s.numbers.is_none());
        // Numbers that never repeat say more as a range.
        let few = few && (s.numbers.is_none() || values[0].count > 1);
        let numbers = s.numbers.as_ref().filter(|n| !identifier && n.max > n.min);
        // "1..40" without a name or unit means nothing to a reader.
        let numbers = numbers.filter(|_| !(s.name.is_empty() && s.unit.is_empty()));
        let trend = numbers.and_then(|n| n.trend());
        let interest = match () {
            _ if concentration.is_some() => 6,
            _ if trend.is_some() => 5,
            _ if few && distinct > 1 => 4,
            _ if numbers.is_some() => 2,
            _ if distinct == 1 && !field => 1,
            _ if !s.complete() && values.first().is_some_and(|v| s.share_of(v) >= 0.3) => 3,
            _ => continue,
        };
        let shown = if few { 8 } else { 5 };
        let listed: u64 = values.iter().take(shown).map(|v| v.count).sum();
        out.push(FieldReport {
            more: s.seen - listed.min(s.seen),
            name: s.name.clone(),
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

/// Removes characters that could drive a terminal or hide text from a reader.
pub(crate) fn display(s: &str) -> String {
    s.chars().filter(|&c| !lines::invisible(c)).collect()
}
