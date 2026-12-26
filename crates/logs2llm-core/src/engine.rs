use crate::diff::{self, Change};
use crate::drain::Drain;
use crate::ingest::multiline::Grouper;
use crate::ingest::{clip_middle, json, lines, Event};
use crate::mask::Masked;
use crate::redact;
use crate::timeline::{Hist, Scale, BUCKETS};
use crate::{ranker, stack, Level};
use std::borrow::Cow;
use std::io::{self, Read};

const MAX_HEAD: usize = 2 * 1024;
const MAX_BODY: usize = 8 * 1024;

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
}

impl Analyzer {
    pub fn new(config: Config) -> Self {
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
        }
    }

    pub fn feed(&mut self, reader: impl Read) -> io::Result<()> {
        self.feed_side(reader, Side::Incident)
    }

    pub fn feed_side(&mut self, reader: impl Read, side: Side) -> io::Result<()> {
        let mut grouper = Grouper::default();
        let bytes = lines::for_each_line(reader, |line| {
            grouper.push(line, &mut |e| self.event(e, side));
        })?;
        self.last_ts = None;
        self.bytes += bytes;
        self.lines += grouper.lines();
        grouper.finish(&mut |e| self.event(e, side));
        Ok(())
    }

    fn event(&mut self, mut e: Event, side: Side) {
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
        if self.config.min_level.is_some_and(|min| e.level < min) {
            return;
        }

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
        let (id, new) = match self.drain.cached(key) {
            Some(id) => (id, false),
            None => {
                // Whatever the tree stores can reach the report, so redact first.
                if let Cow::Owned(clean) = self.redact(head) {
                    self.masked.run(&clean);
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
            });
            self.hists.push([0; BUCKETS]);
        } else if side == Side::Incident && self.stats[id].side == Side::Baseline {
            // Prefer an example from the incident.
            self.stats[id].sample = self.sample(&e);
            self.stats[id].line = e.line;
            self.stats[id].side = side;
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

    fn redact<'a>(&self, s: &'a [u8]) -> Cow<'a, [u8]> {
        if self.config.redact {
            redact::redact(s)
        } else {
            Cow::Borrowed(s)
        }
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
                let shown = matches!(
                    k,
                    b"level"
                        | b"msg"
                        | b"message"
                        | b"time"
                        | b"timestamp"
                        | b"ts"
                        | b"@timestamp"
                        | b"stack"
                        | b"stack_trace"
                        | b"stacktrace"
                        | b"exc_info"
                        | b"err"
                        | b"error"
                        | b"exception"
                        | b"severity"
                        | b"pid"
                        | b"hostname"
                        | b"status"
                        | b"statusCode"
                        | b"status_code"
                        | b"v"
                );
                let nested = v.first().is_none_or(|b| matches!(b, b'{' | b'['));
                if shown || nested || v == b"null" || v.len() > 200 || fields.len() > 400 {
                    return;
                }
                let secret = self.config.redact && redact::is_secret_key(k);
                let value = if secret { redact::REDACTED.into() } else { self.redact(&json::decode(v)).into_owned() };
                if !fields.is_empty() {
                    fields.push(' ');
                }
                fields.push_str(&display(&String::from_utf8_lossy(&self.redact(k))));
                fields.push('=');
                fields.push_str(&display(&String::from_utf8_lossy(&value)).replace('\n', " "));
            });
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

    fn report(self, is_diff: bool) -> Report {
        let total = self.events[1];
        let factor = diff::size_factor(self.stats.iter().map(|s| (s.count[0], s.count[1])));
        let active = match self.scale.width {
            0 => 0,
            w => (1 + (self.range.1 - self.scale.origin) / w) as usize,
        };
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
                first_line: s.line,
                first_seen: seen.then_some(s.first),
                last_seen: seen.then_some(s.last),
                peak,
                sample: s.sample.head,
                stack: s.sample.body,
                fields: s.sample.fields,
            });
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
        }
    }
}

/// Removes characters that could drive a terminal or hide text from a reader:
/// control characters, bidirectional overrides, zero-width and tag characters.
fn display(s: &str) -> String {
    s.chars()
        .filter(|&c| {
            c == '\n'
                || c == '\t'
                || !(c.is_control()
                    || matches!(c, '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}' | '\u{E0000}'..='\u{E0FFF}'))
        })
        .collect()
}
