//! Keeps the original text of inputs that read better as text: ones small
//! enough to print whole, and console output such as CI and build logs, where
//! an explanation spans neighboring lines and their order carries the meaning.

use crate::ingest::multiline::{collector_stamp, key_line, opens_key};
use crate::ingest::{clip_middle, lines, text, time};
use crate::mask::{hash_bytes, Masked};
use crate::{redact, stack, Level};
use rustc_hash::FxHashMap;
use std::borrow::Cow;

/// Any input up to this size is kept, in case it fits the budget as it is.
const WHOLE: usize = 400 * 1024;
/// Limits for console output. Anything larger is treated as a service log.
const MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_LINES: usize = 200_000;
/// Lines examined to decide what kind of input this is.
const PROBE: usize = 2000;
/// A line that occurs this often without being a problem explains no failure.
const ROUTINE: u32 = 20;
/// Lines handed to the renderer.
const MAX_EXCERPT: usize = 4000;
const MAX_LINE: usize = 400;

/// A line of the original input, chosen because it is close to a failure.
#[derive(Clone, Debug)]
pub struct ExcerptLine {
    /// 1-based line number.
    pub line: u64,
    pub text: String,
    /// Lower is more important.
    pub distance: u32,
}

#[derive(Default)]
pub struct Keeper {
    text: Vec<u8>,
    ends: Vec<usize>,
    /// First line of each input, with its name.
    files: Vec<(usize, String)>,
    probed: usize,
    plain: usize,
    off: bool,
    ansi: Vec<u8>,
}

pub struct Kept {
    /// The whole input, redacted, and the same without collector timestamps.
    pub original: Option<(String, Option<String>)>,
    pub excerpt: Vec<ExcerptLine>,
}

impl Keeper {
    pub fn disabled() -> Self {
        Keeper { off: true, ..Keeper::default() }
    }

    pub fn start(&mut self, name: &str) {
        self.files.push((self.ends.len(), name.to_string()));
    }

    #[inline]
    pub fn push(&mut self, raw: &[u8]) {
        if self.off {
            return;
        }
        let mut ansi = std::mem::take(&mut self.ansi);
        let line = lines::strip_ansi(raw, &mut ansi);
        if self.probed < PROBE && !line.trim_ascii().is_empty() {
            self.probed += 1;
            self.plain += usize::from(plain(line));
        }
        self.text.extend_from_slice(line);
        self.ends.push(self.text.len());
        self.ansi = ansi;
        // Every line break counts, or a log of blank lines would seem empty.
        let fits = self.text.len() + self.ends.len() <= WHOLE
            || self.console() && self.text.len() <= MAX_BYTES && self.ends.len() <= MAX_LINES;
        if !fits {
            *self = Keeper::disabled();
        }
    }

    /// Mostly lines without a time of their own, a JSON object or a request.
    fn console(&self) -> bool {
        self.plain * 10 >= self.probed * 6
    }

    fn line(&self, i: usize) -> &[u8] {
        let start = if i == 0 { 0 } else { self.ends[i - 1] };
        &self.text[start..self.ends[i]]
    }

    pub fn finish(self, redact: bool, display: fn(&str) -> String) -> Kept {
        let n = self.ends.len();
        if self.off || n == 0 {
            return Kept { original: None, excerpt: Vec::new() };
        }
        let key = if redact { self.hidden() } else { vec![false; n] };
        let show = |i: usize, line: &[u8], max: usize| -> String {
            let clean: Cow<[u8]> = if key[i] || redact && i > 0 && self.depends(i) {
                Cow::Borrowed(redact::REDACTED)
            } else if redact {
                redact::redact_line(line)
            } else {
                Cow::Borrowed(line)
            };
            display(&String::from_utf8_lossy(clip_middle(&clean, max, &mut Vec::new())))
        };
        let original = (self.text.len() + n <= WHOLE).then(|| {
            let whole = |strip: bool| {
                let mut s = String::new();
                let mut hidden = false;
                for (i, &key) in key.iter().enumerate() {
                    for (at, name) in self.files.iter().filter(|_| self.files.len() > 1) {
                        if *at == i {
                            s.push_str(&format!("==> {} <==\n", crate::sanitize(name)));
                        }
                    }
                    // One mark for a whole key.
                    if key && std::mem::replace(&mut hidden, true) {
                        continue;
                    }
                    hidden &= key;
                    let l = self.line(i);
                    let l = if strip { collector_stamp(l, &mut { time::NO_YEAR }).0 } else { l };
                    s.push_str(&show(i, l, usize::MAX));
                    s.push('\n');
                }
                s
            };
            let stamped = (0..n).all(|i| collector_stamp(self.line(i), &mut { time::NO_YEAR }).1.is_some());
            (whole(false), stamped.then(|| whole(true)))
        });
        let mut excerpt = Vec::new();
        if self.console() && self.files.len() == 1 {
            let order = self.rank();
            for (distance, i) in order.into_iter().take(MAX_EXCERPT) {
                let l = collector_stamp(self.line(i), &mut { time::NO_YEAR }).0;
                excerpt.push(ExcerptLine { line: i as u64 + 1, text: show(i, l, MAX_LINE), distance });
            }
        }
        Kept { original, excerpt }
    }

    /// Whether line `i` holds a secret that only the line before gives away:
    /// `- name: DB_PASSWORD` and then `value: x`.
    fn depends(&self, i: usize) -> bool {
        let bare = |i: usize| collector_stamp(self.line(i), &mut { time::NO_YEAR }).0;
        let (before, line) = (bare(i - 1), bare(i));
        if before.is_empty() || line.is_empty() || before.len() + line.len() > 2000 {
            return false;
        }
        // A name at the end of a line is followed by some punctuation, or the
        // next line calls its value a value. Anything else saves the search.
        let ends = before.trim_ascii_end().last().is_some_and(|b| !b.is_ascii_alphanumeric());
        let value = || line.windows(4).any(|w| w.eq_ignore_ascii_case(b"alue"));
        if !ends && !value() {
            return false;
        }
        let both = redact::redact(&[before, b"\n", line].concat()).into_owned();
        both != [&redact::redact(before)[..], b"\n", &redact::redact(line)].concat()
    }

    /// Marks lines that hold a secret which only their neighbors reveal: private
    /// keys and indented YAML blocks.
    fn hidden(&self) -> Vec<bool> {
        let n = self.ends.len();
        let mut out = vec![false; n];
        let bare = |i: usize| collector_stamp(self.line(i), &mut { time::NO_YEAR }).0;
        let indent = |s: &[u8]| s.iter().take_while(|b| **b == b' ').count();
        let mut i = 0;
        while i < n {
            let l = bare(i);
            if opens_key(l) {
                out[i] = true;
                i += 1;
                while i < n && key_line(strip_time(bare(i))) {
                    out[i] = true;
                    i += 1;
                    if strip_time(bare(i - 1)).starts_with(b"-----") {
                        break;
                    }
                }
                continue;
            }
            if memchr::memmem::find(l, b"-----END ").is_some() && memchr::memmem::find(l, b"PRIVATE KEY").is_some() {
                // The end of a key whose beginning is missing.
                for k in (0..=i).rev().take(1000) {
                    if k < i && (out[k] || !key_line(strip_time(bare(k)))) {
                        break;
                    }
                    out[k] = true;
                }
            }
            // "password: |" with the value below.
            if redact::opens_below(l) {
                let own = indent(l);
                while i + 1 < n && (indent(bare(i + 1)) > own || bare(i + 1).is_empty()) {
                    i += 1;
                    out[i] = true;
                }
            }
            i += 1;
        }
        out
    }

    /// Lines by distance from the nearest failure, closest first. Empty when
    /// nothing failed.
    fn rank(&self) -> Vec<(u32, usize)> {
        const FAR: u32 = 1000;
        let n = self.ends.len();
        let mut distance = vec![FAR; n];
        let mut penalty = vec![0u32; n];
        let mut seen: FxHashMap<u64, u32> = FxHashMap::default();
        // Lines that differ at most in their numbers, wherever they are.
        let shapes: Vec<u64> =
            (0..n).map(|i| outline(collector_stamp(self.line(i), &mut { time::NO_YEAR }).0)).collect();
        let mut common: FxHashMap<u64, u32> = FxHashMap::default();
        shapes.iter().for_each(|s| *common.entry(*s).or_insert(0) += 1);
        let mut masked = Masked::default();
        let mut anchors = 0;
        let mut run = (0u64, 0usize); // shape and start of a run of similar lines
        for i in 0..=n {
            let mut shape = 0;
            if i < n {
                let l = collector_stamp(self.line(i), &mut { time::NO_YEAR }).0;
                let l = &l[..l.len().min(2000)];
                let h = text::parse(l, &mut { time::NO_YEAR });
                let s = l.trim_ascii_start();
                let level = if l.trim_ascii().is_empty() {
                    Level::Unknown
                } else if s.starts_with(b"Caused by: ") || text::exception_header(s).is_some() {
                    h.level.max(Level::Error)
                } else {
                    h.level
                };
                if level >= Level::Warn {
                    masked.run(&l[h.msg..]);
                    let times = seen.entry(hash_bytes(&masked.text)).or_insert(0);
                    *times += 1;
                    let base = if level >= Level::Error { 0 } else { 25 };
                    distance[i] = match *times {
                        // The first errors usually explain the later ones.
                        1 => base + (anchors / 3).min(40),
                        _ => 60,
                    };
                    anchors += u32::from(level >= Level::Error);
                } else {
                    shape = line_shape(&l[h.msg..]);
                    if common[&shapes[i]] >= ROUTINE && worded(l) {
                        penalty[i] = FAR;
                    }
                }
                if stack::is_library_frame(&String::from_utf8_lossy(l)) {
                    penalty[i] = penalty[i].max(15);
                }
            }
            if shape == 0 || shape != run.0 {
                if run.0 != 0 && i - run.1 >= 4 {
                    // Progress output: downloads, compiled units, passed tests.
                    penalty[run.1 + 1..i].iter_mut().for_each(|p| *p = 60.max(*p));
                }
                run = (shape, i);
            }
        }
        if anchors == 0 {
            return Vec::new();
        }
        // A gap between lines goes with them.
        for i in 0..n {
            if self.line(i).trim_ascii().is_empty() {
                let near = [i.checked_sub(1), Some(i + 1).filter(|k| *k < n)];
                if near.into_iter().flatten().any(|k| penalty[k] == FAR) {
                    penalty[i] = FAR;
                }
            }
        }
        // The last lines usually hold the summary.
        for (k, d) in distance.iter_mut().rev().take(12).enumerate() {
            *d = (*d).min(6 + k as u32);
        }
        // What follows an error explains it more often than what precedes it.
        for i in 1..n {
            distance[i] = distance[i].min(distance[i - 1] + 1);
        }
        for i in (1..n).rev() {
            distance[i - 1] = distance[i - 1].min(distance[i] + 2);
        }
        let mut order: Vec<(u32, usize)> = distance.iter().zip(&penalty).map(|(d, p)| d + p).zip(0..n).collect();
        order.retain(|x| x.0 < FAR / 2);
        order.sort_unstable();
        order
    }
}

/// Removes a timestamp in front of a line.
fn strip_time(line: &[u8]) -> &[u8] {
    match time::parse(line, &mut { time::NO_YEAR }) {
        Some((_, n)) => line[n..].trim_ascii_start(),
        None => line,
    }
}

fn plain(line: &[u8]) -> bool {
    let line = collector_stamp(text::strip_container_prefix(line).0, &mut { time::NO_YEAR }).0;
    if line.first() == Some(&b'{') {
        return false;
    }
    let h = text::parse(&line[..line.len().min(2000)], &mut { time::NO_YEAR });
    h.ts.is_none() && h.access.is_none()
}

/// Has a word, unlike `}` or `});`, which only make sense with their neighbors.
fn worded(line: &[u8]) -> bool {
    line.windows(3).any(|w| w.iter().all(u8::is_ascii_alphabetic))
}

/// Hash of a line without its numbers.
fn outline(line: &[u8]) -> u64 {
    let mut out = [0u8; 200];
    let mut n = 0;
    for &b in line.trim_ascii().iter().filter(|b| !b.is_ascii_digit()).take(out.len()) {
        out[n] = b;
        n += 1;
    }
    hash_bytes(&out[..n])
}

/// Lines with the same shape in a row are progress output. 0 means none.
fn line_shape(msg: &[u8]) -> u64 {
    let indent = msg.iter().take_while(|b| **b == b' ').count();
    let s = msg.trim_ascii_start();
    let n = s.iter().take_while(|&&b| !matches!(b, b' ' | b':' | b'[' | b'(' | b'=')).count();
    if n < 4 || !s[0].is_ascii_alphabetic() || s.len() <= n {
        return 0;
    }
    hash_bytes(&s[..n]) ^ indent as u64
}
