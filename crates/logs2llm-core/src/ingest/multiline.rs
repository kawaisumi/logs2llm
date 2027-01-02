//! Groups physical lines into events. Every line of a stack trace, including
//! chained causes, joins the event that raised it.

use super::{clip_middle, json, lines, text, time, Event, MAX_TEXT};
use crate::{redact, Level};
use std::borrow::Cow;

/// Bytes of continuation lines kept per event: the start, plus a tail.
const BODY_HEAD: usize = 12 * 1024;
const BODY_TAIL: usize = 4 * 1024;
/// Lines of a private key.
const MAX_KEY_LINES: usize = 1000;
/// Longer names are data, not names.
const MAX_KEY: usize = 96;
/// Indented lines that may follow an event which is not a stack trace.
const MAX_PLAIN_CONTINUATION: usize = 50;
/// As many as the lines that are searched together in small logs.
const MAX_SECRET_LINES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trace {
    None,
    /// Java, .NET, Ruby, PHP and others whose frames identify themselves.
    Generic,
    /// Inside a Python traceback; an unindented line ends it.
    Python,
    /// The exception line of a Python traceback was read.
    PythonDone,
    /// "During handling of the above exception..." was read; a traceback follows.
    PythonChain,
    Go,
    Node,
    /// `thread 'x' panicked at file:line:` was read; the message comes next.
    RustMessage,
    Rust,
    /// Inside a PEM block such as a private key.
    Pem,
    PemDone,
}

pub struct Grouper {
    /// Hide secrets before long text is cut.
    redact: bool,
    active: bool,
    stamped: bool,
    ts: Option<i64>,
    zoned: bool,
    level: Level,
    line: u64,
    head: Vec<u8>,
    body: Vec<u8>,
    tail: Vec<u8>,
    body_lines: usize,
    trace: Trace,
    blank: bool,
    exact: bool,
    /// The line of an access log entry, for its details.
    access: Vec<u8>,
    /// The beginning of the last line, for messages that Android splits.
    front: Vec<u8>,
    /// The front that was taken off the current line. The line gets it back when
    /// it begins an event after all, or an error would lose its level.
    taken: Vec<u8>,
    origin: Vec<u8>,
    place: Option<&'static str>,
    /// Origin of the line being read.
    now: Vec<u8>,
    now_place: Option<&'static str>,
    year: i32,
    line_no: u64,
    ansi: Vec<u8>,
    /// The line before, at most `MAX_TEXT` of it.
    before: Vec<u8>,
    /// Indentation of the line that opened a structure below the name of a secret, and
    /// how many lines it has so far.
    secret: Option<(usize, usize)>,
    /// The same for a value below a line whose name stands in the line before: "name: PASSWORD", "value: |".
    below: Option<(usize, usize)>,
    /// The message of the event is still to come, on the next line.
    announced: bool,
    /// The last line that was only a file name. Linters list findings below it.
    listed: Vec<u8>,
}

impl Grouper {
    pub fn new(redact: bool) -> Self {
        Grouper {
            redact,
            active: false,
            stamped: false,
            ts: None,
            zoned: false,
            level: Level::Unknown,
            line: 0,
            head: Vec::new(),
            body: Vec::new(),
            tail: Vec::new(),
            body_lines: 0,
            trace: Trace::None,
            blank: false,
            exact: false,
            access: Vec::new(),
            front: Vec::new(),
            taken: Vec::new(),
            origin: Vec::new(),
            place: None,
            now: Vec::new(),
            now_place: None,
            year: time::NO_YEAR,
            line_no: 0,
            ansi: Vec::new(),
            before: Vec::new(),
            secret: None,
            below: None,
            announced: false,
            listed: Vec::new(),
        }
    }
}

impl Grouper {
    /// Takes one line and passes every event it completes to `emit`.
    pub fn push(&mut self, raw: &[u8], emit: &mut impl FnMut(Event)) {
        self.line_no += 1;
        self.taken.clear();
        let mut ansi = std::mem::take(&mut self.ansi);
        let (line, origin) = text::strip_container_prefix(lines::strip_ansi(raw, &mut ansi));
        self.now_place = origin.map(|o| o.0);
        self.now.clear();
        self.now.extend_from_slice(origin.map_or(b"", |o| o.1));
        if self.active && self.now_place.is_some() && self.now != self.origin {
            // Lines of different containers are interleaved, never continued.
            self.flush(emit);
            self.blank = false;
        }
        let (line, outer) = collector_stamp(line, &mut self.year);
        if !(line.first() == Some(&b'{') && self.push_json(line, emit)) {
            let same = text::same_message(&self.front, line);
            let (front, text) = line.split_at(same.unwrap_or(0));
            self.taken.extend_from_slice(front);
            self.front.clear();
            self.front.extend_from_slice(&line[..line.len().min(240)]);
            let line = shorten(text, self.redact);
            self.push_text(&line, outer, emit);
        }
        self.ansi = ansi;
    }

    pub fn finish(&mut self, emit: &mut impl FnMut(Event)) {
        self.flush(emit);
        self.line_no = 0;
    }

    pub fn lines(&self) -> u64 {
        self.line_no
    }

    fn flush(&mut self, emit: &mut impl FnMut(Event)) {
        if !self.active {
            return;
        }
        self.active = false;
        if !self.tail.is_empty() {
            let cut = self.tail.len().saturating_sub(BODY_TAIL);
            let from = memchr::memchr(b'\n', &self.tail[cut..]).map_or(cut, |p| cut + p + 1);
            self.body.extend_from_slice(b"...[cut]...\n");
            self.body.extend_from_slice(&self.tail[from..]);
            self.tail.clear();
        }
        let level = if !matches!(self.trace, Trace::None | Trace::Pem | Trace::PemDone) && self.level == Level::Unknown
        {
            Level::Error
        } else {
            self.level
        };
        let mut fields: [(&[u8], &[u8]); 10] = [(b"", b""); 10];
        let mut n = 0;
        let mut add = |k, v| {
            if n < fields.len() {
                fields[n] = (k, v);
                n += 1;
            }
        };
        let inline = self.access.is_empty();
        if inline {
            text::pairs(&self.head, add);
        } else {
            text::access_fields(&self.access, &mut add);
        }
        emit(Event {
            origin: self.place.map(|p| (p, &self.origin[..])),
            fields: &fields[..n],
            inline,
            access: (!inline).then_some(&self.access[..]),
            ts: self.ts,
            zoned: self.zoned,
            level,
            head: &self.head,
            body: self.body.strip_suffix(b"\n").unwrap_or(&self.body),
            json: None,
            line: self.line,
            exact: self.exact,
        });
    }

    fn append(&mut self, line: &[u8]) {
        self.body_lines += 1;
        if self.body.len() + line.len() <= BODY_HEAD && self.tail.is_empty() {
            self.body.extend_from_slice(line);
            self.body.push(b'\n');
            return;
        }
        self.tail.extend_from_slice(line);
        self.tail.push(b'\n');
        if self.tail.len() > 4 * BODY_TAIL + MAX_TEXT {
            let cut = self.tail.len() - BODY_TAIL;
            self.tail.drain(..cut);
        }
    }

    fn push_text(&mut self, line: &[u8], outer_ts: Option<i64>, emit: &mut impl FnMut(Event)) {
        if !self.redact {
            return self.push_line(line, outer_ts, emit);
        }
        // The name of a secret can stand on the line before its value. Indented lines
        // are joined to their event and searched together with it.
        let mut before = std::mem::take(&mut self.before);
        if let Some((own, lines)) = self.below.take() {
            let h = text::parse(line.trim_ascii_start(), &mut { 2000 });
            let deeper = indent(line) > own && !line.trim_ascii().is_empty();
            if deeper && lines < MAX_SECRET_LINES && h.ts.is_none() && h.msg == 0 && !redact::explains(line) {
                self.below = Some((own, lines + 1));
                return self.push_line(&[&line[..indent(line)], redact::REDACTED].concat(), outer_ts, emit);
            }
        }
        let mut clean = None;
        let near = line.first().is_some_and(|&b| b > b' ') && !before.is_empty();
        if near && redact::may_continue(&before, line) && !opens_key(&before) {
            before.drain(..text::own_text(&before));
            let h = text::parse(line, &mut { 2000 });
            if h.ts.is_none() && h.msg == 0 && h.access.is_none() {
                let joined = |lines: &[&[u8]]| redact::redact_joined(lines)?.pop();
                clean = joined(&[&before, line]).filter(|c| c != line);
                // What the line hides by itself is hidden with its event. Hiding "api_keys = [" or "password: |" here would
                // show the lines below.
                clean = clean.filter(|c| redact::redact_lines(&[b"", line]).pop().as_ref() != Some(c));
                let open = line.trim_ascii_end().last().is_some_and(|b| b":|>-+[{(=".contains(b));
                if open && redact::names_value(line) {
                    let probe = b"  \"x7Q\"";
                    let found = joined(&[&before, line, probe]);
                    self.below = found.is_some_and(|f| f != probe).then_some((0, 0));
                }
            }
        }
        match &clean {
            Some(c) if c == redact::SWALLOWED => self.push_line(redact::REDACTED, outer_ts, emit),
            Some(c) => self.push_line(c, outer_ts, emit),
            None => self.push_line(line, outer_ts, emit),
        }
        before.clear();
        before.extend_from_slice(line);
        self.before = before;
    }

    fn push_line(&mut self, line: &[u8], outer_ts: Option<i64>, emit: &mut impl FnMut(Event)) {
        if line.iter().all(|&b| b <= b' ') {
            // A blank line ends plain continuations but not a trace.
            self.listed.clear();
            self.blank = true;
            if self.trace == Trace::None {
                self.flush(emit);
            }
            return;
        }
        let blank = std::mem::take(&mut self.blank);
        // The common case first: a line that starts like a normal log line.
        let first = line[0];
        let quick = first.is_ascii_digit() && self.trace == Trace::None;
        if std::mem::take(&mut self.announced) && self.active && !blank && line.starts_with(b"    ") {
            // One message must not differ from another only in its second line.
            self.head.push(b' ');
            self.head.extend_from_slice(line.trim_ascii_start());
            if self.redact && redact::opens_structure(line) {
                self.secret = Some((indent(line), 0));
            }
            return;
        }
        if self.active && self.in_secret(line) {
            self.append(line);
            return;
        }
        if self.active && !quick {
            // Collectors may stamp every line of a trace.
            let rest = strip_stamp(line, &mut self.year);
            if let Some(next) = self.continues(line, rest, blank) {
                self.append(if rest.len() < line.len() { rest } else { line });
                self.trace = next;
                if self.redact && next == Trace::None && redact::opens_structure(line) {
                    self.secret = Some((indent(line), 0));
                }
                return;
            }
        } else if self.active {
            let rest = strip_stamp(line, &mut self.year);
            // "10:00:01 #1 ERROR x" after an INFO event is no stack frame.
            if rest.len() < line.len() && (self.level >= Level::Warn || self.level == Level::Unknown) {
                if let Some(next) = strong_frame(rest) {
                    self.append(rest);
                    self.trace = next;
                    return;
                }
            }
        }
        self.flush(emit);
        let mut whole = std::mem::take(&mut self.taken);
        let line = if whole.is_empty() {
            line
        } else {
            whole.extend_from_slice(line);
            &whole
        };
        let first = line[0];
        let h = text::parse(line, &mut self.year);
        self.active = true;
        self.stamped = h.ts.is_some();
        self.ts = h.ts.or(outer_ts);
        // Collectors always write the offset.
        self.zoned = if h.ts.is_some() { h.zoned } else { outer_ts.is_some() };
        self.level = h.level;
        self.line = self.line_no;
        self.body.clear();
        self.body_lines = 0;
        self.head.clear();
        self.exact = false;
        self.access.clear();
        self.origin.clear();
        match h.host {
            Some(host) if self.now_place.is_none() => {
                self.place = Some("host");
                self.origin.extend_from_slice(host);
            }
            _ => {
                self.place = self.now_place;
                self.origin.extend_from_slice(&self.now);
            }
        }
        if let Some((method, path, status)) = h.access {
            for part in [method, b" ", path, b" -> ", status] {
                self.head.extend_from_slice(part);
            }
            self.exact = h.level >= Level::Warn;
            // Telling fields apart can part a secret from its name, so the line is
            // searched first, unless its fields are only numbers and addresses.
            let mut words = false;
            if self.redact {
                let harmless = |b: &u8| b.is_ascii_digit() || matches!(b, b'.' | b':' | b'-' | b'"');
                text::access_fields(line, |k, v| words |= k != b"client" && !v.iter().all(harmless));
            }
            let clean = if words { redact::redact_line(line) } else { Cow::Borrowed(line) };
            self.access.extend_from_slice(&clean);
        } else {
            let msg = &line[h.msg..];
            let msg = if msg.is_empty() { line } else { msg };
            if first == b' ' && !self.listed.is_empty() && text::lint_finding(msg).is_some() {
                self.head.extend_from_slice(&self.listed);
                self.head.push(b':');
            } else {
                self.listed.clear();
                if h.ts.is_none() && file_name(line) {
                    self.listed.extend_from_slice(line);
                }
            }
            self.head.extend_from_slice(msg);
        }
        self.trace = opens_trace(&self.head);
        self.announced = text::dotnet_header(line).is_some();
        self.secret = (self.redact && redact::opens_structure(line)).then(|| (indent(line), 0));
    }

    /// The members of a structure that belongs to a secret stay with it down to
    /// its last bracket, also "error: None". Whatever is no member ends it.
    fn in_secret(&mut self, line: &[u8]) -> bool {
        let Some((own, lines)) = self.secret.take() else {
            return false;
        };
        let body = line.trim_ascii_start();
        let deeper = indent(line) > own;
        if !deeper {
            return indent(line) == own && matches!(body[0], b')' | b'}' | b']');
        }
        let h = text::parse(body, &mut { 2000 });
        if lines >= MAX_SECRET_LINES || h.ts.is_some() || text::states_level(body) || strong_frame(line).is_some() {
            return false;
        }
        // It can still be an error.
        self.level = self.level.max(h.level);
        self.secret = Some((own, lines + 1));
        true
    }

    /// Whether `line` belongs to the current event, and the state after it.
    /// `rest` is the line without a leading timestamp.
    fn continues(&self, line: &[u8], rest: &[u8], blank: bool) -> Option<Trace> {
        use Trace::*;
        let stamped = rest.len() < line.len();
        let indented = matches!(rest[0], b' ' | b'\t');
        let body = rest.trim_ascii_start();
        if let Some(next) = strong_frame(rest).filter(|_| self.trace != Pem) {
            if blank && self.trace == None {
                return Option::None;
            }
            return Some(match self.trace {
                Pem | PemDone | Python | Node | Go | Rust => self.trace,
                _ => next,
            });
        }
        match self.trace {
            Python => {
                if indented {
                    return Some(Python);
                }
                // The exception itself: "ValueError: bad input", "socket.timeout".
                return (!stamped || text::exception_header(rest).is_some()).then_some(PythonDone);
            }
            PythonDone => {
                if rest.starts_with(b"During handling of the above exception")
                    || rest.starts_with(b"The above exception was the direct cause")
                {
                    return Some(PythonChain);
                }
                if blank {
                    return Option::None;
                }
            }
            PythonChain => {
                return rest.starts_with(b"Traceback (most recent call last)").then_some(Python);
            }
            // A key block must stay in one piece so that it can be redacted.
            // Anything else ends it, or one stray marker would swallow the log.
            Pem => {
                if self.body_lines >= MAX_KEY_LINES || !key_line(rest) {
                    return Option::None;
                }
                return Some(if rest.starts_with(b"-----") { PemDone } else { Pem });
            }
            PemDone => return Option::None,
            Go => {
                if go_line(rest) || indented {
                    return Some(Go);
                }
                return Option::None;
            }
            RustMessage => {
                // The panic message, unless it is plainly the next log line.
                let own = (stamped || self.level != Level::Unknown)
                    && text::parse(rest, &mut { 2000 }).level != Level::Unknown;
                return (!blank && !own).then_some(Rust);
            }
            Rust => {
                if rest.starts_with(b"note: ") || rest.starts_with(b"stack backtrace:") {
                    return Some(Rust);
                }
            }
            Node => {
                if text::exception_header(rest).is_some() && !stamped
                    || body.starts_with(b"}")
                    || body == b"^"
                    || rest.starts_with(b"Node.js v")
                {
                    return Some(Node);
                }
            }
            Generic => {
                if body.starts_with(b"}") && !blank {
                    return Some(Generic);
                }
            }
            None => {}
        }
        if blank {
            // Only a trace survives a blank line, and only through the rules above.
            return Option::None;
        }
        if rest.starts_with(b"Traceback (most recent call last)") {
            return (self.level >= Level::Warn && self.body_lines == 0 && !self.exact).then_some(Python);
        }
        if indented && !stamped {
            if self.trace != None {
                return Some(self.trace);
            }
            // An indented line that carries its own level or time is a new event.
            let own = text::parse(body, &mut { 2000 });
            if own.ts.is_some()
                || own.msg > 0
                || text::lint_finding(body).is_some()
                || self.body_lines >= MAX_PLAIN_CONTINUATION
            {
                return Option::None;
            }
            return Some(None);
        }
        // "2026-… ERROR request failed" followed by a bare "java.io.IOException: …".
        if self.stamped
            && !stamped
            && (self.level >= Level::Warn || self.level == Level::Unknown)
            && self.body_lines == 0
            && !self.exact
            && text::exception_header(rest).is_some()
        {
            return Some(Generic);
        }
        if self.level >= Level::Error && !stamped && goroutine(rest) {
            return Some(Go);
        }
        Option::None
    }

    /// Returns false when the line is not usable JSON.
    fn push_json(&mut self, line: &[u8], emit: &mut impl FnMut(Event)) -> bool {
        #[derive(Default)]
        struct Fields<'a> {
            msg: Option<(u8, &'a [u8])>,
            level: Option<&'a [u8]>,
            letter: Option<&'a [u8]>,
            attr: Option<&'a [u8]>,
            ts: Option<&'a [u8]>,
            err: Option<&'a [u8]>,
            stack: Option<&'a [u8]>,
            status: Option<&'a [u8]>,
            stream: bool,
            log: Option<&'a [u8]>,
        }
        let mut f = Fields::default();
        let mut fields: [(&[u8], &[u8]); 16] = [(b"", b""); 16];
        let mut n = 0;
        let complete = json::scan_object(line, |k, v| {
            if v == b"null" || v == b"\"\"" {
                return;
            }
            match k {
                b"message" | b"msg" | b"@m" => set_msg(&mut f.msg, 0, v),
                b"@mt" | b"text" | b"event" | b"body" | b"short_message" => set_msg(&mut f.msg, 1, v),
                b"log" => f.log = Some(v),
                b"stream" => f.stream = true,
                b"level" | b"lvl" | b"severity" | b"loglevel" | b"levelname" | b"log.level" | b"@l" | b"level_name"
                | b"Level" | b"severity_text" => f.level = Some(v),
                b"timestamp" | b"ts" | b"time" | b"@timestamp" | b"@t" | b"datetime" | b"date" | b"t" => f.ts = Some(v),
                b"s" if v.len() <= 4 => f.letter = Some(v),
                b"err" | b"error" | b"exception" | b"exc" | b"@x" | b"error.message" => f.err = Some(v),
                b"stack" | b"stack_trace" | b"stacktrace" | b"exc_info" | b"traceback" | b"error.stack_trace"
                | b"error.stack" | b"stackTrace" | b"exc_text" => f.stack = Some(v),
                b"status" | b"statusCode" | b"status_code" | b"http_status" => f.status = Some(v),
                _ if text::tracks_one_event(k) => {}
                _ => {
                    if k == b"attr" && v[0] == b'{' {
                        f.attr = Some(v);
                    }
                    if n < fields.len() && v.len() <= 240 && k.len() <= MAX_KEY {
                        fields[n] = (k, v);
                        n += 1;
                    }
                }
            }
        });
        if fields[..n].iter().any(|f| redact::is_value(f.0)) && redact::names_secret(line) {
            fields[..n].iter_mut().filter(|f| redact::is_value(f.0)).for_each(|f| f.1 = redact::REDACTED);
        }
        if !complete && f.msg.is_none() && f.level.is_none() {
            return false;
        }
        // MongoDB: {"t":{"$date":"..."},"s":"E","msg":"...","attr":{"error":...}}
        let mongo = f.ts.filter(|raw| raw[0] == b'{').and_then(|raw| {
            let mut date = None;
            json::scan_object(raw, |k, v| date = date.or((k == b"$date").then_some(v)));
            date
        });
        if mongo.is_some() {
            f.ts = mongo;
            f.err = f.err.or_else(|| {
                let mut found = None;
                json::scan_object(f.attr?, |k, v| {
                    if matches!(k, b"error" | b"err" | b"errmsg" | b"reason") && v.len() > 2 {
                        found = found.or(Some(v));
                    }
                });
                found
            });
        }
        let ts = f.ts.and_then(|raw| {
            let v = json::decode(raw);
            let written = time::parse(&v, &mut self.year).map(|(t, n)| (t, time::zoned(&v, n)));
            written.or_else(|| time::from_epoch(&v).map(|t| (t, true)))
        });
        let (ts, zoned) = (ts.map(|t| t.0), ts.is_some_and(|t| t.1));
        if let (Some(inner), true) = (f.log, f.stream) {
            // Docker json-file driver: the real line is inside "log".
            let inner = json::decode(inner);
            let mut ansi = Vec::new();
            for l in inner.strip_suffix(b"\n").unwrap_or(&inner).split(|&b| b == b'\n') {
                let l = lines::strip_ansi(l, &mut ansi);
                if !(l.first() == Some(&b'{') && !l.starts_with(b"{\"log\":") && self.push_json(l, emit)) {
                    self.push_text(&shorten(l, self.redact), ts, emit);
                }
            }
            return true;
        }
        // Another process may write JSON in the middle of a trace; keep the trace open.
        if self.trace == Trace::None {
            self.flush(emit);
        }

        let letter = f.letter.filter(|_| mongo.is_some()).and_then(|raw| match json::unquote(raw) {
            [b'F'] => Some(Level::Fatal),
            [b'E'] => Some(Level::Error),
            [b'W'] => Some(Level::Warn),
            [b'I'] => Some(Level::Info),
            [b'D', ..] => Some(Level::Debug),
            _ => None,
        });
        let mut level = letter.or_else(|| {
            let raw = f.level?;
            let v = json::decode(raw);
            Level::from_word(&v).or_else(|| std::str::from_utf8(&v).ok()?.parse().ok().and_then(Level::from_number))
        });
        let mut msg = match f.msg.map(|m| m.1).or(f.log) {
            Some(raw) => json::decode(raw),
            None => Cow::Borrowed(&b""[..]),
        };
        let mut stack = f.stack.map(json::decode);
        let mut err = Cow::Borrowed(&b""[..]);
        if let Some(raw) = f.err.filter(|r| !matches!(r[..], [b'f', ..] | [b't', ..])) {
            if raw[0] == b'{' {
                let (mut ty, mut m) = (None, None);
                json::scan_object(raw, |k, v| match k {
                    b"type" | b"name" | b"class" | b"code" | b"codeName" | b"kind" if ty.is_none() => ty = Some(v),
                    b"message" | b"msg" | b"errmsg" => m = Some(v),
                    b"stack" | b"stack_trace" | b"stacktrace" | b"trace" if v[0] == b'"' => {
                        stack = Some(json::decode(v))
                    }
                    _ => {}
                });
                let mut text = ty.map(json::decode).unwrap_or_default().into_owned();
                if let Some(m) = m {
                    if !text.is_empty() {
                        text.extend_from_slice(b": ");
                    }
                    text.extend_from_slice(&json::decode(m));
                }
                err = Cow::Owned(text);
            } else {
                err = json::decode(raw);
                if memchr::memchr(b'\n', &err).is_some() && stack.is_none() {
                    stack = Some(std::mem::take(&mut err));
                }
            }
        }
        if msg.is_empty() && err.is_empty() && stack.is_none() {
            msg = Cow::Borrowed(line);
        }
        // A multi-line message carries its own trace.
        let mut msg_body: &[u8] = b"";
        let mut head: &[u8] = &msg;
        if let Some(p) = memchr::memchr(b'\n', &msg) {
            head = &msg[..p];
            msg_body = &msg[p + 1..];
        }
        let mut joined = Vec::new();
        if !err.is_empty() && memchr::memmem::find(head, &err).is_none() {
            joined.extend_from_slice(head);
            if !head.is_empty() {
                joined.extend_from_slice(b": ");
            }
            joined.extend_from_slice(err.split(|&b| b == b'\n').next().unwrap_or(b""));
        }
        if let Some(status) = f.status.map(json::decode) {
            if status.len() == 3 && status.iter().all(u8::is_ascii_digit) {
                if joined.is_empty() {
                    joined.extend_from_slice(head);
                }
                joined.extend_from_slice(b" status=");
                joined.extend_from_slice(&status);
                if status[0] == b'5' && level.is_none_or(|l| l < Level::Error) {
                    level = Some(Level::Error);
                }
            }
        }
        if !joined.is_empty() {
            head = &joined;
        }
        let body: Cow<[u8]> = match &stack {
            Some(s) if s[..] != *b"[]" => {
                if head.is_empty() {
                    head = s.split(|&b| b == b'\n').next().unwrap_or(b"");
                }
                Cow::Borrowed(&s[..])
            }
            _ => Cow::Borrowed(msg_body),
        };
        let level = level.unwrap_or_else(|| {
            let inferred = text::parse(head, &mut { 2000 }).level;
            if stack.is_some() {
                inferred.max(Level::Error)
            } else {
                inferred
            }
        });
        emit(Event {
            ts,
            zoned,
            inline: false,
            access: None,
            level,
            head: &shorten(head, self.redact),
            body: &shorten(&body, self.redact),
            json: Some(line),
            line: self.line_no,
            exact: false,
            origin: self.now_place.map(|p| (p, &self.now[..])),
            fields: &fields[..n],
        });
        true
    }
}

fn indent(line: &[u8]) -> usize {
    line.iter().take_while(|b| matches!(b, b' ' | b'\t')).count()
}

/// `/app/src/a.js` or `src/a.vue`, and nothing else.
fn file_name(line: &[u8]) -> bool {
    line.len() < 300
        && line.contains(&b'/')
        && line.iter().rev().take(12).any(|&b| b == b'.')
        && !line.iter().any(|b| b.is_ascii_whitespace() || matches!(b, b':' | b'=' | b'"'))
}

/// Keeps the candidate with the lowest rank.
fn set_msg<'a>(slot: &mut Option<(u8, &'a [u8])>, rank: u8, value: &'a [u8]) {
    if slot.is_none_or(|(r, _)| rank < r) {
        *slot = Some((rank, value));
    }
}

/// Removes the timestamp that a log collector put in front of every line:
/// the CRI format (`<ts> stdout F `), `kubectl logs --timestamps`, GitHub
/// Actions. The last two are told apart from an application's own timestamp by
/// their sub-microsecond digits.
pub(crate) fn collector_stamp<'a>(line: &'a [u8], year: &mut i32) -> (&'a [u8], Option<i64>) {
    if line.len() < 21 || line[10] != b'T' || !line[0].is_ascii_digit() {
        return (line, None);
    }
    let Some((ts, n)) = time::parse(line, year) else {
        return (line, None);
    };
    let rest = &line[n..];
    for cri in [&b" stdout F"[..], b" stderr F", b" stdout P", b" stderr P"] {
        if let Some(r) = rest.strip_prefix(cri) {
            return (r.strip_prefix(b" ").unwrap_or(r), Some(ts));
        }
    }
    let precise = line[19] == b'.' && line[20..n].iter().take_while(|b| b.is_ascii_digit()).count() >= 7;
    if precise {
        (rest.strip_prefix(b" ").unwrap_or(rest), Some(ts))
    } else {
        (line, None)
    }
}

fn strip_stamp<'a>(line: &'a [u8], year: &mut i32) -> &'a [u8] {
    if !(line[0].is_ascii_digit() || line[0] == b'[') {
        return line;
    }
    let s = line.strip_prefix(b"[").unwrap_or(line);
    match time::parse(s, year) {
        Some((_, n)) => {
            let mut rest = &s[n..];
            for cri in [&b" stdout F "[..], b" stderr F "] {
                if let Some(r) = rest.strip_prefix(cri) {
                    return if r.is_empty() { line } else { r };
                }
            }
            if let Some((_, _, message)) = text::logcat(rest) {
                rest = &rest[message..];
            }
            rest = rest.strip_prefix(b"]").unwrap_or(rest);
            rest = rest.strip_prefix(b" ").unwrap_or(rest);
            if rest.is_empty() {
                line
            } else {
                rest
            }
        }
        None => line,
    }
}

/// Lines that can only be part of a stack trace, whatever came before.
fn strong_frame(rest: &[u8]) -> Option<Trace> {
    let indented = matches!(rest[0], b' ' | b'\t');
    let s = rest.trim_ascii_start();
    match s.first()? {
        b'a' if indented && s.starts_with(b"at ") => Some(Trace::Generic),
        b'C' if s.starts_with(b"Caused by: ") => Some(Trace::Generic),
        b'S' if s.starts_with(b"Suppressed: ") && indented => Some(Trace::Generic),
        b'S' if s == b"Stack trace:" => Some(Trace::Generic),
        // Lua
        b's' if s.starts_with(b"stack traceback:") => Some(Trace::Generic),
        b'.' if indented && s.starts_with(b"... ") => Some(Trace::Generic),
        b'#' if s.len() > 3 && s[1].is_ascii_digit() => {
            let n = 1 + s[1..].iter().take_while(|b| b.is_ascii_digit()).count();
            (s.get(n) == Some(&b' ')).then_some(Trace::Generic)
        }
        // Ruby. "from m13.cpp:1:" is the include path of a C++ compiler.
        b'f' if indented && s.starts_with(b"from ") && memchr::memmem::find(s, b":in ").is_some() => {
            Some(Trace::Generic)
        }
        b'F' if indented && s.starts_with(b"File \"") => Some(Trace::Python),
        _ => None,
    }
}

fn goroutine(s: &[u8]) -> bool {
    s.starts_with(b"goroutine ") && s.get(10).is_some_and(u8::is_ascii_digit)
}

fn go_line(s: &[u8]) -> bool {
    goroutine(s)
        || s.starts_with(b"[signal ")
        || s.starts_with(b"created by ")
        || s.starts_with(b"exit status ")
        || s.starts_with(b"panic: ")
        || s.starts_with(b"runtime stack:")
        || s.starts_with(b"runtime.")
        // main.(*Server).handle(0xc000010000, {0x1, 0x2})
        || s.ends_with(b")")
            && s.iter().take_while(|&&b| b != b'(' && b != b' ').any(|&b| b == b'.')
            && memchr::memchr(b' ', &s[..memchr::memchr(b'(', s).unwrap_or(0)]).is_none()
}

/// Whether a PEM block starts in this line and does not end in it.
pub(crate) fn opens_key(s: &[u8]) -> bool {
    let Some(p) = memchr::memmem::rfind(s, b"-----BEGIN ") else {
        return false;
    };
    let label = &s[p + 11..];
    let n = label.iter().take(64).take_while(|&&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ').count();
    label[n..].starts_with(b"-----") && memchr::memmem::find(label, b"-----END").is_none()
}

/// A line inside a PEM block, or its end: base64, or a header like `DEK-Info: …`.
pub(crate) fn key_line(s: &[u8]) -> bool {
    let s = s.trim_ascii();
    s.starts_with(b"-----END ")
        || [&b"Proc-Type: "[..], b"DEK-Info: ", b"Comment: ", b"Version: "].iter().any(|h| s.starts_with(h))
        || s.len() <= 200 && s.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

/// Cuts long text to a workable size. Secrets go first: the cut could separate
/// one from the name that gives it away.
fn shorten(s: &[u8], redact: bool) -> Cow<'_, [u8]> {
    if s.len() <= MAX_TEXT {
        return Cow::Borrowed(s);
    }
    let clean = if redact { redact::redact_line(s) } else { Cow::Borrowed(s) };
    let mut buf = Vec::new();
    Cow::Owned(clip_middle(&clean, MAX_TEXT, &mut buf).to_vec())
}

fn opens_trace(head: &[u8]) -> Trace {
    let s = head;
    if opens_key(s) {
        return Trace::Pem;
    }
    match s.first() {
        Some(b'T') if s.starts_with(b"Traceback (most recent call last)") => Trace::Python,
        Some(b'p') if s.starts_with(b"panic: ") => Trace::Go,
        Some(b'f') if s.starts_with(b"fatal error: ") => Trace::Go,
        Some(b'g') if goroutine(s) => Trace::Go,
        Some(b't') if s.starts_with(b"thread '") && memchr::memmem::find(s, b"' panicked at").is_some() => {
            Trace::RustMessage
        }
        Some(b'/' | b'f' | b'n') if node_location(s) => Trace::Node,
        Some(b) if b.is_ascii_uppercase() => {
            if text::exception_header(s).is_some() && !s.contains(&b'.') || s.starts_with(b"Uncaught ") {
                Trace::Node
            } else if s.starts_with(b"Exception in thread") || s.starts_with(b"Unhandled exception") {
                Trace::Generic
            } else {
                Trace::None
            }
        }
        _ => Trace::None,
    }
}

/// `/app/server.js:10` alone on a line starts a Node crash report.
fn node_location(s: &[u8]) -> bool {
    let Some(colon) = memchr::memrchr(b':', s) else {
        return false;
    };
    let file = &s[..colon];
    colon + 1 < s.len()
        && s[colon + 1..].iter().all(u8::is_ascii_digit)
        && !file.contains(&b' ')
        && ([&b".js"[..], b".ts", b".mjs", b".cjs"].iter().any(|e| file.ends_with(e)) || file.starts_with(b"node:"))
}
