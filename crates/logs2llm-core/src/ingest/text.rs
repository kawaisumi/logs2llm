//! Finds the timestamp, the level and the message in a line of plain text.

use super::time;
use crate::Level;
use memchr::memmem;
use std::cell::OnceCell;

#[derive(Clone, Copy, Debug)]
pub struct Header<'a> {
    pub ts: Option<i64>,
    /// The time states its offset from UTC.
    pub zoned: bool,
    pub level: Level,
    /// Start of the message within the line.
    pub msg: usize,
    /// Set for web server access logs: method, path and status.
    pub access: Option<(&'a [u8], &'a [u8], &'a [u8])>,
    /// Host name of a syslog line.
    pub host: Option<&'a [u8]>,
}

/// A place in front of a line: ("pod", name).
pub type Origin<'a> = Option<(&'static str, &'a [u8])>;

/// Drops what container tools put in front of every line: `api-1  | ` from
/// docker compose, `[pod/name/container] ` from `kubectl logs --prefix`.
pub fn strip_container_prefix(line: &[u8]) -> (&[u8], Origin<'_>) {
    if line.starts_with(b"[pod/") {
        if let Some(p) = memchr::memchr(b']', line) {
            let rest = &line[p + 1..];
            let pod = line[5..p].split(|&b| b == b'/').next();
            return (rest.strip_prefix(b" ").unwrap_or(rest), pod.map(|n| ("pod", n)));
        }
    }
    if !line.first().is_some_and(u8::is_ascii_alphanumeric) {
        return (line, None);
    }
    let name =
        line.iter().take(64).position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))).unwrap_or(0);
    let pad = line[name..].iter().take_while(|&&b| b == b' ').count();
    if name > 0 && pad > 0 && line[name + pad..].starts_with(b"| ") {
        return (&line[name + pad + 2..], Some(("container", &line[..name])));
    }
    (line, None)
}

fn word_len(s: &[u8]) -> usize {
    s.iter().take_while(|b| b.is_ascii_alphabetic()).count()
}

/// Skips `time=`, `ts=`, `level=` and similar logfmt keys at the start of `s`.
fn logfmt_key(s: &[u8]) -> usize {
    const KEYS: [&[u8]; 8] = [b"timestamp=", b"time=", b"ts=", b"t=", b"level=", b"lvl=", b"severity=", b"loglevel="];
    if !matches!(s.first(), Some(b't' | b'l' | b's')) {
        return 0;
    }
    KEYS.iter().find(|k| s.starts_with(k)).map_or(0, |k| k.len())
}

/// Level markers of tools that do not write a plain level word.
const MARKERS: &[(&str, Level)] = &[
    ("##[error]", Level::Error),
    ("##[warning]", Level::Warn),
    ("::error", Level::Error),
    ("::warning", Level::Warn),
    ("npm error", Level::Error),
    ("npm ERR!", Level::Error),
    ("npm warn", Level::Warn),
    ("npm WARN", Level::Warn),
];
/// Level words in other languages, as they appear in brackets or before a space.
const NATIVE: &[(&str, Level)] = &[
    ("致命", Level::Fatal),
    ("嚴重", Level::Fatal),
    ("严重", Level::Fatal),
    ("치명", Level::Fatal),
    ("錯誤", Level::Error),
    ("错误", Level::Error),
    ("異常", Level::Error),
    ("异常", Level::Error),
    ("エラー", Level::Error),
    ("오류", Level::Error),
    ("에러", Level::Error),
    ("警告", Level::Warn),
    ("경고", Level::Warn),
    ("資訊", Level::Info),
    ("信息", Level::Info),
    ("訊息", Level::Info),
    ("情報", Level::Info),
    ("정보", Level::Info),
    ("除錯", Level::Debug),
    ("偵錯", Level::Debug),
    ("調試", Level::Debug),
    ("调试", Level::Debug),
    ("デバッグ", Level::Debug),
    ("디버그", Level::Debug),
];

/// Reads a level word in another language. It counts only as a label, in
/// brackets or in front of a colon or space, never inside a sentence.
fn native_level(rest: &[u8]) -> Option<(Level, usize)> {
    if *rest.first()? < 0xE0 {
        return None;
    }
    let (word, level) = NATIVE.iter().find(|(w, _)| rest.starts_with(w.as_bytes()))?;
    let after = &rest[word.len()..];
    let label = matches!(after.first(), None | Some(b']' | b')' | b':' | b' ' | b'|'))
        || ["：", "】", "］"].iter().any(|p| after.starts_with(p.as_bytes()));
    label.then_some((*level, word.len()))
}

/// Levels that Android and Ruby write as one letter.
fn letter(b: u8) -> Option<Level> {
    Some(match b {
        b'V' => Level::Trace,
        b'D' => Level::Debug,
        b'I' => Level::Info,
        b'W' => Level::Warn,
        b'E' => Level::Error,
        b'F' | b'A' => Level::Fatal,
        _ => return None,
    })
}

/// What `adb logcat` writes behind the time: ` 1412  1460 E Tag: x`, or
/// `E/Tag( 1412): x`. Returns the level, the start of the tag and of the message.
pub fn logcat(s: &[u8]) -> Option<(Level, usize, usize)> {
    let blank = |from: usize| from + s[from..].iter().take(16).take_while(|b| **b == b' ').count();
    let digits = |from: usize| from + s[from..].iter().take(8).take_while(|b| b.is_ascii_digit()).count();
    let near = &s[..s.len().min(160)];
    let mut at = blank(0);
    if let Some((level, b'/')) = s.get(at).and_then(|b| letter(*b)).zip(s.get(at + 1).copied()) {
        let open = at + memchr::memchr(b'(', &near[at..])?;
        let close = digits(blank(open + 1));
        let id = s[open + 1..close].iter().any(u8::is_ascii_digit);
        return (id && s[close..].starts_with(b"):")).then(|| (level, at + 2, blank(close + 2)));
    }
    // The numbers of the process and the thread, sometimes after a user.
    for n in 0..3 {
        let end = digits(at);
        if end == at || s.get(end) != Some(&b' ') {
            return None;
        }
        at = blank(end);
        if n > 0 {
            if let Some(level) = s.get(at).and_then(|b| letter(*b)).filter(|_| s.get(at + 1) == Some(&b' ')) {
                let tag = at + 2;
                let name = near.get(tag..)?.iter().take_while(|b| !matches!(b, b' ' | b':')).count();
                let colon = blank(tag + name);
                return (name > 0 && s.get(colon) == Some(&b':')).then(|| (level, tag, blank(colon + 1)));
            }
        }
    }
    None
}

/// Android writes the lines of one message as entries with the same time, process
/// and tag. When `line` goes on with the message of the line `before`, returns
/// where its text begins. Only text that no message begins with counts, or an
/// entry of the same millisecond would lose its level.
pub fn same_message(before: &[u8], line: &[u8]) -> Option<usize> {
    // The time down to the millisecond, or the level and a short tag.
    let same = if line.get(1) == Some(&b'/') { 6 } else { 18 };
    if line.len() < same || before.get(..same)? != &line[..same] {
        return None;
    }
    let start = android_text(line)?;
    let goes_on = matches!(line.get(start)?, b' ' | b'\t' | b'-' | b'"' | b'\'' | b'}' | b']' | b')' | b'<');
    // The value to a "name: password" in the entry before.
    let goes_on = goes_on || line[start..].starts_with(b"value:");
    (goes_on && before.starts_with(&line[..start])).then_some(start)
}

/// Where the text of an Android entry begins, with its indentation.
pub fn android_text(line: &[u8]) -> Option<usize> {
    let near = &line[..line.len().min(240)];
    let stamp = time::parse(near, &mut { time::NO_YEAR }).map_or(0, |t| t.1);
    let mut start = stamp + logcat(&near[stamp..])?.2;
    while start >= 2 && line[start - 2..start] == *b"  " {
        start -= 1;
    }
    Some(start)
}

/// Monolog, the logger of Laravel and Symfony: `production.ERROR: x`. Returns
/// the level and the start of the message.
fn monolog(s: &[u8]) -> Option<(Level, usize)> {
    let from = s.iter().take(2).take_while(|b| **b == b' ').count();
    let channel =
        s[from..].iter().take(48).take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')).count();
    let word = from + channel + 1;
    if channel == 0 || s.get(word - 1) != Some(&b'.') {
        return None;
    }
    let n = s[word..].iter().take(14).take_while(|b| b.is_ascii_uppercase()).count();
    let level = Level::from_word(&s[word..word + n])?;
    s[word + n..].starts_with(b":").then_some((level, word + n + 1))
}

/// The first of two lines that the console logger of .NET writes:
/// `fail: Shop.Api.Worker[0]`. The message follows, indented.
pub fn dotnet_header(line: &[u8]) -> Option<Level> {
    if line.get(4) != Some(&b':') || line.get(5) != Some(&b' ') || line.last() != Some(&b']') || line.len() > 300 {
        return None;
    }
    let level = match &line[..4] {
        b"trce" => Level::Trace,
        b"dbug" => Level::Debug,
        b"info" => Level::Info,
        b"warn" => Level::Warn,
        b"fail" => Level::Error,
        b"crit" => Level::Fatal,
        _ => return None,
    };
    let open = memchr::memrchr(b'[', line)?;
    let id = &line[open + 1..line.len() - 1];
    let name = &line[6..open];
    (!id.is_empty() && !name.is_empty() && !name.contains(&b' ') && id.iter().all(|b| b.is_ascii_digit() || *b == b'-'))
        .then_some(level)
}

/// Where a message begins behind the name of a logger: `ShopSvc: - name: x`, when
/// it is a list, or `Shop.Worker[0] x`. Zero when there is none.
pub fn message_start(head: &[u8]) -> usize {
    let near = &head[..head.len().min(302)];
    let logger = near.iter().take_while(|b| **b != b' ').count();
    if near[..logger].ends_with(b"]") {
        let id = near[..logger - 1].iter().rev().take_while(|b| b.is_ascii_digit()).count();
        if id > 0 && near[..logger - 1 - id].ends_with(b"[") {
            return (logger + 1).min(near.len());
        }
    }
    memmem::find(&near[..near.len().min(100)], b": - ").map_or(0, |p| p + 2)
}

/// Where the text of a line begins behind everything that its writer put in
/// front, so that a secret below it is found as if nothing were in front.
pub fn own_text(line: &[u8]) -> usize {
    if dotnet_header(line).is_some() {
        return line.len();
    }
    if let Some(start) = android_text(line) {
        return start;
    }
    // Indentation belongs to the text.
    let start = if line.first().is_some_and(|b| *b > b' ') { parse(line, &mut { time::NO_YEAR }).msg } else { 0 };
    start + message_start(&line[start..])
}

/// Lines of loggers that put something else than a time or a level first.
fn special<'a>(line: &'a [u8], year: &mut i32) -> Option<Header<'a>> {
    let header = |ts: Option<i64>, level, msg| Header { ts, zoned: false, level, msg, access: None, host: None };
    match line {
        // Ruby: "E, [2026-12-26T13:00:01.819477 #41] ERROR -- : x"
        [first @ (b'D' | b'I' | b'W' | b'E' | b'F' | b'A' | b'U'), b',', b' ', b'[', ..] => {
            let (ts, n) = time::parse(&line[4..], year)?;
            let near = &line[..line.len().min(200)];
            let close = 4 + n + memchr::memchr(b']', near.get(4 + n..)?)?;
            let name = close + memmem::find(&near[close..], b" -- ")? + 4;
            let colon = name + memchr::memchr(b':', &near[name..])?;
            // "A" stands for ANY, a message without a level.
            let level = if matches!(first, b'A' | b'U') { None } else { letter(*first) };
            let msg = if colon == name { colon + 1 } else { name };
            let msg = msg + line[msg..].iter().take_while(|b| **b == b' ').count();
            Some(header(Some(ts), level.unwrap_or_else(|| infer(&line[msg..])), msg))
        }
        // Redis: "1:M 26 Dec 2026 13:00:01.200 # x"
        [b'0'..=b'9', ..] => {
            let n = line.iter().take(8).take_while(|b| b.is_ascii_digit()).count();
            if line.get(n) != Some(&b':')
                || !matches!(line.get(n + 1), Some(b'M' | b'S' | b'C' | b'X'))
                || line.get(n + 2) != Some(&b' ')
            {
                return None;
            }
            let (ts, len) = time::parse(&line[n + 3..], year)?;
            let mark = n + 3 + len + 1;
            if line.get(mark - 1) != Some(&b' ') || !matches!(line.get(mark + 1), None | Some(b' ')) {
                return None;
            }
            let msg = (mark + 2).min(line.len());
            let level = match line.get(mark)? {
                b'.' => Level::Debug,
                b'-' | b'*' => Level::Info,
                b'#' => redis_warning(&line[msg..]),
                _ => return None,
            };
            Some(header(Some(ts), level, msg))
        }
        [b'V' | b'D' | b'I' | b'W' | b'E' | b'F' | b'A', b'/', ..] => {
            let (level, tag, _) = logcat(line)?;
            Some(header(None, level, tag))
        }
        _ => dotnet_header(line).map(|level| header(None, level, 6)),
    }
}

/// Redis has no level above "warning" and uses it for failures and for notes at
/// the start alike. The message tells them apart.
fn redis_warning(msg: &[u8]) -> Level {
    const FAILED: [&str; 9] =
        ["can't", "cannot", "unable", "crashed", "bug report", "aborted", "misconf", "error", "failed"];
    let lower = msg[..msg.len().min(240)].to_ascii_lowercase();
    let failed = FAILED.iter().any(|w| memmem::find(&lower, w.as_bytes()).is_some());
    infer(msg).max(if failed { Level::Error } else { Level::Warn })
}

/// Whether the line is one of a logger, although it has no time.
pub fn has_logger(line: &[u8]) -> bool {
    dotnet_header(line).is_some() || logcat(line).is_some() || late_level(line).is_some()
}

pub fn parse<'a>(line: &'a [u8], year: &mut i32) -> Header<'a> {
    if let Some(header) = special(line, year) {
        return header;
    }
    let mut host = None;
    let mut ts = None;
    let mut zoned = false;
    let mut level = None;
    let mut msg = 0;
    let mut pos = 0;
    // syslog priority: <134>
    if line.first() == Some(&b'<') {
        if let Some(p) = line.iter().take(5).position(|&b| b == b'>') {
            if line[1..p].iter().all(u8::is_ascii_digit) && p > 1 {
                let pri = line[1..p].iter().fold(0u32, |n, b| n * 10 + (b - b'0') as u32);
                level = Some(match pri % 8 {
                    0..=2 => Level::Fatal,
                    3 => Level::Error,
                    4 => Level::Warn,
                    5 | 6 => Level::Info,
                    _ => Level::Debug,
                });
                pos = p + 1;
                if line[pos..].starts_with(b"1 ") {
                    pos += 2;
                }
                msg = pos;
            }
        }
    }
    if matches!(line.first(), Some(b'#' | b':' | b'n')) {
        if let Some((_, l)) = MARKERS.iter().find(|(m, _)| line.starts_with(m.as_bytes())) {
            return Header { ts: None, zoned: false, level: *l, msg: 0, access: None, host: None };
        }
    }
    for _ in 0..4 {
        while matches!(line.get(pos), Some(b' ' | b'[' | b'(' | b'\t' | b'|')) {
            pos += 1;
        }
        if line[pos..].starts_with("【".as_bytes()) {
            pos += 3;
        }
        let key = logfmt_key(&line[pos..]);
        pos += key;
        if key > 0 && line.get(pos) == Some(&b'"') {
            pos += 1;
        }
        let rest = &line[pos..];
        if ts.is_none() {
            if let Some((t, n)) = time::parse(rest, year) {
                ts = Some(t);
                zoned = time::zoned(rest, n);
                if rest[0].is_ascii_uppercase() && rest[1].is_ascii_digit() {
                    level = level.or(match rest[0] {
                        b'I' => Some(Level::Info),
                        b'W' => Some(Level::Warn),
                        b'E' => Some(Level::Error),
                        b'F' => Some(Level::Fatal),
                        _ => None,
                    });
                }
                pos += n;
                pos += closers(&line[pos..]);
                // CRI container runtime: "<ts> stdout F <message>"
                for cri in [&b" stdout F "[..], b" stderr F ", b" stdout P ", b" stderr P "] {
                    if line[pos..].starts_with(cri) {
                        pos += cri.len();
                    }
                }
                msg = pos;
                // "Jan  2 03:04:05 web-1 sshd[812]: ..."
                if rest[0].is_ascii_uppercase() && rest[3] == b' ' {
                    if let Some(n) = syslog_host(&line[pos..]) {
                        host = Some(line[pos..pos + n].trim_ascii());
                        pos += n;
                        msg = pos;
                    }
                }
                continue;
            }
        }
        if level.is_none() {
            // Behind a time only: too short to be told from other text.
            let found = if ts.is_none() {
                None
            } else {
                logcat(&line[msg..]).map(|(l, tag, _)| (l, tag)).or_else(|| monolog(&line[msg..]))
            };
            if let Some((l, n)) = found {
                level = Some(l);
                msg += n;
                break;
            }
            if let Some((l, n)) = native_level(rest) {
                level = Some(l);
                pos += n;
                for close in ["】", "］", "："] {
                    if line[pos..].starts_with(close.as_bytes()) {
                        pos += 3;
                    }
                }
                pos += closers(&line[pos..]);
                msg = pos;
                continue;
            }
            // Apache: "[core:error]"
            if ts.is_some() && pos > 0 && line[pos - 1] == b'[' {
                if let Some((l, n)) = module_level(rest) {
                    level = Some(l);
                    pos += n;
                    pos += closers(&line[pos..]);
                    msg = pos;
                    continue;
                }
            }
            let n = word_len(rest);
            let bracketed = pos > 0 && matches!(line[pos - 1], b'[' | b'(' | b'=' | b'"');
            // Celery: "INFO/MainProcess]"
            let worker = celery_worker(&rest[n..]);
            let after_ok = worker > 0
                || !matches!(rest.get(n), Some(b) if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'('| b'-' | b'='));
            if (3..=13).contains(&n) && after_ok && (bracketed || rest[..n].iter().all(u8::is_ascii_uppercase)) {
                if let Some(l) = Level::from_word(&rest[..n]) {
                    level = Some(l);
                    pos += n + worker;
                    pos += closers(&line[pos..]);
                    msg = pos;
                    continue;
                }
            }
        }
        break;
    }
    let mut access = None;
    if level.is_none() {
        if let Some((method, path, status, stamp)) = access_log(line) {
            if ts.is_none() {
                if let Some((t, n)) = time::parse(stamp, year) {
                    ts = Some(t);
                    zoned = time::zoned(stamp, n);
                }
            }
            level = Some(match status[0] {
                b'5' => Level::Error,
                b'4' => Level::Warn,
                _ => Level::Info,
            });
            access = Some((method, path, status));
        }
    }
    while matches!(line.get(msg), Some(b' ' | b'\t')) {
        msg += 1;
    }
    let level = level.or_else(|| ts.and_then(|_| level_behind_brackets(&line[msg..])));
    let level = level.or_else(|| tool_level(&line[msg..])).or_else(|| late_level(line).filter(|_| ts.is_none()));
    Header { ts, zoned, level: level.unwrap_or_else(|| infer(&line[msg..])), msg, access, host }
}

/// An indented "error: x" can belong to a message, "FATAL x" does not.
pub fn states_level(line: &[u8]) -> bool {
    let word = line.trim_ascii_start().split(|b| !b.is_ascii_alphabetic()).next().unwrap_or_default();
    [&b"FATAL"[..], b"ERROR", b"CRITICAL", b"PANIC"].contains(&word)
}

/// `core:error` in front of a closing bracket: the level, and the length of both words.
fn module_level(s: &[u8]) -> Option<(Level, usize)> {
    let end = memchr::memchr(b']', &s[..s.len().min(48)])?;
    let colon = memchr::memchr(b':', &s[..end])?;
    let named = s[..colon].iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    Level::from_word(&s[colon + 1..end]).filter(|_| named).map(|l| (l, end))
}

/// The level behind up to three parts in brackets, such as a process or a thread:
/// `[9001]:[INFO] x`, `[main] INFO x`. They stay in the message.
fn level_behind_brackets(msg: &[u8]) -> Option<Level> {
    let mut s = &msg[..msg.len().min(160)];
    for before in 0..4 {
        let Some(inner) = s.strip_prefix(b"[") else {
            let n = word_len(s);
            let word = &s[..n];
            let ends =
                matches!(s.get(n), Some(b' ' | b':' | b'\t')) && n > 3 && word.iter().all(u8::is_ascii_uppercase);
            return Level::from_word(word).filter(|_| before > 0 && ends);
        };
        let end = inner.iter().take(48).position(|b| matches!(b, b']' | b'['))?;
        if inner[end] == b'[' {
            return None;
        }
        if let Some(level) = Level::from_word(inner[..end].trim_ascii()) {
            return Some(level);
        }
        s = inner[end + 1..].strip_prefix(b":").unwrap_or(&inner[end + 1..]).trim_ascii_start();
    }
    None
}

/// The level behind numbers that may be a time in a form that is not known, such as
/// `17/06/09 20:10:40 INFO x`, where nothing tells the day from the year.
fn late_level(line: &[u8]) -> Option<Level> {
    if !line.first()?.is_ascii_digit() {
        return None;
    }
    let near = &line[..line.len().min(64)];
    let mut clock = false;
    for word in near.split(|b| matches!(b, b' ' | b'\t' | b'|')).filter(|w| !w.is_empty()).take(5) {
        if word.iter().all(|b| b.is_ascii_digit() || matches!(b, b'/' | b':' | b'.' | b',' | b'-' | b'[' | b']')) {
            clock |= word.iter().filter(|b| b.is_ascii_digit()).count() >= 6;
            continue;
        }
        let word = word.trim_ascii_end();
        let word = word.strip_prefix(b"[").and_then(|w| w.strip_suffix(b"]")).unwrap_or(word);
        return Level::from_word(word).filter(|_| clock && word.len() > 2 && word.iter().all(u8::is_ascii_uppercase));
    }
    None
}

/// Length of `/MainProcess` in front of a closing bracket.
fn celery_worker(s: &[u8]) -> usize {
    if s.first() != Some(&b'/') {
        return 0;
    }
    let n = 1 + s[1..].iter().take(64).take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')).count();
    if n > 1 && s.get(n) == Some(&b']') {
        n
    } else {
        0
    }
}

/// `12:5  error  'x' is not defined  no-undef`, as ESLint prints below the
/// name of a file. Returns the level and the length of `12:5`.
pub fn lint_finding(s: &[u8]) -> Option<(Level, usize)> {
    let digits = |s: &[u8]| s.iter().take(8).take_while(|b| b.is_ascii_digit()).count();
    let a = digits(s);
    let b = digits(s.get(a + 1..)?);
    let end = a + 1 + b;
    let rest = &s[end..];
    if a == 0 || b == 0 || s[a] != b':' || !rest.starts_with(b" ") {
        return None;
    }
    let rest = rest.trim_ascii_start();
    let level = match () {
        _ if rest.starts_with(b"error ") => Level::Error,
        _ if rest.starts_with(b"warning ") => Level::Warn,
        _ => return None,
    };
    Some((level, end))
}

/// Levels in the notations of compilers and build tools.
fn tool_level(s: &[u8]) -> Option<Level> {
    let s = &s[..s.len().min(400)];
    if s.starts_with(b"make") {
        // "make[1]: *** [Makefile:5: m3.o] Error 1"
        let rest = &s[4..];
        let depth = if rest.first() == Some(&b'[') { memchr::memchr(b']', rest)? + 1 } else { 0 };
        let rest = rest[depth..].strip_prefix(b": ")?;
        let failed = rest.starts_with(b"*** ") || rest.ends_with(b"not remade because of errors.");
        return failed.then_some(Level::Error);
    }
    if let Some((level, _)) = lint_finding(s) {
        return Some(level);
    }
    // "a.ts(2,7): error TS2322: x", "A.cs(3,5): warning CS0168: x"
    for (word, level) in [(&b": error "[..], Level::Error), (b": warning ", Level::Warn)] {
        if let Some(p) = memmem::find(s, word) {
            let code = &s[p + word.len()..];
            let letters = word_len(&code[..code.len().min(12)]);
            let digits = code[letters..].iter().take(8).take_while(|b| b.is_ascii_digit()).count();
            if letters > 0 && digits > 0 && code.get(letters + digits) == Some(&b':') {
                return Some(level);
            }
        }
    }
    // "./main.go:12:3: undefined: x"
    let p = memmem::find(s, b".go:").filter(|p| !s[..*p].contains(&b' '))?;
    let rest = &s[p + 4..];
    let a = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    let b = rest.get(a + 1..)?.iter().take_while(|b| b.is_ascii_digit()).count();
    (a > 0 && b > 0 && rest[a] == b':' && rest[a + 1 + b..].starts_with(b": ")).then_some(Level::Error)
}

/// Length of ` host ` when a program name such as `sshd[812]:` follows it.
fn syslog_host(s: &[u8]) -> Option<usize> {
    let s1 = s.strip_prefix(b" ")?;
    let host = s1.iter().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')).count();
    let rest = s1[host..].strip_prefix(b" ")?;
    let tag = rest.iter().take(64).take_while(|&&b| b > b' ').count();
    (host > 0 && tag > 1 && rest[tag - 1] == b':').then_some(host + 2)
}

/// Everything an access log entry says after the request line, from the status on.
pub fn access_rest(line: &[u8]) -> Option<&[u8]> {
    let http = memmem::find(&line[..line.len().min(4096)], b" HTTP/")?;
    let quote = line[http + 6..].iter().take(5).position(|&b| b == b'"')?;
    line.get(http + 6 + quote + 2..)
}

/// Details behind the status of an access log entry: `rt=0.005`,
/// `ua="10.0.3.17:8080"`, an upstream address without a name, the reasons that
/// Envoy states, and quoted fields that somebody added to the usual ones.
pub fn access_fields<'a>(line: &'a [u8], mut f: impl FnMut(&'a [u8], &'a [u8])) {
    let client = line.iter().take_while(|&&b| b > b' ').count();
    if address(&line[..client]) {
        f(b"client", &line[..client]);
    }
    let Some(http) = memmem::find(&line[..line.len().min(4096)], b" HTTP/") else {
        return;
    };
    // Envoy begins with the time and has no client in front.
    let envoy = line.first() == Some(&b'[');
    let (mut bare_words, mut numbers, mut quotes) = (0, 0, 0);
    let mut i = http + 6;
    let mut found = 0;
    while i < line.len() && found < 8 {
        while matches!(line.get(i), Some(b' ')) {
            i += 1;
        }
        let start = i;
        let mut eq = None;
        while let Some(&b) = line.get(i) {
            match b {
                b' ' => break,
                // The first quote closes the request line.
                b'"' if found > 0 || start > http + 6 => match memchr::memchr(b'"', &line[i + 1..]) {
                    Some(p) => i += p + 1,
                    None => return,
                },
                b'=' if eq.is_none() => eq = Some(i),
                _ => {}
            }
            i += 1;
        }
        let token = &line[start..i];
        match eq {
            Some(e)
                if e > start && e + 1 < i && line[start..e].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_') =>
            {
                f(&line[start..e], &line[e + 1..i]);
                found += 1;
            }
            _ => {
                let bare = token.strip_prefix(b"\"").and_then(|t| t.strip_suffix(b"\"")).unwrap_or(token);
                let quoted = token.starts_with(b"\"") && start > http + 6;
                quotes += usize::from(quoted);
                let number = !bare.is_empty() && bare.iter().all(|b| b.is_ascii_digit() || *b == b'.');
                let name: &[u8] = if bare.contains(&b':') && address(bare) {
                    b"upstream"
                } else if start == http + 6 {
                    // The version of HTTP.
                    continue;
                } else if envoy && number && !quoted {
                    // Status, bytes in, bytes out, duration.
                    numbers += 1;
                    match numbers {
                        4 => b"duration_ms",
                        _ => continue,
                    }
                } else if envoy && numbers == 1 && !quoted {
                    bare_words += 1;
                    match bare_words {
                        1 => b"flags",
                        2 => b"details",
                        _ => b"termination",
                    }
                } else if envoy && numbers == 1 {
                    b"failure"
                } else if !envoy && quoted {
                    // The first two are the referrer and the browser.
                    match quotes {
                        3 => b"extra1",
                        4 => b"extra2",
                        5 => b"extra3",
                        6 => b"extra4",
                        _ => continue,
                    }
                } else {
                    continue;
                };
                if !matches!(bare, b"" | b"-") {
                    f(name, bare);
                    found += 1;
                }
            }
        }
    }
}

/// Names of values that differ in every event and are never worth a look.
pub fn tracks_one_event(key: &[u8]) -> bool {
    matches!(
        key,
        b"pid" | b"v" | b"request_id" | b"requestId" | b"reqId" | b"trace_id" | b"traceId" | b"span_id" | b"spanId"
    )
}

/// The `key=` a word begins with, as in `(user=bob`.
pub fn pair_key(word: &[u8]) -> Option<&[u8]> {
    let eq = memchr::memchr(b'=', word)?;
    let key = &word[..eq];
    let start = key.iter().take_while(|b| matches!(b, b'(' | b'[' | b'{' | b',' | b'"')).count();
    let key = &key[start..];
    let named = key.first().is_some_and(u8::is_ascii_alphabetic)
        && key.len() <= 48
        && key.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    named.then_some(key)
}

/// Passes the `key=value` pairs of a message to `f`, without the quotes.
pub fn pairs<'a>(s: &'a [u8], mut f: impl FnMut(&'a [u8], &'a [u8])) {
    let mut from = 0;
    while let Some(p) = memchr::memchr(b'=', &s[from..]) {
        let eq = from + p;
        // Names are short, so the way back is bounded.
        let low = from.max(eq.saturating_sub(50));
        let start =
            s[low..eq].iter().rposition(|b| matches!(b, b' ' | b'\t' | b',' | b';')).map_or(low, |p| low + p + 1);
        from = eq + 1;
        let Some(key) = pair_key(&s[start..from]) else { continue };
        let rest = &s[from..];
        let value = if let Some(quoted) = rest.strip_prefix(b"\"") {
            match quoted.iter().take(240).position(|b| matches!(b, b'"' | b'\\')) {
                Some(n) if quoted[n] == b'"' => &quoted[..n],
                _ => continue,
            }
        } else {
            let n = rest
                .iter()
                .take(240)
                .position(|b| matches!(b, b' ' | b'\t' | b',' | b';' | b')' | b']' | b'}' | b'"'))
                .unwrap_or(rest.len().min(240));
            if n >= 240 {
                // Nothing in there can start another pair.
                from += 240;
                continue;
            }
            &rest[..n]
        };
        from += value.len();
        if !value.is_empty() && !tracks_one_event(key) && !matches!(key, b"msg" | b"message" | b"status") {
            f(key, value);
        }
    }
}

/// `10.0.0.1` or `10.0.0.1:8080`
fn address(s: &[u8]) -> bool {
    (7..=21).contains(&s.len())
        && s.iter().all(|b| b.is_ascii_digit() || matches!(b, b'.' | b':'))
        && s.iter().filter(|b| **b == b'.').count() == 3
}

fn closers(s: &[u8]) -> usize {
    s.iter().take_while(|b| matches!(b, b']' | b')' | b':' | b'"' | b'|')).count()
}

/// `... [10/Oct/2026:13:55:36 +0000] "GET /a?b=c HTTP/1.1" 200 12 ...`
#[allow(clippy::type_complexity)]
fn access_log(line: &[u8]) -> Option<(&[u8], &[u8], &[u8], &[u8])> {
    let http = memmem::find(&line[..line.len().min(4096)], b" HTTP/")?;
    let after = &line[http + 6..];
    let quote = after.iter().take(5).position(|&b| b == b'"')?;
    let status = after.get(quote + 2..quote + 5)?;
    if !status.iter().all(u8::is_ascii_digit) || !(b'1'..=b'5').contains(&status[0]) {
        return None;
    }
    let open = memchr::memrchr(b'"', &line[..http])?;
    let request = &line[open + 1..http];
    let sp = memchr::memchr(b' ', request)?;
    let path = &request[sp + 1..];
    let path = memchr::memchr(b'?', path).map_or(path, |q| &path[..q]);
    let stamp = memchr::memchr(b'[', &line[..open]).map_or(&[][..], |p| &line[p + 1..open]);
    Some((&request[..sp], path, status, stamp))
}

/// Guesses a level for a line that does not state one.
fn infer(msg: &[u8]) -> Level {
    let s = &msg[..msg.len().min(240)];
    let mut found = Level::Unknown;
    // Read the line once for a cause, however often it says "error=nil".
    let wrong = [OnceCell::new(), OnceCell::new()];
    let wrong = |json: bool| *wrong[json as usize].get_or_init(|| gone_wrong(s, json));
    if memmem::find(s, b"ut of memory").is_some() || memmem::find(s, b"oom-kill").is_some() {
        found = Level::Fatal;
    }
    let mut i = 0;
    while i < s.len() {
        if !s[i].is_ascii_alphabetic() {
            i += 1;
            continue;
        }
        let n = word_len(&s[i..]);
        let word = &s[i..i + n];
        let joined =
            i > 0 && matches!(s[i - 1], b'_' | b'/' | b'.' | b'-') || matches!(s.get(i + n), Some(b'_' | b'/' | b'-'));
        // "0 errors", "no error": a clean summary is not a problem.
        let negated = s[..i].ends_with(b"0 ") && !s[..i].ends_with(b"00 ")
            || s[..i].ends_with(b"no ")
            || s[..i].ends_with(b"without ")
            // "Failures: 0", "failed=0"
            || matches!(s.get(i + n), Some(b':' | b'='))
                && matches!(s[i + n + 1..].trim_ascii_start(), [b'0'] | [b'0', b',' | b' ' | b';' | b')', ..])
            || !(n > 5 && exception_name(word)) && !word.iter().all(u8::is_ascii_uppercase) && empty_value(&s[..i], word, &s[i + n..], wrong);
        if n >= 4 && !joined && !negated {
            let level = if word.iter().all(u8::is_ascii_uppercase) {
                Level::from_word(word).filter(|&l| l >= Level::Warn)
            } else {
                None
            };
            let level = level.or_else(|| {
                let w = &word[..n];
                let eq = |k: &[u8]| w.eq_ignore_ascii_case(k);
                let colon = s.get(i + n) == Some(&b':');
                match w[0] | 0x20 {
                    b'p' if eq(b"panic") => Some(Level::Fatal),
                    b'f' if eq(b"fatal") => Some(Level::Fatal),
                    b'e' if eq(b"error") && (colon || i == 0) => Some(Level::Error),
                    b'e' if eq(b"error") || eq(b"errors") => Some(Level::Warn),
                    b'e' if eq(b"exception") => Some(Level::Error),
                    b'f' if eq(b"failed") || eq(b"failure") || eq(b"failures") || eq(b"fail") => Some(Level::Error),
                    b'u' if eq(b"uncaught") || eq(b"unhandled") => Some(Level::Error),
                    b's' if eq(b"segfault") => Some(Level::Fatal),
                    b'w' if eq(b"warning") && (colon || i == 0) => Some(Level::Warn),
                    b't' if eq(b"timeout") => Some(Level::Warn),
                    b'r' if eq(b"refused") => Some(Level::Warn),
                    _ if n > 5 && exception_name(w) => Some(Level::Error),
                    _ => None,
                }
            });
            if let Some(l) = level {
                if found == Level::Unknown || l > found {
                    found = l;
                }
            }
        }
        i += n.max(1);
    }
    found
}

/// Whether the failure word that `after` follows is a field that says there was none: `error: nil`,
/// `failed=false`, `"error":null}`. `before` is the text in front of the word. Java prints
/// `Payment failed: null` for a failure without a message, so only a field named `error` can be null,
/// and only when nothing else in the line says what went wrong.
fn empty_value(before: &[u8], word: &[u8], after: &[u8], wrong: impl Fn(bool) -> bool) -> bool {
    let named = word.eq_ignore_ascii_case(b"error") || word.eq_ignore_ascii_case(b"errors");
    let bare = after.strip_prefix(b"\\").unwrap_or(after);
    let quoted = bare.first() == Some(&b'"');
    let bare = bare.strip_prefix(b"\"").unwrap_or(bare);
    // "Connection error: null" and "[pay] error: null" are the message itself. In "saved, error: nil"
    // and "completed with error: nil" it is a detail.
    let front = before.trim_ascii_end();
    let apart = matches!(front, [_, .., b',' | b';' | b'(' | b'|' | b'{']);
    let last = &front[front.iter().rposition(|b| !b.is_ascii_alphanumeric()).map_or(0, |p| p + 1)..];
    let linked = last.is_empty() || [&b"with"[..], b"and"].iter().any(|w| last.eq_ignore_ascii_case(w));
    let field = || quoted || apart || linked && went_well(&front[front.len().saturating_sub(60)..]);
    let (assigned, value) = match bare {
        [b'=', rest @ ..] => (true, rest),
        [b':', rest @ ..] => (false, rest),
        // "done, error nil" at the end
        [b' ', rest @ ..] => {
            let nil = [&b"nil"[..], b"(nil)", b"<nil>", b"null", b"(null)"].iter().any(|v| rest.trim_ascii() == *v);
            return named && nil && field() && !wrong(quoted);
        }
        _ => return false,
    };
    let value = value.trim_ascii_start();
    let open = value.iter().take(1).filter(|b| matches!(b, b'(' | b'<' | b'"')).count();
    let n = word_len(&value[open..]);
    let text = &value[open..open + n];
    let no = text.eq_ignore_ascii_case(b"false");
    const EMPTY: [&[u8]; 5] = [b"nil", b"null", b"none", b"undefined", b"nullptr"];
    let nil = named && EMPTY.iter().any(|v| v.eq_ignore_ascii_case(text)) && (assigned || field());
    if !no && !nil || nil && wrong(quoted) {
        return false;
    }
    let mut end = open + n;
    if open == 1 {
        let close = match value[0] {
            b'(' => b')',
            b'<' => b'>',
            _ => b'"',
        };
        if value.get(end) != Some(&close) {
            return false;
        }
        end += 1;
    }
    match &value[end..] {
        [] | [b')' | b'}' | b']' | b'"', ..] | [b'\\', b'"', ..] | [b'.'] => true,
        [b',' | b';' | b'|', rest @ ..] => next_field(rest),
        [b' ' | b'\t', rest @ ..] => {
            let rest = rest.trim_ascii_start();
            // "failed=false retries left": a flag needs no explanation.
            no && assigned
                || match rest {
                    [] | [b'}' | b')' | b']', ..] => true,
                    [b'|', rest @ ..] => next_field(rest),
                    rest => next_field(rest),
                }
        }
        _ => false,
    }
}

/// Whether a word in `s` says that something came to its end as planned.
fn went_well(s: &[u8]) -> bool {
    const WORDS: [&[u8]; 14] = [
        b"finish",
        b"finished",
        b"complete",
        b"completed",
        b"success",
        b"successful",
        b"successfully",
        b"succeeded",
        b"done",
        b"ended",
        b"returned",
        b"ok",
        b"saved",
        b"closed",
    ];
    s.split(|b| !b.is_ascii_alphanumeric()).any(|w| WORDS.iter().any(|x| x.eq_ignore_ascii_case(w)))
        || ["完成", "成功", "完了"].iter().any(|w| memmem::find(s, w.as_bytes()).is_some())
}

/// Whether the text around an empty error names a cause, in a word or in another field:
/// `error=nil err="disk full"`, `error=nil exit=137`, `Aborted with error: null`.
/// In doubt the line keeps the level it would have without the empty value.
fn gone_wrong(s: &[u8], json: bool) -> bool {
    const WORDS: [&[u8]; 12] = [
        b"abort",
        b"aborted",
        b"crashed",
        b"killed",
        b"terminated",
        b"cannot",
        b"unable",
        b"denied",
        b"rejected",
        b"lost",
        b"not",
        b"never",
    ];
    let part = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
    let mut i = 0;
    while i < s.len() {
        if !part(s[i]) {
            i += 1;
            continue;
        }
        let n = s[i..].iter().take_while(|b| part(**b)).count();
        let word = &s[i..i + n];
        i += n;
        let is = |all: &[&[u8]]| all.iter().any(|w| w.eq_ignore_ascii_case(word));
        if is(&WORDS) {
            return true;
        }
        let rest = &s[i..];
        let rest = rest.strip_prefix(b"\\").unwrap_or(rest);
        let rest = rest.strip_prefix(b"\"").unwrap_or(rest);
        let [b'=' | b':', value @ ..] = rest else { continue };
        let value = value.trim_ascii_start();
        let value = value.strip_prefix(b"\\").unwrap_or(value);
        let string = value.first() == Some(&b'"');
        let value = value.strip_prefix(b"\"").unwrap_or(value);
        let end = |b: &u8| if string { matches!(b, b'"' | b'\\') } else { matches!(b, b',' | b';' | b' ' | b'}') };
        let value = &value[..value.iter().position(end).unwrap_or(value.len())];
        let bare = value.strip_prefix(b"<").and_then(|v| v.strip_suffix(b">")).unwrap_or(value);
        let bare = bare.strip_prefix(b"(").and_then(|v| v.strip_suffix(b")")).unwrap_or(bare);
        let empty = [&b""[..], b"nil", b"null", b"none", b"undefined", b"false", b"0", b"-", b"nullptr"];
        if empty.iter().any(|v| v.eq_ignore_ascii_case(bare)) {
            continue;
        }
        let digits = value.iter().all(u8::is_ascii_digit);
        let cause = is(&[b"err", b"cause", b"reason", b"exception", b"stderr", b"fault", b"error_message", b"errmsg"])
            || is(&[b"error_msg", b"errormessage", b"last_error"]);
        // The text of a reply is often there when all went well, too.
        let text = !json && is(&[b"message", b"msg", b"detail", b"details", b"description"]);
        let exit = digits && is(&[b"exit", b"exit_code", b"exitcode", b"rc", b"signal", b"errno"]);
        let status = digits && value.len() == 3 && value[0] == b'5' && is(&[b"status", b"code", b"http_status"]);
        if cause || text && !went_well(value) || exit || status {
            return true;
        }
    }
    false
}

/// Whether `s` goes on with `key=` or `"key":`. Anything else after an empty error, a cause above
/// all, can be what went wrong: `error: null, cause: disk full`.
fn next_field(s: &[u8]) -> bool {
    let s = s.trim_ascii_start();
    let s = s.strip_prefix(b"\\").unwrap_or(s);
    if s.is_empty() || s[0] == b'"' {
        return true;
    }
    let n = s.iter().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')).count();
    let key = &s[..n];
    let cause = [&b"cause"[..], b"reason"].iter().any(|k| key.eq_ignore_ascii_case(k));
    n > 0 && s.get(n) == Some(&b'=') && !cause
}

fn exception_name(w: &[u8]) -> bool {
    w[0].is_ascii_uppercase() && (w.ends_with(b"Exception") || w.ends_with(b"Error") || w.ends_with(b"Throwable"))
}

/// Matches `com.example.FooException: message`, `TypeError: message`,
/// `ECONNREFUSED` style names excluded. Returns the length of the type name.
pub fn exception_header(s: &[u8]) -> Option<usize> {
    if !s.first()?.is_ascii_alphabetic() {
        return None;
    }
    let n = s.iter().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'$')).count();
    if !matches!(s.get(n), None | Some(b':' | b' ')) {
        return None;
    }
    let name = &s[..n];
    let last = name.rsplit(|&b| b == b'.' || b == b'$').next()?;
    let named = last.first()?.is_ascii_uppercase()
        && (last.ends_with(b"Exception")
            || last.ends_with(b"Error")
            || last.ends_with(b"Throwable")
            || last == b"KeyboardInterrupt"
            || last == b"SystemExit"
            || last == b"StopIteration");
    // "Error [ERR_X]: msg" is Node; "SomeError happened today" is prose.
    let shape = match s.get(n) {
        Some(b' ') => s.get(n + 1) == Some(&b'['),
        _ => true,
    };
    (named && shape).then_some(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> (Level, &str, bool) {
        let mut y = 2026;
        let h = parse(s.as_bytes(), &mut y);
        (h.level, &s[h.msg..], h.ts.is_some())
    }

    #[test]
    fn headers() {
        use Level::*;
        assert_eq!(h("2026-01-01 00:00:00,123 ERROR [main] boom"), (Error, "[main] boom", true));
        assert_eq!(h("2026-01-01T00:00:00Z\tinfo\tstarted"), (Unknown, "info\tstarted", true));
        assert_eq!(h("[2026-01-01 00:00:00] [warn] slow"), (Warn, "slow", true));
        assert_eq!(h("WARN: disk"), (Warn, "disk", false));
        assert_eq!(h(r#"time="2026-01-01T00:00:00Z" level=error msg="x y""#), (Error, r#"msg="x y""#, true));
        assert_eq!(h("E0102 03:04:05.678901       1 a.go:3] oops"), (Error, "1 a.go:3] oops", true));
        assert_eq!(h("<11>Jan  2 03:04:05 host app: x"), (Error, "app: x", true));
        assert_eq!(h("2026-01-01T00:00:00.1Z stdout F ERROR hey"), (Error, "hey", true));
        assert_eq!(h("INFO-service started"), (Unknown, "INFO-service started", false));
    }

    #[test]
    fn inferred_levels() {
        use Level::*;
        for (s, want) in [
            ("Error: boom", Error),
            ("build finished with 0 errors", Unknown),
            ("connection refused by db", Warn),
            ("panic: nil map", Fatal),
            ("server listening", Unknown),
            ("error_count=0", Unknown),
            // A field that says there was no error.
            ("upload finished, error: nil", Unknown),
            ("upload finished, error: (null)", Unknown),
            ("upload finished: Error: <none>, files=12", Unknown),
            ("scan completed with error: nil", Unknown),
            ("done error=nil took=3ms", Unknown),
            ("done failed=false retries left", Unknown),
            ("reply {\"error\": null, \"ok\": true}", Unknown),
            ("reply {\\\"error\\\":null}", Unknown),
            ("task ended with error nil", Unknown),
            ("done, error: none id=7", Unknown),
            // Java prints null for an exception without a message.
            ("Payment failed: null", Error),
            ("Connection error: null", Error),
            ("exception: null", Error),
            ("fatal: null", Fatal),
            ("Failure: none", Error),
            // The cause can stand in another field or in the words around it.
            ("error=nil err=\"disk full\"", Error),
            ("error: null, message=\"disk full\"", Error),
            ("saved, error: null, message=\"disk full\"", Error),
            ("error=nil exit=137", Error),
            ("error=nil status=503", Error),
            ("[pay] error: null", Error),
            ("pay - error: null", Error),
            ("Aborted with error: null", Error),
            ("order not completed, error: null", Error),
            ("order done, error: null\\nCaused by: x", Error),
            ("error=nil exit=0 err=nil status=200 took=3ms", Unknown),
            ("error=nil message=\"upload done\"", Unknown),
            ("[pay] reply done, error: null", Unknown),
            ("reply {\"error\":null,\"message\":\"hello\"}", Unknown),
            ("上傳完成 error: nil", Unknown),
            ("error: null, cause: disk full", Error),
            ("error: null, reason=disk full", Error),
            ("error: nil (disk full)", Error),
            ("error: none; service down", Error),
            ("error: nil. disk full", Error),
            ("error: nil | disk full", Error),
            ("error=nil but payment was lost, disk full", Error),
            ("error: nil pointer dereference", Error),
            ("error: none of the hosts replied", Error),
            ("error: null value in column \"id\"", Error),
            ("error: false alarm handling crashed", Error),
            ("error: undefined is not a function", Error),
            ("error: nilfs mount", Error),
            ("ValueError: None", Error),
            ("upload error: nil, then failed: disk full", Error),
            ("Uncaught TypeError: x", Error),
            ("tests failed", Error),
            ("kernel: Out of memory: Killed process 1", Fatal),
        ] {
            assert_eq!(h(s).0, want, "{s}");
        }
    }

    #[test]
    fn access_logs() {
        let line = br#"10.0.0.1 - - [10/Oct/2026:13:55:36 +0000] "GET /a/b?q=1 HTTP/1.1" 502 12 "-" "curl""#;
        let mut y = 2000;
        let h = parse(line, &mut y);
        assert_eq!(h.level, Level::Error);
        assert_eq!(h.access.unwrap(), (&b"GET"[..], &b"/a/b"[..], &b"502"[..]));
        assert!(h.ts.is_some());
        assert_eq!(y, 2026);
    }

    #[test]
    fn container_prefixes() {
        assert_eq!(strip_container_prefix(b"api-1  | hello"), (&b"hello"[..], Some(("container", &b"api-1"[..]))));
        assert_eq!(strip_container_prefix(b"[pod/a/b] hello"), (&b"hello"[..], Some(("pod", &b"a"[..]))));
        for s in ["a || b", "日誌 | x"] {
            assert_eq!(strip_container_prefix(s.as_bytes()), (s.as_bytes(), None));
        }
    }

    #[test]
    fn tool_and_native_levels() {
        use Level::*;
        for (s, level, msg) in [
            ("[2026-01-01 00:00:00] production.ERROR: No query results", Error, "No query results"),
            ("[2026-01-01T00:00:00.123456+00:00] app.CRITICAL: x {\"a\":1} []", Fatal, "x {\"a\":1} []"),
            ("2026-01-01 00:00:00 www.ERRORS are listed", Unknown, "www.ERRORS are listed"),
            ("01-02 13:00:07.486  1412  1460 E ShopSvc: no route", Error, "ShopSvc: no route"),
            ("2026-01-02 13:00:07.486 10089  1412  1460 W ShopSvc: slow", Warn, "ShopSvc: slow"),
            ("01-02 13:00:07.486 F/libc    ( 1412): abort", Fatal, "libc    ( 1412): abort"),
            ("E/ShopSvc( 1412): no route", Error, "ShopSvc( 1412): no route"),
            ("2026-01-02 13:00:07 200 12 E is a letter", Unknown, "200 12 E is a letter"),
            ("E/S ratio of 12", Unknown, "E/S ratio of 12"),
            ("1:M 02 Jan 2026 13:00:01.200 * Ready to accept connections", Info, "Ready to accept connections"),
            ("1:M 02 Jan 2026 13:00:01.200 # Server initialized", Warn, "Server initialized"),
            (
                "1:M 02 Jan 2026 13:00:01.200 # Can't save in background: fork: x",
                Error,
                "Can't save in background: fork: x",
            ),
            ("E, [2026-01-02T13:00:01.819477 #41] ERROR -- : boom", Error, "boom"),
            ("W, [2026-01-02T13:00:01.819477 #41]  WARN -- sidekiq: slow", Warn, "sidekiq: slow"),
            ("I, [Robot]", Unknown, "I, [Robot]"),
            ("fail: Shop.Api.Worker[0]", Error, "Shop.Api.Worker[0]"),
            ("info: see list[0]", Unknown, "info: see list[0]"),
            ("npm error code ERESOLVE", Error, "npm error code ERESOLVE"),
            ("npm WARN deprecated x", Warn, "npm WARN deprecated x"),
            ("##[error]Process completed with exit code 1.", Error, "##[error]Process completed with exit code 1."),
            ("::warning file=a.js::unused", Warn, "::warning file=a.js::unused"),
            ("2026-01-01 00:00:00 [錯誤] 上傳失敗", Error, "上傳失敗"),
            ("[警告] 延遲", Warn, "延遲"),
            ("【致命】磁碟已滿", Fatal, "磁碟已滿"),
            ("信息：启动完成", Info, "启动完成"),
            ("エラー: 接続失敗", Error, "接続失敗"),
            ("2026-01-01 00:00:00 오류 연결 실패", Error, "연결 실패"),
            ("錯誤碼對照表已載入", Unknown, "錯誤碼對照表已載入"),
            ("Tests run: 2, Failures: 0, Errors: 0", Unknown, "Tests run: 2, Failures: 0, Errors: 0"),
        ] {
            let got = h(s);
            assert_eq!((got.0, got.1), (level, msg), "{s}");
        }
    }

    #[test]
    fn access_details() {
        let get = |s: &str| {
            let mut v = vec![];
            access_fields(s.as_bytes(), |k, x| {
                v.push(format!("{}={}", String::from_utf8_lossy(k), String::from_utf8_lossy(x)))
            });
            v
        };
        let front = r#"1.2.3.4 - - [10/Oct/2026:13:55:36 +0000] "GET /a?b=1 HTTP/1.1" 502 12 "-" "Mozilla/5.0 (a=b)""#;
        assert_eq!(
            get(&format!("{front} rt=0.5 ua=\"10.0.0.1:80\"")),
            ["client=1.2.3.4", "rt=0.5", "ua=\"10.0.0.1:80\""]
        );
        assert_eq!(
            get(&format!("{front} 33 0.01 [svc-80] [] 10.1.2.3:8080 12 0.01 502")),
            ["client=1.2.3.4", "upstream=10.1.2.3:8080"]
        );
        assert_eq!(
            get(&format!("{front} \"-\" \"HIT\" \"no live upstreams\"")),
            ["client=1.2.3.4", "extra2=HIT", "extra3=no live upstreams"]
        );
        let envoy = "[2026-12-26T13:00:00.004Z] \"POST /v2 HTTP/2\" 503";
        assert_eq!(
            get(&format!("{envoy} UF,URX upstream_reset{{timeout}} - \"TLS error\" 321 0 5003 - \"-\" \"curl\" \"10.8.1.96:8080\"")),
            [
                "flags=UF,URX",
                "details=upstream_reset{timeout}",
                "failure=TLS error",
                "duration_ms=5003",
                "upstream=10.8.1.96:8080"
            ]
        );
        assert_eq!(get(&format!("{envoy} UF 0 91 5001 - \"-\"")), ["flags=UF", "duration_ms=5001"]);
        assert_eq!(access_rest(envoy.as_bytes()), Some(&b"503"[..]));
    }
}
