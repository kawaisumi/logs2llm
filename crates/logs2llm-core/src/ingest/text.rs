//! Finds the timestamp, the level and the message in a line of plain text.

use super::time;
use crate::Level;
use memchr::memmem;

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

pub fn parse<'a>(line: &'a [u8], year: &mut i32) -> Header<'a> {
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
    let level = level.or_else(|| tool_level(&line[msg..]));
    Header { ts, zoned, level: level.unwrap_or_else(|| infer(&line[msg..])), msg, access, host }
}

/// An indented "error: x" can belong to a message, "FATAL x" does not.
pub fn states_level(line: &[u8]) -> bool {
    let word = line.trim_ascii_start().split(|b| !b.is_ascii_alphabetic()).next().unwrap_or_default();
    [&b"FATAL"[..], b"ERROR", b"CRITICAL", b"PANIC"].contains(&word)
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

/// Details behind the status of an access log entry: `rt=0.005`,
/// `ua="10.0.3.17:8080"`, or an upstream address without a name.
pub fn access_fields<'a>(line: &'a [u8], mut f: impl FnMut(&'a [u8], &'a [u8])) {
    let client = line.iter().take_while(|&&b| b > b' ').count();
    if address(&line[..client]) {
        f(b"client", &line[..client]);
    }
    let Some(http) = memmem::find(&line[..line.len().min(4096)], b" HTTP/") else {
        return;
    };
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
                if bare.contains(&b':') && address(bare) {
                    f(b"upstream", bare);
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
                && matches!(s[i + n + 1..].trim_ascii_start(), [b'0'] | [b'0', b',' | b' ' | b';' | b')', ..]);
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
    }
}
