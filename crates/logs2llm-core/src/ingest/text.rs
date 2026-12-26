//! Finds the timestamp, the level and the message in a line of plain text.

use super::time;
use crate::Level;
use memchr::memmem;

#[derive(Clone, Copy, Debug)]
pub struct Header<'a> {
    pub ts: Option<i64>,
    pub level: Level,
    /// Start of the message within the line.
    pub msg: usize,
    /// Set for web server access logs: method, path and status.
    pub access: Option<(&'a [u8], &'a [u8], &'a [u8])>,
}

/// Drops what container tools put in front of every line: `api-1  | ` from
/// docker compose, `[pod/name/container] ` from `kubectl logs --prefix`.
pub fn strip_container_prefix(line: &[u8]) -> &[u8] {
    if line.starts_with(b"[pod/") {
        if let Some(p) = memchr::memchr(b']', line) {
            let rest = &line[p + 1..];
            return rest.strip_prefix(b" ").unwrap_or(rest);
        }
    }
    if !line.first().is_some_and(u8::is_ascii_alphanumeric) {
        return line;
    }
    let name =
        line.iter().take(64).position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))).unwrap_or(0);
    let pad = line[name..].iter().take_while(|&&b| b == b' ').count();
    if name > 0 && pad > 0 && line[name + pad..].starts_with(b"| ") {
        return &line[name + pad + 2..];
    }
    line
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

pub fn parse<'a>(line: &'a [u8], year: &mut i32) -> Header<'a> {
    let mut ts = None;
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
    for _ in 0..4 {
        while matches!(line.get(pos), Some(b' ' | b'[' | b'(' | b'\t' | b'|')) {
            pos += 1;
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
                continue;
            }
        }
        if level.is_none() {
            let n = word_len(rest);
            let bracketed = pos > 0 && matches!(line[pos - 1], b'[' | b'(' | b'=' | b'"');
            let after_ok = !matches!(rest.get(n), Some(b) if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'('| b'-' | b'='));
            if (3..=13).contains(&n) && after_ok && (bracketed || rest[..n].iter().all(u8::is_ascii_uppercase)) {
                if let Some(l) = Level::from_word(&rest[..n]) {
                    level = Some(l);
                    pos += n;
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
                ts = time::parse(stamp, year).map(|t| t.0);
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
    Header { ts, level: level.unwrap_or_else(|| infer(&line[msg..])), msg, access }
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
            || s[..i].ends_with(b"without ");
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
                    b'f' if eq(b"failed") || eq(b"failure") || eq(b"fail") => Some(Level::Error),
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
        assert_eq!(h("<11>Jan  2 03:04:05 host app: x"), (Error, "host app: x", true));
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
        assert_eq!(strip_container_prefix(b"api-1  | hello"), b"hello");
        assert_eq!(strip_container_prefix(b"[pod/a/b] hello"), b"hello");
        assert_eq!(strip_container_prefix(b"a || b"), b"a || b");
        assert_eq!(strip_container_prefix("日誌 | x".as_bytes()), "日誌 | x".as_bytes());
    }
}
