//! Hand-written timestamp parsing. No regex, no allocation.

/// Year given to timestamps that carry none, until a full date is seen.
pub const NO_YEAR: i32 = 2000;

#[inline]
fn num(s: &[u8], at: usize, len: usize) -> Option<i64> {
    let mut n = 0i64;
    for &b in s.get(at..at + len)? {
        if !b.is_ascii_digit() {
            return None;
        }
        n = n * 10 + (b - b'0') as i64;
    }
    Some(n)
}

/// Days since 1970-01-01 (Howard Hinnant's algorithm).
fn days(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468
}

/// Year, month and day for a day number.
fn civil(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, doy - (153 * mp + 2) / 5 + 1)
}

fn millis(y: i64, mo: i64, d: i64, secs: i64, ms: i64) -> Option<i64> {
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    Some((days(y, mo, d) * 86400 + secs) * 1000 + ms)
}

/// `HH:MM:SS` with an optional fraction. Returns (seconds, millis, end index).
fn clock(s: &[u8], at: usize) -> Option<(i64, i64, usize)> {
    if s.get(at + 2) != Some(&b':') || s.get(at + 5) != Some(&b':') {
        return None;
    }
    let (h, m, sec) = (num(s, at, 2)?, num(s, at + 3, 2)?, num(s, at + 6, 2)?);
    if h > 23 || m > 59 || sec > 60 {
        return None;
    }
    let mut end = at + 8;
    let mut ms = 0;
    if matches!(s.get(end), Some(b'.' | b',')) && s.get(end + 1).is_some_and(u8::is_ascii_digit) {
        end += 1;
        let mut scale = 100;
        while let Some(b) = s.get(end).filter(|b| b.is_ascii_digit()) {
            ms += (b - b'0') as i64 * scale;
            scale /= 10;
            end += 1;
        }
    }
    Some((h * 3600 + m * 60 + sec, ms, end))
}

/// `Z`, `+09:00`, `+0900`, ` +0000` or `+09`. Returns (offset in seconds, end index).
fn zone(s: &[u8], at: usize) -> (i64, usize) {
    if s.get(at) == Some(&b'Z') {
        return (0, at + 1);
    }
    let i = if s.get(at) == Some(&b' ') { at + 1 } else { at };
    let sign = match s.get(i) {
        Some(b'+') => 1,
        Some(b'-') => -1,
        _ => return (0, at),
    };
    let Some(h) = num(s, i + 1, 2) else {
        return (0, at);
    };
    let colon = usize::from(s.get(i + 3) == Some(&b':'));
    let Some(m) = num(s, i + 3 + colon, 2) else {
        // "03:04:05 -12 degrees" is no offset.
        let alone = i == at && matches!(s.get(i + 3), None | Some(b' ' | b'\t' | b']' | b',' | b'|' | b'"' | b')'));
        return if h <= 14 && alone { (sign * h * 3600, i + 3) } else { (0, at) };
    };
    let end = i + 5 + colon;
    if h > 14 || s.get(end).is_some_and(u8::is_ascii_digit) {
        return (0, at);
    }
    (sign * (h * 3600 + m * 60), end)
}

fn month(s: &[u8]) -> Option<i64> {
    const NAMES: &[u8; 36] = b"JanFebMarAprMayJunJulAugSepOctNovDec";
    let s = s.get(..3)?;
    NAMES.chunks(3).position(|m| m == s).map(|p| p as i64 + 1)
}

/// Parses a timestamp at the start of `s`. Returns milliseconds and the length used.
///
/// `year` supplies the year for formats that have none (syslog, klog) and is
/// updated from formats that do.
#[inline]
pub fn parse(s: &[u8], year: &mut i32) -> Option<(i64, usize)> {
    let &[a, b, c, d, e, ..] = s else {
        return None;
    };
    if a.is_ascii_digit() {
        if d.is_ascii_digit() && (e == b'-' || e == b'/') {
            // 2026-01-02T03:04:05.678Z, 2026/01/02 03:04:05
            if s.get(7) != Some(&e) || !matches!(s.get(10), Some(b'T' | b't' | b' ' | b'_')) {
                return None;
            }
            let y = num(s, 0, 4)?;
            let (secs, ms, end) = clock(s, 11)?;
            let (off, end) = zone(s, end);
            let t = millis(y, num(s, 5, 2)?, num(s, 8, 2)?, secs - off, ms)?;
            *year = y as i32;
            return Some((t, end));
        }
        if c == b'/' && b.is_ascii_digit() && s.get(6) == Some(&b'/') && s.get(11) == Some(&b':') {
            // 10/Oct/2026:13:55:36 +0000
            let (secs, ms, end) = clock(s, 12)?;
            let (off, end) = zone(s, end);
            let y = num(s, 7, 4)?;
            let t = millis(y, month(&s[3..])?, num(s, 0, 2)?, secs - off, ms)?;
            *year = y as i32;
            return Some((t, end));
        }
        if c == b' ' && b.is_ascii_digit() && s.get(6) == Some(&b' ') && s.get(11) == Some(&b' ') {
            // Redis: 26 Dec 2026 13:00:01.200
            let (secs, ms, end) = clock(s, 12)?;
            let y = num(s, 7, 4)?;
            let t = millis(y, month(&s[3..])?, num(s, 0, 2)?, secs, ms)?;
            *year = y as i32;
            return Some((t, end));
        }
        if c == b'-' && b.is_ascii_digit() && s.get(5) == Some(&b' ') && s.get(14) == Some(&b'.') {
            // Android: 12-26 13:00:07.486
            let (secs, ms, end) = clock(s, 6)?;
            return Some((millis(*year as i64, num(s, 0, 2)?, num(s, 3, 2)?, secs, ms)?, end));
        }
        return None;
    }
    if a.is_ascii_uppercase() {
        if d == b' ' {
            if [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"].contains(&&[a, b, c]) {
                // Apache errors: Sun Jan 02 03:04:05.678901 2026
                let day = if s.get(8) == Some(&b' ') { num(s, 9, 1)? } else { num(s, 8, 2)? };
                if s.get(7) != Some(&b' ') || s.get(10) != Some(&b' ') {
                    return None;
                }
                let (secs, ms, end) = clock(s, 11)?;
                let y = num(s, end + 1, 4).filter(|y| s[end] == b' ' && *y >= 1970)?;
                let t = millis(y, month(&s[4..])?, day, secs, ms)?;
                *year = y as i32;
                return Some((t, end + 5));
            }
            // Jan  2 03:04:05 or Jan 02 03:04:05
            let mo = month(s)?;
            let day = if e == b' ' { num(s, 5, 1)? } else { num(s, 4, 2)? };
            if s.get(6) != Some(&b' ') {
                return None;
            }
            let (secs, ms, end) = clock(s, 7)?;
            return Some((millis(*year as i64, mo, day, secs, ms)?, end));
        }
        if b.is_ascii_digit() && s.get(5) == Some(&b' ') {
            // klog: E0102 03:04:05.678901
            let (secs, ms, end) = clock(s, 6)?;
            return Some((millis(*year as i64, num(s, 1, 2)?, num(s, 3, 2)?, secs, ms)?, end));
        }
    }
    None
}

/// Whether the time at the start of `s`, `n` bytes long, says how it relates to UTC.
pub fn zoned(s: &[u8], n: usize) -> bool {
    let stamp = &s[..n];
    let offset = |len: usize| {
        n > len + 10
            && matches!(stamp[n - len], b'+' | b'-')
            && stamp[n - len + 1..].iter().all(|b| b.is_ascii_digit() || *b == b':')
            && stamp[..n - len].contains(&b':')
    };
    matches!(stamp.last(), Some(b'Z' | b'z'))
        || offset(3)
        || offset(5)
        || offset(6)
        || [&b" UTC"[..], b" GMT"].iter().any(|z| s[n..].starts_with(z))
}

/// A JSON number: Unix time in seconds, milliseconds, microseconds or nanoseconds.
pub fn from_epoch(raw: &[u8]) -> Option<i64> {
    let v: f64 = std::str::from_utf8(raw).ok()?.parse().ok()?;
    let ms = match v {
        v if (1e8..1e11).contains(&v) => v * 1e3,
        v if (1e11..1e14).contains(&v) => v,
        v if (1e14..1e17).contains(&v) => v / 1e3,
        v if (1e17..1e20).contains(&v) => v / 1e6,
        _ => return None,
    };
    Some(ms as i64)
}

/// `02-01 03:04`, the short form for the steps of a timeline.
pub fn format_day(ms: i64, seconds: bool) -> String {
    let full = format(ms, true);
    let from = full.len() - "02-01 03:04:05".len();
    full[from..full.len() - if seconds { 0 } else { 3 }].to_string()
}

/// `2026-01-02 03:04:05`, without the year when the log had none.
pub fn format(ms: i64, with_date: bool) -> String {
    let secs = ms.div_euclid(1000);
    let t = secs.rem_euclid(86400);
    let clock = format!("{:02}:{:02}:{:02}", t / 3600, t / 60 % 60, t % 60);
    if !with_date {
        return clock;
    }
    let (y, m, d) = civil(secs.div_euclid(86400));
    if y == NO_YEAR as i64 {
        format!("{m:02}-{d:02} {clock}")
    } else {
        format!("{y}-{m:02}-{d:02} {clock}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Option<(String, usize)> {
        let mut y = NO_YEAR;
        parse(s.as_bytes(), &mut y).map(|(t, n)| (format(t, true), n))
    }

    #[test]
    fn apache_errors() {
        let day = "2005-12-04 04:47:44".to_string();
        assert_eq!(p("Sun Dec 04 04:47:44 2005] [x"), Some((day.clone(), 24)));
        assert_eq!(p("Sun Dec  4 04:47:44.123456 2005"), Some((day, 31)));
        for s in
            ["Sun Dec 04 04:47:44", "Sun Dec 04 04:47:44 200", "Sun Dec", "Sun Dec 04 04:47:44x2005", "Sunny Dec 04"]
        {
            assert_eq!(p(s), None, "{s}");
        }
    }

    #[test]
    fn zones() {
        for (s, want) in [
            ("2026-03-04T05:06:07Z", true),
            ("2026-03-04T05:06:07.123+09:00 x", true),
            ("04/Mar/2026:05:06:07 +0000] x", true),
            ("2026-03-04 05:06:07.031 UTC [1]", true),
            ("2026-03-04 05:06:07.123+09 host a[1]: x", true),
            ("2026-03-04 05:06:07 +09 x", false),
            ("2026-03-04 05:06:07-40 x", false),
            ("2026-03-04 05:06:07,123 x", false),
            ("Mar  4 05:06:07 host", false),
        ] {
            let n = parse(s.as_bytes(), &mut { 2026 }).unwrap().1;
            assert_eq!(zoned(s.as_bytes(), n), want, "{s}");
        }
    }

    #[test]
    fn formats() {
        let want = "2026-03-04 05:06:07";
        for s in [
            "2026-03-04T05:06:07Z",
            "2026-03-04 05:06:07,123",
            "2026/03/04 05:06:07",
            "2026-03-04T14:06:07.123456789+09:00",
            "04/Mar/2026:05:06:07 +0000",
            "2026-03-04 14:06:07+09",
            "2026-03-04 14:06:07.250+09",
            "2026-03-03 21:06:07-08",
        ] {
            let (t, n) = p(s).unwrap_or_else(|| panic!("{s}"));
            assert_eq!((t.as_str(), n), (want, s.len()), "{s}");
        }
        assert_eq!(p("Mar  4 05:06:07 host").unwrap().0, "03-04 05:06:07");
        assert_eq!(p("03-04 05:06:07.486  1412 I x"), Some(("03-04 05:06:07".into(), 18)));
        assert_eq!(p("04 Mar 2026 05:06:07.200 * x"), Some((want.into(), 24)));
        assert_eq!(p("Mar 14 05:06:07 host").unwrap().0, "03-14 05:06:07");
        assert_eq!(p("E0304 05:06:07.123456       1 x.go").unwrap().0, "03-04 05:06:07");
    }

    #[test]
    fn rejects_non_timestamps() {
        for s in ["", "2026", "2026-13-04T05:06:07Z", "2026-03-04", "Mar", "1.2.3.4 - -", "2026-03-04T99:06:07"] {
            assert!(p(s).is_none(), "{s}");
        }
    }

    #[test]
    fn epoch_units() {
        for s in ["1767225600", "1767225600000", "1767225600000000", "1767225600.0"] {
            assert_eq!(from_epoch(s.as_bytes()), Some(1767225600000), "{s}");
        }
        assert_eq!(from_epoch(b"42"), None);
    }

    #[test]
    fn civil_round_trip() {
        for z in (-200000..200000).step_by(37) {
            let (y, m, d) = civil(z);
            assert_eq!(days(y, m, d), z);
        }
    }
}
