//! A minimal scanner for the top level of a JSON object. It borrows from the
//! line, skips values nobody asked for, and still yields the fields it saw
//! when the object is cut off.

use memchr::{memchr2, memmem};
use std::borrow::Cow;

/// Calls `f(key, raw_value)` for each member. Returns whether the object was complete.
pub fn scan_object<'a>(s: &'a [u8], mut f: impl FnMut(&'a [u8], &'a [u8])) -> bool {
    let mut i = ws(s, 0);
    if s.get(i) != Some(&b'{') {
        return false;
    }
    i = ws(s, i + 1);
    if s.get(i) == Some(&b'}') {
        return true;
    }
    loop {
        if s.get(i) != Some(&b'"') {
            return false;
        }
        let Some(end) = string_end(s, i) else {
            return false;
        };
        let key = &s[i + 1..end - 1];
        i = ws(s, end);
        if s.get(i) != Some(&b':') {
            return false;
        }
        i = ws(s, i + 1);
        let Some(end) = value_end(s, i) else {
            return false;
        };
        f(key, &s[i..end]);
        i = ws(s, end);
        match s.get(i) {
            Some(b',') => i = ws(s, i + 1),
            Some(b'}') => return true,
            _ => return false,
        }
    }
}

/// The scalar members of the objects that `s` contains in its text, such as
/// `call returned {"code":1,"data":{"status":"OPEN"}}`: calls `f(nth, path, raw_value)`
/// with the number of the object, `code` and `data.status`. Returns where the first object begins and the
/// last one ends. Looks at two objects, three levels and 32 members.
pub fn embedded(s: &[u8], mut f: impl FnMut(usize, &[u8], &[u8])) -> Option<std::ops::Range<usize>> {
    let mut found: Option<std::ops::Range<usize>> = None;
    let (mut at, mut left) = (0, 32);
    for nth in 0..2 {
        let Some(start) = memmem::find(&s[at..], b"{\"").map(|p| at + p) else { break };
        // Without its end there is nothing to say where the text goes on.
        let Some(end) = value_end(s, start) else { break };
        members(&s[start..end], &mut Vec::new(), &mut left, &mut |k: &[u8], v: &[u8]| f(nth, k, v));
        found = Some(found.map_or(start, |r| r.start)..end);
        at = end;
    }
    found
}

fn members(s: &[u8], path: &mut Vec<u8>, left: &mut usize, f: &mut impl FnMut(&[u8], &[u8])) {
    let depth = path.iter().filter(|b| **b == b'.').count();
    scan_object(s, |k, v| {
        if *left == 0 || k.len() > 48 || k.contains(&b'.') {
            return;
        }
        *left -= 1;
        let n = path.len();
        path.extend_from_slice(k);
        match v[0] {
            b'{' if depth < 2 => {
                path.push(b'.');
                members(v, path, left, f);
            }
            b'{' | b'[' => {}
            _ => f(path, v),
        }
        path.truncate(n);
    });
}

#[inline]
fn ws(s: &[u8], mut i: usize) -> usize {
    while matches!(s.get(i), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        i += 1;
    }
    i
}

/// Index just past the closing quote of the string that opens at `i`.
#[inline]
fn string_end(s: &[u8], i: usize) -> Option<usize> {
    let mut j = i + 1;
    loop {
        j += memchr2(b'"', b'\\', s.get(j..)?)?;
        if s[j] == b'"' {
            return Some(j + 1);
        }
        j += 2;
    }
}

fn value_end(s: &[u8], i: usize) -> Option<usize> {
    match s.get(i)? {
        b'"' => string_end(s, i),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut j = i;
            loop {
                match s.get(j)? {
                    b'"' => {
                        j = string_end(s, j)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(j + 1);
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
        }
        _ => {
            let mut j = i;
            while !matches!(s.get(j)?, b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') {
                j += 1;
            }
            (j > i).then_some(j)
        }
    }
}

/// The text between the quotes of a string, as written. Cheap and good enough
/// to compare values.
pub fn unquote(raw: &[u8]) -> &[u8] {
    raw.strip_prefix(b"\"").and_then(|r| r.strip_suffix(b"\"")).unwrap_or(raw)
}

/// Decodes a raw string value. Other values are returned as written.
pub fn decode(raw: &[u8]) -> Cow<'_, [u8]> {
    let [b'"', inner @ .., b'"'] = raw else {
        return Cow::Borrowed(raw);
    };
    if memchr::memchr(b'\\', inner).is_none() {
        return Cow::Borrowed(inner);
    }
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0;
    while i < inner.len() {
        if inner[i] != b'\\' {
            out.push(inner[i]);
            i += 1;
            continue;
        }
        i += 1;
        match inner.get(i) {
            Some(b'n') => out.push(b'\n'),
            Some(b't') => out.push(b'\t'),
            Some(b'r') => {}
            Some(b'b' | b'f') => out.push(b' '),
            Some(b'u') => {
                let mut c = hex4(inner, i + 1);
                i += 4;
                if let Some(hi @ 0xD800..=0xDBFF) = c {
                    c = None;
                    if inner.get(i + 1..i + 3) == Some(b"\\u") {
                        if let Some(lo @ 0xDC00..=0xDFFF) = hex4(inner, i + 3) {
                            c = Some(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00));
                            i += 6;
                        }
                    }
                }
                let c = c.and_then(char::from_u32).unwrap_or('\u{FFFD}');
                out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            }
            Some(&c) => out.push(c),
            None => {}
        }
        i += 1;
    }
    Cow::Owned(out)
}

fn hex4(s: &[u8], i: usize) -> Option<u32> {
    let h = std::str::from_utf8(s.get(i..i + 4)?).ok()?;
    u32::from_str_radix(h, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(s: &str) -> (Vec<(String, String)>, bool) {
        let mut v = vec![];
        let ok = scan_object(s.as_bytes(), |k, x| {
            v.push((String::from_utf8_lossy(k).into(), String::from_utf8_lossy(x).into()))
        });
        (v, ok)
    }

    #[test]
    fn finds_objects_in_text() {
        let get = |s: &str| {
            let mut out = Vec::new();
            let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
            let range = embedded(s.as_bytes(), |n, k, v| out.push(format!("{n}:{}={}", text(k), text(v))));
            (range, out.join(" "))
        };
        let s = r#"a {"code":1,"d":{"s":"x","e":{"f":2,"g":{"h":3}}},"l":[1]} b {"ok":true} c {"no":1}"#;
        assert_eq!(get(s), (Some(2..s.len() - 11), r#"0:code=1 0:d.s="x" 0:d.e.f=2 1:ok=true"#.into()));
        assert_eq!(get(r#"cut {"a":1,"b":{"#), (None, String::new()));
        assert_eq!(get("none {a:1}"), (None, String::new()));
    }

    #[test]
    fn scans_top_level_only() {
        let (v, ok) = fields(r#"{"a": "x\"}", "b":{"c":[1,"]"]}, "d":-1.5 , "e":null}"#);
        assert!(ok);
        assert_eq!(v[0].1, r#""x\"}""#);
        assert_eq!(v[1].1, r#"{"c":[1,"]"]}"#);
        assert_eq!(v[2].1, "-1.5");
        assert_eq!(v.len(), 4);
    }

    #[test]
    fn cut_off_object_keeps_earlier_fields() {
        let (v, ok) = fields(r#"{"level":"error","msg":"boom","dump":"aaaa"#);
        assert!(!ok);
        assert_eq!(v.len(), 2);
    }

    #[test]
    fn garbage_never_panics() {
        for s in ["{", "{\"", "{\"a\"", "{\"a\":", "{\"a\":\"\\", "{\"a\":[", "{,}", "{\"a\":}"] {
            assert!(!fields(s).1, "{s}");
        }
        for s in [&br#""\u12""#[..], br#""\ud83d""#, br#""\ud83d\u0041""#, b"\"", b""] {
            decode(s);
        }
    }

    #[test]
    fn decodes_escapes() {
        assert_eq!(&*decode(br#""a\n\tb\u00e9\ud83d\ude00\/""#), "a\n\tbé😀/".as_bytes());
    }
}
