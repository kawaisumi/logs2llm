use memchr::memchr;
use std::borrow::Cow;
use std::io::{self, Read};

const CHUNK: usize = 256 * 1024;
/// Bytes of one line kept in memory. Longer lines lose their middle.
const MAX_LINE: usize = 4 * 1024 * 1024;
const LONG_TAIL: usize = 16 * 1024;

/// Calls `f` for every line of `reader`, without the line ending.
///
/// Memory use is bounded by `MAX_LINE` whatever the input looks like. Reading
/// in chunks rather than through mmap also keeps the file out of our RSS.
pub fn for_each_line<R: Read>(reader: R, mut f: impl FnMut(&[u8])) -> io::Result<u64> {
    let mut reader = Utf16 { reader, state: State::Start, pending: Vec::new(), ready: Vec::new() };
    let mut buf = vec![0u8; CHUNK];
    let mut len = 0; // valid bytes in buf
    let mut scanned = 0; // bytes already known to hold no newline
    let mut total = 0u64;
    let mut cut = false; // the pending line lost its middle
    loop {
        if len == buf.len() {
            if buf.len() >= MAX_LINE {
                // Keep the head and the latest tail, drop the middle.
                let head = MAX_LINE / 2;
                buf.copy_within(len - LONG_TAIL..len, head);
                len = head + LONG_TAIL;
                scanned = len;
                cut = true;
            } else {
                buf.resize(buf.len() * 2, 0);
            }
        }
        let n = match reader.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        total += n as u64;
        len += n;
        let mut start = 0;
        while let Some(p) = memchr(b'\n', &buf[scanned..len]) {
            let end = scanned + p;
            let end_kept = if cut { mend(&mut buf, end) } else { end };
            cut = false;
            f(trim_cr(&buf[start..end_kept]));
            start = end + 1;
            scanned = start;
        }
        if start > 0 {
            buf.copy_within(start..len, 0);
            len -= start;
        }
        scanned = len;
    }
    if cut {
        len = mend(&mut buf, len);
    }
    if len > 0 {
        f(trim_cr(&buf[..len]));
    }
    Ok(total)
}

/// Converts UTF-16, which Windows PowerShell writes, to UTF-8. Read as bytes, it
/// would hide every key and level behind NULs. Other input passes through.
struct Utf16<R> {
    reader: R,
    state: State,
    /// Input bytes read but not yet handed out.
    pending: Vec<u8>,
    /// Converted text that did not fit the last buffer.
    ready: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Start,
    Bytes,
    Little,
    Big,
}

impl<R: Read> Read for Utf16<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.state == State::Start {
            // Enough to recognize a file without a byte order mark.
            let mut b = [0u8; 64];
            while self.pending.len() < 64 {
                match self.reader.read(&mut b[..64 - self.pending.len()]) {
                    Ok(0) => break,
                    Ok(n) => self.pending.extend_from_slice(&b[..n]),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            let nul = |odd: usize| self.pending.iter().skip(odd).step_by(2).filter(|b| **b == 0).count();
            let half = self.pending.len() / 2;
            // A mark in front of what is plainly ASCII is a stray one.
            let ascii =
                self.pending.iter().skip(2).filter(|b| matches!(b, b' '..=b'~' | b'\n' | b'\r' | b'\t')).count();
            let stray = half >= 4 && ascii * 10 >= (self.pending.len() - 2) * 9;
            self.state = match &self.pending[..] {
                [0xff, 0xfe, ..] | [0xfe, 0xff, ..] if stray => State::Bytes,
                [0xff, 0xfe, ..] => State::Little,
                [0xfe, 0xff, ..] => State::Big,
                _ if half >= 4 && nul(1) * 4 >= half * 3 && nul(0) * 8 <= half => State::Little,
                _ if half >= 4 && nul(0) * 4 >= half * 3 && nul(1) * 8 <= half => State::Big,
                _ => State::Bytes,
            };
        }
        if self.state == State::Bytes {
            if self.pending.is_empty() {
                return self.reader.read(out);
            }
            let n = out.len().min(self.pending.len());
            out[..n].copy_from_slice(&self.pending[..n]);
            self.pending.drain(..n);
            return Ok(n);
        }
        if !self.ready.is_empty() {
            let n = out.len().min(self.ready.len());
            out[..n].copy_from_slice(&self.ready[..n]);
            self.ready.drain(..n);
            return Ok(n);
        }
        // One unit of UTF-16 needs at most three bytes in UTF-8.
        let mut utf8 = Vec::new();
        while utf8.is_empty() {
            let mut b = [0u8; 8192];
            let n = self.reader.read(&mut b[..(out.len() / 3 * 2).clamp(2, 8192)])?;
            self.pending.extend_from_slice(&b[..n]);
            let mut whole = self.pending.len() / 2 * 2;
            let unit = |c: &[u8]| match self.state {
                State::Big => u16::from_be_bytes([c[0], c[1]]),
                _ => u16::from_le_bytes([c[0], c[1]]),
            };
            // Keep the first half of a pair until the second arrives.
            if n > 0 && whole >= 2 && (0xD800..0xDC00).contains(&unit(&self.pending[whole - 2..])) {
                whole -= 2;
            }
            let units: Vec<u16> = self.pending[..whole].chunks_exact(2).map(unit).collect();
            for c in char::decode_utf16(units).map(|c| c.unwrap_or('\u{FFFD}')) {
                utf8.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            }
            self.pending.drain(..whole);
            if n == 0 {
                break;
            }
        }
        let n = out.len().min(utf8.len());
        out[..n].copy_from_slice(&utf8[..n]);
        self.ready.extend_from_slice(&utf8[n..]);
        Ok(n)
    }
}

/// Drops the partial value at the start of the kept tail of an oversized line,
/// so that the end of a secret cannot appear without the context that marks it.
fn mend(buf: &mut [u8], end: usize) -> usize {
    let at = MAX_LINE / 2;
    let skip = buf[at..end].iter().position(|&b| super::delimiter(b)).unwrap_or(end - at);
    buf.copy_within(at + skip..end, at);
    end - skip
}

fn trim_cr(mut s: &[u8]) -> &[u8] {
    while let [rest @ .., b'\r'] = s {
        s = rest;
    }
    s
}

/// Removes escape sequences and characters that a reader cannot see. They could
/// drive a terminal, or split a key so that it is not recognized as secret.
pub fn strip_invisible(s: &[u8]) -> Cow<'_, [u8]> {
    // Nearly every text is clean. This check compiles to vector code.
    if !s.iter().fold(false, |x, &b| x | !(b' '..0x7f).contains(&b)) {
        return Cow::Borrowed(s);
    }
    let mut ansi = Vec::new();
    let visible = strip_ansi(s, &mut ansi);
    let mut out = Vec::new();
    let mut copied = 0;
    let mut i = 0;
    while i < visible.len() {
        // Other widths of space separate words as well: "password\u{A0}= x".
        let space = wide_space(&visible[i..]);
        if space > 0 {
            out.extend_from_slice(&visible[copied..i]);
            out.push(b' ');
            i += space;
            copied = i;
            continue;
        }
        let n = match visible[i] {
            b'\n' | b'\t' | b' '..=0x7e => 0,
            0..=0x1f | 0x7f => 1,
            _ => invisible_char(&visible[i..]),
        };
        if n > 0 {
            out.extend_from_slice(&visible[copied..i]);
            copied = i + n;
        }
        i += n.max(1);
    }
    if copied == 0 {
        return if visible.len() == s.len() { Cow::Borrowed(s) } else { Cow::Owned(visible.to_vec()) };
    }
    out.extend_from_slice(&visible[copied..]);
    Cow::Owned(out)
}

/// Length of a Unicode space at the start of `s`, or 0.
fn wide_space(s: &[u8]) -> usize {
    match s {
        [0xC2, 0xA0, ..] => 2,
        [0xE2, 0x80, 0x80..=0x8A | 0xAF, ..] | [0xE2, 0x81, 0x9F, ..] | [0xE3, 0x80, 0x80, ..] => 3,
        _ => 0,
    }
}

/// Length of the invisible character at the start of `s`, or 0.
fn invisible_char(s: &[u8]) -> usize {
    // The one-character form of `ESC [`, with its parameters.
    if let [0xC2, 0x9B, rest @ ..] = s {
        let n = rest.iter().take(32).take_while(|b| (0x20..0x40).contains(*b)).count();
        return 2 + n + usize::from(rest.get(n).is_some_and(|b| (0x40..=0x7e).contains(b)));
    }
    let n = match s[0] {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return 0,
    };
    let c = s.get(..n).and_then(|c| std::str::from_utf8(c).ok()).and_then(|c| c.chars().next());
    if c.is_some_and(invisible) {
        n
    } else {
        0
    }
}

/// Control characters, direction marks, zero-width characters, fillers,
/// variation selectors and tags.
pub fn invisible(c: char) -> bool {
    c.is_control() && c != '\n' && c != '\t'
        || matches!(c, '\u{AD}' | '\u{34F}' | '\u{61C}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}'
            | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}'
            | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF0}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E0FFF}')
}

/// Removes ANSI escape sequences. Returns `s` itself when it has none.
pub fn strip_ansi<'a>(s: &'a [u8], buf: &'a mut Vec<u8>) -> &'a [u8] {
    let Some(first) = memchr(0x1b, s) else {
        return s;
    };
    buf.clear();
    buf.extend_from_slice(&s[..first]);
    let mut i = first;
    while i < s.len() {
        if s[i] != 0x1b {
            buf.push(s[i]);
            i += 1;
            continue;
        }
        i += 1;
        match s.get(i) {
            Some(b'[') => {
                i += 1;
                while i < s.len() && !(0x40..=0x7e).contains(&s[i]) {
                    i += 1;
                }
                i += 1;
            }
            Some(b']') => {
                // OSC: ends with BEL or ESC \.
                while i < s.len() && s[i] != 0x07 && s[i] != 0x1b {
                    i += 1;
                }
                if s.get(i) == Some(&0x1b) {
                    i += 1;
                }
                i += 1;
            }
            Some(_) => i += 1,
            None => {}
        }
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(input: &[u8]) -> Vec<Vec<u8>> {
        let mut out = vec![];
        for_each_line(input, |l| out.push(l.to_vec())).unwrap();
        out
    }

    #[test]
    fn splits_lines_and_crlf() {
        assert_eq!(lines(b"a\r\n\nb"), [&b"a"[..], b"", b"b"]);
        assert!(lines(b"").is_empty());
    }

    #[test]
    fn lines_across_chunks_survive() {
        let mut input = vec![b'x'; CHUNK + 10];
        input.extend_from_slice(b"\nsecond\n");
        let got = lines(&input);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].len(), CHUNK + 10);
        assert_eq!(got[1], b"second");
    }

    #[test]
    fn giant_line_is_bounded_and_keeps_both_ends() {
        let mut input = b"HEAD".to_vec();
        input.resize(3 * MAX_LINE, b'x');
        input.extend_from_slice(b" TAIL\nnext");
        let got = lines(&input);
        assert_eq!(got.len(), 2);
        assert!(got[0].len() <= MAX_LINE);
        assert!(got[0].starts_with(b"HEAD") && got[0].ends_with(b"TAIL"));
        assert_eq!(got[1], b"next");
    }

    #[test]
    fn utf16_becomes_utf8() {
        let text = "ERROR café 失敗 😀 x\r\nsecond\n".repeat(3000);
        for big in [false, true] {
            for mark in ["\u{FEFF}", ""] {
                let bytes: Vec<u8> = format!("{mark}{text}")
                    .encode_utf16()
                    .flat_map(|u| if big { u.to_be_bytes() } else { u.to_le_bytes() })
                    .collect();
                let got = lines(&bytes);
                assert_eq!(got.len(), 6000);
                assert!(got[0].ends_with("ERROR café 失敗 😀 x".as_bytes()));
                assert!(got[2..].chunks(2).all(|l| l[0] == "ERROR café 失敗 😀 x".as_bytes() && l[1] == b"second"));
            }
        }
        assert_eq!(lines(b"\0\0\0\0\0\0\0\0\0a\n")[0].len(), 10);
        assert_eq!(lines(b"a")[0], b"a");
        assert!(lines(b"\xff\xfe2026-05-01 FATAL payment down\n")[0].ends_with(b"FATAL payment down"));
    }

    #[test]
    fn ansi_is_removed() {
        let mut b = vec![];
        assert_eq!(strip_ansi(b"\x1b[31mERROR\x1b[0m x\x1b", &mut b), b"ERROR x");
    }
}
