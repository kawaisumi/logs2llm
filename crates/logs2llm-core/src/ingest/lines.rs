use memchr::memchr;
use std::io::{self, Read};

const CHUNK: usize = 256 * 1024;
/// Bytes of one line kept in memory. Longer lines lose their middle.
const MAX_LINE: usize = 4 * 1024 * 1024;
const LONG_TAIL: usize = 16 * 1024;

/// Calls `f` for every line of `reader`, without the line ending.
///
/// Memory use is bounded by `MAX_LINE` whatever the input looks like. Reading
/// in chunks rather than through mmap also keeps the file out of our RSS.
pub fn for_each_line<R: Read>(mut reader: R, mut f: impl FnMut(&[u8])) -> io::Result<u64> {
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
    fn ansi_is_removed() {
        let mut b = vec![];
        assert_eq!(strip_ansi(b"\x1b[31mERROR\x1b[0m x\x1b", &mut b), b"ERROR x");
    }
}
