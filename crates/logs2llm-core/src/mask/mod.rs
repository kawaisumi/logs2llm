//! Replaces the variable parts of a message with typed placeholders in a
//! single pass over its bytes, and splits it into tokens as it goes.

use rustc_hash::FxHasher;
use std::hash::Hasher;

/// Tokens compared per message. The rest of a longer message is ignored.
pub const MAX_TOKENS: usize = 64;

#[derive(Clone, Copy, Debug)]
pub struct Token {
    pub start: u32,
    pub end: u32,
    pub hash: u64,
    /// Holds a placeholder or a digit, so it is a poor key for the prefix tree.
    pub variable: bool,
}

/// Where a value was replaced by a placeholder.
#[derive(Clone, Copy, Debug)]
pub struct Var {
    /// Index of the token, and position among the values of that token.
    pub token: u16,
    pub nth: u16,
    /// Span in the source text.
    pub start: u32,
    pub end: u32,
    /// Offset of the placeholder in the masked text, and its length.
    pub at: u32,
    pub len: u32,
}

/// Reusable output buffers.
#[derive(Default)]
pub struct Masked {
    pub text: Vec<u8>,
    pub tokens: Vec<Token>,
    /// Numbers, addresses and identifiers, but no times or e-mail addresses.
    pub vars: Vec<Var>,
}

pub fn hash_bytes(b: &[u8]) -> u64 {
    let mut h = FxHasher::default();
    h.write(b);
    h.finish()
}

const WORD: u8 = 1;
const DIGIT: u8 = 2;
const HEX: u8 = 4;
const SPACE: u8 = 8;

static CLASS: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        let b = i as u8;
        if b.is_ascii_alphabetic() || b == b'_' || b >= 0x80 {
            t[i] |= WORD;
        }
        if b.is_ascii_digit() {
            t[i] |= WORD | DIGIT;
        }
        if b.is_ascii_hexdigit() {
            t[i] |= HEX;
        }
        if b == b' ' || b == b'\t' || b < 0x20 {
            t[i] |= SPACE;
        }
        i += 1;
    }
    t
};

#[inline(always)]
fn is(b: u8, class: u8) -> bool {
    CLASS[b as usize] & class != 0
}

impl Masked {
    pub fn token(&self, i: usize) -> &[u8] {
        let t = &self.tokens[i];
        &self.text[t.start as usize..t.end as usize]
    }

    /// Masks `s`, replacing the previous contents.
    pub fn run(&mut self, s: &[u8]) {
        self.text.clear();
        self.tokens.clear();
        self.vars.clear();
        let mut i = 0;
        while i < s.len() && self.tokens.len() < MAX_TOKENS {
            if is(s[i], SPACE) {
                i += 1;
                continue;
            }
            if !self.text.is_empty() {
                self.text.push(b' ');
            }
            let start = self.text.len();
            let mut variable = false;
            i = self.token_at(s, i, start, &mut variable);
            if variable && self.continues_list(start) {
                continue;
            }
            let hash = hash_bytes(&self.text[start..]);
            self.tokens.push(Token { start: start as u32, end: self.text.len() as u32, hash, variable });
        }
    }

    /// Joins `<NUM>, <NUM>, <NUM>` into `<NUM>,...`, so that lists of different
    /// lengths look alike. The new token starts at `start`.
    fn continues_list(&mut self, start: usize) -> bool {
        let Some(last) = self.tokens.last().copied() else { return false };
        let (from, end) = (last.start as usize, last.end as usize);
        if !matches!(self.text[end - 1], b',' | b'.') || self.text[from] != b'<' || self.text[start] != b'<' {
            return false;
        }
        let name = from + self.text[from..end].iter().position(|&b| b == b'>').map_or(0, |p| p + 1);
        let len = name - from;
        let list = matches!(&self.text[name..end], b"," | b",...");
        let same = self.text[start..].starts_with(&self.text[from..name]);
        if len == 0 || !list || !same || !matches!(&self.text[start + len..], b"" | b"," | b"." | b";" | b")" | b"]") {
            return false;
        }
        self.text.truncate(name);
        self.text.extend_from_slice(b",...");
        let hash = hash_bytes(&self.text[from..]);
        let token = self.tokens.len() as u16;
        while self.vars.last().is_some_and(|v| v.token >= token) {
            self.vars.pop();
        }
        let last = self.tokens.len() - 1;
        self.tokens[last] = Token { end: self.text.len() as u32, hash, ..self.tokens[last] };
        true
    }

    /// The same inside a word: `1,2,3,4` becomes `<NUM>,<NUM>,...`.
    fn inside_list(&mut self, start: usize, name: &[u8]) -> bool {
        let Some(t) = self.text[start..].strip_suffix(b",") else { return false };
        let ends = |t: &[u8]| t.strip_suffix(b",").is_some_and(|t| t.ends_with(name));
        if t.strip_suffix(b"...").is_some_and(ends) {
            self.text.pop();
            return true;
        }
        if t.strip_suffix(name).is_some_and(ends) {
            self.text.extend_from_slice(b"...");
            return true;
        }
        false
    }

    /// Masks one whitespace-delimited token and returns the index after it.
    #[inline]
    fn token_at(&mut self, s: &[u8], mut i: usize, start: usize, variable: &mut bool) -> usize {
        while i < s.len() && !is(s[i], SPACE) {
            let b = s[i];
            if !is(b, WORD) {
                if b == b'?' && self.text.len() > start {
                    let end = i + s[i..]
                        .iter()
                        .take_while(|&&c| !is(c, SPACE) && !matches!(c, b'"' | b'\'' | b'>' | b')'))
                        .count();
                    if s[i..end].contains(&b'=') {
                        self.text.extend_from_slice(b"?<QUERY>");
                        *variable = true;
                        i = end;
                        continue;
                    }
                }
                if b == b':' && s.get(i + 1) == Some(&b':') && (i == 0 || !is(s[i - 1], WORD)) {
                    if let Some(n) = ipv6(&s[i..]) {
                        self.text.extend_from_slice(b"<IP>");
                        *variable = true;
                        i += n;
                        continue;
                    }
                }
                self.text.push(b);
                i += 1;
                continue;
            }
            // A run of word characters.
            let mut end = i;
            let mut class = 0u8;
            let mut all = 0xFFu8;
            while end < s.len() && is(s[end], WORD) {
                let c = CLASS[s[end] as usize];
                class |= c;
                all &= c;
                end += 1;
            }
            if class & DIGIT == 0 && (all & HEX == 0 || end - i < 4) {
                // Plain word, unless it is the start of an e-mail address.
                if s.get(end) == Some(&b'@') && self.email(s, end, start) {
                    *variable = true;
                    i = email_end(s, end);
                    continue;
                }
                self.text.extend_from_slice(&s[i..end]);
                i = end;
                continue;
            }
            if let Some((n, name)) = self.special(s, i, end, all, class) {
                *variable = true;
                if self.inside_list(start, name) {
                    i += n;
                    continue;
                }
                self.keep(start, i, n, name, s);
                self.text.extend_from_slice(name);
                i += n;
                continue;
            }
            if s.get(end) == Some(&b'@') && self.email(s, end, start) {
                *variable = true;
                i = email_end(s, end);
                continue;
            }
            *variable |= class & DIGIT != 0;
            self.text.extend_from_slice(&s[i..end]);
            i = end;
        }
        i
    }

    /// Notes the value that `name` is about to replace.
    #[inline]
    fn keep(&mut self, token_start: usize, i: usize, n: usize, name: &[u8], s: &[u8]) {
        if matches!(name, b"<TS>" | b"<DATE>" | b"<TIME>") {
            return;
        }
        let token = self.tokens.len() as u16;
        let mut end = i + n;
        if name == b"<IP>" && s.get(end) == Some(&b':') {
            // An address and its port are one value.
            end += 1 + s[end + 1..].iter().take_while(|b| b.is_ascii_digit()).count();
        } else if self.text.len() > token_start && self.text.ends_with(b"<IP>:") {
            return;
        }
        let nth = self.vars.last().map_or(0, |v| if v.token == token { v.nth + 1 } else { 0 });
        self.vars.push(Var {
            token,
            nth,
            start: i as u32,
            end: end as u32,
            at: self.text.len() as u32,
            len: name.len() as u32,
        });
    }

    /// Replaces the local part already written, `alice.b` in `alice.b@x.io`.
    fn email(&mut self, s: &[u8], at: usize, start: usize) -> bool {
        if !s[at + 1..].first().is_some_and(u8::is_ascii_alphanumeric) || !s[at + 1..email_end(s, at)].contains(&b'.') {
            return false;
        }
        while self.text.len() > start
            && self.text.last().is_some_and(|&b| is(b, WORD) || matches!(b, b'.' | b'-' | b'+' | b'%'))
        {
            self.text.pop();
        }
        self.text.extend_from_slice(b"<EMAIL>");
        true
    }

    /// Recognizes a value that starts at `i`, where a word run ends at `end`.
    #[inline]
    fn special(&self, s: &[u8], i: usize, end: usize, all: u8, class: u8) -> Option<(usize, &'static [u8])> {
        let len = end - i;
        let next = s.get(end).copied().unwrap_or(0);
        if all & HEX != 0 {
            if len == 8 && next == b'-' && uuid(&s[i..]) {
                return Some((36, b"<UUID>"));
            }
            if next == b':' && len <= 4 {
                if let Some(n) = ipv6(&s[i..]) {
                    return Some((n, b"<IP>"));
                }
            }
        }
        if all & DIGIT != 0 {
            if next == b'.' {
                if let Some(n) = ipv4(&s[i..]) {
                    return Some((n, b"<IP>"));
                }
            }
            if matches!(next, b'-' | b'/' | b':') && (len == 4 || len == 2) {
                if let Some((_, n)) = crate::ingest::time::parse(&s[i..], &mut 0) {
                    return Some((n, b"<TS>"));
                }
                if len == 4 && next == b'-' && date(&s[i..]) {
                    return Some((10, b"<DATE>"));
                }
                if len == 2 && next == b':' {
                    if let Some(n) = clock(&s[i..]) {
                        return Some((n, b"<TIME>"));
                    }
                }
            }
            if len == 3 && (b'1'..=b'5').contains(&s[i]) && self.after_status() {
                return None;
            }
            // 12, 12.5
            let mut n = len;
            if next == b'.' {
                let frac = s[end + 1..].iter().take_while(|b| b.is_ascii_digit()).count();
                if frac > 0 && !s.get(end + 1 + frac).is_some_and(|&b| is(b, WORD) && !b.is_ascii_alphabetic()) {
                    n += 1 + frac;
                }
            }
            return Some((n, b"<NUM>"));
        }
        if class & DIGIT == 0 {
            // Letters a-f only: a hash if long, otherwise a word like "defaced".
            return (all & HEX != 0 && len >= 8).then_some((len, b"<HEX>"));
        }
        if s[i] == b'0' && matches!(s.get(i + 1), Some(b'x' | b'X')) && len > 2 {
            return Some((len, b"<HEX>"));
        }
        if all & HEX != 0 && len >= 6 {
            return Some((len, b"<HEX>"));
        }
        // 12ms, 3.5s, 40MB
        let digits = s[i..end].iter().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0 && len - digits <= 3 && s[i + digits..end].iter().all(u8::is_ascii_alphabetic) {
            return Some((digits, b"<NUM>"));
        }
        // Random identifiers: long, with digits spread through the word.
        let count = s[i..end].iter().filter(|b| b.is_ascii_digit()).count();
        if len >= 8 && count >= 3 && !s[i..end].contains(&b'_') {
            return Some((len, b"<ID>"));
        }
        None
    }

    /// A three-digit number after "status" or "->" is an HTTP status. Keep it:
    /// 200 and 500 must not share a template.
    fn after_status(&self) -> bool {
        let tail = &self.text[self.text.len().saturating_sub(24)..];
        let tail = tail.strip_suffix(b" ").unwrap_or(tail);
        let tail = tail.strip_suffix(b"\"").unwrap_or(tail);
        let tail = tail.strip_suffix(b":").or(tail.strip_suffix(b"=")).unwrap_or(tail);
        let tail =
            tail.strip_suffix(b" code").or(tail.strip_suffix(b"_code")).or(tail.strip_suffix(b"Code")).unwrap_or(tail);
        tail.ends_with(b"status") || tail.ends_with(b"Status") || tail.ends_with(b"->") || tail.ends_with(b"HTTP")
    }
}

fn email_end(s: &[u8], at: usize) -> usize {
    at + 1 + s[at + 1..].iter().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')).count()
}

fn uuid(s: &[u8]) -> bool {
    s.len() >= 36
        && s[..36].iter().enumerate().all(|(i, &b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => is(b, HEX),
        })
        && !s.get(36).is_some_and(|&b| is(b, WORD))
}

fn ipv4(s: &[u8]) -> Option<usize> {
    let mut i = 0;
    for part in 0..4 {
        let n = s[i..].iter().take(4).take_while(|b| b.is_ascii_digit()).count();
        if n == 0 || n > 3 {
            return None;
        }
        i += n;
        if part < 3 {
            if s.get(i) != Some(&b'.') {
                return None;
            }
            i += 1;
        }
    }
    (!s.get(i).is_some_and(|&b| is(b, WORD))).then_some(i)
}

fn ipv6(s: &[u8]) -> Option<usize> {
    let n = s.iter().take(46).take_while(|&&b| is(b, HEX) || b == b':').count();
    let colons = s[..n].iter().filter(|&&b| b == b':').count();
    let double = s[..n].windows(2).any(|w| w == b"::");
    // "a::b" is far more often a path in code than an address.
    let digits = s[..n].iter().filter(|b| b.is_ascii_digit()).count();
    let groups_ok = s[..n].split(|&b| b == b':').all(|g| g.len() <= 4);
    let ok = groups_ok && digits > 0 && (colons == 7 || double && (2..=7).contains(&colons));
    (ok && !s.get(n).is_some_and(|&b| is(b, WORD))).then_some(n)
}

fn date(s: &[u8]) -> bool {
    s.len() >= 10
        && s[7] == b'-'
        && [5, 6, 8, 9].iter().all(|&i| s[i].is_ascii_digit())
        && !s.get(10).is_some_and(|&b| is(b, WORD))
}

fn clock(s: &[u8]) -> Option<usize> {
    if s.len() < 8 || s[5] != b':' || ![3, 4, 6, 7].iter().all(|&i| s[i].is_ascii_digit()) {
        return None;
    }
    let mut n = 8;
    if matches!(s.get(8), Some(b'.' | b',')) {
        n += 1 + s[9..].iter().take_while(|b| b.is_ascii_digit()).count();
    }
    (!s.get(n).is_some_and(|&b| is(b, WORD))).then_some(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(s: &str) -> String {
        let mut x = Masked::default();
        x.run(s.as_bytes());
        String::from_utf8(x.text).unwrap()
    }

    #[test]
    fn placeholders() {
        for (input, want) in [
            ("took 12ms, 3.5s and 40 MB", "took <NUM>ms, <NUM>s and <NUM> MB"),
            ("from 10.0.0.1:8080", "from <IP>:<NUM>"),
            ("peer 2001:db8::ff00:42:8329 up", "peer <IP> up"),
            ("listen [::1]:80", "listen [<IP>]:<NUM>"),
            ("id=550e8400-e29b-41d4-a716-446655440000,", "id=<UUID>,"),
            ("ptr 0xc000010000", "ptr <HEX>"),
            ("commit 9fceb02 merged", "commit <HEX> merged"),
            ("GET /users/42?a=1&b=2 ok", "GET /users/<NUM>?<QUERY> ok"),
            ("at src/app.js:12:34", "at src/app.js:<NUM>:<NUM>"),
            ("due 2026-01-02 at 03:04:05", "due <DATE> at <TIME>"),
            ("seen 2026-01-02T03:04:05Z.", "seen <TS>."),
            ("mail to a.b@example.com!", "mail to <EMAIL>!"),
            ("order ord7x91k2m4 shipped", "order <ID> shipped"),
            ("queue: 1, 2, 3, 4.", "queue: <NUM>,..."),
            ("queue: 1, 2.", "queue: <NUM>,..."),
            ("ids [1,2] [1,2,3] [1,2,3,4,5]", "ids [<NUM>,<NUM>] [<NUM>,<NUM>,...] [<NUM>,<NUM>,...]"),
            ("at 1, 10.0.0.1", "at <NUM>, <IP>"),
        ] {
            assert_eq!(m(input), want);
        }
    }

    #[test]
    fn words_stay() {
        for s in [
            "the added facade was dead",
            "std::vector failed",
            "user_id is utf8",
            "a::b",
            "what? yes",
            "使用者登入失敗",
        ] {
            assert_eq!(m(s), s);
        }
    }

    #[test]
    fn http_status_is_not_a_variable() {
        assert_eq!(m("done status=500 in 20ms"), "done status=500 in <NUM>ms");
        assert_eq!(m("GET /a -> 200"), "GET /a -> 200");
        assert_eq!(m("status code: 404"), "status code: 404");
    }

    #[test]
    fn token_count_is_bounded() {
        let mut x = Masked::default();
        x.run("a ".repeat(1000).as_bytes());
        assert_eq!(x.tokens.len(), MAX_TOKENS);
    }
}
