//! Removes credentials and personal identifiers from text.
//!
//! The report is meant to be pasted into an AI chat or a public issue, so
//! everything that can reach it passes through [`redact`] first, before any
//! truncation. When in doubt this module removes too much rather than too little.

use crate::ingest::json;
use crate::ingest::lines::strip_invisible;
use std::borrow::Cow;

pub const REDACTED: &[u8] = b"<REDACTED>";

/// Words that make a key secret, when nothing but a [`NEUTRAL`] word follows.
const SECRET_WORDS: &[&[u8]] = &[
    b"password",
    b"passwords",
    b"passwd",
    b"passphrase",
    b"passcode",
    b"pwd",
    b"pw",
    b"psk",
    b"sig",
    b"storepass",
    b"keypass",
    b"srcstorepass",
    b"deststorepass",
    b"passin",
    b"passout",
    b"psw",
    b"mnemonic",
    b"pass",
    b"secret",
    b"secrets",
    b"token",
    b"authorization",
    b"credential",
    b"credentials",
    b"cookie",
    b"cookies",
    b"signature",
    b"otp",
    b"totp",
    b"pin",
    b"cvv",
    b"cvc",
    b"ssn",
    b"jwt",
    b"bearer",
    b"csrf",
    b"xsrf",
    b"dsn",
    b"nonce",
    b"sid",
];
/// Pairs of words that make a key secret: `api_key`, `apiKey`, `api key`.
const SECRET_PAIRS: &[(&[u8], &[u8])] = &[
    (b"api", b"key"),
    (b"access", b"key"),
    (b"secret", b"key"),
    (b"private", b"key"),
    (b"signing", b"key"),
    (b"encryption", b"key"),
    (b"master", b"key"),
    (b"account", b"key"),
    (b"shared", b"key"),
    (b"auth", b"key"),
    (b"service", b"key"),
    (b"webhook", b"url"),
    (b"session", b"id"),
    (b"connection", b"string"),
    (b"credit", b"card"),
    (b"card", b"number"),
    (b"mfa", b"code"),
    (b"key", b"id"),
    (b"secret", b"id"),
    (b"jwt", b"key"),
    (b"functions", b"key"),
    (b"function", b"key"),
    (b"subscription", b"key"),
    (b"license", b"key"),
    (b"ssh", b"key"),
    (b"app", b"key"),
    (b"client", b"key"),
    (b"storage", b"key"),
    (b"consumer", b"key"),
    (b"hmac", b"key"),
    (b"aes", b"key"),
    (b"rsa", b"key"),
    (b"otp", b"code"),
    (b"totp", b"code"),
    (b"pin", b"code"),
    (b"verification", b"code"),
    (b"security", b"code"),
    (b"recovery", b"code"),
    (b"backup", b"code"),
    (b"login", b"code"),
    (b"passcode", b"code"),
    (b"seed", b"phrase"),
    (b"recovery", b"phrase"),
    (b"recovery", b"key"),
    (b"backup", b"key"),
    (b"unlock", b"key"),
];
/// Names written as one word: `dbpassword`, `accesstoken`, `apikey`.
const SECRET_ENDINGS: &[&[u8]] = &[
    b"password",
    b"passwd",
    b"pwd",
    b"passphrase",
    b"mnemonic",
    b"secret",
    b"token",
    b"apikey",
    b"accesskey",
    b"secretkey",
    b"privatekey",
    b"credential",
    b"credentials",
    b"cookie",
    b"authorization",
    b"sessionid",
    b"sessid",
    b"authkey",
    b"connectionstring",
    b"signature",
];
/// Words before "tokens" that make it a count of a language model or a parser.
/// Other counts are recognized by their value, see `value_after`.
const COUNTED: &[&[u8]] = &[
    b"max",
    b"min",
    b"total",
    b"num",
    b"input",
    b"output",
    b"prompt",
    b"completion",
    b"cached",
    b"reasoning",
    b"context",
    b"new",
    b"used",
    b"remaining",
    b"stop",
    b"special",
];

/// Words after a secret word that do not change its meaning. `token_count` is
/// not secret, `token_value` is.
const NEUTRAL: &[&[u8]] = &[
    b"value",
    b"hash",
    b"base",
    b"str",
    b"string",
    b"raw",
    b"text",
    b"data",
    b"old",
    b"new",
    b"current",
    b"plain",
    b"confirm",
    b"confirmation",
    b"header",
    b"digest",
    b"b64",
    b"base64",
    b"encoded",
    b"bytes",
    b"again",
    b"json",
];
/// The same idea in other languages.
const NATIVE_KEYS: &[&str] = &[
    "密碼",
    "密码",
    "口令",
    "令牌",
    "權杖",
    "金鑰",
    "密鑰",
    "密钥",
    "パスワード",
    "暗証番号",
    "トークン",
    "비밀번호",
    "암호",
    "토큰",
    "пароль",
    "Пароль",
    "токен",
];
/// Keys that are secret only as a URL query parameter.
const QUERY_KEYS: &[&[u8]] = &[b"key", b"code", b"auth", b"sig", b"state", b"session", b"access"];
/// Values that carry no secret. Redacting them would hide the cause of an error.
const HARMLESS: &[&[u8]] = &[
    b"null",
    b"none",
    b"nil",
    b"undefined",
    b"true",
    b"false",
    b"empty",
    b"missing",
    b"invalid",
    b"incorrect",
    b"wrong",
    b"expired",
    b"required",
    b"not",
    b"too",
    b"is",
    b"was",
    b"has",
    b"must",
    b"cannot",
    b"rejected",
    b"revoked",
    b"mismatch",
    b"unauthorized",
    b"failed",
    b"the",
];
/// What `auth` is set to when it is no secret.
const AUTH_KINDS: &[&[u8]] = &[
    b"ok",
    b"ldap",
    b"oauth",
    b"oauth2",
    b"basic",
    b"bearer",
    b"saml",
    b"sso",
    b"enabled",
    b"disabled",
    b"success",
    b"failure",
    b"plain",
    b"login",
    b"cram-md5",
    b"xoauth2",
    b"mechanism",
    b"digest-md5",
    b"scram-sha-256",
    b"command",
    b"password",
    b"method",
    b"type",
    b"error",
];
/// Words that start the reason of an error. They say so only when more follows.
const REASONS: &[&[u8]] = &[
    b"signature",
    b"open",
    b"read",
    b"unknown",
    b"quota",
    b"verification",
    b"connection",
    b"could",
    b"unable",
    b"error",
    b"no",
    b"cannot",
    b"does",
    b"unexpected",
    b"unsupported",
    b"malformed",
    b"permission",
    b"access",
    b"should",
    b"already",
];
/// Prefixes of well-known credentials, with the least length of what follows.
const PREFIXES: &[(&[u8], usize)] = &[
    (b"ghp_", 16),
    (b"gho_", 16),
    (b"ghu_", 16),
    (b"ghs_", 16),
    (b"ghr_", 16),
    (b"github_pat_", 16),
    (b"glpat-", 12),
    (b"gldt-", 12),
    (b"glrt-", 12),
    (b"sk-", 16),
    (b"sk_live_", 8),
    (b"sk_test_", 8),
    (b"rk_live_", 8),
    (b"rk_test_", 8),
    (b"pk_live_", 8),
    (b"whsec_", 8),
    (b"xoxb-", 8),
    (b"xoxp-", 8),
    (b"xoxa-", 8),
    (b"xoxr-", 8),
    (b"xoxs-", 8),
    (b"xoxe-", 8),
    (b"xapp-", 8),
    (b"AKIA", 12),
    (b"ASIA", 12),
    (b"AIza", 20),
    (b"ya29.", 16),
    (b"GOCSPX-", 12),
    (b"npm_", 20),
    (b"pypi-", 16),
    (b"dop_v1_", 16),
    (b"doo_v1_", 16),
    (b"hf_", 16),
    (b"SG.", 16),
    (b"shpat_", 16),
    (b"shpss_", 16),
    (b"lin_api_", 16),
    (b"sbp_", 16),
    (b"dckr_pat_", 12),
    (b"hvs.", 12),
    (b"hvb.", 12),
    (b"figd_", 12),
    (b"key-", 24),
    (b"AGE-SECRET-KEY-", 8),
    (b"PMAK-", 16),
    (b"NRAK-", 12),
    (b"sntrys_", 12),
    (b"vercel_", 16),
    (b"gsk_", 16),
    (b"xai-", 16),
    (b"r8_", 16),
    (b"tskey-", 12),
    (b"ATATT3", 16),
    (b"eyJ", 8),
    (b"sq0", 16),
    (b"EAAC", 24),
    (b"dapi", 28),
];

/// Whether the value of a field with this name should never be shown.
pub fn is_secret_key(key: &[u8]) -> bool {
    if key.contains(&b'\\') {
        if let Cow::Owned(plain) = unescape(key) {
            return is_secret_key(&plain);
        }
    }
    if NATIVE_KEYS.iter().any(|k| key.ends_with(k.as_bytes())) {
        return true;
    }
    // Only the end of a long key matters.
    let key = &key[key.len().saturating_sub(96)..];
    let mut words: Vec<Vec<u8>> = Vec::new();
    let mut fresh = true;
    for (i, &b) in key.iter().enumerate() {
        if !b.is_ascii_alphanumeric() {
            fresh = true;
            continue;
        }
        let camel = i > 0 && b.is_ascii_uppercase() && key[i - 1].is_ascii_lowercase()
            // "APIKey" splits before "Key"
            || i > 0 && b.is_ascii_uppercase() && key[i - 1].is_ascii_uppercase() && key.get(i + 1).is_some_and(u8::is_ascii_lowercase);
        if fresh || camel {
            words.push(Vec::new());
            fresh = false;
        }
        if let Some(w) = words.last_mut() {
            w.push(b.to_ascii_lowercase());
        }
    }
    // "password1", "access_token_2"
    for w in &mut words {
        while w.last().is_some_and(u8::is_ascii_digit) && !NEUTRAL.contains(&&w[..]) {
            w.pop();
        }
    }
    words.retain(|w| !w.is_empty());
    while words.len() > 1 && words.last().is_some_and(|w| NEUTRAL.contains(&&w[..])) {
        // "connection_string" and the like end in a neutral word themselves.
        if secret_words(&words) {
            return true;
        }
        words.pop();
    }
    secret_words(&words)
}

fn secret_words(words: &[Vec<u8>]) -> bool {
    let Some(last) = words.last() else {
        return false;
    };
    // "myapi_key", "pgaccess_key"
    let glued = |w: &[u8], a: &[u8]| {
        matches!(a, b"api" | b"access" | b"private" | b"secret" | b"recovery" | b"seed") && w.ends_with(a)
    };
    let pair = words.len() > 1 && {
        let w = &words[words.len() - 2][..];
        SECRET_PAIRS.iter().any(|(a, b)| last == b && (w == *a || glued(w, a)))
    };
    // The shell's own variable is a directory.
    if last.ends_with(b"oldpwd") {
        return false;
    }
    if pair || SECRET_WORDS.contains(&&last[..]) || SECRET_ENDINGS.iter().any(|e| last.ends_with(e)) {
        return true;
    }
    // "api_keys", "access_tokens". Only "tokens" also counts something.
    let Some(one) = last.strip_suffix(b"s").filter(|one| one.len() > 2) else {
        return false;
    };
    if let Some(glued) = one.strip_suffix(b"token") {
        let kind = if glued.is_empty() && words.len() > 1 { &words[words.len() - 2][..] } else { glued };
        // "-DmaxTokens"
        let kind = kind.strip_prefix(b"d").filter(|k| k.is_empty() || COUNTED.contains(k)).unwrap_or(kind);
        return !kind.is_empty() && !COUNTED.contains(&kind);
    }
    let mut single = words.to_vec();
    single[words.len() - 1].pop();
    secret_words(&single)
}

/// Returns `s` without secrets and invisible characters. Borrows when there was
/// nothing to remove.
///
/// The invisible characters go first: `pass\u{200B}word=x` has to be read the
/// way a person reads the report.
///
/// Keys such as `pass\\u0077ord` are recognized too, in any text. JSON encoders
/// write non-English keys that way.
pub fn redact(s: &[u8]) -> Cow<'_, [u8]> {
    redact_with(s, false)
}

fn redact_with(s: &[u8], lines: bool) -> Cow<'_, [u8]> {
    // Text can be escaped more than once, such as JSON inside HTML.
    let mut plain = unescape(s);
    for _ in 0..2 {
        let Cow::Owned(once) = &plain else { break };
        let Cow::Owned(again) = unescape(once) else { break };
        plain = Cow::Owned(again);
    }
    if let Cow::Owned(plain) = plain {
        if let Cow::Owned(r) = redact_visible(&strip_invisible(&plain), lines) {
            return Cow::Owned(r);
        }
    }
    match strip_invisible(s) {
        Cow::Borrowed(s) => redact_visible(s, lines),
        Cow::Owned(clean) => {
            if let Cow::Owned(r) = redact_visible(&clean, lines) {
                return Cow::Owned(r);
            }
            Cow::Owned(clean)
        }
    }
}

/// A line whose content went into the mark on a line before it.
pub const SWALLOWED: &[u8] = b"\0";

/// Redacts neighboring lines together, because the name of a secret can stand
/// on another line than its value. Returns one text for each line.
///
/// Only lines that plainly belong to a secret are removed whole: nobody should
/// be able to hide the lines below by printing `password="`.
pub fn redact_lines(lines: &[&[u8]]) -> Vec<Vec<u8>> {
    redact_joined(lines).unwrap_or_else(|| lines.iter().map(|l| redact(l).into_owned()).collect())
}

/// The same, or `None` when the lines show nothing more together than each alone.
pub fn redact_joined(lines: &[&[u8]]) -> Option<Vec<Vec<u8>>> {
    if lines.len() < 2 {
        return None;
    }
    let Cow::Owned(clean) = redact_with(&lines.join(&b'\n'), true) else { return None };
    let mut out: Vec<Vec<u8>> = clean.split(|&b| b == b'\n').map(<[u8]>::to_vec).collect();
    if out.len() != lines.len() {
        return None;
    }
    // The indentation decides what a line belongs to.
    for (new, old) in out.iter_mut().zip(lines).filter(|(new, _)| new.starts_with(b"<REDACTED")) {
        new.splice(0..0, old[..indent(old, 0)].iter().copied());
    }
    Some(out)
}

/// Whether `line` may hold the value for a name in the line before it, or the
/// name for a value there. Saves a search for most lines.
pub fn may_continue(before: &[u8], line: &[u8]) -> bool {
    let before = before.trim_ascii_end();
    let open = before.last().is_some_and(|&b| match b {
        // Only a quote that opens, not the end of an access log line.
        b'"' | b'\'' => memchr::memchr_iter(b, before).count() % 2 == 1,
        _ => b":=\\|>[{(,-+".contains(&b),
    });
    // See `value_below`: a value without indentation is quoted or a list.
    let below = before.ends_with(b"\\") || line.first().is_some_and(|b| b" \t\"'[{-".contains(b));
    open && below && ends_with_name(before) || names_value(line) || names_value(before)
}

/// "password: Foo {": the lines below belong to the secret until it closes.
pub fn opens_structure(line: &[u8]) -> bool {
    match line.trim_ascii_end().split_last() {
        Some((b'(' | b'{' | b'[', before)) if !before.is_empty() => ends_with_name(before),
        _ => false,
    }
}

/// Whether one of the last words is the name of a secret, or cannot be read
/// without a closer look.
fn ends_with_name(s: &[u8]) -> bool {
    let end = &s[s.len().saturating_sub(100)..];
    if end[..end.len() - 1].iter().any(|b| *b >= 0x80 || matches!(b, b'\\' | b'&' | b'%')) {
        return true;
    }
    // Two at a time, for names such as "api key".
    let mut words = end.rsplit(|b| !wordy(*b)).filter(|w| !w.is_empty()).take(4);
    let mut last = words.next().unwrap_or_default();
    if is_secret_key(last) {
        return true;
    }
    words.any(|w| {
        let pair = [w, b" ", std::mem::replace(&mut last, w)].concat();
        is_secret_key(w) || is_secret_key(&pair)
    })
}

/// Whether the text may have a field that `is_value`. `ValueError` is none.
pub fn names_value(s: &[u8]) -> bool {
    memchr::memchr2_iter(b'v', b'V', s).any(|p| {
        let word = &s[p..s.len().min(p + 6)];
        is_value(&word[..word.iter().take_while(|b| b.is_ascii_alphanumeric()).count()])
    })
}

/// Characters written as entities in HTML.
const ENTITIES: &[(&[u8], u8)] = &[
    (b"&quot;", b'"'),
    (b"&apos;", b'\''),
    (b"&amp;", b'&'),
    (b"&lt;", b'<'),
    (b"&gt;", b'>'),
    (b"&equals;", b'='),
    (b"&colon;", b':'),
];

/// Resolves `\\uXXXX`, `\\xXX`, `&quot;` and `&#34;`. A quote or backslash that was
/// escaped with a backslash becomes `\\"`, which keeps the structure of the text
/// around it. Line breaks stay as they are.
fn unescape(s: &[u8]) -> Cow<'_, [u8]> {
    let escaped = |p: usize| matches!(s.get(p + 1), Some(b'u' | b'x'));
    let entity = |p: usize| s.get(p + 1).is_some_and(|b| *b == b'#' || b.is_ascii_lowercase());
    if !memchr::memchr2_iter(b'\\', b'&', s).any(|p| if s[p] == b'&' { entity(p) } else { escaped(p) }) {
        return Cow::Borrowed(s);
    }
    let hex = |digits: Option<&[u8]>| digits?.iter().try_fold(0u32, |n, d| Some(n * 16 + (*d as char).to_digit(16)?));
    let unit = |at: usize| s.get(at..)?.strip_prefix(b"\\u").and_then(|r| hex(r.get(..4)));
    let mut out = Vec::with_capacity(s.len());
    let mut changed = false;
    let mut i = 0;
    while i < s.len() {
        let mut found: Option<(char, usize)> = None;
        if s[i] == b'\\' {
            if let Some(byte) = s[i..].strip_prefix(b"\\x").and_then(|r| hex(r.get(..2))) {
                if byte >= 0x80 {
                    // One byte of a longer character.
                    out.push(byte as u8);
                    changed = true;
                    i += 4;
                    continue;
                }
                found = char::from_u32(byte).map(|c| (c, 4));
            } else {
                found = match (unit(i), unit(i + 6)) {
                    (Some(hi @ 0xD800..=0xDBFF), Some(lo @ 0xDC00..=0xDFFF)) => {
                        char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)).map(|c| (c, 12))
                    }
                    (c, _) => c.and_then(char::from_u32).map(|c| (c, 6)),
                };
            }
        } else if s[i] == b'&' {
            found = ENTITIES.iter().find(|(e, _)| s[i..].starts_with(e)).map(|(e, c)| (*c as char, e.len()));
            if let Some(rest) = s[i..].strip_prefix(b"&#") {
                let (digits, radix, skip) = match rest.first() {
                    Some(b'x' | b'X') => (&rest[1..], 16, 3),
                    _ => (rest, 10, 2),
                };
                let n = digits.iter().take(7).take_while(|b| b.is_ascii_hexdigit()).count();
                let code = std::str::from_utf8(&digits[..n]).ok().and_then(|d| u32::from_str_radix(d, radix).ok());
                let end = digits.get(n) == Some(&b';');
                found = code.filter(|_| end).and_then(char::from_u32).map(|c| (c, skip + n + 1));
            }
        }
        // An escaped space stays as well, except next to a separator: a real one
        // would end an unquoted value.
        let part = |len: usize| {
            !out.last().is_some_and(|b| b":=,{[".contains(b))
                && !out[out.len().saturating_sub(6)..].eq_ignore_ascii_case(b"bearer")
                && !matches!(s.get(i + len), Some(b'=' | b':'))
        };
        match found.filter(|&(c, len)| !matches!(c, '\n' | '\r') && !(c == ' ' && part(len))) {
            Some((c, len)) => {
                if s[i] == b'\\' && matches!(c, '"' | '\'' | '\\') {
                    out.push(b'\\');
                }
                out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                changed = true;
                i += len;
            }
            None => {
                out.push(s[i]);
                i += 1;
            }
        }
    }
    if changed {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(s)
    }
}

/// With `lines`, every line break stays, and a removal cannot run on over lines
/// that do not belong to it.
fn redact_visible(s: &[u8], lines: bool) -> Cow<'_, [u8]> {
    let mut hits = find_all(s, lines);
    // What a text in quotes stands for is searched like any other text. Each notation would need a rule
    // of its own otherwise, and there was always one more.
    let mut view = decoded(s, None);
    for _ in 1..VIEWS {
        let Some((text, at)) = view else { break };
        hits.extend(find_all(&text, false).into_iter().map(|(a, b, label)| (at[a], at[b], label)));
        view = decoded(&text, Some(&at));
    }
    if let Some((text, at)) = view {
        hits.extend(find_all(&text, false).into_iter().map(|(a, b, label)| (at[a], at[b], label)));
    }
    if hits.is_empty() {
        return Cow::Borrowed(s);
    }
    hits.sort_by_key(|h| h.0);
    let mut out: Vec<u8> = Vec::new();
    let mut copied = 0; // s[..copied] is already in `out`
    for (start, end, label) in hits {
        if end <= copied {
            continue;
        }
        if start >= copied {
            out.extend_from_slice(&s[copied..start]);
            out.extend_from_slice(label);
        }
        let start = start.max(copied);
        if lines {
            for _ in memchr::memchr_iter(b'\n', &s[start..end]) {
                out.push(b'\n');
                out.extend_from_slice(SWALLOWED);
            }
        }
        copied = end;
    }
    out.extend_from_slice(&s[copied..]);
    Cow::Owned(out)
}

/// How often a text can be escaped and is still searched as what it stands for.
const VIEWS: usize = 3;

/// The text that `s` stands for, where it is escaped, and the position in the first text of each byte of it.
/// A string in quotes stands on lines of its own. `None` when nothing is escaped.
fn decoded(s: &[u8], before: Option<&[usize]>) -> Option<(Vec<u8>, Vec<usize>)> {
    let escape = |p: usize| matches!(s.get(p + 1), Some(b'n' | b'r' | b't' | b'"' | b'\'' | b'\\' | b'/'));
    if !memchr::memchr_iter(b'\\', s).any(escape) {
        return None;
    }
    let (mut out, mut at) = (Vec::with_capacity(s.len()), Vec::with_capacity(s.len() + 1));
    let position = |i: usize| before.map_or(i, |b| b[i]);
    // In "don't" or `&'static`, but not in `b'x'`.
    let inner = |i: usize| {
        let letter = |p: usize| s.get(p).is_some_and(u8::is_ascii_alphanumeric);
        i > 0 && letter(i + 1) && (s[i - 1] == b'&' || i > 1 && letter(i - 1) && letter(i - 2))
    };
    // For `"` and `'`: whether one was opened that stays as it is, and whether one encloses the text here.
    let (mut open, mut around) = ([false; 2], [false; 2]);
    // Each text between two quotes is read once.
    let wraps = |i: usize| {
        let mut signs = memchr::memchr2_iter(b'\\', s[i], &s[i + 1..]).map(|p| i + 1 + p);
        signs.find(|&p| s[p] == s[i] || escape(p)).is_some_and(|p| s[p] == b'\\')
    };
    let closes = |i: usize| s.get(i + 1).is_none_or(|b| b",)}]; \n:\"".contains(b));
    let mut i = 0;
    while i < s.len() {
        // `\\r\\n` is one line break, as in a file.
        i += if s[i..].starts_with(b"\\r\\n") { 2 } else { 0 };
        at.push(position(i));
        let (b, n) = match s[i] {
            b'\\' if escape(i) => match s[i + 1] {
                b'n' => (b'\n', 2),
                b'r' => (b'\r', 2),
                b't' => (b'\t', 2),
                b => (b, 2),
            },
            // Python does not escape a `"` between single quotes.
            b'"' if !around[1] => (b'\n', 1),
            // `\\\\"` there is a quote that was escaped in the text itself.
            q @ (b'"' | b'\'') if around[1] && out.last() == Some(&b'\\') => (q, 1),
            b'\'' if inner(i) => (b'\'', 1),
            q @ (b'"' | b'\'') => {
                // Only the quotes around an escaped text go: `('a', 'b')` is a part of it.
                let k = usize::from(q == b'\'');
                if std::mem::take(&mut open[k]) {
                    (q, 1)
                } else if around[k] && closes(i) {
                    around[k] = false;
                    (b'\n', 1)
                } else if wraps(i) {
                    around[k] = true;
                    (b'\n', 1)
                } else {
                    open[k] = true;
                    (q, 1)
                }
            }
            b => (b, 1),
        };
        out.push(b);
        i += n;
    }
    at.push(position(s.len()));
    Some((out, at))
}

/// Everything in `s` that has to go, in order.
fn find_all(s: &[u8], lines: bool) -> Vec<Hit> {
    let mut hits = Vec::new();
    let mut copied = 0; // The end of the last one.
    let mut i = 0;
    let mut runs = Runs { lines, ..Runs::default() };
    // Start of the line at `seen`. Looking for it from every secret would take
    // quadratic time in a long line.
    let (mut line, mut seen) = (0, 0);
    while i < s.len() {
        let hit = if at_word_start(s, i) { find_at(s, i, copied, &mut runs) } else { None };
        let hit = hit.map(|(start, end, label)| {
            // The start of a cut-off key lies before everything that was already removed.
            let start = start.max(copied);
            let end = explained(s, start, end);
            if !lines {
                return (start, end, label);
            }
            line = memchr::memrchr(b'\n', &s[seen..i]).map_or(line, |p| seen + p + 1);
            seen = i;
            (start, bounded(s, line, start, end), label)
        });
        match hit {
            Some((start, end, label)) if end > start => {
                hits.push((start, end, label));
                copied = end;
                i = end;
            }
            _ => i += 1,
        }
    }
    hits
}

/// Cuts a removal at the first line that `explains`.
fn explained(s: &[u8], start: usize, end: usize) -> usize {
    if start > 0 && s[start - 1] == b'\n' && start < end && explains(&s[start..end.min(start + 300)]) {
        return start;
    }
    let text = &s[start.min(end)..end];
    // In a structure that closes, "error: None" is a member like any other. Only
    // a stack frame shows that the bracket belongs to something else.
    let last = memchr::memrchr(b'\n', text).map_or(&[][..], |p| text[p + 1..].trim_ascii_start());
    let closed = matches!(last.first(), Some(b')' | b'}' | b']'));
    let stops = if closed { stack_frame } else { explains };
    let mut breaks = memchr::memchr_iter(b'\n', text).map(|p| start + p);
    breaks.find(|&p| stops(&s[p + 1..end.min(p + 300)])).unwrap_or(end)
}

/// Cuts a removal at the first line that is not indented below the line of its
/// key, which starts at `line`, except for the line that closes a bracket or quote.
fn bounded(s: &[u8], line: usize, start: usize, end: usize) -> usize {
    let mut own = None;
    let mut at = start;
    while let Some(p) = memchr::memchr(b'\n', &s[at..end]) {
        let own = *own.get_or_insert_with(|| indent(s, line));
        let next = at + p + 1;
        let closes = matches!(s[next..].trim_ascii_start().first(), Some(b']' | b'}' | b')' | b'"' | b'\'' | b'<'));
        let key = s[start..].starts_with(b"-----") && crate::ingest::multiline::key_line(line_at(s, next));
        if indent(s, next) <= own && !closes && !key {
            return at + p;
        }
        at = next;
    }
    end
}

fn line_start(s: &[u8], i: usize) -> usize {
    memchr::memrchr(b'\n', &s[..i]).map_or(0, |p| p + 1)
}

fn line_at(s: &[u8], start: usize) -> &[u8] {
    &s[start..memchr::memchr(b'\n', &s[start..]).map_or(s.len(), |p| start + p)]
}

fn indent(s: &[u8], start: usize) -> usize {
    s[start..].iter().take_while(|b| matches!(b, b' ' | b'\t')).count()
}

/// Ends of runs that were already measured. A run such as `k-k-k-` holds many
/// word starts, and walking to its end from each would take quadratic time.
#[derive(Default)]
struct Runs {
    /// End of the current run of [`wordy`] bytes.
    word: usize,
    /// Whether a long key that ends at `word` is secret. Only its end counts.
    secret: Option<bool>,
    /// End of the current URL, and its last `@`.
    url: usize,
    at: Option<usize>,
    /// The text consists of lines that must stay apart.
    lines: bool,
    /// Where members name a secret, in order. Searched once, when the first value is found.
    members: Option<Vec<usize>>,
}

impl Runs {
    /// Whether a member around `i` names a secret, as far as `sibling_names_secret` and `tag_names_secret` look. Most
    /// have none, and looking for the ends of an object at every value is slow.
    fn named_near(&mut self, s: &[u8], i: usize) -> bool {
        let members = self.members.get_or_insert_with(|| secret_members(s).collect());
        let next = members.partition_point(|m| *m + FAR < i);
        members.get(next).is_some_and(|m| *m < i + FAR)
    }
}

/// How far the name of a value can be from it within an object or a tag.
const FAR: usize = 512;

/// Credentials show their nature within this many bytes.
const LOOK: usize = 64;

/// Redacts one line that is shown as it was written.
///
/// A JSON line is also decoded, because escapes such as `\\u0070` or `\\n` can
/// hide a key or a value from a scan of the raw text.
pub fn redact_line(line: &[u8]) -> Cow<'_, [u8]> {
    let s = line.trim_ascii_start();
    let nested = || s.contains(&b'\\') || memchr::memmem::find(s, b"alue\"").is_some();
    if matches!(s.first(), Some(b'{' | b'[')) && nested() || s.first() == Some(&b'"') {
        if let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(s) {
            if redact_value(&mut v) {
                return Cow::Owned(redact(v.to_string().as_bytes()).into_owned());
            }
        }
    }
    redact(line)
}

/// Redacts decoded JSON in place. Returns whether anything changed.
fn redact_value(v: &mut serde_json::Value) -> bool {
    use serde_json::Value;
    let clean = |s: &str| match redact(s.as_bytes()) {
        Cow::Borrowed(_) => None,
        Cow::Owned(o) => Some(String::from_utf8_lossy(&o).into_owned()),
    };
    match v {
        Value::String(s) => match clean(s) {
            Some(c) => {
                *s = c;
                true
            }
            None => false,
        },
        Value::Array(a) => a.iter_mut().fold(false, |x, v| redact_value(v) | x),
        Value::Object(o) => {
            let mut changed = false;
            let named =
                o.iter().any(|(k, v)| is_name(k.as_bytes()) && v.as_str().is_some_and(|v| is_secret_key(v.as_bytes())));
            for (k, v) in o.iter_mut() {
                if (is_secret_key(k.as_bytes()) || named && is_value(k.as_bytes()))
                    && !matches!(v, Value::Null | Value::Bool(_))
                {
                    *v = Value::String("<REDACTED>".into());
                    changed = true;
                } else {
                    changed |= redact_value(v);
                }
            }
            let bad: Vec<String> = o.keys().filter(|k| clean(k).is_some()).cloned().collect();
            for k in bad {
                if let (Some(c), Some(v)) = (clean(&k), o.remove(&k)) {
                    o.insert(c, v);
                    changed = true;
                }
            }
            changed
        }
        _ => false,
    }
}

/// Members that hold the name and the value of a setting or header.
fn is_name(key: &[u8]) -> bool {
    [&b"name"[..], b"key", b"k", b"id", b"header", b"variable", b"field"].iter().any(|n| key.eq_ignore_ascii_case(n))
}

pub fn is_value(key: &[u8]) -> bool {
    const NAMES: &[&[u8]] =
        &[b"value", b"val", b"v", b"content", b"default", b"defaultValue", b"newValue", b"oldValue", b"data"];
    NAMES.iter().any(|n| key.eq_ignore_ascii_case(n))
}

/// Whether a JSON object names a secret whose value is in another member:
/// `{"name":"DB_PASSWORD","type":"string","value":"x"}`.
pub fn names_secret(object: &[u8]) -> bool {
    let mut found = false;
    json::scan_object(object, |k, v| found |= is_name(k) && is_secret_key(&json::decode(v)));
    found
}

/// The same for objects inside any text. Looks from the `value` member at `i`
/// to both ends of the object, within limits.
fn sibling_names_secret(s: &[u8], i: usize) -> bool {
    let mut depth = 0;
    let open = s[..i].iter().rev().take(FAR).position(|b| match b {
        b'}' => {
            depth += 1;
            false
        }
        b'{' if depth > 0 => {
            depth -= 1;
            false
        }
        b => *b == b'{',
    });
    let Some(open) = open else {
        return false;
    };
    let mut depth = 0;
    let close = s[i..].iter().take(FAR).position(|b| match b {
        b'{' => {
            depth += 1;
            false
        }
        b'}' if depth > 0 => {
            depth -= 1;
            false
        }
        b => *b == b'}',
    });
    member_names_secret(&s[i - open..close.map_or(s.len().min(i + FAR), |c| i + c)])
}

/// Whether one of the members or attributes is `name="password"` or the like.
fn member_names_secret(object: &[u8]) -> bool {
    secret_members(object).next().is_some()
}

/// Where the members begin that name a secret.
fn secret_members(s: &[u8]) -> impl Iterator<Item = usize> + '_ {
    let mut at = 0;
    std::iter::from_fn(move || {
        while at < s.len() {
            let start = at;
            let n = s[at..].iter().take_while(|&&b| wordy(b)).count();
            at += n + 1;
            if n == 0 || !is_name(&s[start..start + n]) {
                continue;
            }
            let rest = &s[start + n..];
            let gap = rest.iter().take(12).take_while(|b| b" \"'`$@\\:=>\n\t".contains(b)).count();
            let path = rest[gap..].iter().take(96).take_while(|&&b| wordy(b) || b"/+%\\:?=&@".contains(&b)).count();
            if rest[..gap].iter().any(|b| matches!(b, b':' | b'=')) && path_names_secret(&rest[gap..gap + path]) {
                return Some(start);
            }
        }
        None
    })
}

/// Whether the last part of a path is the name of a secret: `/app/db_password`, `arn:x:parameter/app/token`.
///
/// In escaped text, `DB_PASSWORD\n  value` and `DB_PASSWORD\"` look like `C:\app\token`. Both readings count, and so
/// does the first word alone.
fn path_names_secret(path: &[u8]) -> bool {
    let last = |end: usize| {
        let n = path[..end].iter().rev().take_while(|&&b| wordy(b)).count();
        is_secret_key(&path[end - n..end])
    };
    let first = path.iter().take_while(|&&b| wordy(b)).count();
    last(path.len()) || last(first) || memchr::memchr3_iter(b'\\', b'%', b'&', path).any(last)
}

/// Bytes that make up keys and most credentials.
fn wordy(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn at_word_start(s: &[u8], i: usize) -> bool {
    match s[i] {
        b'-' => s[i..].starts_with(b"-----") || i > 0 && matches!(s[i - 1], b' ' | b'"' | b'\''),
        b'%' => [&b"%40"[..], b"%3D", b"%3d", b"%22", b"%3A", b"%3a"].iter().any(|e| s[i..].starts_with(e)),
        b':' => s[i..].starts_with(b"://"),
        b'@' => true,
        0x80.. => s[i] >= 0xC0,
        b => b.is_ascii_alphanumeric() && (i == 0 || !s[i - 1].is_ascii_alphanumeric()),
    }
}

type Hit = (usize, usize, &'static [u8]);

fn find_at(s: &[u8], i: usize, copied: usize, runs: &mut Runs) -> Option<Hit> {
    match s[i] {
        b'-' if s[i..].starts_with(b"-----") => return pem(s, i, runs.lines),
        b'-' => return command_flag(s, i).map(|(a, b)| (a, b, REDACTED)),
        0x80.. => {
            let key = NATIVE_KEYS.iter().find(|k| s[i..].starts_with(k.as_bytes()))?;
            return value_after(s, i, i + key.len(), key.as_bytes()).map(|(a, b)| (a, b, REDACTED));
        }
        b':' => return url_credentials(s, i, runs),
        b'@' => return dsn(s, i).or_else(|| email(s, i, 1, copied)),
        b'%' if s[i..].starts_with(b"%40") => return email(s, i, 3, copied),
        // "param%3Dx": the value begins behind the sign.
        b'%' => {
            let blob = random_blob(s, i + 3)?;
            // "%22param%22%3A%22x": a long name can look random, too.
            let hit = keyed_value(s, i + 1, runs).map(|(start, end)| name_or_value(s, i + 3, start, end));
            let (start, end) = hit.unwrap_or_else(|| (i + 3, path_value(s, i + 3, blob).unwrap_or(blob)));
            return Some((start, end, REDACTED));
        }
        _ => {}
    }
    if let Some(end) = known_prefix(s, i).or_else(|| bot_token(s, i)) {
        return Some((i, end, REDACTED));
    }
    if let Some(end) = webhook(s, i) {
        return Some((i, end, REDACTED));
    }
    // Keys are examined once, from their first letter or digit: `_password`,
    // `.password` and `__token__` are names, too.
    let signs = s[..i].iter().rev().take(16).take_while(|b| matches!(b, b'_' | b'.' | b'-')).count();
    let first = signs == 16 || signs == i || !wordy(s[i - signs - 1]);
    if first || s[i - 1] == b'-' && (i == 1 || !wordy(s[i - 2]) || s[i - 2] == b'-') {
        if let Some((start, end)) = keyed_value(s, i, runs) {
            let (start, end) = name_or_value(s, i, start, end);
            return Some((start, end, REDACTED));
        }
    }
    if s[i].is_ascii_digit() {
        if let Some(end) = card(s, i) {
            return Some((i, end, b"<CARD>"));
        }
    }
    let blob = random_blob(s, i)?;
    let end = path_value(s, i, blob).unwrap_or_else(|| wrapped_end(s, i, blob));
    Some((blob_start(s, i, copied), end, REDACTED))
}

/// Whether what follows a random value, and was taken for the value of a name, is only what stands between two
/// members, or a word too short for a password.
fn no_value(s: &[u8], start: usize, end: usize) -> bool {
    let next = &s[start..end];
    next.len() < 6 && s[..start].ends_with(b"== ") && next.iter().all(u8::is_ascii_lowercase)
        || next.iter().all(|b| b",;)]} \t\"'".contains(b))
}

/// `/config/name=x`: a path with a long name can look random, and ends before the value. Returns the end of
/// the value when the last part of what is at `i..end` is the name of a secret.
fn path_value(s: &[u8], i: usize, end: usize) -> Option<usize> {
    let (mut at, mut part) = (i, i);
    while let Some((len, sign)) = base64_sign(&s[at..end]) {
        at += len;
        if matches!(sign, b'/' | b'+') {
            part = at;
        }
    }
    // The name can go on behind it, as in `aB3.password`. Not far, because the search begins again there.
    let more = s[end..].iter().take(2 * LOOK).take_while(|b| wordy(**b)).count();
    let name = s[part..end + more].split(|b| !wordy(*b)).next().unwrap_or_default();
    if name.is_empty() || !is_secret_key(name) {
        return None;
    }
    value_after(s, part, part + name.len(), name).filter(|v| !no_value(s, v.0, v.1)).map(|v| v.1)
}

/// "...8ePw== ok" can be a value that ends like a name, or a name with its value. What was read is hidden whole:
/// to give back a part would leak in one case, and read it again for every name.
fn name_or_value(s: &[u8], i: usize, start: usize, end: usize) -> (usize, usize) {
    if start <= i + 28 {
        return (start, end);
    }
    let Some(blob) = random_blob(&s[..start], i).filter(|&e| e + 2 >= start) else { return (start, end) };
    (i, if no_value(s, start, end) { blob } else { end })
}

/// Base64 can begin with `+` or `/`, where no word starts. A slash after a space
/// or a word is a path.
fn blob_start(s: &[u8], i: usize, copied: usize) -> usize {
    let signs = s[copied..i].iter().rev().take(16).take_while(|b| matches!(b, b'+' | b'/')).count();
    let start = i - signs;
    let value = start == copied || matches!(s[start - 1], b'"' | b'\'' | b'=' | b':' | b'\n' | b',' | b'[');
    let plus = s[start..i].contains(&b'+') && !s[..start].last().is_some_and(u8::is_ascii_alphanumeric);
    if value && start != 0 || plus {
        start
    } else {
        i
    }
}

/// The end of base64 that is wrapped at 64 or 76 characters, as MIME and PEM do.
/// The last line is short and shows nothing of its own that gives it away.
fn wrapped_end(s: &[u8], start: usize, mut end: usize) -> usize {
    if end - start < 60 {
        return end;
    }
    loop {
        // A line break, also one that was escaped more than once.
        let mut gap = 0;
        for name in *b"rn" {
            let slashes = s[end + gap..].iter().take(9).take_while(|b| **b == b'\\').count();
            let raw = if name == b'r' { b'\r' } else { b'\n' };
            match s.get(end + gap + slashes) {
                Some(&b) if slashes == 0 && b == raw || slashes > 0 && b == name => gap += slashes + 1,
                _ if name == b'n' => return end,
                _ => {}
            }
        }
        let line = &s[end + gap..];
        let n = line.iter().take(81).take_while(|b| b.is_ascii_alphanumeric() || b"+/=".contains(b)).count();
        if n == 0 {
            return end;
        }
        let ends = match line.get(n) {
            // A sentence goes on after its first word, base64 ends its line.
            Some(b' ') => {
                let has = |f: fn(&u8) -> bool| line[..n].iter().any(f);
                line[n - 1] == b'='
                    || n >= 8
                        && has(u8::is_ascii_uppercase)
                        && has(u8::is_ascii_lowercase)
                        && has(|b| !b.is_ascii_alphabetic())
            }
            next => matches!(next, None | Some(b'\n' | b'\r' | b'\\' | b'"' | b'\'' | b'<' | b',')),
        };
        if n > 80 || n % 4 != 0 || !ends || n < 60 && names_something(&line[..n]) {
            return end;
        }
        end += gap + n;
        if n < 60 {
            return end;
        }
    }
}

/// `Done`, `FATAL`, `NullPointerException`, `Worker12`, `src/main` or `1200`, not the end of base64.
fn names_something(s: &[u8]) -> bool {
    // `ORA01017`
    let capitals = s.iter().take_while(|b| b.is_ascii_uppercase()).count();
    if capitals > 0 && s[capitals..].iter().all(u8::is_ascii_digit) {
        return true;
    }
    // `OutOfMemoryError`: every capital starts a word, and chance rarely leaves words that long.
    let (mut words, mut letters, mut length) = (0, 0, 2);
    for (i, &b) in s.iter().enumerate() {
        match b {
            b'/' | b'0'..=b'9' => {}
            _ if !b.is_ascii_alphabetic() => return false,
            _ if i == 0 || !s[i - 1].is_ascii_alphabetic() || b.is_ascii_uppercase() => {
                // The S of `S3Denied` is a word, the capitals of chance are not.
                if length < 2 && !s[i - 1].is_ascii_digit() {
                    return false;
                }
                (words, letters, length) = (words + 1, letters + 1, 1);
            }
            _ => (letters, length) = (letters + 1, length + 1),
        }
    }
    length >= 2 && 2 * letters >= 7 * words
}

/// First bytes of `PREFIXES`.
static PREFIX_STARTS: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0;
    while i < PREFIXES.len() {
        t[PREFIXES[i].0[0] as usize] = true;
        i += 1;
    }
    t
};

fn known_prefix(s: &[u8], i: usize) -> Option<usize> {
    // Few words start like a key, and this runs at every word.
    if !PREFIX_STARTS[s[i] as usize] {
        return None;
    }
    let rest = &s[i..];
    PREFIXES.iter().filter(|(p, _)| p[0] == rest[0]).find_map(|&(p, min)| {
        let tail = rest.strip_prefix(p)?;
        let run = |b: &u8| wordy(*b) || matches!(b, b'=' | b'/' | b'+');
        let n = tail.iter().take(LOOK).take_while(|b| run(b)).count();
        // "sk-" and "key-" also start ordinary hyphenated words.
        let random = tail[..n].iter().any(u8::is_ascii_digit) || tail[..n].iter().any(u8::is_ascii_uppercase);
        (n >= min && random).then(|| i + p.len() + tail.iter().take_while(|b| run(b)).count())
    })
}

/// Telegram: `123456789:AA…` (35 characters).
fn bot_token(s: &[u8], i: usize) -> Option<usize> {
    let digits = s[i..].iter().take(12).take_while(|b| b.is_ascii_digit()).count();
    if !(8..=10).contains(&digits) || s.get(i + digits) != Some(&b':') {
        return None;
    }
    let at = i + digits + 1;
    let n = s[at..].iter().take_while(|&&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')).count();
    (n >= 30).then_some(at + n)
}

fn webhook(s: &[u8], i: usize) -> Option<usize> {
    for host in [
        &b"hooks.slack.com/"[..],
        b"discord.com/api/webhooks/",
        b"discordapp.com/api/webhooks/",
        b"outlook.office.com/webhook/",
    ] {
        if s[i..].starts_with(host) {
            return Some(i + s[i..].iter().take_while(|&&b| !ends_value(b)).count());
        }
    }
    None
}

fn ends_value(b: u8) -> bool {
    b <= b' ' || matches!(b, b'"' | b'\'' | b',' | b';' | b'&' | b')' | b'}' | b']' | b'>' | b'<' | b'`' | b'\\')
}

/// Passwords given to common commands: `mysql -pX`, `sshpass -p X`, `curl -u name:X`,
/// also as a list of arguments: `['curl', '-u', 'name:X']`.
fn command_flag(s: &[u8], i: usize) -> Option<(usize, usize)> {
    let rest = &s[i..];
    let before = &s[i.saturating_sub(200)..i];
    let ran = |name: &[u8]| memchr::memmem::find(before, name).is_some();
    let word = |at: usize| (at, at + s[at..].iter().take_while(|&&b| b > b' ' && b != b'"' && b != b'\'').count());
    for flag in [&b"-u"[..], b"--user", b"--proxy-user", b"-U"] {
        if let Some((a, b)) = rest.strip_prefix(flag).and_then(|_| argument(s, i + flag.len())).map(word) {
            let colon = memchr::memchr(b':', before_break(&s[a..b]))?;
            return (a + colon + 1 < b).then_some((a, b));
        }
    }
    let spaced = argument(s, i + 2);
    let password = rest.starts_with(b"-p")
        && (ran(b"sshpass")
            || spaced.is_none() && (ran(b"mysql") || ran(b"mariadb"))
            || spaced.is_some() && ran(b"login"))
        || rest.starts_with(b"-P") && spaced.is_some() && ran(b"sqlcmd")
        || rest.starts_with(b"-a") && spaced.is_some() && ran(b"redis-cli");
    if !password {
        return None;
    }
    let (a, b) = word(spaced.unwrap_or(i + 2));
    (b > a).then_some((a, b))
}

/// Start of the argument after a command line flag that ends at `at`:
/// `--user x`, `--user=x`, `'--user', 'x'`.
fn argument(s: &[u8], at: usize) -> Option<usize> {
    let quote = |j: usize| matches!(s.get(j), Some(b'"' | b'\''));
    match s.get(at)? {
        b' ' | b'=' => Some(at + 1 + usize::from(quote(at + 1))),
        b'"' | b'\'' if s.get(at + 1) == Some(&b',') => {
            let j = at + 2 + s[at + 2..].iter().take(4).take_while(|b| **b == b' ').count();
            quote(j).then_some(j + 1)
        }
        _ => None,
    }
}

/// `password=x`, `"api_key": "x"`, `Authorization: Bearer x`, `--token x`.
fn keyed_value(s: &[u8], mut i: usize, runs: &mut Runs) -> Option<(usize, usize)> {
    if runs.word <= i {
        runs.word = i + s[i..].iter().take_while(|&&b| wordy(b)).count();
        runs.secret = None;
    }
    let mut end = runs.word;
    let start = i;
    // "%5Bpassword%5D": the first two characters belong to the encoded bracket.
    if i > 0 && s[i - 1] == b'%' && end > i + 2 && s[i..i + 2].iter().all(u8::is_ascii_hexdigit) {
        i += 2;
    }
    // "-> x" after a key: the arrow is not part of the name.
    while end > i + 1 && s[end - 1] == b'-' {
        end -= 1;
    }
    // "api key", "private key"
    if s[end..].len() >= 4
        && s[end..end + 4].eq_ignore_ascii_case(b" key")
        && !s.get(end + 4).is_some_and(|&b| wordy(b))
    {
        end += 4;
    } else {
        // "OTP code is x", "seed phrase: x"
        for word in [&b" code"[..], b" phrase"] {
            if s[end..].len() > word.len()
                && s[end..end + word.len()].eq_ignore_ascii_case(word)
                && !wordy(s[end + word.len()])
                && is_secret_key(&s[i.max(end.saturating_sub(96))..end + word.len()])
            {
                end += word.len();
            }
        }
    }
    // What stands before the name decides how it is quoted.
    let lead = i - s[..i].iter().rev().take(16).take_while(|b| matches!(b, b'_' | b'.')).count();
    if let Some(hit) = auth_value(s, lead, i, end) {
        return Some(hit);
    }
    // "$password", "@password"
    let lead = lead - usize::from(lead > 0 && matches!(s[lead - 1], b'$' | b'@'));
    let key = &s[i..end];
    let in_query = start > 0 && matches!(s[start - 1], b'?' | b'&');
    let known =
        if key.len() > 96 { *runs.secret.get_or_insert_with(|| is_secret_key(key)) } else { is_secret_key(key) };
    // "\napi_key=x" with an escaped line break: the "n" is not part of the name.
    let escaped =
        || start > 0 && s[start - 1] == b'\\' && matches!(s[start], b'n' | b'r' | b't') && is_secret_key(&key[1..]);
    // "\nstop_tokens": without the "n" it counts something.
    let counts = || {
        start > 0 && s[start - 1] == b'\\' && s[start] == b'n' && key.ends_with(b"tokens") && !is_secret_key(&key[1..])
    };
    let secret = known && !counts()
        || escaped()
        || in_query && QUERY_KEYS.iter().any(|k| key.eq_ignore_ascii_case(k))
        || key.eq_ignore_ascii_case(b"IDENTIFIED")
        || is_value(key)
            // A lone letter only as a member. It is common, and the search is slow.
            && (key.len() > 1 || start > 0 && matches!(s[start - 1], b'"' | b'\'' | b'{' | b','))
            && (named_secret(&s[..i])
                || runs.named_near(s, i) && (sibling_names_secret(s, i) || tag_names_secret(s, i))
                || line_names_secret(s, i));
    if secret {
        value_after(s, lead, end, if escaped() { &key[1..] } else { key })
    } else {
        random_value(s, end, key)
    }
}

/// Names that hold a key, a signature or encrypted data, or something harmless: `key: user:42`, `sign=-1`.
/// What they hold decides, so the value has to look random.
fn may_be_secret(key: &[u8]) -> bool {
    let end = &key[key.len().saturating_sub(40)..].to_ascii_lowercase()[..];
    let has = |words: &[&[u8]]| words.iter().any(|w| memchr::memmem::find(end, w).is_some());
    // Made of other data, to find it again.
    let lookup =
        || has(&[b"cache", b"idempot", b"dedup", b"partition", b"primary", b"foreign", b"sort", b"rout", b"public"]);
    let one = end.strip_suffix(b"s").unwrap_or(end);
    (one.ends_with(b"key") || one.ends_with(b"sign")) && !lookup() || has(&[b"encrypt", b"cipher"])
}

/// The value of a name that [`may_be_secret`], on the same line and close to it.
fn random_value(s: &[u8], key_end: usize, key: &[u8]) -> Option<(usize, usize)> {
    if !may_be_secret(key) {
        return None;
    }
    let (mut j, mut separated) = (key_end, false);
    let encoded: [&[u8]; 4] = [b"%22", b"%27", b"%3A", b"%3D"];
    while j < key_end + 24 {
        match s.get(j)? {
            b'=' | b':' | b'>' => separated = true,
            b'"' | b'\'' | b'`' | b'\\' | b']' | b' ' | b'\t' | b'[' => {}
            b'%' => {
                let sign = encoded.iter().position(|e| s[j..].len() > 3 && s[j..j + 3].eq_ignore_ascii_case(e))?;
                separated |= sign > 1;
                j += 2;
            }
            _ => break,
        }
        j += 1;
    }
    if !separated {
        return None;
    }
    let rest = &s[j..];
    let hex = rest.iter().take(LOOK).take_while(|b| b.is_ascii_hexdigit()).count();
    let run = rest.iter().take(LOOK).take_while(|b| b.is_ascii_alphanumeric() || b"+/_-".contains(b)).count();
    let random = if hex == run && run >= 32 {
        rest[..run].iter().any(u8::is_ascii_digit) && rest[..run].iter().any(u8::is_ascii_alphabetic)
    } else {
        run >= 16 && is_mixed_key(&rest[..run]) && !reads_as_words(&rest[..run])
    };
    if !random {
        return None;
    }
    let end = j + rest.iter().take_while(|b| b.is_ascii_alphanumeric() || b"+/=_-".contains(b)).count();
    // `<entry key="name">x</entry>`: a long name can look random, too.
    Some((j, path_value(s, j, end).unwrap_or(end)))
}

/// `"auth":"x"` of Docker, `_auth=x` of npm, `AUTH PLAIN x` of SMTP and
/// `"AUTH" "x"` of Redis. The bare word is too common to be a secret name.
fn auth_value(s: &[u8], lead: usize, i: usize, end: usize) -> Option<(usize, usize)> {
    let key = &s[i..end];
    if !key.eq_ignore_ascii_case(b"auth") {
        return None;
    }
    let harmless = |v: &[u8]| {
        v.is_empty()
            || v.starts_with(b"<REDACTED")
            || AUTH_KINDS.iter().chain(HARMLESS).any(|k| v.eq_ignore_ascii_case(k))
    };
    let quoted = lead > 0 && s[lead - 1] == b'"';
    if key == b"AUTH" {
        let rest = &s[end..];
        for kind in [&b" PLAIN "[..], b" LOGIN ", b" XOAUTH2 ", b" CRAM-MD5 "] {
            if let Some(v) = rest.strip_prefix(kind) {
                let n = v.iter().take_while(|&&b| !ends_value(b)).count();
                return (!harmless(&v[..n])).then_some((end + kind.len(), end + kind.len() + n));
            }
        }
        // As a user name can come first, everything up to the end of the line goes.
        if quoted && rest.starts_with(b"\" \"") {
            return Some((end + 3, end + memchr::memchr(b'\n', rest).unwrap_or(rest.len())));
        }
    }
    if !quoted && lead == i {
        return None;
    }
    let (start, stop) = value_after(s, lead, end, b"_auth")?;
    // `value_after` decides the same before it reads on. This is only the last word.
    (!harmless(&s[start..stop]) && !matches!(s[start], b'{' | b'[')).then_some((start, stop))
}

/// The members of a YAML entry stand on lines of their own:
/// `- name: DB_PASSWORD`, `type: string`, `value: x`, in any order.
fn line_names_secret(s: &[u8], i: usize) -> bool {
    const LINES: usize = 6;
    // A window, as a long line can hold this key many times.
    let from = i.saturating_sub(200);
    let start = match memchr::memrchr(b'\n', &s[from..i]) {
        Some(p) => from + p + 1,
        None if from == 0 => 0,
        None => return false,
    };
    let entry = |at: usize| entry_text(line_at(s, at));
    // The key has to be the first word on its line.
    if !matches!(entry_text(&s[start..i]), b"" | b"\"") {
        return false;
    }
    let names = |at: usize| {
        let line = entry(at);
        let Some(colon) = name_key(line) else { return false };
        let trim = |s: &[u8]| -> Vec<u8> {
            s.iter().copied().filter(|b| !matches!(b, b'"' | b'\'' | b',' | b' ')).take(97).collect()
        };
        is_secret_key(&trim(&line[colon + 1..]))
    };
    let opens = |at: usize| s[at..].trim_ascii_start().starts_with(b"- ");
    let mut at = start;
    for _ in 0..LINES {
        if at == 0 || opens(at) {
            break;
        }
        at = line_start(s, at - 1);
        if names(at) {
            return true;
        }
    }
    let mut at = start;
    for _ in 0..LINES {
        at += line_at(s, at).len() + 1;
        if at >= s.len() || opens(at) {
            break;
        }
        if names(at) {
            return true;
        }
    }
    false
}

/// The colon of `name: x`, also behind a logger: `shop.Svc - name: x`. Not in a sentence: `the user name: x`.
fn name_key(line: &[u8]) -> Option<usize> {
    let near = &line[..line.len().min(300)];
    memchr::memchr_iter(b':', near).find(|&c| {
        let before = near[..c].trim_ascii_end();
        let n = before.iter().rev().take(16).take_while(|b| wordy(**b) || matches!(b, b'"' | b'\'')).count();
        let (front, key) = before.split_at(before.len() - n);
        let quoted = |b: &u8| matches!(b, b'"' | b'\'');
        let key = key.split(quoted).find(|k| !k.is_empty()).unwrap_or_default();
        is_name(key) && ends_a_front(front)
    })
}

/// `{"name":"password","value":` with `before` ending just ahead of `value`.
fn named_secret(before: &[u8]) -> bool {
    let punct = |b: &u8| matches!(b, b'"' | b'\'' | b'`' | b'\\' | b' ' | b',' | b':' | b'=' | b'\n');
    let skipped = before.iter().rev().take(64).take_while(|b| punct(b)).count();
    let name = &before[..before.len() - skipped];
    let len = name.iter().rev().take(96).take_while(|&&b| wordy(b)).count();
    skipped > 1 && is_secret_key(&name[name.len() - len..])
}

/// Finds the value that follows the key `s[i..key_end]`.
fn value_after(s: &[u8], i: usize, key_end: usize, key: &[u8]) -> Option<(usize, usize)> {
    if s[i.saturating_sub(11)..i].to_ascii_lowercase().ends_with(b"unexpected ") {
        // A parser error: Unexpected token 'export', unexpected token: '}'
        return None;
    }
    if key.eq_ignore_ascii_case(b"pass") && test_result(s, i, key_end) {
        return None;
    }
    let before = i.checked_sub(1).map(|p| s[p]);
    // An object below "auth" has names of its own and is no value. Asked wherever a value begins, before it is read to
    // its end: a line can hold this name many times.
    let settings = |at: usize| key == b"_auth" && matches!(s.get(at), Some(b'{' | b'['));
    // --token x, -storepass x, aws configure set aws_secret_access_key x
    let flag = s[..i].ends_with(b"--")
        || before == Some(b'-') && (i == 1 || matches!(s[i - 2], b' ' | b'"' | b'\''))
        || [&b"configure set "[..], b"config set "].iter().any(|c| s[..i].ends_with(c));
    let spaces = |mut j: usize| loop {
        j += s[j..].iter().take_while(|&&b| b == b' ' || b == b'\t').count();
        // A command continued on the next line.
        if !s[j..].starts_with(b"\\\n") {
            return j;
        }
        j += 2;
    };
    let mut j = key_end;
    // Closing quote or bracket of the key, possibly escaped: "key", \"key\", ['key'].
    loop {
        if matches!(s.get(j), Some(b'"' | b'\'' | b'`' | b'\\' | b']')) {
            j += 1;
        } else if s.get(j) == Some(&b'[') && j == key_end {
            // password[]=x, password[0]=x
            let digits = s[j + 1..].iter().take(8).take_while(|b| b.is_ascii_digit()).count();
            if s.get(j + 1 + digits) != Some(&b']') {
                break;
            }
            j += digits + 2;
        } else if s.get(j) == Some(&b')') && before == Some(b'(') && matches!(s.get(j + 1), Some(b'=' | b':')) {
            j += 1;
        } else if [&b"%22"[..], b"%5D", b"%5d", b"%27"].iter().any(|e| s[j..].starts_with(e)) {
            j += 3;
        } else {
            break;
        }
    }
    if let Some(at) = element(s, i, j).map(|at| child(s, at)) {
        let text = s[at..].strip_prefix(b"<![CDATA[").map_or(at, |_| at + 9);
        if settings(text) {
            return None;
        }
        let len = if text > at { memchr::memmem::find(&s[text..], b"]]>") } else { memchr::memchr(b'<', &s[text..]) };
        let len = len.unwrap_or(s.len() - text);
        return (len > 0).then_some((text, text + len));
    }
    if let Some(at) = attribute(s, i, j) {
        if settings(at) || s[at..].starts_with(b"<![CDATA[") && settings(at + 9) {
            return None;
        }
        if s[at..].starts_with(b"<![CDATA[") {
            let end = memchr::memmem::find(&s[at..], b"]]>").map_or(s.len(), |p| at + p);
            return (end > at + 9).then_some((at + 9, end));
        }
        let len = memchr::memchr(b'<', &s[at..]).unwrap_or(s.len() - at);
        return (len > 0 && !s[at..].starts_with(b"<REDACTED")).then_some((at, at + len));
    }
    let after_key = j;
    j = spaces(j);
    // "Password for bob: x"
    if s[j..].starts_with(b"for ") {
        let line = &s[j..s.len().min(j + 80)];
        j += memchr::memmem::find(line, b": ")?;
    }
    // <key>password</key><string>x</string>
    if before == Some(b'>') && s[j..].starts_with(b"</") {
        let open = j + memchr::memchr(b'>', &s[j..s.len().min(j + 100)])? + 1;
        let open = open + s[open..].iter().take(100).take_while(|b| b.is_ascii_whitespace()).count();
        if s.get(open) != Some(&b'<') || s.get(open + 1) == Some(&b'/') {
            return None;
        }
        let text = open + memchr::memchr(b'>', &s[open..s.len().min(open + 100)])? + 1;
        if settings(text) {
            return None;
        }
        let len = memchr::memchr(b'<', &s[text..]).unwrap_or(s.len() - text);
        return (len > 0).then_some((text, text + len));
    }
    // ['--token', 'x'], ["Authorization", "x"]
    let quoted_key = flag || matches!(before, Some(b'"' | b'\''));
    let listed = if quoted_key && after_key > key_end { next_item(s, after_key) } else { None };
    if let Some(at) = listed {
        j = at;
    }
    // SET PASSWORD = PASSWORD('x')
    let call = key.eq_ignore_ascii_case(b"password") && matches!(s[j..], [b'(', b'"' | b'\'', ..]);
    j += usize::from(call);
    let mut separated = listed.is_some() || call;
    loop {
        let rest = &s[j..];
        let n = match rest {
            [b'=' | b':', ..] => 1,
            [b'-', b'>', ..] => 2,
            [b'>', ..] if separated => 1,
            [b'%', b'3', b'D' | b'd' | b'A' | b'a', ..] => 3,
            _ if rest.starts_with("：".as_bytes()) || rest.starts_with("＝".as_bytes()) => 3,
            _ => break,
        };
        separated = true;
        j += n;
    }
    if separated {
        j = spaces(j);
        if s[j..].starts_with(b"%22") {
            j += 3;
        }
        // A header has several words: `Authorization:\\nBasic x`.
        if s[j - 1] == b':' && !holds_header(key) && line_follows(s, j) {
            return None;
        }
        if s.get(j) == Some(&b'\n') {
            let item = j + 1 + indent(s, j + 1);
            if s[item..].starts_with(b"- ") && settings(item + 2) {
                return None;
            }
            match value_below(s, i, j + 1, matches!(before, Some(b'"' | b'\''))) {
                Below::At(at) => j = at,
                Below::List(start, end) => return Some((start, end)),
                Below::Nothing => return None,
            }
        }
    } else if j == after_key {
        return None;
    } else if !flag && !key.eq_ignore_ascii_case(b"bearer") {
        // "password is hunter2", "IDENTIFIED BY 'x'"
        let rest = &s[j..];
        if let Some(r) = rest.strip_prefix(b"is ").or(rest.strip_prefix(b"BY ")).or(rest.strip_prefix(b"by ")) {
            j = s.len() - r.len();
        } else {
            // "password 'x'", "password (x)", "api key x7": only if it looks like a value.
            let word = &rest[..rest.iter().take_while(|&&b| !ends_value(b)).count()];
            let quoted = matches!(rest.first(), Some(b'\'' | b'"' | b'(')) && before != Some(b'"');
            let code =
                matches!(&key.to_ascii_lowercase()[..], b"otp" | b"pin" | b"totp" | b"passcode" | b"cvv" | b"cvc")
                    && word.len() >= 3
                    && word.iter().all(u8::is_ascii_digit);
            let random = word.len() >= 6
                && word.iter().any(u8::is_ascii_digit)
                && word.iter().any(|b| !b.is_ascii_digit() && !matches!(b, b'.' | b':' | b'-'));
            // "machine h login bob password x"
            let netrc = key == b"password" && {
                let mut words = s[i.saturating_sub(200)..i].rsplit(|&b| b == b' ').skip(2);
                words.next() == Some(b"login")
            };
            if !quoted && !random && !code && !netrc {
                return None;
            }
            j += usize::from(rest.first() == Some(&b'('));
        }
    }
    if separated && listed.is_none() {
        j = literal(s, j);
        if settings(j) {
            return None;
        }
        if let Some(end) = call_end(s, j) {
            return Some((j, end));
        }
        // """x"""
        if let Some(q @ (b"\"\"\"" | b"'''")) = s.get(j..j + 3) {
            if settings(j + 3) {
                return None;
            }
            let text = &s[j + 3..s.len().min(j + 4096)];
            let len = memchr::memmem::find(text, q)
                .or_else(|| memchr::memchr(b'\n', text))
                .unwrap_or_else(|| s[j + 3..].iter().take_while(|b| **b != b'\n').count());
            if len > 0 {
                return (!text.starts_with(b"<REDACTED")).then_some((j + 3, j + 3 + len));
            }
        }
    }
    let mut quote = None;
    let mut escapes = 0;
    while let Some(&b) = s.get(j).filter(|b| matches!(b, b'"' | b'\'' | b'\\' | b'`')) {
        match b {
            b'\\' => escapes += 1,
            _ => quote = Some((b, escapes)),
        }
        j += 1;
        if quote.is_some() {
            break;
        }
    }
    let first = *s.get(j)?;
    if settings(j) {
        return None;
    }
    let lower = key.to_ascii_lowercase();
    let whole_header = holds_header(key);
    if s[j..].starts_with(b"<REDACTED") {
        return None;
    }
    // "token: null\\nhost: x", "{\"audio_tokens\": 80}\\nhost: x": decided before the value is read to its end.
    let near = &s[j..s.len().min(j + LOOK)];
    let head = before_break(near);
    let closing = head.iter().rev().take_while(|b| **b == b'}').count();
    let head = &head[..head.len() - closing];
    if near.len() > head.len() && !head.is_empty() && near[head.len() + closing..].starts_with(b"\\") {
        let auth = key == b"_auth" && AUTH_KINDS.iter().any(|k| head.eq_ignore_ascii_case(k));
        if auth || no_secret(&lower, head) {
            return None;
        }
    }
    // Looked up only when needed: from every key it would take quadratic time.
    let line_end = || memchr::memchr(b'\n', &s[j..]).map_or(s.len(), |p| j + p);
    // The value is the indented block below: "password: |", also with a comment.
    if quote.is_none() && matches!(first, b'|' | b'>') && opens_block(&s[j..]) {
        let indent = |at: usize| s[at..].iter().take_while(|b| **b == b' ').count();
        let key_line = memchr::memrchr(b'\n', &s[..i]).map_or(0, |p| p + 1);
        let line_end = line_end();
        let mut end = line_end;
        while end < s.len() && indent(end + 1) > indent(key_line) {
            end = memchr::memchr(b'\n', &s[end + 1..]).map_or(s.len(), |p| end + 1 + p);
        }
        return (end > line_end + 1).then_some((line_end + 1, end));
    }
    // "token: signature verification failed", "credentials: open /a: no such file"
    if separated && quote.is_none() && !lower.ends_with(b"phrase") && !lower.starts_with(b"pass") {
        // No further than such a word can be: a header that ends at a quote is not read to its end here.
        let word = &s[j..j + s[j..].iter().take(LOOK).take_while(|b| b.is_ascii_alphabetic()).count()];
        let more = matches!(s[j + word.len()..], [b' ', b, ..] if b.is_ascii_lowercase() || b == b'/');
        if more && REASONS.contains(&word) {
            return None;
        }
    }
    let account = || {
        let near = s[i.saturating_sub(200)..i].to_ascii_lowercase();
        near.contains(&b';') || [&b"uid"[..], b"user"].iter().any(|w| memchr::memmem::find(&near, w).is_some())
    };
    if key == b"PWD" && !account() && is_directory(s, j) {
        return None;
    }
    // Several words: "passphrase: correct horse", "password: the x".
    let phrase = [&b"passphrase"[..], b"mnemonic", b"phrase"].iter().any(|k| lower.ends_with(k))
        || separated
            && s[j..].starts_with(b"the ")
            && [&b"pass"[..], b"pwd", b"pw"].iter().any(|k| lower.starts_with(k));
    // "'ab'cd" and "[ab]cd" are passwords, not a string and a list. A tag or an
    // escape can end right after a string.
    let more = |k: usize, but: &[u8]| s.get(k).is_some_and(|b| *b > b' ' && !but.contains(b));
    let end = if let Some((q, escapes)) = quote {
        let end = closing_quote(s, j, q, escapes);
        if s.get(end) == Some(&q) && more(end + 1, b">\\") && !ends_here(s, end) {
            unquoted_end(s, end + 1)
        } else {
            end
        }
    } else if matches!(first, b'[' | b'{') {
        // The whole list or object.
        unquoted_end(s, closing_bracket(s, j))
    } else if whole_header {
        // Up to the quote that encloses the header, or the end of the line.
        match before {
            Some(q @ (b'"' | b'\'')) => {
                closing_quote(s, j, q, s[..i - 1].iter().rev().take_while(|&&b| b == b'\\').count())
            }
            _ => line_end(),
        }
    } else if phrase && !HARMLESS[..HARMLESS.len() - 1].contains(&&s[j..unquoted_end(s, j)]) {
        // Not `line_end`: a line can hold many short phrases.
        let words = phrase_end(s, j) - j;
        // "a,b" is one passphrase.
        (j + words).max(unquoted_end(s, j))
    } else {
        let mut end = unquoted_end(s, j);
        // "token: Bearer abc"
        for scheme in [&b"bearer"[..], b"basic", b"token", b"digest"] {
            if s[j..end].eq_ignore_ascii_case(scheme) {
                let next = spaces(end);
                end = unquoted_end(s, next);
            }
        }
        // "API_KEYS: a, b"
        let several = lower.ends_with(b"s") && !lower.ends_with(b"ss");
        while several && s[end..].starts_with(b", ") && !HARMLESS.iter().any(|h| s[j..end].eq_ignore_ascii_case(h)) {
            let next = unquoted_end(s, end + 2);
            let word = &s[end + 2..next];
            let ends = matches!(s.get(next), None | Some(b',' | b'\n' | b']' | b'}' | b')' | b'"' | b'\'' | b'\\'));
            if word.is_empty() || !ends || word.iter().any(|b| b"=:<\"'\\{[(".contains(b)) {
                break;
            }
            end = next;
        }
        end
    };
    let value = &s[j..end.min(s.len())];
    if value.is_empty() || no_secret(&lower, value.trim_ascii_end()) {
        return None;
    }
    Some((j, j + value.len()))
}

/// `null`, `expired.`, or a number where none is secret.
fn no_secret(lower: &[u8], word: &[u8]) -> bool {
    let word = word.strip_suffix(b".").unwrap_or(word);
    // sig=11 is a signal.
    lower == b"sig" && word.len() <= 2 && word.iter().all(u8::is_ascii_digit)
        // audio_tokens=1532
        || lower.ends_with(b"tokens") && word.iter().all(|b| b.is_ascii_digit() || b"., []".contains(b))
        || word.starts_with(b"<REDACTED")
        || HARMLESS.iter().any(|h| word.eq_ignore_ascii_case(h))
}

/// Skips what a programming language puts between the separator and the quote:
/// `b'x'`, `r#"x"#`, and the type in `password: str = 'x'`.
/// Returns `j` when no such literal follows. What is skipped stays visible, so it
/// must not be able to hold a value: `password=x name="y"`.
fn literal(s: &[u8], j: usize) -> usize {
    const TYPES: &[&[u8]] = &[
        b"str",
        b"string",
        b"String",
        b"bytes",
        b"Option",
        b"Optional",
        b"SecretStr",
        b"char",
        b"any",
        b"Any",
        b"text",
    ];
    let rest = &s[j..s.len().min(j + LOOK)];
    let count = |at: usize, f: &dyn Fn(u8) -> bool| rest[at..].iter().take_while(|b| f(**b)).count();
    let mut at = 0;
    let kind = [&b"&'static "[..], b"&"].iter().find(|p| rest.starts_with(p)).map_or(0, |p| p.len());
    let name = kind + count(kind, &|b| b.is_ascii_alphabetic());
    if TYPES.contains(&&rest[kind..name]) {
        // "Option<String> = ", "string | null = "
        let mut end = name;
        if matches!(rest.get(end), Some(b'<' | b'[')) {
            end += count(end, &|b| b.is_ascii_alphabetic() || b"<>[]&".contains(&b));
        }
        for or in [&b" | null"[..], b" | None", b" | undefined"] {
            end += if rest[end..].starts_with(or) { or.len() } else { 0 };
        }
        if rest[end..].starts_with(b" = ") {
            at = end + 3;
        }
    }
    let prefix = at + count(at, &|b| b"bBuUrRfFlL8@$".contains(&b)).min(3);
    let hashes = prefix + count(prefix, &|b| b == b'#');
    match rest.get(hashes + count(hashes, &|b| b == b'\\')) {
        Some(b'"' | b'\'') => j + hashes,
        _ => j + at,
    }
}

/// End of a value that a program wrote as a call or a structure: `Some("x")`,
/// `[]byte("x")`, `Password { inner: "x" }`. All of it goes, as a password can
/// look like the name of a function.
///
/// It goes on below only the way debug output does, where every line ends with
/// a comma or a bracket: an open bracket must not hide the stack below it.
fn call_end(s: &[u8], j: usize) -> Option<usize> {
    let rest = &s[j..s.len().min(j + LOOK)];
    let new = if rest.starts_with(b"new ") { 4 } else { 0 };
    let name = rest[new..].iter().take_while(|&&b| wordy(b) || b"[]:&*".contains(&b)).count();
    let at = match &rest[new + name..] {
        [b'(', ..] => new + name,
        // Not "token: missing {…}".
        [b' ', b'{', ..] if rest[new].is_ascii_uppercase() => new + name + 1,
        [b'{', ..] => new + name,
        _ => return None,
    };
    if name == 0 {
        return None;
    }
    // Every look ahead stays in this window: a line can hold many calls.
    let near = &s[..s.len().min(j + 4096)];
    let mut depth = 0usize;
    let mut k = j + at;
    // Where the value ends if the structure does not close.
    let mut stop = None;
    while k < near.len() {
        match s[k] {
            b'(' | b'{' | b'[' => depth += 1,
            b')' | b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    // "abc(d)e" is a password and no call.
                    return Some(unquoted_end(s, k + 1));
                }
            }
            b'\n' => {
                let open = matches!(s[..k].trim_ascii_end().last(), Some(b',' | b'(' | b'{' | b'['));
                let closes = matches!(near[k..].trim_ascii_start().first(), Some(b')' | b'}' | b']'));
                if !open && !closes {
                    stop.get_or_insert(k);
                }
            }
            q @ (b'"' | b'\'') => {
                let escapes = s[j..k].iter().rev().take_while(|b| **b == b'\\').count();
                let end = closing_quote(&s[..k + line_at(near, k).len()], k + 1, q, escapes) + escapes;
                if s.get(end) != Some(&q) {
                    break;
                }
                k = end;
            }
            _ => {}
        }
        k += 1;
    }
    let k = k.min(s.len());
    Some(stop.unwrap_or_else(|| k + line_at(s, k).len()))
}

/// Whether a line tells what went wrong or where. Nothing that a line above it
/// left open may remove it.
pub fn explains(line: &[u8]) -> bool {
    let line = line.trim_ascii_start();
    let word = line.iter().take(200).take_while(|&&b| wordy(b) || b == b'$').count();
    let names = |w: &[u8]| {
        [&b"error"[..], b"exception", b"fatal", b"panic"]
            .iter()
            .any(|e| w.len() >= e.len() && w[w.len() - e.len()..].eq_ignore_ascii_case(e))
    };
    stack_frame(line) || line.get(word) == Some(&b':') && names(&line[..word])
}

fn stack_frame(line: &[u8]) -> bool {
    let line = line.trim_ascii_start();
    [&b"at "[..], b"File \"", b"Caused by", b"... ", b"stack traceback:"].iter().any(|p| line.starts_with(p))
}

enum Below {
    At(usize),
    List(usize, usize),
    Nothing,
}

/// Whether nothing but a time, a level or a logger can be before the text that
/// follows: `` or `ERROR:shop.svc:` or `[main] `, unlike the words of a sentence.
fn ends_a_front(before: &[u8]) -> bool {
    const LEVELS: [&[u8]; 7] = [b"ERROR", b"WARN", b"WARNING", b"INFO", b"DEBUG", b"FATAL", b"TRACE"];
    let before = before.trim_ascii_end();
    let n = before.iter().rev().take(8).take_while(|b| wordy(**b)).count();
    before.last().is_none_or(|b| matches!(b, b':' | b']' | b'-' | b'#' | b'|'))
        || LEVELS.contains(&&before[before.len() - n..])
}

/// The text of a line that begins an entry of a list: behind its last dash, when
/// only a front is before it.
fn entry_text(line: &[u8]) -> &[u8] {
    let near = &line[..line.len().min(200)];
    match memchr::memmem::rfind(near, b"- ") {
        Some(p) if ends_a_front(&line[..p]) => line[p + 2..].trim_ascii_start(),
        _ => line.trim_ascii_start(),
    }
}

/// Looks for the value on the line below its key at `i`. It has to be indented,
/// or quoted like the key.
fn value_below(s: &[u8], i: usize, next: usize, quoted: bool) -> Below {
    let own = &s[line_start(s, i)..i];
    // "error: bad credentials:" and "Generated admin password:" end in a name, too.
    let word = own
        .strip_suffix(b" ")
        .map(|o| &o[o.len() - o.iter().rev().take(LOOK).take_while(|b| b.is_ascii_alphabetic()).count()..]);
    let sentence = word.is_some_and(|w| !w.is_empty() && !w.iter().all(u8::is_ascii_uppercase));
    let deeper = indent(s, next) > indent(own, 0);
    let at = next + indent(s, next);
    let line = line_at(s, at);
    let string = matches!(line.first(), Some(b'"' | b'\'' | b'[' | b'{'));
    // YAML allows the items of a list right below their key.
    let list = line.starts_with(b"- ") && ends_a_front(own);
    // "token:\nx7Q.. expires in 3600": `bounded` keeps this to lines of one text, not of a log.
    let word = &line[..line.iter().take(LOOK).take_while(|b| **b > b' ').count()];
    if !string && !explains(line) && looks_secret(word) && !word.ends_with(b":") && !word.contains(&b'=') {
        return Below::At(at);
    }
    if line.is_empty() || !(deeper || quoted && string || list) {
        return Below::Nothing;
    }
    // A mapping has names of its own, which are examined one by one.
    let mapping = |line: &[u8]| {
        let line = line.trim_ascii_end();
        !line.starts_with(b"\"") && (memchr::memmem::find(line, b": ").is_some() || line.ends_with(b":"))
    };
    // "Invalid token:" above a stack trace
    if mapping(line) || explains(line) || line.starts_with(b"--> ") {
        return Below::Nothing;
    }
    // Below a sentence, several words are a reason and a list is a list of names.
    if sentence && !string && line.trim_ascii_end().contains(&b' ') {
        return Below::Nothing;
    }
    if !line.starts_with(b"- ") {
        return Below::At(at);
    }
    let mut end = at + line.len();
    while end < s.len() {
        let item = line_at(s, end + 1).trim_ascii_start();
        if !item.starts_with(b"- ") || mapping(item) || indent(s, end + 1) != indent(s, next) {
            break;
        }
        end += 1 + line_at(s, end + 1).len();
    }
    Below::List(at + 2, end)
}

/// Whether the whole header behind this name is secret, not only its first word.
fn holds_header(key: &[u8]) -> bool {
    let ends = |w: &[u8]| key.len() >= w.len() && key[key.len() - w.len()..].eq_ignore_ascii_case(w);
    ends(b"cookie") || ends(b"cookies") || ends(b"authorization")
}

/// The part of a value in front of an escaped line break.
fn before_break(value: &[u8]) -> &[u8] {
    let breaks = |p: &usize| matches!(value.get(p + 1), Some(b'n' | b'r' | b't'));
    let end = memchr::memchr_iter(b'\\', value).find(breaks).unwrap_or(value.len());
    &value[..end - value[..end].iter().rev().take_while(|b| **b == b'\\').count()]
}

/// Whether a word below the name of a secret is rather its value than the start of a sentence.
fn looks_secret(word: &[u8]) -> bool {
    let digits = word.iter().any(u8::is_ascii_digit) && word.iter().any(u8::is_ascii_alphabetic);
    let signs = word.iter().any(|b| !b.is_ascii_alphanumeric() && *b < 0x80 && !b"_-.,:/()".contains(b));
    word.len() >= 6 && (digits || signs)
}

/// Whether an escaped line break at `j` begins a line of several words, as in `"Enter password:\n  host: x"`. The
/// decoded text shows whether that is a value. A single word may be a password that begins with a backslash, and a first
/// word with digits or signs in it may be one, too: `"token:\nx7Q.. expires in 3600"`.
fn line_follows(s: &[u8], j: usize) -> bool {
    let signs = s[j..].iter().take(8).take_while(|b| **b == b'\\').count();
    if signs == 0 || !matches!(s.get(j + signs), Some(b'n' | b'r')) {
        return false;
    }
    let mut at = j + signs + 1;
    if s[at..].starts_with(&s[j..j + signs]) && s.get(at + signs) == Some(&b'n') {
        at += signs + 1;
    }
    let near = &s[at..s.len().min(at + LOOK)];
    let Some(end) = near.iter().position(|b| matches!(b, b'\\' | b'"' | b'\'' | b' ' | b'\n')) else { return false };
    near[end] == b' ' && !looks_secret(&near[..end])
}

/// The shell's `PWD=/srv/app`. In a connection string more settings follow.
fn is_directory(s: &[u8], from: usize) -> bool {
    let path = |b: &u8| b.is_ascii_lowercase() || matches!(b, b'/' | b'-' | b'_' | b'.');
    let end = from + s[from..].iter().take_while(|b| path(b)).count();
    s[from..].starts_with(b"/")
        && s[from..end].iter().filter(|b| **b == b'/').count() > 1
        && (end == s.len()
            || s[end] <= b' '
            || ends_here(s, end)
            || before_break(&s[end..s.len().min(end + LOOK)]).is_empty())
}

/// Whether "pass" is the verdict of a test runner. Each accepted form is one
/// that a password cannot take, because `PASS: x` may just as well be one.
fn test_result(s: &[u8], i: usize, end: usize) -> bool {
    let window = i.saturating_sub(LOOK);
    let start = memchr::memrchr(b'\n', &s[window..i]).map_or(window, |p| window + p + 1);
    let breaks = memchr::memchr_iter(b'\\', &s[start..i]).rfind(|p| s[start + p + 1] == b'n');
    let start = breaks.map_or(start, |p| start + p + 2).min(i);
    let before = s[start..i].trim_ascii_start();
    let rest = &s[end..];
    let word = |s: &[u8]| s.iter().take(300).take_while(|b| !b.is_ascii_whitespace()).count();
    if s[i..end] == *b"PASS" {
        // "--- PASS: TestLogin/empty (0.02s)"
        if let Some(name) = rest.strip_prefix(b": ").filter(|_| before == b"--- ") {
            let n = word(name);
            let go = [&b"Test"[..], b"Benchmark", b"Example", b"Fuzz"].iter().any(|p| name.starts_with(p));
            let time = name[n..].strip_prefix(b" (").unwrap_or_default();
            let digits = time.iter().take(12).take_while(|b| b.is_ascii_digit() || **b == b'.').count();
            return go && digits > 0 && time[digits..].starts_with(b"s)");
        }
        // "PASS src/login.test.js (5.2 s)"
        if let Some(path) = rest.strip_prefix(b" ").filter(|_| before.is_empty()) {
            let path = path.trim_ascii_start();
            let path = &path[..word(path)];
            return [&b".test."[..], b".spec.", b"__tests__/"].iter().any(|m| memchr::memmem::find(path, m).is_some());
        }
    }
    // "pass: 12, fail: 0", but not "login user=bob pass=482913 failed=3"
    let account = before.to_ascii_lowercase();
    if [&b"user"[..], b"login", b"auth", b"account"].iter().any(|w| memchr::memmem::find(&account, w).is_some()) {
        return false;
    }
    let Some(count) = rest.strip_prefix(b": ").or(rest.strip_prefix(b"=")) else { return false };
    let digits = count.iter().take(8).take_while(|b| b.is_ascii_digit()).count();
    let next = &count[digits..];
    let next = next.strip_prefix(b",").unwrap_or(next);
    let next = next.strip_prefix(b" ").unwrap_or(next);
    let Some(next) = next.strip_prefix(b"fail").filter(|_| digits > 0) else { return false };
    let next = next.strip_prefix(b"ed").unwrap_or(next);
    next.strip_prefix(b": ").or(next.strip_prefix(b"=")).is_some_and(|n| n.first().is_some_and(u8::is_ascii_digit))
}

/// `|`, `>-` or `|2 # comment` at the end of a line.
fn opens_block(s: &[u8]) -> bool {
    // Room for a comment. A line can hold many names.
    let s = &s[..s.len().min(256)];
    let n = 1 + s[1..].iter().take(2).take_while(|b| matches!(b, b'-' | b'+' | b'1'..=b'9')).count();
    let n = n + s[n..].iter().take_while(|&&b| b == b' ').count();
    matches!(s.get(n), Some(b'\n' | b'#')) && s.contains(&b'\n')
}

/// Whether the value of a secret starts below this line: `password: |`,
/// `"secrets": [`.
pub fn opens_below(line: &[u8]) -> bool {
    let line = line.trim_ascii_end();
    let line = memchr::memmem::rfind(line, b" #").map_or(line, |p| line[..p].trim_ascii_end());
    let end = line.iter().rev().take(3).take_while(|b| matches!(b, b'-' | b'+' | b'1'..=b'9')).count();
    let Some((opener, name)) = line[..line.len() - end].split_last() else {
        return false;
    };
    let name = name.trim_ascii_end();
    (matches!(opener, b'|' | b'>') || end == 0 && matches!(opener, b'[' | b'{'))
        && name.strip_suffix(b":").or(name.strip_suffix(b"=")).is_some_and(is_secret_key)
}

/// The next string of a list, if `at` is at the comma between two strings.
/// Not in `"type":"password","id":1`, where the next string is a key.
fn next_item(s: &[u8], at: usize) -> Option<usize> {
    if s.get(at) != Some(&b',') || !matches!(s[at - 1], b'"' | b'\'') {
        return None;
    }
    let start = at + 1 + s[at + 1..].iter().take(80).take_while(|b| b.is_ascii_whitespace()).count();
    let escapes = s[start..].iter().take(8).take_while(|b| **b == b'\\').count();
    let quote = *s.get(start + escapes).filter(|b| matches!(b, b'"' | b'\''))?;
    let end = closing_quote(s, start + escapes + 1, quote, escapes);
    let after = end + s[end..].iter().take(20).take_while(|b| matches!(b, b'"' | b'\'' | b'\\' | b' ')).count();
    let key = matches!(s.get(after), Some(b':')) || s[after..].starts_with(b"=>");
    (!key).then_some(start)
}

/// `<password>x`, `<ns:Password Type="t">x`: where the content starts, if the
/// key `s[i..]`, followed by `j`, is the name of an XML element.
fn element(s: &[u8], i: usize, j: usize) -> Option<usize> {
    let name = s[..i].iter().rev().take(40).take_while(|&&b| wordy(b) || b == b':').count();
    if i <= name || s[i - name - 1] != b'<' {
        return None;
    }
    match s.get(j)? {
        b'>' => Some(j + 1),
        b' ' => {
            let end = j + s[j..].iter().take(400).position(|&b| b == b'>')?;
            (s[end - 1] != b'/').then_some(end + 1)
        }
        _ => None,
    }
}

/// Skips the tags of elements that enclose the content at `at`:
/// `<password><value>x</value></password>`.
fn child(s: &[u8], mut at: usize) -> usize {
    for _ in 0..3 {
        let from = at + s[at..].iter().take(LOOK).take_while(|b| b.is_ascii_whitespace()).count();
        let opens = s.get(from) == Some(&b'<') && s.get(from + 1).is_some_and(u8::is_ascii_alphabetic);
        let tag = &s[from..s.len().min(from + 200)];
        let Some(end) = memchr::memchr(b'>', tag).filter(|&e| opens && e > 0 && tag[e - 1] != b'/') else { break };
        // Not the mark of an earlier search.
        if tag.starts_with(b"<REDACTED") {
            break;
        }
        at = from + end + 1;
    }
    at
}

/// `<property name="password">x`, `<entry key="password" a="b">x`: where the
/// content starts. `j` follows the quote that closes the name.
fn attribute(s: &[u8], i: usize, j: usize) -> Option<usize> {
    let quote = s[..i].iter().rev().take(200).position(|b| matches!(b, b'"' | b'\''))?;
    let before = &s[i.saturating_sub(quote + 14)..i - quote - 1];
    let before = before.trim_ascii_end().strip_suffix(b"=")?.trim_ascii_end();
    let name = before.iter().rev().take_while(|&&b| wordy(b)).count();
    if !is_name(&before[before.len() - name..]) || !matches!(s.get(j - 1), Some(b'"' | b'\'')) {
        return None;
    }
    let tag = &s[j..s.len().min(j + 200)];
    let end = tag.iter().position(|b| matches!(b, b'<' | b'>')).filter(|&e| tag[e] == b'>')?;
    // <add name="password" value="x"/> and <input name="password" value="x"> have it in the tag.
    let holds_value =
        |t: &[u8]| t.windows(6).any(|w| w[..5].eq_ignore_ascii_case(b"value") && matches!(w[5], b'=' | b' '));
    let front = &s[i.saturating_sub(200)..i];
    let front = &front[front.iter().rposition(|b| *b == b'<').unwrap_or(0)..];
    if end > 0 && tag[end - 1] == b'/' || holds_value(&tag[..end]) || holds_value(front) {
        return None;
    }
    Some(child(s, j + end + 1)).filter(|&at| s.get(at).is_some_and(|b| *b != b'<' || s[at..].starts_with(b"<![CDATA[")))
}

/// The attributes of `<input value="x" name="password">`, in any order.
fn tag_names_secret(s: &[u8], i: usize) -> bool {
    let edge = |b: &u8| matches!(b, b'<' | b'>');
    let Some(open) = s[..i].iter().rev().take(FAR).position(edge).filter(|&p| s[i - p - 1] == b'<') else {
        return false;
    };
    let close = s[i..].iter().take(FAR).position(edge).unwrap_or(s.len().min(i + FAR) - i);
    member_names_secret(&s[i - open..i + close])
}

/// End of a value of several words. The name of the next secret does not belong to it, or its value would stay.
/// Nothing is read twice: the next search begins where this one ends.
fn phrase_end(s: &[u8], from: usize) -> usize {
    let mut k = from;
    while let Some(&b) = s.get(k) {
        let escaped = b == b'\\' && matches!(s.get(k + 1), Some(b'n' | b'r'));
        if matches!(b, b'\n' | b',' | b';' | b'"' | b'\'' | b'`') || escaped {
            break;
        }
        let n = s[k..].iter().take_while(|b| wordy(**b)).count();
        if n == 0 {
            k += 1;
            continue;
        }
        let rest = &s[k + n..];
        let rest = rest.strip_prefix(b" ").unwrap_or(rest);
        // The n of `\\ntoken`.
        let n_sign = usize::from(s[k - 1] == b'\\' && matches!(b, b'n' | b'r' | b't'));
        let name = &s[k + n_sign..k + n];
        // `<input value="x" name="token">` begins with the value.
        let next = is_secret_key(name) || name.len() > 1 && is_value(name) || n_sign > 0;
        let signs = s[from..k].iter().rev().take(4).take_while(|b| matches!(b, b'$' | b'@')).count();
        let flag = s[from..k - signs].ends_with(b"--") || name.starts_with(b"--");
        if k > from && (flag || matches!(rest.first(), Some(b':' | b'=' | b'>'))) && next {
            return k;
        }
        k += n;
    }
    k
}

/// End of a value without quotes. Passwords hold any punctuation, so a character
/// that can end a value does so only when what follows fits, see `ends_here`.
///
/// The name of the next secret does not belong to it, whatever stands between them.
fn unquoted_end(s: &[u8], from: usize) -> usize {
    let end = from + (from..s.len()).take_while(|&j| s[j] > b' ' && !ends_here(s, j)).count();
    next_name(s, from, end).unwrap_or(end)
}

/// Where the name begins that ends a value without a space in front of it: `x\ntoken: y`, `x<br>token = y`,
/// `x\n{'value': 'y'`, `x\n--token y`. Otherwise the name would be removed, and its value would stay.
fn next_name(s: &[u8], from: usize, end: usize) -> Option<usize> {
    let quote = |b: &u8| matches!(b, b'"' | b'\'' | b'`' | b'\\');
    // `secrets:\n` in front of an indented line.
    let mut to = end;
    while to > from + 1 && matches!(s[to - 1], b'n' | b'r' | b't') && s[to - 2] == b'\\' {
        to -= 2;
        to -= s[from..to].iter().rev().take_while(|b| **b == b'\\').count();
    }
    let signs = s[from..to].iter().rev().take_while(|b| matches!(b, b':' | b'=' | b'>')).count();
    let mut rest = &s[end..];
    // "api key: x"
    let key = signs == 0 && to == end && rest.get(..4).is_some_and(|w| w.eq_ignore_ascii_case(b" key"));
    rest = &rest[if key { 4 } else { 0 }..];
    rest = &rest[rest.iter().take(4).take_while(|b| quote(b)).count()..];
    rest = &rest[rest.iter().take(2).take_while(|b| matches!(b, b' ' | b'\t')).count()..];
    let separated = signs > 0 || matches!(rest.first(), Some(b':' | b'=')) || rest.starts_with("：".as_bytes());
    to -= signs;
    to -= s[from..to].iter().rev().take_while(|b| quote(b)).count();
    let native = NATIVE_KEYS.iter().find(|k| s[from..to].ends_with(k.as_bytes())).filter(|_| separated);
    let mut at = match native {
        Some(k) => to - k.len(),
        None => {
            let mut at = to - s[from..to].iter().rev().take(LOOK).take_while(|b| wordy(**b)).count();
            // The n of `\ntoken`.
            at += usize::from(at > from && s[at - 1] == b'\\' && matches!(s.get(at), Some(b'n' | b'r' | b't')));
            let name = &s[at.min(to)..to];
            let secret = is_secret_key(name) || key && is_secret_key(&s[at.min(to)..end + 4]);
            let member = is_value(name) || is_name(name);
            if !(separated && (secret || member) || name.starts_with(b"--") && secret) {
                return None;
            }
            // Random text ends like a name, too: `Zq8vR2/k=` and `Zq8vR2_pwd=` are padded base64. A name has a value,
            // and stands behind something that separates it. Otherwise it is hidden as a part of this value.
            let padded = signs > 0 && to + signs == end && s[to..end].iter().all(|b| *b == b'=');
            if padded && s.get(end).is_some_and(|b| *b > b' ') {
                return None;
            }
            let sigils = s[from..at].iter().rev().take(2).take_while(|b| matches!(b, b'$' | b'@')).count();
            let apart = match &s[from..at - sigils] {
                [] => !padded && !looks_secret(name),
                [.., b'\\', b'n' | b'r' | b't'] => true,
                [.., b] => b"\"'`\\<>{}[](),;&|".contains(b),
            };
            if !apart {
                return None;
            }
            at
        }
    };
    // What belongs to the next name: its quote, the line break, and the bracket.
    loop {
        let text = &s[from..at];
        let escape = matches!(text, [.., b'\\', b'n' | b'r' | b't']);
        match text.last() {
            _ if escape => at -= 2,
            Some(b) if quote(b) || matches!(b, b'{' | b'[') => at -= 1,
            _ => return Some(at),
        }
    }
}

/// Whether the punctuation at `j` belongs to the text around a value:
/// `&user=`, `, `, `;b:`, `"}`, `}` before a space. In `a&b}c,d"e` nothing does.
fn ends_here(s: &[u8], j: usize) -> bool {
    /// Runs of brackets are short, and a long one would be walked from each.
    const RUN: usize = 16;
    let gone = |k: usize| s.get(k).is_none_or(|&b| b <= b' ');
    // A name with its separator, in quotes or not.
    let named = |k: usize| {
        let k = k + s[k..].iter().take(4).take_while(|b| matches!(b, b'"' | b'\'' | b'\\')).count();
        let name = s[k..].iter().take(64).take_while(|&&b| wordy(b) || b == b'[' || b == b']').count();
        let rest = &s[k + name..];
        let rest = &rest[rest.iter().take(4).take_while(|b| matches!(b, b'"' | b'\'' | b'\\')).count()..];
        let encoded = s[j] == b'%' && [&b"%3D"[..], b"%3d"].iter().any(|e| rest.starts_with(e));
        name > 0 && (encoded || matches!(rest, [b'=' | b':', ..]))
    };
    match s[j] {
        b',' | b';' | b'&' => gone(j + 1) || named(j + 1),
        b'%' if s[j..].starts_with(b"%26") => gone(j + 3) || named(j + 3),
        b'%' if s[j..].starts_with(b"%22") => {
            gone(j + 3) || matches!(s[j + 3], b'&' | b'"' | b'\'' | b',' | b'}') || {
                [&b"%7D"[..], b"%7d", b"%5D", b"%5d", b"%2C", b"%2c"].iter().any(|e| s[j + 3..].starts_with(e))
            }
        }
        first @ (b'}' | b'"' | b'\'' | b'`') => {
            let run = s[j..].iter().take(RUN).take_while(|b| b"}])\"'`\\>".contains(b)).count();
            let k = j + run;
            let quote = first != b'}';
            run == RUN
                || gone(k)
                || match s[k] {
                    b',' | b';' | b'&' if gone(k + 1) || named(k + 1) => true,
                    // "a","b"
                    b',' => {
                        let next = &s[k + 1..];
                        quote && next.strip_prefix(b"\\").unwrap_or(next).first() == Some(&first)
                    }
                    b':' => quote && (gone(k + 1) || s[k + 1] == first),
                    b'/' => quote && s.get(k + 1) == Some(&b'>') && (gone(k + 2) || s[k + 2] == b'<'),
                    b'<' => quote && s.get(k + 1) == Some(&b'/'),
                    _ => false,
                }
        }
        _ => false,
    }
}

/// End of the list or object that opens at `from`, or of the line if it does
/// not close.
fn closing_bracket(s: &[u8], from: usize) -> usize {
    let mut depth = 0usize;
    let mut line_end = None;
    for (k, &b) in s[from..].iter().enumerate() {
        match b {
            b'[' | b'{' => depth += 1,
            b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return from + k + 1;
                }
            }
            b'\n' => _ = line_end.get_or_insert(from + k),
            _ => {}
        }
        // Below the first line only a list of moderate size.
        if k > 4096 && line_end.is_some() {
            break;
        }
    }
    line_end.unwrap_or(s.len())
}

/// Finds the end of a quoted value that starts at `from`. The opening quote had
/// `escapes` backslashes, as in `\"key\":\"value\"`; a quote with more belongs
/// to the value. Without a closing quote the value runs to the end of the line.
fn closing_quote(s: &[u8], from: usize, quote: u8, escapes: usize) -> usize {
    let mut at = from;
    while let Some(p) = memchr::memchr(quote, &s[at..]) {
        let q = at + p;
        let n = s[from..q].iter().rev().take_while(|&&b| b == b'\\').count();
        if n == escapes || escapes == 0 && n % 2 == 0 {
            return q - escapes.min(n);
        }
        at = q + 1;
    }
    memchr::memchr(b'\n', &s[from..]).map_or(s.len(), |p| from + p)
}

/// `scheme://user:pass@host`: `i` is at `://`.
fn url_credentials(s: &[u8], i: usize, runs: &mut Runs) -> Option<Hit> {
    let start = i + 3;
    if runs.url <= start {
        let inside = |b: &u8| *b > b' ' && !matches!(b, b'"' | b'\'' | b'<' | b'>' | b'`');
        runs.url = start + s[start..].iter().take_while(|b| inside(b)).count();
        runs.at = memchr::memrchr(b'@', &s[start..runs.url]).map(|p| start + p);
    }
    let run = &s[start..runs.url.max(start)];
    let slash = run.iter().position(|&b| matches!(b, b'/' | b'?' | b'#')).unwrap_or(run.len());
    // With user:password, the password may hold an unescaped "/" or "@", so look
    // for the last "@" of the whole URL. host:8080/ is a port, not a password.
    let password = memchr::memchr(b':', &run[..slash])
        .is_some_and(|c| slash == c + 1 || !run[c + 1..slash].iter().all(u8::is_ascii_digit));
    let at = if password { runs.at } else { memchr::memrchr(b'@', &run[..slash]).map(|p| start + p) };
    at.filter(|&at| at > start).map(|at| (start, at, REDACTED))
}

/// Credentials in front of an `@` without a URL scheme: `user:pass@tcp(host)`
/// of Go's MySQL driver, `jdbc:oracle:thin:user/pass@host`, `sqlplus user/pass@db`.
fn dsn(s: &[u8], i: usize) -> Option<Hit> {
    let run = s[..i].iter().rev().take(128).take_while(|&&b| b > b' ' && !matches!(b, b'"' | b'\'' | b'`')).count();
    let mut start = i - run;
    let rest = &s[i + 1..];
    // user:pass@localhost, user:pass@/db
    let plain = !s[start..i].contains(&b'/') && (rest.starts_with(b"/") || rest.starts_with(b"localhost"));
    let go = plain || [&b"tcp("[..], b"tcp6(", b"unix(", b"udp("].iter().any(|p| rest.starts_with(p));
    if let Some(p) = memchr::memmem::rfind(&s[start..i], b":thin:").or(memchr::memmem::rfind(&s[start..i], b":oci:")) {
        start += p + 5;
        start += usize::from(s[start] == b':');
    } else if !(s[..start].ends_with(b"sqlplus ") || go && s[start..i].contains(&b':')) {
        return None;
    }
    (i > start).then_some((start, i, REDACTED))
}

/// `i` is at the `@`, or at its encoded form of length `sign`. The local part
/// was already passed over, but not yet written out unless it lies before `copied`.
fn email(s: &[u8], i: usize, sign: usize, copied: usize) -> Option<Hit> {
    let local = s[copied..i].iter().rev().take(64).take_while(|&&b| wordy(b) || matches!(b, b'+' | b'%')).count();
    let from = i + sign;
    let domain =
        s[from..].iter().take(255).take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')).count();
    let host = s[from..from + domain].strip_suffix(b".").unwrap_or(&s[from..from + domain]);
    let tld = host.rsplit(|&b| b == b'.').next().unwrap_or(b"");
    let ok = local > 0 && host.contains(&b'.') && tld.len() >= 2 && tld.iter().all(u8::is_ascii_alphabetic);
    ok.then_some((i - local, from + host.len(), b"<EMAIL>"))
}

fn pem(s: &[u8], i: usize, lines: bool) -> Option<Hit> {
    let rest = &s[i..];
    let first_line = rest.len().min(80);
    let first_line = memchr::memchr(b'\n', &rest[..first_line]).unwrap_or(first_line);
    memchr::memmem::find(&rest[..first_line], b"PRIVATE KEY")?;
    if rest.starts_with(b"-----END") {
        if lines {
            // Its lines are found by their looks, see `console`.
            return None;
        }
        // The beginning was cut off: remove everything before it.
        let after = memchr::memmem::find(&rest[8..first_line.max(8)], b"-----").map_or(first_line, |p| p + 13);
        return Some((0, i + after, REDACTED));
    }
    if !rest.starts_with(b"-----BEGIN") {
        return None;
    }
    let end = match memchr::memmem::find(rest, b"-----END") {
        Some(e) => {
            let tail = &rest[e + 8..];
            e + 8 + memchr::memmem::find(tail, b"-----").map_or(tail.len(), |p| p + 5)
        }
        None => rest.len(),
    };
    Some((i, i + end, b"<REDACTED PRIVATE KEY>"))
}

/// 13 to 19 digits, optionally grouped, that pass the Luhn check and start like a card.
fn card(s: &[u8], i: usize) -> Option<usize> {
    if i > 0 && matches!(s[i - 1], b'.' | b'-' | b'_' | b'+') || !matches!(s[i], b'2'..=b'6') {
        return None;
    }
    let mut digits = [0u8; 19];
    let (mut n, mut j) = (0, i);
    while let Some(&b) = s.get(j) {
        if b.is_ascii_digit() {
            if n == 19 {
                return None;
            }
            digits[n] = b - b'0';
            n += 1;
        } else if !(matches!(b, b' ' | b'-')
            && (n % 4 == 0 || n == 10 && digits[0] == 3) // 4-4-4-4, or 4-6-5 for American Express
            && s.get(j + 1).is_some_and(u8::is_ascii_digit))
        {
            break;
        }
        j += 1;
    }
    if n < 13 || s.get(j).is_some_and(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let sum: u32 = digits[..n]
        .iter()
        .rev()
        .enumerate()
        .map(|(k, &d)| {
            let d = d as u32 * (1 + k as u32 % 2);
            if d > 9 {
                d - 9
            } else {
                d
            }
        })
        .sum();
    (sum % 10 == 0).then_some(j)
}

/// The end of a run that is long and mixed like random base64. A shorter one has to be padded like base64, too.
fn random_blob(s: &[u8], i: usize) -> Option<usize> {
    let mut run = [0u8; LOOK];
    let (mut n, mut end) = (0, i);
    while let Some((len, b)) = base64_sign(&s[end..]).filter(|x| x.1 != b'=') {
        if n == LOOK {
            break;
        }
        run[n] = b;
        n += 1;
        end += len;
    }
    let run = &run[..n];
    if n < 16 || !run.iter().any(u8::is_ascii_uppercase) || !run.iter().any(u8::is_ascii_lowercase) {
        return None;
    }
    // Decide before the end is known: the search begins again at the next sign, and may not read all of it each time.
    if n == LOOK && (!is_mixed(run) || reads_as_words(run)) {
        return None;
    }
    // The rest of a long one.
    while let Some((len, _)) = base64_sign(&s[end..]).filter(|x| x.1 != b'=') {
        end += len;
    }
    let (mut to, mut signs) = (end, 0);
    while let Some((len, _)) = base64_sign(&s[to..]).filter(|x| x.1 == b'=') {
        to += len;
        signs += 1;
    }
    // In `name=x` the sign is no padding.
    let padded = signs > 0 && base64_sign(&s[to..]).is_none();
    // `/` and `+` in front of it can belong to it.
    let whole = (0..=signs_before(&s[..i])).any(|k| (k + n + signs) % 4 == 0);
    let random = match padded && signs < 3 && whole {
        // Nothing else ends like this, except for a comparison: `someName== other`. One random value in thirty
        // changes too rarely between digits, capitals and small letters to be told from a name.
        true => n >= 18 && (s.get(to) != Some(&b' ') || !reads_as_words(run)),
        false if n < 28 => named(s, i, n) && is_mixed_key(run) && !reads_as_words(run),
        false => is_mixed(run) && (padded || !reads_as_words(run)),
    };
    random.then_some(if padded { to } else { end })
}

/// Whether the `n` signs at `i` are the value of `name=`, and as long as a random value together with it.
fn named(s: &[u8], i: usize, n: usize) -> bool {
    let Some(before) = s[..i].strip_suffix(b"=") else { return false };
    let name = before.iter().rev().take(28).take_while(|b| b.is_ascii_alphanumeric() || b"_-".contains(b)).count();
    name > 0 && name + 1 + n >= 28
}

/// How many signs other than letters and digits, up to three, base64 may have at the end of `s`.
fn signs_before(mut s: &[u8]) -> usize {
    let mut n = 0;
    while n < 3 {
        let written = SIGNS.iter().filter(|x| x.1 != b'=').map(|x| x.0);
        let end = |t: &&[u8]| s.len() >= t.len() && s[s.len() - t.len()..].eq_ignore_ascii_case(t);
        match written.chain([&b"/"[..], b"+"]).find(end) {
            Some(t) => s = &s[..s.len() - t.len()],
            None => break,
        }
        n += 1;
    }
    n
}

/// Signs of base64 as JSON and URLs write them. A URL inside a URL is encoded twice.
const SIGNS: &[(&[u8], u8)] = &[
    (b"\\/", b'/'),
    (b"%2f", b'/'),
    (b"%2b", b'+'),
    (b"%3d", b'='),
    (b"%252f", b'/'),
    (b"%252b", b'+'),
    (b"%253d", b'='),
];

/// The base64 digit or sign at the start of `s`, and its length.
fn base64_sign(s: &[u8]) -> Option<(usize, u8)> {
    match *s.first()? {
        b if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-') => Some((1, b)),
        b'\\' | b'%' => {
            let is = |sign: &&(&[u8], u8)| s.get(..sign.0.len()).is_some_and(|t| t.eq_ignore_ascii_case(sign.0));
            SIGNS.iter().find(is).map(|sign| (sign.0.len(), sign.1))
        }
        _ => None,
    }
}

/// Like [`is_mixed`], for a shorter value whose name makes it likely.
fn is_mixed_key(run: &[u8]) -> bool {
    let (mut count, mut changes, mut last) = ([0usize; 4], 0, 4);
    for &b in run {
        let class = match b {
            b'0'..=b'9' => 0,
            b'A'..=b'Z' => 1,
            b'a'..=b'z' => 2,
            _ => 3,
        };
        count[class] += 1;
        changes += usize::from(class != last);
        last = class;
    }
    let digits = count[0] >= 1 && changes * 4 >= run.len();
    count[1] >= 2 && count[2] >= 2 && (digits || changes * 5 >= run.len() * 2)
}

fn is_mixed(run: &[u8]) -> bool {
    let class = |b: u8| match b {
        b'0'..=b'9' => 0,
        b'A'..=b'Z' => 1,
        b'a'..=b'z' => 2,
        _ => 3,
    };
    let mut count = [0usize; 4];
    run.iter().for_each(|&b| count[class(b)] += 1);
    let changes = run.windows(2).filter(|w| class(w[0]) != class(w[1])).count();
    count[0] >= 1 && count[1] >= 4 && count[2] >= 4 && changes * 3 >= run.len()
}

const SHORT_WORDS: &[&[u8]] = &[b"By", b"Of", b"Or", b"In", b"At", b"To", b"On", b"Is", b"Id", b"No"];

/// Names and paths such as `Order/v4/GetInvoicesForSelectedDateRange` are mixed, too, but each of their
/// capitals begins a word or belongs to an abbreviation. Of random
/// text, one in a thousand looks like that, see `masking_grid.rs::random_values_without_a_secret_name`.
fn reads_as_words(run: &[u8]) -> bool {
    let mut long = 0;
    for part in run.split(|b| matches!(b, b'/' | b'_' | b'-' | b'+')) {
        let mut rest = match part {
            [b'v' | b'V', version @ ..] if version.iter().all(u8::is_ascii_digit) => &[],
            _ => part,
        };
        while !rest.is_empty() {
            let count = |s: &[u8], f: fn(&u8) -> bool| s.iter().take_while(|b| f(b)).count();
            let (digits, capitals) = (count(rest, u8::is_ascii_digit), count(rest, u8::is_ascii_uppercase));
            let small = count(&rest[capitals..], u8::is_ascii_lowercase);
            // At the end of what was looked at, a word may be cut off.
            let last = rest.len() == capitals + small && run.ends_with(part);
            let fits = match (digits, capitals, small) {
                (1..=4, _, _) => true,
                (0, 0..=5, 2..) => true,
                (0, 2..=5, 0) => true,
                (0, 1.., 1) => SHORT_WORDS.contains(&&rest[capitals - 1..capitals + 1]) || capitals == 1 && last,
                (0, 1, 0) => last,
                _ => false,
            };
            if !fits {
                return false;
            }
            let word = small + capitals.min(1);
            long += if word >= 3 { word } else { 0 };
            rest = &rest[digits.max(capitals + small)..];
        }
    }
    long * 5 >= run.len() * 3
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(s: &str) -> String {
        String::from_utf8_lossy(&redact(s.as_bytes())).into_owned()
    }

    #[test]
    fn keyed_secrets() {
        for (input, want) in [
            ("login password=hunter2 ok", "login password=<REDACTED> ok"),
            (r#"{"apiKey": "abc def", "n":1}"#, r#"{"apiKey": "<REDACTED>", "n":1}"#),
            (r#"body {\"password\":\"p\\\"w\",\"a\":1}"#, r#"body {\"password\":\"<REDACTED>\",\"a\":1}"#),
            ("DB_PASSWORD: s3cr3t!", "DB_PASSWORD: <REDACTED>"),
            ("Authorization: Bearer abc.def", "Authorization: <REDACTED>"),
            ("curl -H 'Authorization: Basic dXNlcjpwYXNz' http://x", "curl -H 'Authorization: <REDACTED>' http://x"),
            ("Cookie: sid=1; theme=dark", "Cookie: <REDACTED>"),
            ("run --token abc --verbose", "run --token <REDACTED> --verbose"),
            ("GET /cb?code=xyz&state=1&page=2", "GET /cb?code=<REDACTED>&state=<REDACTED>&page=2"),
            ("the password is hunter2", "the password is <REDACTED>"),
            ("ALTER USER a IDENTIFIED BY 'pw'", "ALTER USER a IDENTIFIED BY '<REDACTED>'"),
            ("your OTP 482913 is valid", "your OTP <REDACTED> is valid"),
            ("sent Bearer abcdef", "sent Bearer <REDACTED>"),
        ] {
            assert_eq!(r(input), want);
        }
    }

    /// What follows a value is not part of it.
    #[test]
    fn neighbors_of_a_value_stay() {
        for (s, clean) in [
            ("GET /?token=abc&user=bob", "GET /?token=<REDACTED>&user=bob"),
            ("GET /?token=abc&user[name]=bob", "GET /?token=<REDACTED>&user[name]=bob"),
            ("{token: abc, user: bob}", "{token: <REDACTED>, user: bob}"),
            ("{token:abc,user:bob}", "{token:<REDACTED>,user:bob}"),
            ("{token=abc}, next", "{token=<REDACTED>}, next"),
            ("{\"a\":{token:abc},\"user\":1}", "{\"a\":{token:<REDACTED>},\"user\":1}"),
            ("a=1;token=abc;user=bob", "a=1;token=<REDACTED>;user=bob"),
            ("[\"--token=abc\",\"bob\"]", "[\"--token=<REDACTED>\",\"bob\"]"),
            ("'token=abc': bob", "'token=<REDACTED>': bob"),
            ("token=abc%26user%3Dbob", "token=<REDACTED>%26user%3Dbob"),
            ("<a token=\"abc\">bob</a>", "<a token=\"<REDACTED>\">bob</a>"),
            ("<a token=\"abc\"/> bob", "<a token=\"<REDACTED>\"/> bob"),
            ("f(token=\"abc\", user=1)", "f(token=\"<REDACTED>\", user=1)"),
            ("f(token=\"abc\"); bob", "f(token=\"<REDACTED>\"); bob"),
            ("{\"token\":[\"abc\"],\"user\":1}", "{\"token\":<REDACTED>,\"user\":1}"),
            ("API_KEYS: abc, def, user: bob", "API_KEYS: <REDACTED>, user: bob"),
            ("API_KEYS=abc, retrying soon", "API_KEYS=<REDACTED>, retrying soon"),
            ("token=\"abc\" user=bob", "token=\"<REDACTED>\" user=bob"),
        ] {
            assert_eq!(r(s), clean);
        }
    }

    #[test]
    fn useful_text_survives() {
        for s in [
            "ERROR missing credentials:\n- run login first",
            "ERROR svc: no api key:\n- set one in the file",
            "invalid token: expired",
            "password is incorrect",
            "max_tokens=3000 total tokens: 512",
            "token=null",
            "mapping=1 outside=2",
            "Unexpected token < in JSON at position 0",
            "error code=500 key=user:42 state=open",
            "at com.example.payment.internal.PaymentServiceImplementation2.charge(PaymentService.java:42)",
            "commit 9fceb02d0ae598e95dc970b74767f19372d61af8",
            "550e8400-e29b-41d4-a716-446655440000",
            "GET http://host:8080/a/@scope/pkg",
            "elapsed 1767225600000 ms",
            "sk-learn-pipeline-failed-to-start",
            "SyntaxError: Unexpected token 'export'",
            "parse error: unexpected token: '}' in line 3",
            "FATAL: password authentication failed for user \"postgres\"",
            "Invalid token at position 12345 in line 7",
            "csrf token mismatch, cookie parser loaded",
            "missing required header: authorization",
            "token expired at 2026-05-01T10:00:00Z",
            "token_count=5123 passed=12 bypass: on",
            "secret my-app/tls not found in namespace prod",
            "docker run -u 1000 -p 8080:80 app",
            "npm view pkg@tcp and user:x@y",
            "host key verification failed",
            "error code is 500, exit code: 1",
            "password: invalid",
            "passphrase: required",
            "<tokens count=\"3\">12</tokens>",
            "primary key: id, foreign key: order_id",
            "--- PASS: TestLogin (0.00s)",
            "    --- PASS: TestLogin/row_3 (12.40s)",
            "PASS t/s9.test.js",
            "PASS src/auth/login2.spec.ts (5.12 s)",
            "pass: 1204, fail: 3",
            "pass=1204 failed=3",
            "Error: ACME /Order/v4/GetInvoicesForSelectedDateRange failed",
            "GET /api/v2/GetOrderHistoryByIDForUser2/list 404",
            "POST /Gateway/v3/QueryBetRecordByUserIdAndTime 500",
            "at com/acme/web/http2/HttpServerRequestHandlerImpl2",
            "cache_key=0123456789abcdef0123456789abcdef",
            "key: UserProfile2Cache5Entry",
            "key=uploads/2026/05/report.pdf",
            "{\"key\":\"user:42\",\"sign\":-1}",
            "key=00000000000000000000000000000042",
            "hex dump 0123456789abcdef0123456789abcdef",
            "retryCount2Value= 5",
            "GET /a%3Db%2Fc%3D1",
        ] {
            assert_eq!(r(s), s);
        }
    }

    /// The first sign and the last line of a ciphertext are part of it.
    #[test]
    fn wrapped_base64_is_masked_whole() {
        let line = |n: usize, seed: usize| -> String {
            let set = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            (0..n).map(|i| set[(i * 37 + seed * 11 + i * i * 5) % 64] as char).collect()
        };
        for width in [64, 76] {
            for tail in ["6MSGJXc=", "tzFd9DayOhLHWQ==", "cc1VTZX1/0LgD2zEwrIN+38o"] {
                for br in ["\n", "\r\n", "\\n", "\\r\\n"] {
                    let text = [line(width, 1), line(width, 2), tail.to_string()].join(br);
                    assert_eq!(r(&format!("body {text}")), "body <REDACTED>", "{text}");
                    assert_eq!(r(&format!("{{\"data\":\"{text}\"}}")), "{\"data\":\"<REDACTED>\"}");
                    // What follows is not part of it.
                    for next in [
                        "Done",
                        "FATAL",
                        "NullPointerException",
                        "OutOfMemoryError",
                        "src/main",
                        "1200",
                        "Shutdown complete",
                        "Err0 now",
                        "Worker12 started",
                        "ORA01017",
                        "E1234567",
                        "S3Denied",
                        "at com.a.B(C.java:1)",
                        "ERROR disk full",
                        "{\"a\":1}",
                        "failed",
                    ] {
                        let out = r(&format!("{}{br}{next}", line(width, 1)));
                        assert!(out.starts_with("<REDACTED>") && out.ends_with(next), "{out}");
                    }
                }
            }
        }
        for sign in ["+", "/", "+/"] {
            assert_eq!(r(&format!("data=\"{sign}{}\"", line(40, 3))), "data=\"<REDACTED>\"");
        }
        // A path keeps its slash.
        assert_eq!(r(&format!("GET /{}", line(40, 3))), "GET /<REDACTED>");
        let name = format!("{}8ePw== ok", line(40, 3));
        assert_eq!(r(&name), "<REDACTED> ok");
    }

    /// Forms close to a test result that may hold a password.
    #[test]
    fn a_test_verdict_does_not_open_a_leak() {
        for s in [
            "PASS: LEAK1x",
            "--- PASS: LEAK1x",
            "--- PASS: TestLEAK1x",
            "PASS LEAK1x",
            "ftp> PASS LEAK1x",
            "smtp PASS LEAK1x.test.js",
            "pass: LEAK1x, fail: 3",
            "pass=LEAK1x fail=3",
            "Pass: TestLEAK1x (0.00s)",
            "DB_PASS: LEAK1x",
        ] {
            assert!(!r(s).contains("LEAK1x"), "{s}: {}", r(s));
        }
        assert!(!r("UID=sa;PWD=/secret/word;").contains("secret"));
        assert!(!r("Bearer\\u0020LEAK1x0123").contains("LEAK1x"));
        assert_eq!(r("pass: 482913"), "pass: <REDACTED>");
        assert_eq!(r("login user=bob pass=482913 failed=3"), "login user=bob pass=<REDACTED> failed=3");
        assert_eq!(r("login failed pass: 482913"), "login failed pass: <REDACTED>");
    }

    #[test]
    fn bare_credentials() {
        // Assembled at run time so that secret scanners do not flag this file.
        let body = "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z";
        for p in ["ghp_", "sk-", "xoxb-", "AIza", "glpat-", "npm_", "sk_live_", "hf_"] {
            let s = format!("using {p}{body}.");
            assert!(!r(&s).contains(&body[..8]), "{p}: {}", r(&s));
        }
        assert_eq!(r(&format!("id {}{}", "AKIA", "IOSFODNN7EXAMPLE")), "id <REDACTED>");
        assert_eq!(r("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl end"), "jwt <REDACTED> end");
        assert_eq!(r("blob wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"), "blob <REDACTED>");
    }

    #[test]
    fn urls_mail_and_cards() {
        assert_eq!(r("postgres://app:p@ss/w0rd@db:5432/x"), "postgres://<REDACTED>@db:5432/x");
        assert_eq!(r("https://tok@sentry.io/1"), "https://<REDACTED>@sentry.io/1");
        assert_eq!(r("mail a.b+c@example.com."), "mail <EMAIL>.");
        assert_eq!(r("card 4111 1111 1111 1111 declined"), "card <CARD> declined");
        assert_eq!(r("order 4111111111111112"), "order 4111111111111112");
    }

    #[test]
    fn private_keys() {
        let (b, e) = ("-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----");
        assert_eq!(r(&format!("k {b}\nMIIE\nabc\n{e} z")), "k <REDACTED PRIVATE KEY> z");
        assert_eq!(r(&format!("k {b}\nMIIE")), "k <REDACTED PRIVATE KEY>");
        assert_eq!(r(&format!("MIIE\nabc\n{e} z")), "<REDACTED> z");
    }
}
