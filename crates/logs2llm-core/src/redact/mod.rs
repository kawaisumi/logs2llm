//! Removes credentials and personal identifiers from text.
//!
//! The report is meant to be pasted into an AI chat or a public issue, so
//! everything that can reach it passes through [`redact`] first, before any
//! truncation. When in doubt this module removes too much rather than too little.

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
];
/// Names written as one word: `dbpassword`, `accesstoken`, `apikey`.
const SECRET_ENDINGS: &[&[u8]] = &[
    b"password",
    b"passwd",
    b"passphrase",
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
    b"again",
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
    let pair = words.len() > 1 && SECRET_PAIRS.iter().any(|(a, b)| words[words.len() - 2] == *a && last == b);
    pair || SECRET_WORDS.contains(&&last[..]) || SECRET_ENDINGS.iter().any(|e| last.ends_with(e))
}

/// Returns `s` without secrets. Borrows when there was nothing to remove.
pub fn redact(s: &[u8]) -> Cow<'_, [u8]> {
    let mut out: Vec<u8> = Vec::new();
    let mut copied = 0; // s[..copied] is already in `out`
    let mut i = 0;
    while i < s.len() {
        let hit = if at_word_start(s, i) { find_at(s, i, copied) } else { None };
        match hit {
            Some((start, end, label)) if end > start => {
                out.extend_from_slice(&s[copied..start.max(copied)]);
                out.extend_from_slice(label);
                copied = end;
                i = end;
            }
            _ => i += 1,
        }
    }
    if copied == 0 && out.is_empty() {
        return Cow::Borrowed(s);
    }
    out.extend_from_slice(&s[copied..]);
    Cow::Owned(out)
}

/// Bytes that make up keys and most credentials.
fn wordy(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn at_word_start(s: &[u8], i: usize) -> bool {
    match s[i] {
        b'-' => s[i..].starts_with(b"-----") || i > 0 && s[i - 1] == b' ',
        b':' => s[i..].starts_with(b"://"),
        b'@' => true,
        0x80.. => s[i] >= 0xC0,
        b => b.is_ascii_alphanumeric() && (i == 0 || !s[i - 1].is_ascii_alphanumeric()),
    }
}

type Hit = (usize, usize, &'static [u8]);

fn find_at(s: &[u8], i: usize, copied: usize) -> Option<Hit> {
    match s[i] {
        b'-' if s[i..].starts_with(b"-----") => return pem(s, i),
        b'-' => return command_flag(s, i).map(|(a, b)| (a, b, REDACTED)),
        0x80.. => {
            let key = NATIVE_KEYS.iter().find(|k| s[i..].starts_with(k.as_bytes()))?;
            return value_after(s, i, i + key.len(), key.as_bytes()).map(|(a, b)| (a, b, REDACTED));
        }
        b':' => return url_credentials(s, i),
        b'@' => return email(s, i, copied),
        _ => {}
    }
    if let Some(end) = known_prefix(s, i).or_else(|| bot_token(s, i)) {
        return Some((i, end, REDACTED));
    }
    if let Some(end) = webhook(s, i) {
        return Some((i, end, REDACTED));
    }
    // Keys are examined once, from their first character.
    if i == 0 || !wordy(s[i - 1]) || s[i - 1] == b'-' && (i == 1 || !wordy(s[i - 2]) || s[i - 2] == b'-') {
        if let Some((start, end)) = keyed_value(s, i) {
            return Some((start, end, REDACTED));
        }
    }
    if s[i].is_ascii_digit() {
        if let Some(end) = card(s, i) {
            return Some((i, end, b"<CARD>"));
        }
    }
    random_blob(s, i).map(|end| (i, end, REDACTED))
}

fn known_prefix(s: &[u8], i: usize) -> Option<usize> {
    let rest = &s[i..];
    PREFIXES.iter().find_map(|&(p, min)| {
        let tail = rest.strip_prefix(p)?;
        let n = tail.iter().take_while(|&&b| wordy(b) || matches!(b, b'=' | b'/' | b'+')).count();
        // "sk-" and "key-" also start ordinary hyphenated words.
        let random = tail[..n].iter().any(u8::is_ascii_digit) || tail[..n].iter().any(u8::is_ascii_uppercase);
        (n >= min && random).then_some(i + p.len() + n)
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

/// Passwords given to common commands: `mysql -pX`, `sshpass -p X`, `curl -u name:X`.
fn command_flag(s: &[u8], i: usize) -> Option<(usize, usize)> {
    let rest = &s[i..];
    let before = &s[i.saturating_sub(200)..i];
    let ran = |name: &[u8]| memchr::memmem::find(before, name).is_some();
    let word = |at: usize| (at, at + s[at..].iter().take_while(|&&b| b > b' ' && b != b'"').count());
    for flag in [&b"-u "[..], b"--user "] {
        if rest.starts_with(flag) {
            let (a, b) = word(i + flag.len());
            let colon = memchr::memchr(b':', &s[a..b])?;
            return (a + colon + 1 < b).then_some((a, b));
        }
    }
    if !rest.starts_with(b"-p") {
        return None;
    }
    let spaced = rest.get(2) == Some(&b' ');
    if ran(b"sshpass") || !spaced && (ran(b"mysql") || ran(b"mariadb")) {
        let (a, b) = word(i + 2 + usize::from(spaced));
        return (b > a).then_some((a, b));
    }
    None
}

/// `password=x`, `"api_key": "x"`, `Authorization: Bearer x`, `--token x`.
fn keyed_value(s: &[u8], i: usize) -> Option<(usize, usize)> {
    let mut end = i + s[i..].iter().take_while(|&&b| wordy(b)).count();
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
    }
    let key = &s[i..end];
    let in_query = i > 0 && matches!(s[i - 1], b'?' | b'&');
    let secret = is_secret_key(key)
        || in_query && QUERY_KEYS.iter().any(|k| key.eq_ignore_ascii_case(k))
        || key.eq_ignore_ascii_case(b"IDENTIFIED")
        || key.eq_ignore_ascii_case(b"value") && named_secret(&s[..i]);
    if secret {
        value_after(s, i, end, key)
    } else {
        None
    }
}

/// `{"name":"password","value":` with `before` ending just ahead of `value`.
fn named_secret(before: &[u8]) -> bool {
    let punct = |b: &u8| matches!(b, b'"' | b'\'' | b'\\' | b' ' | b',' | b':' | b'=');
    let skipped = before.iter().rev().take(16).take_while(|b| punct(b)).count();
    let name = &before[..before.len() - skipped];
    let len = name.iter().rev().take(96).take_while(|&&b| wordy(b)).count();
    skipped > 1 && is_secret_key(&name[name.len() - len..])
}

/// Finds the value that follows the key `s[i..key_end]`.
fn value_after(s: &[u8], i: usize, key_end: usize, key: &[u8]) -> Option<(usize, usize)> {
    let before = i.checked_sub(1).map(|p| s[p]);
    let flag = s[..i].ends_with(b"--");
    let spaces = |j: usize| j + s[j..].iter().take_while(|&&b| b == b' ' || b == b'\t').count();
    let mut j = key_end;
    // Closing quote or bracket of the key, possibly escaped: "key", \"key\", ['key'].
    loop {
        if matches!(s.get(j), Some(b'"' | b'\'' | b'\\' | b']')) {
            j += 1;
        } else if s[j..].starts_with(b"%22") {
            j += 3;
        } else {
            break;
        }
    }
    if before == Some(b'<') && s.get(j) == Some(&b'>') {
        let len = memchr::memchr(b'<', &s[j..])? - 1;
        return (len > 0).then_some((j + 1, j + 1 + len));
    }
    let after_key = j;
    j = spaces(j);
    // "Password for bob: x"
    if s[j..].starts_with(b"for ") {
        let line = &s[j..s.len().min(j + 80)];
        j += memchr::memmem::find(line, b": ")?;
    }
    let mut separated = false;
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
    } else if j == after_key {
        return None;
    } else if !flag && !key.eq_ignore_ascii_case(b"bearer") {
        // "password is hunter2", "IDENTIFIED BY 'x'"
        let rest = &s[j..];
        if let Some(r) = rest.strip_prefix(b"is ").or(rest.strip_prefix(b"BY ")).or(rest.strip_prefix(b"by ")) {
            j = s.len() - r.len();
        } else if s[i.saturating_sub(11)..i].to_ascii_lowercase().ends_with(b"unexpected ") {
            // A parser error: Unexpected token 'export'
            return None;
        } else {
            // "password 'x'", "password (x)", "api key x7": only if it looks like a value.
            let word = &rest[..rest.iter().take_while(|&&b| !ends_value(b)).count()];
            let quoted = matches!(rest.first(), Some(b'\'' | b'"' | b'(')) && before != Some(b'"');
            let random = word.len() >= 6
                && word.iter().any(u8::is_ascii_digit)
                && word.iter().any(|b| !b.is_ascii_digit() && !matches!(b, b'.' | b':' | b'-'));
            if !quoted && !random {
                return None;
            }
            j += usize::from(rest.first() == Some(&b'('));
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
    let lower = key.to_ascii_lowercase();
    let whole_header = lower.ends_with(b"cookie") || lower.ends_with(b"cookies") || lower.ends_with(b"authorization");
    let line_end = memchr::memchr(b'\n', &s[j..]).map_or(s.len(), |p| j + p);
    let end = if let Some((q, escapes)) = quote {
        closing_quote(s, j, q, escapes)
    } else if matches!(first, b'[' | b'{') {
        // The whole list or object.
        closing_bracket(s, j)
    } else if whole_header {
        // Up to the quote that encloses the header, or the end of the line.
        match before {
            Some(q @ (b'"' | b'\'')) => {
                closing_quote(s, j, q, s[..i - 1].iter().rev().take_while(|&&b| b == b'\\').count())
            }
            _ => line_end,
        }
    } else {
        let mut end = unquoted_end(s, j);
        // "token: Bearer abc"
        for scheme in [&b"bearer"[..], b"basic", b"token", b"digest"] {
            if s[j..end].eq_ignore_ascii_case(scheme) {
                let next = spaces(end);
                end = next + s[next..].iter().take_while(|&&b| !ends_value(b)).count();
            }
        }
        end
    };
    let value = &s[j..end.min(s.len())];
    let word = value.trim_ascii_end();
    let word = word.strip_suffix(b".").unwrap_or(word);
    if value.is_empty() || word.starts_with(b"<REDACTED") || HARMLESS.iter().any(|h| word.eq_ignore_ascii_case(h)) {
        return None;
    }
    Some((j, j + value.len()))
}

/// Unquoted values may hold most punctuation. A comma or semicolon ends one
/// only when another `key=value` pair follows, or a space.
fn unquoted_end(s: &[u8], from: usize) -> usize {
    let mut j = from;
    while let Some(&b) = s.get(j) {
        if b <= b' '
            || matches!(b, b'"' | b'\'' | b'&' | b'}' | b'`')
            || s[j..].starts_with(b"%26")
            || s[j..].starts_with(b"%22")
        {
            break;
        }
        if matches!(b, b',' | b';') {
            let next = &s[j + 1..];
            let name = next.iter().take(64).take_while(|&&b| wordy(b) || b == b' ').count();
            if next.first().is_none_or(|&b| b <= b' ') || name > 0 && matches!(next.get(name), Some(b'=' | b':')) {
                break;
            }
        }
        j += 1;
    }
    j
}

/// End of the list or object that opens at `from`, or of the line.
fn closing_bracket(s: &[u8], from: usize) -> usize {
    let mut depth = 0usize;
    for (k, &b) in s[from..].iter().enumerate() {
        match b {
            b'[' | b'{' => depth += 1,
            b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return from + k + 1;
                }
            }
            b'\n' => return from + k,
            _ => {}
        }
    }
    s.len()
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
fn url_credentials(s: &[u8], i: usize) -> Option<Hit> {
    let start = i + 3;
    let len = s[start..].iter().take_while(|&&b| b > b' ' && !matches!(b, b'"' | b'\'' | b'<' | b'>' | b'`')).count();
    let run = &s[start..start + len];
    let slash = run.iter().position(|&b| matches!(b, b'/' | b'?' | b'#')).unwrap_or(len);
    // With user:password, the password may hold an unescaped "/" or "@", so look
    // for the last "@" of the whole URL. host:8080/ is a port, not a password.
    let password = memchr::memchr(b':', &run[..slash])
        .is_some_and(|c| slash == c + 1 || !run[c + 1..slash].iter().all(u8::is_ascii_digit));
    let at = memchr::memrchr(b'@', if password { run } else { &run[..slash] })?;
    (at > 0).then_some((start, start + at, REDACTED))
}

/// `i` is at the `@`. The local part was already passed over, but not yet
/// written out unless it lies before `copied`.
fn email(s: &[u8], i: usize, copied: usize) -> Option<Hit> {
    let local = s[copied..i].iter().rev().take(64).take_while(|&&b| wordy(b) || matches!(b, b'+' | b'%')).count();
    let domain =
        s[i + 1..].iter().take(255).take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')).count();
    let host = s[i + 1..i + 1 + domain].strip_suffix(b".").unwrap_or(&s[i + 1..i + 1 + domain]);
    let tld = host.rsplit(|&b| b == b'.').next().unwrap_or(b"");
    let ok = local > 0 && host.contains(&b'.') && tld.len() >= 2 && tld.iter().all(u8::is_ascii_alphabetic);
    ok.then_some((i - local, i + 1 + host.len(), b"<EMAIL>"))
}

fn pem(s: &[u8], i: usize) -> Option<Hit> {
    let rest = &s[i..];
    let first_line = memchr::memchr(b'\n', rest).unwrap_or(rest.len()).min(80);
    memchr::memmem::find(&rest[..first_line], b"PRIVATE KEY")?;
    if rest.starts_with(b"-----END") {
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
        } else if !(matches!(b, b' ' | b'-') && n % 4 == 0 && s.get(j + 1).is_some_and(u8::is_ascii_digit)) {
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

/// A long run that mixes upper case, lower case and digits like random base64.
fn random_blob(s: &[u8], i: usize) -> Option<usize> {
    let run = s[i..]
        .iter()
        .take_while(|&&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'))
        .count();
    if run < 28 {
        return None;
    }
    let r = &s[i..i + run];
    let class = |b: u8| match b {
        b'0'..=b'9' => 0,
        b'A'..=b'Z' => 1,
        b'a'..=b'z' => 2,
        _ => 3,
    };
    let mut count = [0usize; 4];
    let mut changes = 0;
    for (k, &b) in r.iter().enumerate() {
        count[class(b)] += 1;
        changes += usize::from(k > 0 && class(b) != class(r[k - 1]));
    }
    let mixed = count[0] >= 1 && count[1] >= 4 && count[2] >= 4 && changes * 3 >= run;
    mixed.then_some(i + run)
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
            ("sent Bearer abcdef", "sent Bearer <REDACTED>"),
        ] {
            assert_eq!(r(input), want);
        }
    }

    #[test]
    fn useful_text_survives() {
        for s in [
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
            "FATAL: password authentication failed for user \"postgres\"",
            "Invalid token at position 12345 in line 7",
            "csrf token mismatch, cookie parser loaded",
            "missing required header: authorization",
            "token expired at 2026-05-01T10:00:00Z",
            "token_count=5123 passed=12 bypass: on",
            "secret my-app/tls not found in namespace prod",
            "docker run -u 1000 -p 8080:80 app",
            "primary key: id, foreign key: order_id",
        ] {
            assert_eq!(r(s), s);
        }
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
