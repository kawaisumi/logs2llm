//! Turns raw bytes into log events: line splitting, JSON field extraction,
//! timestamp and level detection, and multiline (stack trace) grouping.

pub(crate) mod json;
pub(crate) mod lines;
pub(crate) mod multiline;
pub(crate) mod text;
pub(crate) mod time;

use crate::Level;

/// Text longer than this is reduced to its head and tail before clustering.
pub(crate) const MAX_TEXT: usize = 16 * 1024;

/// One logical log event. A stack trace is part of the event that raised it.
#[derive(Clone, Copy, Debug)]
pub struct Event<'a> {
    /// Milliseconds since the Unix epoch.
    pub ts: Option<i64>,
    /// The time states its offset from UTC.
    pub zoned: bool,
    pub level: Level,
    /// The message, without its timestamp and level.
    pub head: &'a [u8],
    /// Continuation lines, joined with `\n`.
    pub body: &'a [u8],
    /// The original line when the event came from JSON.
    pub json: Option<&'a [u8]>,
    /// 1-based number of the line the event starts on.
    pub line: u64,
    /// An access log entry that reports a failure: keep its URL apart from others.
    pub exact: bool,
    /// The pod, container or host that wrote the event, with the kind of place.
    pub origin: Option<(&'static str, &'a [u8])>,
    /// Structured details: JSON members as written, or `key=value` pairs.
    pub fields: &'a [(&'a [u8], &'a [u8])],
    /// The whole line of an access log entry.
    pub access: Option<&'a [u8]>,
    /// The fields are part of the message, as in logfmt.
    pub inline: bool,
}

/// Cuts the middle out of `s` when it is longer than `max`.
///
/// Both cuts move to a delimiter. A secret that lost its beginning could no
/// longer be recognized, so a fragment of one must never survive a cut.
pub(crate) fn clip_middle<'a>(s: &'a [u8], max: usize, buf: &'a mut Vec<u8>) -> &'a [u8] {
    if s.len() <= max {
        return s;
    }
    let tail = max / 4;
    let head_end = s[..max - tail].iter().rposition(|&b| delimiter(b)).unwrap_or(0);
    let tail_start = s.len() - tail;
    let tail_start = s[tail_start..].iter().position(|&b| delimiter(b)).map_or(s.len(), |p| tail_start + p);
    buf.clear();
    buf.extend_from_slice(&s[..head_end]);
    buf.extend_from_slice(b" ...[cut]... ");
    buf.extend_from_slice(&s[tail_start..]);
    buf
}

pub(crate) fn delimiter(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b',' | b';' | b'&')
}
