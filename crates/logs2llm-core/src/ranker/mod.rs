//! Scores templates: severity first, then rarity and bursts.

use crate::timeline::Hist;
use crate::Level;

pub fn severity(level: Level) -> f64 {
    match level {
        Level::Fatal => 130.0,
        Level::Error => 80.0,
        Level::Warn => 40.0,
        Level::Unknown => 15.0,
        Level::Info => 10.0,
        Level::Debug => 2.0,
        Level::Trace => 1.0,
    }
}

/// Whether a message reports a change to the system, the usual cause of trouble.
pub fn is_change(message: &str) -> bool {
    change(message) > 0
}

/// 2 for a message about a new version, 1 for one about another change to the system, 0 for others.
pub fn change(message: &str) -> u8 {
    const VERSION: &[&str] = &[
        "version", "deploy", "redeploy", "release", "rollout", "rolled", "publish", "upgrad", "downgrad", "migrat",
        "部署", "發布", "发布", "版本", "升級", "升级", "배포",
    ];
    const OTHER: &[&str] = &[
        "config",
        "reconfig",
        "revision",
        "rotat",
        "feature flag",
        "switched",
        "enabled",
        "disabled",
        "restart",
        "reload",
        "scaled",
        "autoscaled",
        "upscaled",
        "downscaled",
        "replaced",
        "changed",
        "配置",
        "設定",
        "设置",
        "輪換",
        "轮换",
        "切換",
        "切换",
        "變更",
        "变更",
        "更新",
        "変更",
        "변경",
    ];
    let lower = message.to_ascii_lowercase();
    let has =
        |words: &[&str]| words.iter().any(|w| lower.match_indices(w).any(|(at, _)| is_word(message, at, w.len())));
    match () {
        _ if has(VERSION) => 2,
        _ if has(OTHER) => 1,
        _ => 0,
    }
}

/// Whether the text at `at` begins a word, or ends a name such as `appVersion`. `SetMemoryReleaseRate` is no release.
fn is_word(text: &str, at: usize, len: usize) -> bool {
    let b = text.as_bytes();
    let small = |i: Option<usize>| i.and_then(|i| b.get(i)).is_some_and(u8::is_ascii_alphabetic);
    let begins = !small(at.checked_sub(1)) && !b.get(at + len).is_some_and(u8::is_ascii_uppercase) || !b[at].is_ascii();
    let capitals = b[at..at + len].iter().all(u8::is_ascii_uppercase) && !small(at.checked_sub(1));
    begins || capitals || b[at].is_ascii_uppercase() && !small(Some(at + len))
}

/// 1 for a template seen once, 0 for one that makes up the whole log.
pub fn rarity(count: u64, total: u64) -> f64 {
    if total <= 1 {
        return 1.0;
    }
    (1.0 - (count.max(1) as f64).ln() / (total as f64).ln()).clamp(0.0, 1.0)
}

/// How concentrated a template is in one time bucket: 0 for an even spread
/// over the log's `active` buckets, 1 when every event falls into one of them.
pub fn burst(hist: &Hist, active: usize) -> f64 {
    let total: u64 = hist.iter().map(|&n| n as u64).sum();
    let peak = hist.iter().copied().max().unwrap_or(0) as f64;
    if total < 10 || active < 5 {
        return 0.0;
    }
    let active = active as f64;
    ((peak * active / total as f64).ln() / active.ln()).clamp(0.0, 1.0)
}

/// `level_total` is the number of events at this level. An error matters when it
/// is rare, and also when it is most of what goes wrong.
pub fn score(level: Level, count: u64, total: u64, level_total: u64, burst: f64, has_stack: bool) -> f64 {
    let dominance = (count as f64 / level_total.max(1) as f64).sqrt();
    let weight = if level >= Level::Warn { rarity(count, total).max(dominance) } else { rarity(count, total) };
    severity(level) + 20.0 * weight + 15.0 * burst + if has_stack { 12.0 } else { 0.0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::timeline::BUCKETS;

    #[test]
    fn errors_outrank_warnings_whatever_else_happens() {
        let error = score(Level::Error, 1000, 1_000_000, 1000, 0.0, false);
        assert!(error > score(Level::Warn, 1, 1_000_000, 10, 1.0, true));
    }

    /// Thousands of one-off 502s must not hide the crash that caused them.
    #[test]
    fn a_dominant_failure_is_not_buried() {
        let crash = score(Level::Error, 5700, 570_000, 12_400, 0.0, true);
        assert!(crash > score(Level::Error, 1, 570_000, 12_400, 0.0, false));
    }

    #[test]
    fn bursts() {
        let even = [5u32; BUCKETS];
        let mut spike = [0u32; BUCKETS];
        spike[7] = 300;
        assert!(burst(&even, BUCKETS) < 0.01);
        assert!(burst(&spike, BUCKETS) > 0.99);
    }

    #[test]
    fn changes_are_whole_words() {
        for (text, want) in [
            ("now at version:V1_2", 2),
            ("DEPLOYED build 7", 2),
            ("appVersion=7", 2),
            ("app_version=7", 2),
            ("Redeploying api", 2),
            ("已發布新版本", 2),
            ("config reloaded", 1),
            ("資料庫設定已變更", 1),
            ("[tcmalloc] SetMemoryReleaseRate(10.0) applied", 0),
            ("releaseConnection took 3 ms", 0),
            ("conversion finished, unchanged", 0),
            ("user created", 0),
        ] {
            assert_eq!(change(text), want, "{text}");
        }
    }

    #[test]
    fn rare_beats_common() {
        assert!(rarity(1, 1000) > rarity(100, 1000));
    }
}
