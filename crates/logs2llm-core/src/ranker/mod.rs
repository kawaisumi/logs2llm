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
    const WORDS: &[&str] = &[
        "config",
        "deploy",
        "rollout",
        "rolled",
        "revision",
        "release",
        "version",
        "migrat",
        "rotat",
        "feature flag",
        "switched",
        "enabled",
        "disabled",
        "upgrad",
        "downgrad",
        "restart",
        "reload",
        "scaled",
        "replaced",
        "changed",
        "配置",
        "設定",
        "设置",
        "部署",
        "發布",
        "发布",
        "輪換",
        "轮换",
        "切換",
        "切换",
        "升級",
        "升级",
        "變更",
        "变更",
        "更新",
        "変更",
        "배포",
        "변경",
    ];
    let lower = message.to_lowercase();
    WORDS.iter().any(|w| lower.contains(w))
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
    fn rare_beats_common() {
        assert!(rarity(1, 1000) > rarity(100, 1000));
    }
}
