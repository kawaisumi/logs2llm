//! Token estimation and the greedy planner that decides how much of each
//! template fits into the budget.

use std::collections::HashMap;

/// Counts tokens. Implement this to plug in an exact tokenizer.
pub trait TokenCounter {
    fn count(&self, text: &str) -> usize;
}

/// Estimates tokens without a vocabulary.
///
/// It is tuned to land slightly above the counts of OpenAI's `cl100k_base`
/// and `o200k_base`, so a report that fits the estimate also fits in reality.
#[derive(Clone, Copy, Debug, Default)]
pub struct HeuristicCounter;

impl TokenCounter for HeuristicCounter {
    fn count(&self, text: &str) -> usize {
        estimate(text)
    }
}

/// Cost in hundredths of a token.
pub fn estimate(text: &str) -> usize {
    let b = text.as_bytes();
    let mut cost = 0usize;
    let mut i = 0;
    while i < b.len() {
        let start = i;
        if let Some(end) = random_run(b, i) {
            cost += (end - i) * 76;
            i = end;
            continue;
        }
        match b[i] {
            b'a'..=b'z' | b'A'..=b'Z' => {
                // One camelCase part: "Socket", "timed", "HTTP".
                let upper = b[i].is_ascii_uppercase();
                i += 1;
                if upper && b.get(i).is_some_and(u8::is_ascii_uppercase) {
                    while b.get(i).is_some_and(u8::is_ascii_uppercase) {
                        i += 1;
                    }
                    cost += 100 + (i - start).saturating_sub(3) * 28;
                } else {
                    while b.get(i).is_some_and(u8::is_ascii_lowercase) {
                        i += 1;
                    }
                    let n = i - start;
                    cost += match rare_pairs(&b[start..i]) {
                        rare @ 0..=1 => rare * 70,
                        rare => rare * 88,
                    };
                    let glued = start > 0 && b[start - 1] != b' ';
                    cost += 100 + n.saturating_sub(7) * 11 + if glued { 8 } else { 0 };
                }
            }
            b'0'..=b'9' => {
                while b.get(i).is_some_and(u8::is_ascii_digit) {
                    i += 1;
                }
                cost += (i - start).div_ceil(3) * 100;
            }
            b' ' => {
                while b.get(i) == Some(&b' ') {
                    i += 1;
                }
                // A single space joins the next word.
                if start > 0 && b[start - 1] == b'\n' {
                    cost += 45; // indentation joins the line break
                } else if i - start > 1 || b.get(i).is_some_and(u8::is_ascii_digit) {
                    cost += 100;
                }
            }
            b'\n' | b'\t' | b'\r' => {
                i += 1;
                cost += if start > 0 && b[start - 1].is_ascii_punctuation() { 70 } else { 100 };
            }
            0x80.. => {
                let c = text[i..].chars().next().unwrap_or(' ');
                i += c.len_utf8();
                cost += match c as u32 {
                    0x80..=0x24F => 100,
                    0x2010..=0x2027 => 100,
                    0x3000..=0x9FFF | 0xAC00..=0xD7A3 | 0xFF00..=0xFFEF => 160,
                    0x250..=0x5FF => 45,
                    0x600..=0x1FFF => 110,
                    _ => 220,
                };
            }
            _ => {
                // Runs such as `":"` or `----` share tokens.
                i += 1;
                let before_word = b.get(i).is_some_and(u8::is_ascii_alphabetic);
                cost += match start.checked_sub(1).map(|p| b[p]) {
                    // ".shop", "/app", "_id" and "(main" are often one token.
                    _ if before_word && matches!(b[start], b'.' | b'/' | b'_' | b'-' | b'(') => 50,
                    Some(p) if p == b[start] => 40,
                    Some(b'"' | b'{' | b'}' | b':' | b',' | b'[' | b']' | b'(' | b')') => 45,
                    Some(p) if p.is_ascii_punctuation() => 80,
                    _ => 100,
                };
            }
        }
    }
    // Raw log lines are denser than prose. Stay on the safe side.
    (cost + cost / 20).div_ceil(100)
}

/// Letter pairs (row = first letter, bit = second) that are rare in the
/// vocabulary of `o200k_base`. Words full of them are split into small pieces.
const RARE_PAIRS: [u32; 26] = [
    0x0814010, 0x3e9b6ee, 0x2e1b26a, 0x2e9b6e6, 0x0000200, 0x3e5b6ce, 0x3e9962e, 0x2e5b6ee, 0x1d10180, 0x3efbfee,
    0x3e3b6ee, 0x2e3a6e6, 0x3eb2eec, 0x0c39a02, 0x2810280, 0x3e1366e, 0x3efffff, 0x2c10280, 0x2a3226a, 0x2e1b66a,
    0x3f14280, 0x3ffbeee, 0x3ff9eee, 0x3f77eff, 0x3fb1fee, 0x3ffbeee,
];

fn rare_pairs(word: &[u8]) -> usize {
    let n = |b: u8| (b.to_ascii_lowercase() - b'a') as usize;
    word.windows(2).filter(|w| RARE_PAIRS[n(w[0])] >> n(w[1]) & 1 == 1).count()
}

/// Base64 and similar identifiers split into far more tokens than words do.
/// Returns the end of such a run if one starts at `i`.
fn random_run(b: &[u8], i: usize) -> Option<usize> {
    if !b[i].is_ascii_alphanumeric() || i > 0 && b[i - 1].is_ascii_alphanumeric() {
        return None;
    }
    let class = |c: u8| (c.is_ascii_digit(), c.is_ascii_uppercase());
    let mut end = i + 1;
    let mut changes = 0;
    while end < b.len() && b[end].is_ascii_alphanumeric() {
        changes += usize::from(class(b[end]) != class(b[end - 1]));
        end += 1;
    }
    (changes >= 3 && changes * 7 >= (end - i) * 2).then_some(end)
}

/// How much of a template the report shows, from least to most.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Detail {
    /// Template and count on one line.
    Line,
    /// Plus one complete sample message.
    Sample,
    /// Plus exception headers and the closest frames.
    Key,
    /// Plus every application frame.
    Full,
}

/// Chooses a detail level for each of `important` + `noise` items.
///
/// Items are in rank order, the important ones first. `cost(i, detail)` gives
/// the tokens needed to show item `i`. The result pairs item and detail.
pub fn plan(
    important: usize,
    noise: usize,
    budget: usize,
    cost: impl FnMut(usize, Detail) -> usize,
) -> Vec<(usize, Detail)> {
    plan_with_bulk(important, noise, budget, &[], &[], |_| false, cost)
}

/// Like `plan`, and names each item in `bulk`, what most of the log consists
/// of, as long as no item that `matters` disappears for it. The items in `first`
/// are named right after the three most important ones.
pub fn plan_with_bulk(
    important: usize,
    noise: usize,
    budget: usize,
    first: &[usize],
    bulk: &[usize],
    matters: impl Fn(usize) -> bool,
    mut cost: impl FnMut(usize, Detail) -> usize,
) -> Vec<(usize, Detail)> {
    let mut known = HashMap::new();
    let mut cost = |i: usize, d: Detail| *known.entry((i, d)).or_insert_with(|| cost(i, d));
    let plain = choose(important, noise, budget, first, &[], &[], &mut cost);
    // These keep their line, and the worst problem its details. The bulk takes from the details of the others.
    let keep: Vec<usize> = plain.iter().map(|x| x.0).filter(|&i| matters(i)).collect();
    for n in (1..=bulk.len()).rev() {
        let with = choose(important, noise, budget, first, &bulk[..n], &keep, &mut cost);
        let of = |i: usize| with.binary_search_by_key(&i, |w| w.0).ok().map(|at| with[at].1);
        let worst = plain.first().is_none_or(|&(i, d)| of(i) >= Some(d.min(Detail::Key)));
        if worst && keep.iter().all(|&i| of(i).is_some()) && bulk[..n].iter().all(|&i| of(i).is_some()) {
            return with;
        }
    }
    plain
}

fn choose(
    important: usize,
    noise: usize,
    budget: usize,
    first: &[usize],
    bulk: &[usize],
    keep: &[usize],
    cost: &mut impl FnMut(usize, Detail) -> usize,
) -> Vec<(usize, Detail)> {
    let mut chosen: Vec<Option<(Detail, usize)>> = vec![None; important + noise];
    let mut used = 0;
    // 1. Name as many problems as fit into 40%, more of a small budget, so that depth never hides breadth.
    let breadth = (budget * 3 / 5).min(700).max(budget * 2 / 5);
    let top = important.min(3);
    let mut full = false;
    let mut named = vec![false; important + noise];
    first.iter().for_each(|&i| named[i] = true);
    for i in (0..top).chain(first.iter().copied()).chain(top..important) {
        if chosen[i].is_some() || full && !named[i] {
            continue;
        }
        let c = cost(i, Detail::Line);
        let share = if i < 3 { budget * 17 / 20 } else { breadth };
        if used + c <= share || i == 0 && c <= budget {
            chosen[i] = Some((Detail::Line, c));
            used += c;
        } else if used > breadth * 5 / 6 {
            full = true;
        }
    }
    let mut upgrade =
        |chosen: &mut Vec<Option<(Detail, usize)>>, used: &mut usize, i: usize, to: &[Detail], limit: usize| {
            for &d in to {
                let (have, paid) = chosen[i].map_or((None, 0), |(d, c)| (Some(d), c));
                if have >= Some(d) {
                    return;
                }
                let c = cost(i, d);
                if *used - paid + c <= limit {
                    *used = *used - paid + c;
                    chosen[i] = Some((d, c));
                    return;
                }
            }
        };
    // Bulk is worth more than the details of a problem.
    let limit = budget.min(used + budget / 3);
    for &i in bulk {
        upgrade(&mut chosen, &mut used, i, &[Detail::Line], limit);
    }
    for &i in keep.iter().filter(|_| !bulk.is_empty()) {
        upgrade(&mut chosen, &mut used, i, &[Detail::Line], budget);
    }
    // 2. Key frames for the worst problems, leaving room for the background.
    let limit = if noise > 0 { budget * 17 / 20 } else { budget };
    for i in 0..important {
        if chosen[i].is_some() {
            upgrade(&mut chosen, &mut used, i, &[Detail::Key, Detail::Sample], limit);
        }
    }
    // 3. Background: one line each, at most a quarter of the budget.
    let limit = budget.min(used + (budget / 4).max(budget.saturating_sub(used) / 3));
    for i in important..important + noise {
        upgrade(&mut chosen, &mut used, i, &[Detail::Line], limit);
    }
    // 4. Spend what is left on full traces, then on problems not yet named.
    for i in 0..important {
        if chosen[i].is_some() {
            upgrade(&mut chosen, &mut used, i, &[Detail::Full], budget);
        }
    }
    for i in 0..important + noise {
        if chosen[i].is_none() {
            upgrade(&mut chosen, &mut used, i, &[Detail::Line], budget);
        }
    }
    // 5. An unused budget helps nobody: show complete background events, the
    // most unusual first.
    for i in important..important + noise {
        if chosen[i].is_some() {
            upgrade(&mut chosen, &mut used, i, &[Detail::Key], budget);
        }
    }
    chosen.iter().enumerate().filter_map(|(i, c)| c.map(|(d, _)| (i, d))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_respects_the_budget() {
        for budget in [0, 10, 100, 1000] {
            let cost = |i: usize, d: Detail| 5 + i % 7 + d as usize * 40;
            let p = plan(50, 50, budget, cost);
            assert!(p.iter().map(|&(i, d)| cost(i, d)).sum::<usize>() <= budget);
        }
    }

    #[test]
    fn bulk_never_replaces_what_matters() {
        for budget in (0..3000).step_by(37) {
            let cost = |i: usize, d: Detail| 12 + i * 5 % 17 + d as usize * 30;
            let matters = |i: usize| i < 60;
            let plain = plan(70, 50, budget, cost);
            let bulk = plan_with_bulk(70, 50, budget, &[], &[119, 118, 80], matters, cost);
            assert!(bulk.iter().map(|&(i, d)| cost(i, d)).sum::<usize>() <= budget);
            assert!(plain.iter().filter(|x| matters(x.0)).all(|x| bulk.iter().any(|y| x.0 == y.0)), "{budget}");
            assert!(budget < 2500 || bulk.last().unwrap().0 == 119, "{bulk:?}");
        }
    }

    #[test]
    fn plan_prefers_breadth_then_rank() {
        let p = plan(3, 100, 300, |_, d| 10 + d as usize * 25);
        assert!(p[..3].iter().all(|x| x.1 >= Detail::Key), "{p:?}");
        assert!(p.len() > 3);
    }
}
