//! Drain template mining (He et al., 2017): a fixed-depth prefix tree routes a
//! message to a small group of templates, and token similarity picks one.
//!
//! Differences from the paper: level and stack signature are the first tree
//! layer, so an ERROR can never be absorbed by an INFO template; warnings and
//! errors need a closer match; and the number of templates is capped, with
//! slots reserved for warnings and errors.

use crate::mask::{Masked, Token, MAX_TOKENS};
use crate::Level;
use rustc_hash::FxHashMap;

/// Children per tree node before new keys share the wildcard child.
const MAX_CHILDREN: usize = 100;
/// Templates compared per leaf.
const MAX_LEAF: usize = 200;
/// Distinct wildcard values remembered per template.
pub const MAX_EXAMPLES: usize = 5;
/// Templates per leaf that are kept apart although only their URL differs.
const MAX_EXACT: usize = 20;
const CACHE_LIMIT: usize = 1 << 16;
const WILDCARD: u64 = 0;

#[derive(Debug)]
pub struct Template {
    pub level: Level,
    /// `None` marks a wildcard.
    tokens: Vec<Option<Box<str>>>,
    hashes: Vec<u64>,
    /// Some of the values seen where the template now has a wildcard.
    pub examples: Vec<String>,
    /// Wildcard positions, with the token each had at first.
    pub wild: Vec<(u32, Box<str>)>,
    /// Collects events that found no free slot.
    pub overflow: bool,
}

impl Template {
    pub fn text(&self) -> String {
        if self.overflow {
            return format!("(other {} events, over the template limit)", self.level.label());
        }
        let mut s = String::new();
        for t in &self.tokens {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(t.as_deref().unwrap_or("<*>"));
        }
        if self.tokens.len() == MAX_TOKENS {
            s.push_str(" ...");
        }
        s
    }

    /// Whether the token at this position differs between messages.
    pub fn varies(&self, token: usize) -> bool {
        self.tokens.get(token).is_none_or(Option::is_none)
    }

    fn remember(&mut self, value: &[u8]) {
        if self.examples.len() < MAX_EXAMPLES {
            let v = String::from_utf8_lossy(&value[..value.len().min(80)]).into_owned();
            if !self.examples.contains(&v) {
                self.examples.push(v);
            }
        }
    }
}

pub struct Drain {
    pub templates: Vec<Template>,
    nodes: FxHashMap<(u32, u64), u32>,
    children: Vec<u32>,
    leaves: Vec<Vec<u32>>,
    cache: FxHashMap<u64, u32>,
    overflow: FxHashMap<Level, u32>,
    max_templates: usize,
    low_used: usize,
    used: usize,
    similarity: f32,
}

impl Drain {
    pub fn new(max_templates: usize, similarity: f32) -> Self {
        Drain {
            templates: Vec::new(),
            nodes: FxHashMap::default(),
            children: vec![0],
            leaves: vec![Vec::new()],
            cache: FxHashMap::default(),
            overflow: FxHashMap::default(),
            max_templates: max_templates.max(1),
            low_used: 0,
            used: 0,
            similarity,
        }
    }

    /// Size of the prefix tree.
    pub fn nodes(&self) -> usize {
        self.leaves.len()
    }

    /// Hashes a masked message together with everything that separates templates.
    pub fn key(level: Level, signature: u64, m: &Masked) -> u64 {
        let mut key = (signature ^ level as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        for t in &m.tokens {
            key = (key.rotate_left(5) ^ t.hash).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        key
    }

    /// The template an identical message went to earlier.
    #[inline]
    pub fn cached(&self, key: u64) -> Option<u32> {
        self.cache.get(&key).copied()
    }

    /// Finds or creates the template for a message that is not cached.
    /// Returns its index and whether it is new.
    pub fn insert(&mut self, key: u64, level: Level, signature: u64, exact: bool, m: &Masked) -> (u32, bool) {
        let (id, new) = self.search(level, signature, exact, m);
        if self.cache.len() >= CACHE_LIMIT {
            self.cache.clear();
        }
        self.cache.insert(key, id);
        (id, new)
    }

    fn search(&mut self, level: Level, signature: u64, exact: bool, m: &Masked) -> (u32, bool) {
        // Low levels may use at most 80% of the slots.
        let low = level < Level::Warn;
        let full = self.used >= self.max_templates || low && self.low_used >= (self.max_templates * 4 / 5).max(1);
        let first = [signature.rotate_left(8) ^ (level as u64 + 1), m.tokens.len() as u64 + 1];
        let words = m.tokens.iter().take(2).map(|t| if t.variable { WILDCARD } else { t.hash });
        let mut node = 0;
        for (depth, key) in first.into_iter().chain(words).enumerate() {
            // Without a free slot the tree must not grow either, or a flood of
            // distinct stack traces would fill the memory with nodes.
            match self.child(node, key, depth < 2, !full) {
                Some(n) => node = n,
                None => return self.spill(level, m),
            }
        }
        let need = if exact && self.leaves[node as usize].len() < MAX_EXACT {
            1.0
        } else if level >= Level::Warn {
            (self.similarity + 0.2).min(1.0)
        } else {
            self.similarity
        };
        let mut best: Option<(f32, u32)> = None;
        for &id in &self.leaves[node as usize] {
            let s = similarity(&self.templates[id as usize].hashes, &m.tokens);
            if s >= need && best.is_none_or(|(b, _)| s > b) {
                best = Some((s, id));
            }
        }
        if let Some((_, id)) = best {
            self.generalize(id, m);
            return (id, false);
        }

        if full || self.leaves[node as usize].len() >= MAX_LEAF {
            return self.spill(level, m);
        }
        self.used += 1;
        self.low_used += usize::from(low);
        let id = self.templates.len() as u32;
        self.templates.push(Template {
            level,
            tokens: (0..m.tokens.len()).map(|i| Some(String::from_utf8_lossy(m.token(i)).into())).collect(),
            hashes: m.tokens.iter().map(|t| t.hash).collect(),
            examples: Vec::new(),
            wild: Vec::new(),
            overflow: false,
        });
        self.leaves[node as usize].push(id);
        (id, true)
    }

    fn spill(&mut self, level: Level, m: &Masked) -> (u32, bool) {
        let mut new = false;
        let id = *self.overflow.entry(level).or_insert_with(|| {
            new = true;
            self.templates.push(Template {
                level,
                tokens: Vec::new(),
                hashes: Vec::new(),
                examples: Vec::new(),
                wild: Vec::new(),
                overflow: true,
            });
            self.templates.len() as u32 - 1
        });
        self.templates[id as usize].remember(&m.text);
        (id, new)
    }

    fn child(&mut self, node: u32, key: u64, unlimited: bool, grow: bool) -> Option<u32> {
        if let Some(&c) = self.nodes.get(&(node, key)) {
            return Some(c);
        }
        let key = if !unlimited && self.children[node as usize] as usize >= MAX_CHILDREN {
            if let Some(&c) = self.nodes.get(&(node, WILDCARD)) {
                return Some(c);
            }
            WILDCARD
        } else {
            key
        };
        if !grow {
            return None;
        }
        let id = self.leaves.len() as u32;
        self.nodes.insert((node, key), id);
        self.children[node as usize] += 1;
        self.children.push(0);
        self.leaves.push(Vec::new());
        Some(id)
    }

    fn generalize(&mut self, id: u32, m: &Masked) {
        let t = &mut self.templates[id as usize];
        for (i, tok) in m.tokens.iter().enumerate() {
            if t.hashes[i] == tok.hash {
                continue;
            }
            if let Some(old) = t.tokens[i].take() {
                t.hashes[i] = WILDCARD;
                t.remember(old.as_bytes());
                t.wild.push((i as u32, old));
            }
            t.remember(m.token(i));
        }
    }
}

/// Share of positions where the template and the message hold the same token.
fn similarity(template: &[u64], tokens: &[Token]) -> f32 {
    if template.len() != tokens.len() {
        return 0.0;
    }
    if tokens.is_empty() {
        return 1.0;
    }
    let same = template.iter().zip(tokens).filter(|(a, b)| **a == b.hash).count();
    same as f32 / tokens.len() as f32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn add(d: &mut Drain, level: Level, s: &str) -> u32 {
        let mut m = Masked::default();
        m.run(s.as_bytes());
        d.insert(Drain::key(level, 0, &m), level, 0, false, &m).0
    }

    #[test]
    fn merges_and_generalizes() {
        let mut d = Drain::new(100, 0.5);
        let a = add(&mut d, Level::Info, "user alice logged in from 10.0.0.1");
        let b = add(&mut d, Level::Info, "user bob logged in from 10.0.0.2");
        assert_ne!(a, b, "the second token routes the tree");
        let a = add(&mut d, Level::Info, "session opened for alice");
        let b = add(&mut d, Level::Info, "session opened for bob");
        assert_eq!(a, b);
        assert_eq!(d.templates[a as usize].text(), "session opened for <*>");
        assert_eq!(d.templates[a as usize].examples, ["alice", "bob"]);
    }

    #[test]
    fn levels_never_mix() {
        let mut d = Drain::new(100, 0.1);
        assert_ne!(add(&mut d, Level::Info, "job done now"), add(&mut d, Level::Error, "job done now"));
    }

    #[test]
    fn errors_keep_reserved_slots() {
        let mut d = Drain::new(10, 0.5);
        for i in 0..100 {
            let w: String = (0..5).map(|k| ((b'a' + ((i >> k) % 26) as u8) as char).to_string() + "x ").collect();
            add(&mut d, Level::Info, &format!("{w}{}", "z ".repeat(i % 7)));
        }
        let id = add(&mut d, Level::Error, "the needle");
        assert!(!d.templates[id as usize].overflow);
        assert!(d.templates.iter().filter(|t| !t.overflow).count() <= 10);
    }
}
