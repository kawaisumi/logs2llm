//! The parts of a report that compare its inputs: a table, and the moments
//! when several of them began to fail.

use super::{clip, code, duration, file_name, same_day, Renderer};
use crate::ingest::time;
use crate::{FileReport, Incident, Level, TemplateReport, TokenCounter, Zone};
use serde_json::{json, Map, Value};
use std::fmt::Write;

/// How many rows and moments the report has room for.
#[derive(Clone, Copy, Default)]
pub struct Room {
    pub rows: usize,
    pub moments: usize,
}

impl Renderer<'_> {
    fn md(&self) -> bool {
        self.options.format == super::Format::Markdown
    }

    fn several(&self) -> bool {
        !self.report.files.is_empty()
    }

    fn file(&self, i: usize) -> String {
        file_name(&self.report.files[i].name, 60, self.md())
    }

    /// One file of a service may end and the next begin after an outage, or the files have nothing to do with each other.
    pub fn between(&self, (from, to, before, after): (i64, i64, usize, usize)) -> String {
        let (a, b) = (self.file(before), self.file(after));
        let (from, to, gap) = (time::format(from, true), time::format(to, true), duration(to - from));
        format!("No file has a time from {from} to {to} ({gap}): {a} ends, {b} begins.")
    }

    /// Files with something to tell, those with the most errors first. What only repeats another one is named elsewhere.
    fn rows(&self) -> Vec<usize> {
        let f = &self.report.files;
        let mut rows: Vec<usize> = (0..f.len())
            .filter(|&i| f[i].errors > 0 || f[i].unknown_levels)
            .filter(|&i| f[i].repeats.is_none())
            .collect();
        rows.sort_by_key(|&i| (std::cmp::Reverse(f[i].errors), i));
        rows
    }

    /// At most a quarter of the budget for the table and 15% for the moments, 30% of a small one.
    pub fn room(&self, budget: usize, counter: &dyn TokenCounter) -> Room {
        if !self.several() {
            return Room::default();
        }
        let fits = |costs: &mut dyn Iterator<Item = usize>, limit: usize| {
            let mut used = 20;
            costs.take_while(|c| (used += c, used <= limit).1).count()
        };
        let json = self.options.format == super::Format::Json;
        let row = |i: usize| match json {
            true => self.json_row(i, 100).to_string(),
            false => self.row(i, 100),
        };
        let moment = |i: &Incident| match json {
            true => self.json_moment(i).to_string(),
            false => self.moment(i),
        };
        let all = self.rows();
        let rows = fits(&mut all.iter().map(|&i| counter.count(&row(i))), budget / 4);
        // Of a small budget, a common failure is worth more than a table.
        let share = if budget < 1000 { 30 } else { 15 };
        Room {
            // The errors themselves come first.
            rows: if budget < 900 || rows < all.len().min(3) { 0 } else { rows },
            moments: fits(&mut self.report.incidents.iter().map(|i| counter.count(&moment(i))), budget * share / 100),
        }
    }

    /// Positions in `order` of the most common error of each file, so that a large
    /// file does not hide a small one.
    pub fn one_per_file(&self, order: &[usize]) -> Vec<usize> {
        let files = &self.report.files;
        let mut best: Vec<Option<(u64, usize)>> = vec![None; files.len()];
        for (at, t) in order.iter().map(|&i| &self.report.templates[i]).enumerate() {
            if t.level < Level::Error || t.overflow {
                continue;
            }
            for f in &t.files {
                if best[f.file].is_none_or(|b| b.0 < f.count) {
                    best[f.file] = Some((f.count, at));
                }
            }
        }
        let mut out: Vec<usize> = Vec::new();
        let mut known = std::collections::HashSet::new();
        for (_, at) in self.rows().into_iter().filter_map(|i| best[i]) {
            if known.insert(at) {
                out.push(at);
            }
        }
        out
    }

    /// The percentage of each file's events that the report tells about, and the
    /// number of files with errors of which it names none.
    pub fn shown(&self, hidden: &[bool]) -> (Vec<u32>, usize) {
        let r = self.report;
        let mut shown = vec![0u64; r.files.len()];
        let mut named = vec![false; r.files.len()];
        for (t, _) in r.templates.iter().zip(hidden).filter(|x| !x.0.overflow && !*x.1) {
            for f in &t.files {
                shown[f.file] += f.count;
                named[f.file] |= t.level >= Level::Error;
            }
        }
        let of = |f: &FileReport| if r.filtered { f.counted } else { f.events };
        let percent = r.files.iter().zip(&shown).map(|(f, n)| (n * 100).checked_div(of(f)).unwrap_or(100) as u32);
        let silent =
            r.files.iter().zip(&named).filter(|(f, named)| f.errors > 0 && f.repeats.is_none() && !**named).count();
        (percent.collect(), silent)
    }

    fn minute(&self, at: i64) -> String {
        let days = self.report.time_range.is_some_and(|(a, b)| !same_day(a, b));
        if days {
            time::format_day(at, false)
        } else {
            clock(at)
        }
    }

    fn row(&self, i: usize, shown: u32) -> String {
        let f = &self.report.files[i];
        let name = self.file(i).replace('|', "\\|");
        let errors = if f.unknown_levels && f.errors == 0 { "?".into() } else { f.errors.to_string() };
        let worst = f.worst_minute.map_or("-".into(), |(at, n)| format!("{} x{n}", self.minute(at)));
        format!("| {name} | {} | {errors} | {shown}% | {worst} |\n", f.events)
    }

    fn json_row(&self, i: usize, shown: u32) -> Value {
        let f = &self.report.files[i];
        let mut m = Map::new();
        m.insert("name".into(), json!(clip(&f.name, 60)));
        m.insert("events".into(), json!(f.events));
        m.insert("errors".into(), json!(f.errors));
        m.insert("shown_percent".into(), json!(shown));
        if f.unknown_levels {
            m.insert("note".into(), json!("most events state no known level"));
        }
        if let Some((at, n)) = f.worst_minute {
            m.insert("worst_minute".into(), json!({"start": time::format(at, true), "errors": n}));
        }
        Value::Object(m)
    }

    fn when(&self, i: &Incident) -> String {
        let from = self.minute(i.start);
        match i.every {
            _ if i.times < 2 && i.end == i.start => from,
            _ if i.times < 2 && same_day(i.start, i.end) => format!("{from} to {}", clock(i.end)),
            _ if i.times < 2 => format!("{from} to {}", self.minute(i.end)),
            Some(step) => {
                format!("every {}, {} times from {from} to {}", duration(step), i.times, self.minute(i.last))
            }
            None if !i.at.is_empty() => {
                let at = i.at.iter().enumerate().map(|(n, &t)| match n {
                    0 => self.minute(t),
                    _ if same_day(i.at[n - 1], t) => clock(t),
                    _ => self.minute(t),
                });
                format!("{} times ({})", i.times, at.collect::<Vec<_>>().join(", "))
            }
            None => format!("{} times from {from} to {}", i.times, self.minute(i.last)),
        }
    }

    fn moment(&self, i: &Incident) -> String {
        let max = if self.options.max_tokens < 1500 { 4 } else { 8 };
        let names = i.members.iter().take(max).map(|m| match i.times {
            1 => format!("{} {} x{}", self.file(m.file), clock(m.start), m.errors),
            n if m.times < n => format!("{} ({} of {n})", self.file(m.file), m.times),
            _ => self.file(m.file),
        });
        let mut s = format!("- {}, {} files: {}", self.when(i), i.members.len(), names.collect::<Vec<_>>().join(", "));
        if i.members.len() > max {
            let _ = write!(s, " and {} more", i.members.len() - max);
        }
        if !i.certain {
            s.push_str(" | could be chance");
        }
        for &t in &i.shared {
            let text = clip(&self.report.templates[t].template.replace(['\n', '\t'], " "), 100);
            let _ = write!(s, " | only then: {}", code(&text, self.md()));
        }
        s.push('\n');
        s
    }

    fn json_moment(&self, i: &Incident) -> Value {
        let names = i.members.iter().take(12).map(|m| {
            let name = clip(&self.report.files[m.file].name, 60);
            let mut file = json!({"name": name, "start": time::format(m.start, true), "errors": m.errors});
            if i.times > 1 {
                file["times"] = json!(m.times);
            }
            file
        });
        let mut m = Map::new();
        m.insert("start".into(), json!(time::format(i.start, true)));
        m.insert("end".into(), json!(time::format(i.end, true)));
        m.insert("file_count".into(), json!(i.members.len()));
        m.insert("files".into(), json!(names.collect::<Vec<_>>()));
        m.insert("could_be_chance".into(), json!(!i.certain));
        if i.times > 1 {
            m.insert("times".into(), json!(i.times));
            m.insert("last".into(), json!(time::format(i.last, true)));
        }
        if !i.at.is_empty() {
            m.insert("at".into(), json!(i.at.iter().map(|&t| time::format(t, true)).collect::<Vec<_>>()));
        }
        if let Some(step) = i.every {
            m.insert("every_minutes".into(), json!(step / 60_000));
        }
        if !i.shared.is_empty() {
            let only = i.shared.iter().map(|&t| clip(&self.report.templates[t].template, 100));
            m.insert("only_then".into(), json!(only.collect::<Vec<_>>()));
        }
        Value::Object(m)
    }

    /// Which files hold the errors of another one.
    fn repeated(&self) -> Option<String> {
        let f = &self.report.files;
        let all: Vec<(usize, usize)> = (0..f.len()).filter_map(|i| f[i].repeats.map(|of| (i, of))).collect();
        let max = if self.options.max_tokens < 1500 { 2 } else { 6 };
        let names: Vec<String> =
            all.iter().take(max).map(|&(i, of)| format!("{} (in {})", self.file(i), self.file(of))).collect();
        let more = if all.len() > max { format!(" and {} more", all.len() - max) } else { String::new() };
        let names = names.join(", ");
        let what = match all.iter().all(|x| f[x.0].repeats_warnings) {
            true => "Errors and warnings",
            false => "Errors",
        };
        (!all.is_empty()).then(|| format!("{what} that are in another file, too, count once. Copies: {names}{more}."))
    }

    /// What the comparison of the files could not take into account.
    fn not_compared(&self) -> Option<String> {
        let f = &self.report.files;
        let count = |what: &dyn Fn(&FileReport) -> bool| f.iter().filter(|f| f.events > 0 && what(f)).count();
        let files = |n| if n == 1 { "1 file".to_string() } else { format!("{n} files") };
        let mut parts = Vec::new();
        match count(&|f| f.time_range.is_none()) {
            0 => {}
            n => parts.push(format!("{} without times", files(n))),
        }
        match count(&|f| f.time_range.is_some() && f.errors == 0 && f.unknown_levels) {
            0 => {}
            n => parts.push(format!("{} without known levels", files(n))),
        }
        match count(&|f| f.time_range.is_some() && f.zone == Zone::Mixed) {
            0 => {}
            n => parts.push(format!("{} where only some times name a zone", files(n))),
        }
        match count(&|f| f.partial) {
            0 => {}
            n => parts.push(format!("some errors of {} that fail all the time", files(n))),
        }
        let (no_year, all) = (count(&|f| f.no_year), count(&|f| f.time_range.is_some()));
        if no_year > 0 && no_year < all {
            parts.push(format!("{} without a year with those that have one", files(no_year)));
        }
        let timed = |zone| count(&|f| f.time_range.is_some() && f.zone == zone);
        let mut s = match parts.is_empty() {
            true => String::new(),
            false => format!("Not compared for common failures: {}.", parts.join(", ")),
        };
        if timed(Zone::Utc) > 0 && timed(Zone::AsWritten) > 0 {
            let sep = if s.is_empty() { "" } else { " " };
            let n = timed(Zone::AsWritten);
            let but = if n == 1 { "it was not compared" } else { "these were compared only with each other" };
            let _ = write!(s, "{sep}The times of {} name no zone, so {but}.", files(n));
        }
        (!s.is_empty()).then_some(s)
    }

    /// What was not read, one line, also for a log that is printed as it is.
    pub fn unread(&self) -> Option<String> {
        let r = self.report;
        let show = |name: &str, reason: &str| format!("{} ({})", file_name(name, 60, self.md()), clip(reason, 80));
        let few = self.options.max_tokens < 1000;
        let max = if few { 2 } else { 8 };
        let mut s = String::new();
        let cut: Vec<_> = r.cut.iter().map(|(n, c)| show(n, c)).collect();
        let all: Vec<_> = r.unread.iter().map(|(n, c)| show(n, c)).collect();
        for (what, all, more) in [("Read only in part", cut, 0), ("Not read", all, r.more_unread)] {
            if all.is_empty() {
                continue;
            }
            let sep = if s.is_empty() { "" } else { " " };
            let _ = write!(s, "{sep}{what}: {}", all[..all.len().min(max)].join(", "));
            match all.len().saturating_sub(max) + more {
                0 => s.push('.'),
                n => {
                    let _ = write!(s, " and {n} more.");
                }
            }
        }
        (!s.is_empty()).then_some(s)
    }

    /// The table and the moments.
    pub fn inputs(&self, s: &mut String, room: Room, hidden: &[bool]) {
        if !self.several() {
            return;
        }
        let r = self.report;
        let md = self.md();
        let all = &r.incidents;
        if room.moments > 0 {
            s.push_str(if md { "\n## Failures at the same time\n" } else { "\nFailures at the same time:\n" });
            all[..room.moments.min(all.len())].iter().for_each(|i| s.push_str(&self.moment(i)));
        }
        if all.len() > room.moments {
            let _ = writeln!(s, "Moments when files failed together, not listed: {}.", all.len() - room.moments);
        }
        if let Some(note) = self.repeated() {
            let _ = writeln!(s, "{note}");
        }
        // With two or three files and little room, the errors say it all.
        if r.files.len() <= 3 && self.options.max_tokens < 1000 {
            return;
        }
        let (shown, silent) = self.shown(hidden);
        let rows = self.rows();
        let (listed, rest) = rows.split_at(room.rows.min(rows.len()));
        if !listed.is_empty() {
            s.push_str(if md { "\n## Files\n" } else { "\nFiles:\n" });
            s.push_str("| File | Events | Errors | Shown | Worst minute |\n");
            if md {
                s.push_str("| --- | --- | --- | --- | --- |\n");
            }
            listed.iter().for_each(|&i| s.push_str(&self.row(i, shown[i])));
        }
        let mut others = Vec::new();
        let sum = |files: &[usize], of: fn(&FileReport) -> u64| files.iter().map(|&i| of(&r.files[i])).sum::<u64>();
        let (bad, unknown): (Vec<usize>, Vec<usize>) = rest.iter().partition(|&&i| r.files[i].errors > 0);
        if !bad.is_empty() {
            others.push(format!("{} with {} errors", bad.len(), sum(&bad, |f| f.errors)));
        }
        if !unknown.is_empty() {
            others.push(format!("{} without known levels", unknown.len()));
        }
        let fine = |i: &usize| !rows.contains(i) && r.files[*i].repeats.is_none();
        let fine: Vec<usize> = (0..r.files.len()).filter(|i| fine(i) && r.files[*i].events > 0).collect();
        if !fine.is_empty() {
            let mut names = String::new();
            if fine.len() <= 5 && self.options.max_tokens >= 1000 {
                names = format!(" ({})", fine.iter().map(|&i| self.file(i)).collect::<Vec<_>>().join(", "));
            }
            others.push(format!("{} without errors{names}, {} events", fine.len(), sum(&fine, |f| f.events)));
        }
        let empty = r.files.iter().filter(|f| f.events == 0).count();
        if empty > 0 {
            others.push(format!("{empty} empty"));
        }
        if !others.is_empty() {
            let _ = writeln!(s, "{}: {}.", if listed.is_empty() { "Files" } else { "Other files" }, others.join("; "));
        }
        if silent > 0 {
            let _ = writeln!(s, "Files whose errors are all left out below: {silent}.");
        }
        if let Some(note) = self.not_compared().filter(|_| self.options.max_tokens >= 400) {
            let _ = writeln!(s, "{note}");
        }
    }

    pub fn json_inputs(&self, m: &mut Map<String, Value>, room: Room, hidden: &[bool]) {
        let r = self.report;
        if !r.unread.is_empty() {
            let few = self.options.max_tokens < 1000;
            let max = if few { 2 } else { 8 };
            let each = r.unread.iter().take(max).map(|(n, c)| json!({"name": clip(n, 60), "reason": clip(c, 80)}));
            m.insert("not_read".into(), json!(each.collect::<Vec<_>>()));
            let more = r.unread.len().saturating_sub(max) + r.more_unread;
            if more > 0 {
                m.insert("more_not_read".into(), json!(more));
            }
        }
        let cut = r.cut.iter().take(8).map(|(n, c)| json!({"name": clip(n, 60), "reason": clip(c, 80)}));
        let cut: Vec<Value> = cut.collect();
        if !cut.is_empty() {
            m.insert("read_in_part".into(), json!(cut));
        }
        if !self.several() {
            return;
        }
        m.insert("file_count".into(), json!(r.files.len()));
        let (shown, silent) = self.shown(hidden);
        let rows = self.rows();
        let listed = &rows[..room.rows.min(rows.len())];
        m.insert("files".into(), json!(listed.iter().map(|&i| self.json_row(i, shown[i])).collect::<Vec<_>>()));
        m.insert("omitted_files".into(), json!(rows.len() - listed.len()));
        m.insert(
            "files_without_errors".into(),
            json!(r.files.iter().filter(|f| f.errors == 0 && !f.unknown_levels).count()),
        );
        if let Some(note) = self.repeated() {
            m.insert("repeated_files".into(), json!(note));
        }
        m.insert("files_with_unlisted_errors".into(), json!(silent));
        let all = &r.incidents;
        let moments: Vec<Value> = all.iter().take(room.moments).map(|i| self.json_moment(i)).collect();
        m.insert("omitted_incidents".into(), json!(all.len() - moments.len()));
        m.insert("incidents".into(), json!(moments));
        if let Some(note) = self.not_compared() {
            m.insert("files_not_compared".into(), json!(note));
        }
    }

    /// ` in 4 files`, when that says something.
    pub fn in_files(&self, t: &TemplateReport) -> String {
        if t.files.len() > 1 {
            format!(" in {} files", t.files.len())
        } else {
            String::new()
        }
    }

    /// `a.log x60, b.log x25 and 3 more files`
    pub fn origins(&self, t: &TemplateReport, max: usize) -> String {
        let only = t.files.len() == 1;
        // Where a routine message comes from says little.
        let max = if t.level < Level::Warn { max.min(3) } else { max };
        let name = |f: &crate::FileCount| match only {
            true => self.file(f.file),
            false => format!("{} x{}", self.file(f.file), f.count),
        };
        let mut s = t.files.iter().take(max).map(name).collect::<Vec<_>>().join(", ");
        if t.files.len() > max {
            let _ = write!(s, " and {} more files", t.files.len() - max);
        }
        s
    }
}

/// `14:22`
fn clock(at: i64) -> String {
    let mut s = time::format(at, false);
    s.truncate(5);
    s
}
