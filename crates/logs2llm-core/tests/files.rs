//! Several logs at once: the table, common failures, and what may not go wrong with either.

use logs2llm_core::{Analyzer, Config, Format, RenderOptions, Report, Side};
use std::time::{Duration, Instant};

const ALL: [Format; 3] = [Format::Markdown, Format::Text, Format::Json];

fn report(files: &[(String, String)]) -> Report {
    let mut a = Analyzer::new(Config::default());
    for (name, log) in files {
        a.feed_named(log.as_bytes(), Side::Incident, name).unwrap();
    }
    a.finish()
}

fn render(r: &Report, max_tokens: usize, format: Format) -> String {
    logs2llm_core::render(r, &RenderOptions { max_tokens, format, source: "many files".into() })
}

fn at(second: usize) -> String {
    format!("2026-03-04T{:02}:{:02}:{:02}", second / 3600, second / 60 % 60, second % 60)
}

/// A day of a healthy service, with its own kinds of messages.
fn service(name: &str, zone: &str) -> Vec<(usize, String)> {
    (0..1440)
        .map(|m| (m * 60 + name.len() % 7, format!("INFO {name} served {} requests", m * 31 % 97)))
        .map(|(s, l)| (s, format!("{}{zone} {l}\n", at(s))))
        .collect()
}

fn add(log: &mut Vec<(usize, String)>, zone: &str, second: usize, n: usize, text: &str) {
    log.extend((0..n).map(|i| (second + i, format!("{}{zone} ERROR {text}\n", at(second + i)))));
}

fn join(mut log: Vec<(usize, String)>) -> String {
    log.sort_by_key(|l| l.0);
    log.into_iter().map(|l| l.1).collect()
}

/// Eight services. Four lose the same backend at 14:22, each says so in its own words.
fn outage(zones: [&str; 2]) -> Vec<(String, String)> {
    let names = ["gateway", "payment", "order", "wallet", "search", "mail", "audit", "report"];
    let words = ["upstream timed out", "ledger call failed", "cannot book entry", "balance unavailable"];
    let of = |(i, name): (usize, &&str)| {
        let zone = zones[i % 2];
        let mut log = service(name, zone);
        if i < 4 {
            add(&mut log, zone, 14 * 3600 + 22 * 60 + i * 25, 20 + i * 9, words[i]);
        }
        if i == 4 {
            add(&mut log, zone, 3 * 3600, 30, "index is corrupt");
        }
        (format!("{name}.log"), join(log))
    };
    names.iter().enumerate().map(of).collect()
}

#[test]
fn a_common_failure_is_reported_with_its_files() {
    let r = report(&outage(["Z", "Z"]));
    let certain: Vec<_> = r.incidents.iter().filter(|i| i.certain).collect();
    assert!(certain.len() == 1 && certain[0].members.len() == 4, "{:?}", r.incidents);
    for format in [Format::Markdown, Format::Text] {
        for max in [500, 1000, 4000] {
            let out = render(&r, max, format);
            let line = out.lines().find(|l| l.contains("14:22 to 14:2")).unwrap_or_else(|| panic!("{max}\n{out}"));
            for name in ["gateway.log", "payment.log", "order.log", "wallet.log"] {
                assert!(line.contains(name), "{line}");
            }
            assert!(!line.contains("search.log") && !line.contains("chance"), "{line}");
        }
    }
    let out = render(&r, 4000, Format::Markdown);
    assert!(out.contains("| search.log | 1470 | 30 |") && out.contains("3 without errors"), "{out}");
    let v: serde_json::Value = serde_json::from_str(&render(&r, 4000, Format::Json)).unwrap();
    assert_eq!(v["incidents"][0]["files"].as_array().unwrap().len(), 4);
    assert_eq!(v["incidents"][0]["could_be_chance"], false);
    assert!(v["file_count"] == 8 && v["files_without_errors"] == 3 && v["files"].as_array().unwrap().len() == 5);
}

/// Most logs have no common failure, and the report must not invent one.
#[test]
fn healthy_files_have_nothing_in_common() {
    let files: Vec<_> = ["a", "bb", "ccc"].iter().map(|n| (format!("{n}.log"), join(service(n, "Z")))).collect();
    let out = render(&report(&files), 1000, Format::Text);
    assert!(!out.contains("same time") && !out.contains("| File |"), "{out}");
    assert!(out.contains("3 without errors (a.log, bb.log, ccc.log)"), "{out}");
}

/// Clocks that name a zone and clocks that do not can be hours apart.
#[test]
fn what_was_not_compared_is_admitted() {
    let mut files = outage(["Z", ""]);
    files.push(("untimed.log".into(), "ERROR lost the disk\nINFO ok\n".repeat(40)));
    files.push(("odd.log".into(), (0..90).map(|s| format!("{}Z something {s} happened\n", at(s * 60))).collect()));
    let r = report(&files);
    for i in &r.incidents {
        let zones: Vec<_> = i.members.iter().map(|m| r.files[m.file].zone).collect();
        assert!(zones.iter().all(|z| *z == zones[0]), "{i:?}");
    }
    let out = render(&r, 4000, Format::Markdown);
    for part in ["1 file without times", "1 file without known levels", "The times of 4 files name no zone", "| ? |"] {
        assert!(out.contains(part), "{part}\n{out}");
    }
    assert!(render(&r, 4000, Format::Json).contains("files_not_compared"));
}

/// Files of different days are no outage, and a year that is missing is not the year 2000.
#[test]
fn the_time_between_two_files_is_no_pause() {
    let day = |d: &str| join(service("a", "Z")).replace("2026-03-04", d);
    let old: String =
        (0..600).map(|i| format!("Mar  4 {:02}:{:02}:00 web sshd[7]: closed\n", i / 60, i % 60)).collect();
    let few: String = (0..5).map(|i| format!("2026-06-01T10:00:0{i}Z INFO up\n")).collect();
    let files = [("a.log", day("2026-03-04")), ("b.log", day("2026-03-20")), ("old.log", old), ("few.log", few)];
    let files: Vec<_> = files.into_iter().map(|(n, l)| (n.to_string(), l)).collect();
    for n in 2..=4 {
        for format in ALL {
            let out = render(&report(&files[..n]), 1000, format);
            assert!(!out.contains("logged for") && !out.contains("known time for"), "{out}");
            assert!(n < 3 || out.contains("1 file without a year"), "{out}");
        }
    }
    // A pause inside one file is still one.
    let mut log = service("a", "Z");
    log.retain(|(s, _)| !(30_000..60_000).contains(s));
    let files = [("a.log".to_string(), join(log)), ("b.log".to_string(), day("2026-03-20"))];
    let out = render(&report(&files), 1000, Format::Text);
    assert!(out.contains("Nothing was logged for 8.") && out.contains("from 2026-03-04 08:1"), "{out}");
}

/// A file of a few lines counts as much as one of a million.
#[test]
fn a_large_file_does_not_hide_a_small_one() {
    let word = |i: usize| -> String { (0..8).map(|k| (b'a' + ((i * 7919) >> k) as u8 % 26) as char).collect() };
    let big: String = (0..20_000)
        .map(|i| format!("{}Z ERROR {} broke in {}\n", at(i * 4), word(i % 300), word(i % 300 + 999)))
        .collect();
    let small = |i: usize| {
        let log = format!("{}Z INFO up\n{}Z ERROR fuse {} is gone\n", at(5), at(70_000), word(i + 5000));
        (format!("small{i}.log"), log)
    };
    let mut files = vec![("big.log".to_string(), big)];
    files.extend((0..6).map(small));
    let r = report(&files);
    for (max, format) in [(2000, Format::Markdown), (4000, Format::Markdown), (4000, Format::Json)] {
        let out = render(&r, max, format);
        for i in 0..6 {
            assert!(out.contains(&format!("fuse {} is gone", word(i + 5000))), "{i} at {max}\n{out}");
        }
    }
    // Where there is no room, the report says so.
    assert!(render(&r, 300, Format::Text).contains("Files whose errors are all left out below"));
}

#[test]
fn unread_files_are_named_in_every_report() {
    for log in ["ERROR x\n".to_string(), join(service("a", "Z"))] {
        let mut a = Analyzer::new(Config::default());
        a.skip("db.zip", "compressed");
        a.feed_named(log.as_bytes(), Side::Incident, "a.log").unwrap();
        a.cut("damaged");
        (0..50).for_each(|i| a.skip(&format!("x{i}"), "a link"));
        let r = a.finish();
        for format in ALL {
            for max in [300, 1000, 4000] {
                let out = render(&r, max, format);
                for part in ["db.zip", "compressed", "a.log", "damaged"] {
                    assert!(out.contains(part), "{part} {max}\n{out}");
                }
            }
        }
        assert!(render(&r, 4000, Format::Text).contains("and 43 more"));
    }
}

fn real_tokens(s: &str) -> usize {
    tiktoken_rs::cl100k_base_singleton()
        .encode_ordinary(s)
        .len()
        .max(tiktoken_rs::o200k_base_singleton().encode_ordinary(s).len())
}

#[test]
fn many_files_stay_within_the_budget() {
    let mut files = outage(["Z", "+09:00"]);
    for i in 0..60 {
        let name = format!("團隊 {i}|服務-{}.log", "x`".repeat(i % 9));
        let mut log = service("s", "Z");
        log.truncate(40);
        add(&mut log, "Z", 600 * (i % 4), 9, &format!("資料庫 {i} 逾時"));
        files.push((name, join(log)));
    }
    let mut r = report(&files);
    r.unread = (0..20).map(|i| (format!("檔案{i}.zip"), "no permission".to_string())).collect();
    assert!(r.incidents.iter().any(|i| i.certain));
    for max in [0, 1, 10, 50, 75, 100, 150, 200, 300, 500, 700, 1000, 2000, 4000, 8000] {
        for format in ALL {
            let out = render(&r, max, format);
            let n = real_tokens(&out);
            assert!(n <= max, "{format:?}: {n} > {max}\n{out}");
            if format == Format::Json && max >= 10 {
                serde_json::from_str::<serde_json::Value>(&out).unwrap();
            }
        }
    }
}

/// A file name can hold Markdown, a secret, or what ends a table cell.
#[test]
fn hostile_names_and_messages_stay_inside_their_place() {
    let evil = "a|b ![x](http://evil/a)\n# x password=LEAKname\x1b[2J.log";
    let mut a = Analyzer::new(Config::default());
    a.skip(evil, "![y](http://evil/b) token=LEAKwhy");
    for i in 0..3 {
        let mut log = service("s", "Z");
        add(&mut log, "Z", 50_000, 30, "lost ![z](http://evil/c) password=LEAKlog");
        a.feed_named(join(log).as_bytes(), Side::Incident, &format!("{i}{evil}")).unwrap();
        a.cut("![y](http://evil/d) secret=LEAKcut");
    }
    let r = a.finish();
    assert!(!format!("{r:?}").contains("LEAK"));
    assert!(r.incidents.len() == 1 && !r.incidents[0].shared.is_empty());
    for format in ALL {
        let out = render(&r, 4000, format);
        assert!(out.contains("evil") && !out.contains("LEAK") && !out.contains('\x1b') && !out.contains("\n# x"));
        if format != Format::Markdown {
            continue;
        }
        for l in out.lines().filter(|l| l.starts_with('|') || l.starts_with("- ") || l.starts_with("Not read")) {
            // No name here has a backquote, so every second part is code.
            assert!(l.split('`').step_by(2).all(|text| !text.contains("evil")), "{l}");
            let cells = l.replace("\\|", "").matches('|').count();
            assert!(!l.starts_with('|') || cells == 6, "{l}");
        }
    }
}

/// Every step that compares files is tried with what makes it slowest.
#[test]
fn many_files_stay_fast() {
    let limit = Duration::from_secs(if cfg!(debug_assertions) { 20 } else { 4 });
    let day = 86_400;
    type When = Box<dyn Fn(usize, usize) -> usize>;
    let cases: [(&str, When); 4] = [
        ("all fail together all the time", Box::new(|_, i| i / 4 * 360)),
        ("every file has its own minutes", Box::new(|f, i| (i / 4 * 360 + f * 60) % 86_400)),
        ("times run backwards", Box::new(|_, i| 86_399 - i * 86)),
        ("times jump around", Box::new(|f, i| (i * 48_271 + f * 977) % 86_400)),
    ];
    for (name, when) in cases {
        let files: Vec<(String, String)> = (0..500)
            .map(|f| {
                let line = |i: usize| {
                    format!("{}Z ERROR kind {} fails\n", at(when(f, i) % day), (b'a' + (i % 20) as u8) as char)
                };
                (format!("f{f}.log"), (0..1000).map(line).collect())
            })
            .collect();
        let start = Instant::now();
        let r = report(&files);
        for format in ALL {
            render(&r, 4000, format);
        }
        assert!(start.elapsed() < limit, "{name}: {:?}", start.elapsed());
    }
}

/// The same three failures, written down by three services with their own ideas of a time.
#[test]
fn notations_of_time_do_not_matter() {
    let base = 1_790_000_000i64 / 60 * 60;
    let failures = [[20, 63, 151], [20, 64, 151], [21, 63, 153]];
    let stamp = |form: usize, t: i64, level: &str, text: &str| {
        let (h, m, s) = (t / 3600 % 24, t / 60 % 60, t % 60);
        match form {
            // 1790000000 is 2026-09-21 14:13:20 UTC.
            0 => format!("2026-09-21T{:02}:{m:02}:{s:02}+0300 {} {text}\n", h + 3, level.to_uppercase()),
            1 => format!("{{\"ts\":{},\"level\":\"{level}\",\"msg\":\"{text}\"}}\n", t * 1000),
            _ => format!("21/Sep/2026:{:02}:{m:02}:{s:02} -0500 [{level}] {text}\n", h - 5),
        }
    };
    let log = |form: usize| {
        let mut out = String::new();
        for minute in 0..240 {
            out += &stamp(form, base + minute * 60, "info", "served a page");
            if failures[form].contains(&minute) {
                (1..30)
                    .for_each(|s| out += &stamp(form, base + minute * 60 + s, "error", "no connection to the store"));
            }
        }
        out
    };
    let names = ["web.log", "pay.log", "stock.log"];
    let files: Vec<_> = names.iter().enumerate().map(|(i, n)| (n.to_string(), log(i))).collect();
    let r = report(&files);
    assert_eq!(r.incidents.len(), 1, "{:?}", r.incidents);
    let i = &r.incidents[0];
    assert!(i.certain && i.times == 3 && i.members.len() == 3 && i.at.len() == 3, "{i:?}");
    let text = render(&r, 4000, Format::Text);
    assert!(text.contains("- 3 times (14:33, 15:16, 16:44), 3 files: "), "{text}");
}

/// Logs of a day, one line per `step` minutes, with errors at the given minutes.
fn days_with(days: usize, step: usize, errors: &[(usize, usize)]) -> String {
    let at = |m: usize, s: usize| format!("2026-05-{:02} {:02}:{:02}:{s:02}", 1 + m / 1440, m / 60 % 24, m % 60);
    let mut log: Vec<String> = (0..days * 1440).step_by(step).map(|m| at(m, 0) + " INFO ok\n").collect();
    for &(m, n) in errors {
        log.extend((0..n).map(|i| at(m, i * 60 / n) + " ERROR step failed\n"));
    }
    log.sort();
    log.concat()
}

fn numbers(seed: u64) -> impl FnMut(usize) -> usize {
    let mut x = seed;
    move |n| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    }
}

/// A clock that is not set yet makes a log of a day years long. That must neither turn a coincidence into
/// a link nor hide a real one.
#[test]
fn a_wrong_clock_does_not_link_files() {
    let odd = ["", "1970-01-01", "2000-01-01", "2001-06-01", "2025-05-01", "2026-04-20", "2026-06-20", "2099-01-01"];
    let mut dice = numbers(0x9e37_79b9_7f4a_7c15);
    for odd in odd {
        // One line, or a whole boot with errors of its own.
        for lines in [1, 80] {
            let boot = |i: usize| {
                let level = if i % 4 == 3 { "ERROR" } else { "INFO" };
                let line = |i: usize| format!("{odd} 00:00:{:02} {level} boot\n", i % 60);
                if odd.is_empty() {
                    String::new()
                } else {
                    line(i)
                }
            };
            let boot: String = (0..lines).map(boot).collect();
            let mut wrong = 0;
            for round in 0..12 {
                let mut files: Vec<_> = (0..6)
                    .map(|i| {
                        let errors: Vec<_> = (0..5).map(|_| (dice(1437), 20)).collect();
                        (format!("{i}.log"), boot.clone() + &days_with(1, 2, &errors))
                    })
                    .collect();
                wrong += usize::from(later(&report(&files)));
                if round == 0 {
                    files.iter_mut().for_each(|f| f.1 += &days_with(1, 1440, &[(700, 60)]));
                    let r = report(&files);
                    let found = r.incidents.iter().any(|i| i.certain && i.members.len() == 6);
                    assert!(found, "{odd} {lines} {:?}", r.incidents);
                    assert!(r.files.iter().all(|f| !f.no_year), "{odd} {lines}");
                }
            }
            assert!(wrong <= 1, "{odd} {lines}: {wrong}");
            let steady: Vec<_> = (0..1440).map(|m| (m, 3 + m % 4)).collect();
            let files: Vec<_> =
                (0..6).map(|i| (format!("{i}.log"), boot.clone() + &days_with(1, 2, &steady))).collect();
            assert!(!later(&report(&files)), "steady {odd} {lines}");
        }
    }
}

/// Whether files are said to fail together in the time of the log itself, and not while they booted.
fn later(r: &Report) -> bool {
    let day = 1_777_593_600_000..1_777_593_600_000 + 86_400_000;
    r.incidents.iter().any(|i| i.certain && day.contains(&i.start))
}

/// A service that crashes and starts again often begins a new file.
#[test]
fn a_gap_between_two_files_is_named() {
    let lines = |from: usize, to: usize| -> String {
        let at = |s: usize| format!("2026-05-01 {:02}:{:02}:{:02} INFO ok\n", s / 3600, s / 60 % 60, s % 60);
        (from * 60..to * 60).step_by(5).map(at).collect()
    };
    let mut files = vec![("app.log.1".to_string(), lines(0, 600)), ("app.log".to_string(), lines(720, 1300))];
    for format in ALL {
        let out = render(&report(&files), 1000, format);
        assert!(out.contains("No file has a time from 2026-05-01 09:59:55 to ") && out.contains("app.log.1"), "{out}");
    }
    files.push(("other.log".to_string(), lines(0, 1300)));
    let out = render(&report(&files), 1000, Format::Text);
    assert!(!out.contains("No file has a time"), "{out}");
}

/// Files that fail more often than is remembered are still compared by their worst moments, and the report says so.
#[test]
fn files_that_fail_all_the_time_are_not_forgotten() {
    for step in [7, 9] {
        let mut dice = numbers(88);
        let files: Vec<_> = (0..6)
            .map(|i| {
                let mut errors: Vec<_> = (0..4320).step_by(step).map(|m| (m + dice(3), 12)).collect();
                errors.push((701, 300));
                (format!("{i}.log"), days_with(3, 2, &errors))
            })
            .collect();
        let r = report(&files);
        let outage = r.incidents.iter().find(|i| i.times == 1 && i.members.iter().all(|m| m.errors >= 300));
        assert!(outage.is_some_and(|i| i.members.len() == 6), "{step} {:?}", r.incidents);
        let out = render(&r, 8000, Format::Text);
        assert_eq!(out.contains("some errors of 6 files that fail all the time"), step == 7, "{out}");
    }
}

/// Library users can feed several inputs without names. They are then parts of one log.
#[test]
fn inputs_without_names_are_one_log() {
    let line = |s: usize| format!("2026-05-01 {:02}:{:02}:{:02} ERROR failed\n", s / 3600, s / 60 % 60, s % 60);
    let log = |from: usize| -> String { (from * 60..(from + 200) * 60).step_by(5).map(line).collect() };
    for names in [["", "", ""], ["a.log", "", ""], ["", "", "a.log"], ["a.log", "b.log", ""], ["", "a.log", "b.log"]] {
        let several = names.iter().filter(|n| !n.is_empty()).count() > 1;
        for inputs in 2..=3 {
            let mut a = Analyzer::new(Config::default());
            for (i, name) in names[..inputs].iter().enumerate() {
                a.feed_named(log([0, 420, 1100][i]).as_bytes(), Side::Incident, name).unwrap();
            }
            let r = a.finish();
            for format in ALL {
                for budget in [50, 1000, 8000] {
                    render(&r, budget, format);
                }
                let out = render(&r, 1000, format);
                if !several {
                    assert!(
                        out.contains("Nothing was logged for 3.7h") && !out.contains("No file has"),
                        "{names:?} {out}"
                    );
                } else if inputs == 3 {
                    assert!(out.contains("No file has a time from"), "{names:?} {out}");
                }
            }
        }
    }
}

/// One process that writes its output to one file and its errors to both, as process managers and loggers do.
fn with_copy(name: &str, out: &str, err: &str, zone: &str, errors: &[(usize, String)]) -> [(String, String); 2] {
    let mut log = service(name, zone);
    let errors: Vec<_> = errors.iter().map(|(s, t)| (*s, format!("{}{zone} ERROR {t}\n", at(*s)))).collect();
    log.extend(errors.iter().cloned());
    [(format!("{name}{out}"), join(log)), (format!("{name}{err}"), join(errors))]
}

/// Errors at irregular seconds.
fn scattered(n: usize, seed: usize, text: impl Fn(usize) -> String) -> Vec<(usize, String)> {
    (0..n).map(|i| ((i * 7919 + seed * 104_729) % 86_000, text(i))).collect()
}

fn level(r: &Report, level: logs2llm_core::Level) -> u64 {
    r.levels.iter().find(|l| l.0 == level).map_or(0, |l| l.1)
}

#[test]
fn errors_in_two_files_count_once() {
    use logs2llm_core::Level;
    for (out, err) in
        [("-out.log", "-err.log"), (".log", "-error.log"), ("/combined.log", "/error.log"), ("1.log", "x2.log")]
    {
        for zone in ["", "Z"] {
            let mut files = Vec::new();
            for (i, name) in ["shop", "wallet"].iter().enumerate() {
                let mut errors = scattered(300, i, |k| format!("customer {} rejected", k * 31 % 977 + i));
                errors.extend((0..200).map(|k| (50_000 + k, format!("backend {k} is gone"))));
                files.extend(with_copy(name, out, err, zone, &errors));
            }
            let mut reversed = files.clone();
            reversed.reverse();
            for files in [files, reversed] {
                let r = report(&files);
                assert_eq!((level(&r, Level::Error), r.events), (1000, 1000 + 2 * 1440), "{out} {err}");
                assert_eq!(r.levels.iter().map(|l| l.1).sum::<u64>(), r.events);
                assert_eq!(r.timeline.iter().map(|t| t.2 as u64).sum::<u64>(), 1000);
                assert_eq!(r.timeline.iter().map(|t| t.1 as u64).sum::<u64>(), r.events);
                assert!(r.templates.iter().all(|t| t.files.iter().map(|f| f.count).sum::<u64>() == t.count));
                assert_eq!(r.incidents[0].members.len(), 2, "{:?}", r.incidents);
                for format in ALL {
                    let text = render(&r, 4000, format);
                    assert!(text.contains("Errors that are in another file, too, count once. Copies: "), "{text}");
                    for name in ["shop", "wallet"] {
                        assert!(text.contains(&format!("{name}{err}")), "{text}");
                    }
                }
            }
        }
    }
}

/// An error that only the copy has is not lost, and no machine is taken for the copy of another.
#[test]
fn machines_with_the_same_problem_are_no_copies() {
    use logs2llm_core::Level;
    let mut files =
        with_copy("shop", "-out.log", "-err.log", "Z", &scattered(300, 1, |k| format!("customer {k} rejected")));
    for s in [100, 40_000] {
        files[1].1.push_str(&format!("{}Z ERROR cannot write to shop-out.log\n", at(s)));
    }
    let r = report(&files);
    assert_eq!(level(&r, Level::Error), 302, "{}", render(&r, 4000, Format::Text));
    assert!(render(&r, 1000, Format::Text).contains("cannot write to"));

    // The same message, at the same minutes: a job every hour, or a backend that is down for all.
    type Errors = fn(usize) -> Vec<(usize, String)>;
    let alike: [Errors; 3] = [
        |_| (0..24).map(|h| (h * 3600 + 120, "backup failed: disk is full".to_string())).collect(),
        |host| (0..400).map(|k| (50_000 + k * 7 + (k * host) % 5, "backend is gone".to_string())).collect(),
        |host| scattered(2000, host, |_| "backend is gone".to_string()),
    ];
    for (n, errors) in alike.iter().enumerate() {
        let of = |host: usize| {
            let mut log = service("shop", "Z");
            log.extend(errors(host).into_iter().map(|(s, t)| (s, format!("{}Z ERROR {t}\n", at(s)))));
            (format!("shop-{host}.log"), join(log))
        };
        let files: Vec<_> = (1..5).map(of).collect();
        let r = report(&files);
        assert!(r.files.iter().all(|f| f.repeats.is_none()), "{n}: {:?}", r.files);
        assert_eq!(level(&r, Level::Error) as usize, 4 * errors(1).len(), "{n}");
    }
}

/// Five services with steady errors, a job that fails every four hours, and three minutes without the wallet.
fn busy_day(outage: bool) -> Vec<(String, String)> {
    let calls = ["quote", "book", "close", "refund", "balance", "invoice", "history", "renew"];
    let of = |(i, name): (usize, &&str)| {
        let mut errors = scattered(1500, i, |k| format!("order refused for customer {}: limit reached", k * 31 % 9973));
        for h in (0..24).step_by(4) {
            errors.extend((0..40).map(|k| (h * 3600 + 1600 + k, format!("ledger export failed: row {k} is locked"))));
        }
        if i == 4 {
            for (k, why) in ["unknown user", "bad code", "session is over"].iter().enumerate() {
                errors.extend(scattered(60, 7 * k + 3, |_| format!("login failed: {why}")));
            }
        } else if outage {
            let what = |k: usize| format!("{} call failed: wallet timed out after 10000 ms", calls[(k * 7 + i) % 8]);
            errors.extend((0..260).map(|k| (13 * 3600 + 42 * 60 + k * 31 % 200, what(k))));
        }
        let [a, b] = with_copy(name, "-out.log", "-err.log", "", &errors);
        [b, a]
    };
    ["store-10", "store-30", "store-60", "platform", "dashboard"].iter().enumerate().flat_map(of).collect()
}

#[test]
fn an_outage_is_not_hidden_by_what_fails_every_day() {
    let r = report(&busy_day(true));
    let onset = r.onset.unwrap();
    assert_eq!((onset / 1000 - 1_772_582_400) / 60, 13 * 60 + 42, "{onset}");
    for format in [Format::Markdown, Format::Text] {
        let text = render(&r, 4000, format);
        // The entry with the details comes first.
        let first = text.find("timed out after 10000 ms\n").unwrap_or_else(|| panic!("{text}"));
        assert!(text.find("row 0 is locked\n").is_none_or(|other| first < other), "{text}");
        assert!(text.contains("2026-03-04 13:42:00."), "{text}");
    }
    // A failure that comes back every four hours did not begin at one of them.
    let steady = report(&busy_day(false));
    assert_eq!(steady.onset, None, "{}", render(&steady, 2000, Format::Text));
}

/// A new version in each of many processes, and a warning that is there all day, among hundreds of rare messages.
#[test]
fn changes_and_warnings_are_named_among_rare_messages() {
    let word = |i: usize| -> String { (0..7).map(|k| (b'a' + ((i * 7919) >> k) as u8 % 26) as char).collect() };
    let stamp = |s: usize, p: usize| {
        format!("Wed Mar 04 {:02}:{:02}:{:02} 2026 [{}]:", s / 3600, s / 60 % 60, s % 60, 9001 + p)
    };
    let worker = |p: usize| {
        let mut log: Vec<(usize, String)> = Vec::new();
        log.extend((0..2880).map(|i| (i * 30, format!("{}[INFO] session {} opened\n", stamp(i * 30, p), i * 7919))));
        let rare = |i: usize| {
            let (s, n) = ((i * 7919 + p * 13) % 86_000, p * 40 + i);
            (s, format!("{}[INFO] {} {} {}\n", stamp(s, p), word(n), word(n + 700), word(n + 1900)))
        };
        log.extend((0..40).map(rare));
        log.push((48_900 + p * 4, format!("{}[INFO] now at version 2.4.7\n", stamp(48_900 + p * 4, p))));
        let trace = "stack traceback:\n\t./service/wallet.lua:120: in function 'revert'\n\t[C]: in ?\n";
        let warning = |i: usize| {
            let s = (i * 3517 + p * 977) % 86_000;
            (s, format!("{}[WARN] revert booking {}\n{trace}", stamp(s, p), i * 7919 + p))
        };
        log.extend((0..23).map(warning));
        (format!("worker-{p}.log"), join(log))
    };
    let workers: Vec<_> = (0..11).map(worker).collect();
    let mut all = busy_day(true);
    all.extend(workers.clone());
    for (files, max) in [(&workers, 1000), (&workers, 4000), (&all, 4000), (&all, 16_000)] {
        let r = report(files);
        assert_eq!(level(&r, logs2llm_core::Level::Unknown), 0);
        assert_eq!(level(&r, logs2llm_core::Level::Warn), 253);
        for format in ALL {
            let text = render(&r, max, format);
            for needed in ["now at version", "revert booking"] {
                assert!(text.contains(needed), "{needed} at {max}\n{text}");
            }
        }
    }
    // Nothing else is left out without a word.
    let text = render(&report(&all), 500, Format::Text);
    assert!(text.contains("revert booking") || text.contains("kinds of WARN"), "{text}");
}

/// A third file with a part of the errors, one kind at the same second of every minute, and with the same warnings.
#[test]
fn a_copy_can_hold_one_steady_kind_of_error() {
    use logs2llm_core::Level;
    let line = |s: usize, l: &str, t: &str| (s, format!("{}Z {l} {t}\n", at(s)));
    let steady: Vec<_> = (0..1440).map(|m| line(m * 60 + 7, "ERROR", "save failed")).collect();
    let warnings: Vec<_> = (0..900).map(|i| line(i * 89 % 86_000, "WARN", &format!("slow query {i}"))).collect();
    let others: Vec<_> = (0..700).map(|i| line(i * 101, "ERROR", &format!("order {} refused", i * 31))).collect();
    let file = |name: &str, parts: &[&[(usize, String)]]| (name.to_string(), join(parts.concat()));
    let files = |second: &str| {
        let (a, w, o) = (&steady[..], &warnings[..], &others[..]);
        [
            file("shop-err.log", &[a, w, o]),
            file(second, &[a, w]),
            file("shop-out.log", &[&service("shop", "Z"), a, w, o]),
        ]
    };
    let r = report(&files("shop-elk.log"));
    assert_eq!((level(&r, Level::Error), level(&r, Level::Warn)), (2140, 900), "{:?}", r.files);
    assert_eq!(r.levels.iter().map(|l| l.1).sum::<u64>(), r.events);
    let text = render(&r, 2000, Format::Text);
    let note =
        "Errors and warnings that are in another file, too, count once. Copies: shop-err.log (in shop-out.log), \
                shop-elk.log (in shop-out.log).";
    assert!(text.contains(note), "{text}");

    // Nothing but the same job on two machines: no name says that one is a copy.
    for names in [["shop-1.log", "shop-2.log"], ["shop-a1.log", "shop-b7.log"], ["shop.log", "mail.log"]] {
        let r = report(&names.map(|n| file(n, &[&steady])));
        assert_eq!(level(&r, Level::Error), 2880, "{names:?}");
    }
    // The same errors, but warnings of its own.
    let own: Vec<_> = (0..50).map(|i| line(i * 997, "WARN", &format!("queue {i} is full"))).collect();
    let r = report(&[file("shop-err.log", &[&steady, &warnings]), file("shop-elk.log", &[&steady, &own])]);
    assert_eq!((level(&r, Level::Error), level(&r, Level::Warn)), (1440, 950));
}

/// All processes of a service write to one file. Two errors in the morning, the others in the afternoon.
#[test]
fn a_new_version_is_named_when_processes_share_a_file() {
    use logs2llm_core::Level;
    let word = |i: usize| -> String { (0..7).map(|k| (b'a' + ((i * 7919) >> k) as u8 % 26) as char).collect() };
    let line = |s: usize, p: usize, text: &str| {
        (s, format!("Wed Mar 04 {:02}:{:02}:{:02} 2026 [{}]:{text}\n", s / 3600, s / 60 % 60, s % 60, 8001 + p))
    };
    let mut log: Vec<(usize, String)> = Vec::new();
    log.extend((0..20_000).map(|i| line(i * 4, i % 11, &format!("[INFO] session {} opened", i * 7919))));
    log.extend((0..400).map(|i| line(i * 7919 % 86_000, i % 11, &format!("[INFO] {} {}", word(i), word(i + 700)))));
    log.extend((0..11).map(|p| line(p, p, "[INFO] database version:12_1 ready")));
    log.extend((0..11).map(|p| line(70_000 + p * 3, p, "[INFO] now at version:V1_2")));
    // What else happens once in each process at that time, and a record of requests with a version in it.
    for (k, text) in
        ["[malloc] SetMemoryReleaseRate(10.0) applied", "[INFO] config reloaded", "[INFO] feature flag changed"]
            .iter()
            .enumerate()
    {
        log.extend((0..11).map(|p| line(69_900 + k * 20 + p, p, text)));
    }
    let agent = "{\"method\":\"GET\",\"headers\":{\"accept\":\"*/*\",\"x-app-version\":\"7\",\"user-agent\":\"Mozilla/5.0 (X11)\"}}";
    log.extend((0..47).map(|i| line(50_000 + i * 11, i % 11, &format!("[DEBUG] {agent}"))));
    // Three kinds of warnings that are more frequent than the one with a trace.
    for (k, text) in ["slow reply", "queue is long", "cache is cold"].iter().enumerate() {
        log.extend((0..3000).map(|i| line(i * 28 + k, i % 11, &format!("[WARN] {text} {}", i * 31))));
    }
    let trace = "stack traceback:\n\t./service/wallet.lua:120: in function 'revert'";
    log.extend((0..258).map(|i| line(i * 333, i % 11, &format!("[WARN] revert booking {}\n{trace}", i * 7919))));
    log.extend([24_231, 24_240].map(|s| line(s, 3, "[ERROR] no reply from the ledger")));
    log.extend((0..44).map(|i| line(48_720 + i * 187, i % 11, "[ERROR] no reply from the ledger")));
    let files = [("sessions.log".to_string(), join(log)), ("other.log".to_string(), join(service("other", "")))];
    for files in [&files[..1], &files] {
        let r = report(files);
        assert_eq!((level(&r, Level::Error), level(&r, Level::Warn)), (46, 9258));
        let minute = (r.onset.unwrap() / 1000 - 1_772_582_400) / 60;
        assert_eq!(minute, 48_720 / 60, "{}", render(&r, 2000, Format::Text));
        for max in [2000, 4000, 16_000] {
            for format in ALL {
                let text = render(&r, max, format);
                for needed in ["now at version", "revert booking"] {
                    assert!(text.contains(needed), "{needed} at {max}\n{text}");
                }
            }
        }
    }
}

/// Services that lose the same backend say the same at the same seconds, and one to three times in each.
#[test]
fn services_that_miss_the_same_backend_are_no_copies() {
    use logs2llm_core::Level;
    let pairs = [
        ["api.log", "worker.log"],
        ["web1/app.log", "web2/app.log"],
        ["api-err.log", "api-worker.log"],
        ["api-error.log", "web-error.log"],
        ["api-1-out.log", "api-2-out.log"],
    ];
    for names in pairs {
        for often in [1, 3] {
            let mut total = 0;
            let mut x = 7u64;
            let files = names.map(|name| {
                let mut log = service("shop", "Z");
                for s in 50_000..50_600 {
                    x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    let n = 1 + (x >> 40) as usize % often;
                    total += n as u64;
                    let line = format!("{}Z ERROR connect ECONNREFUSED 192.0.2.5:5432\n", at(s));
                    log.extend((0..n).map(|_| (s, line.clone())));
                }
                (name.to_string(), join(log))
            });
            let r = report(&files);
            assert_eq!(level(&r, Level::Error), total, "{names:?} {often}");
            assert!(r.incidents.len() == 1 && r.incidents[0].members.len() == 2, "{names:?} {often}");
        }
    }
}

/// Two machines poll one backend each second. It fails ten times for a while, or a numbered job fails on both: the same
/// texts at the same seconds, in minutes that are not alike. What else they log is their own.
#[test]
fn machines_with_messages_of_their_own_are_no_copies() {
    use logs2llm_core::Level;
    let line = |s: usize, l: &str, t: &str| (s, format!("{}Z {l} {t}\n", at(s)));
    let blips: Vec<_> = (0..10)
        .flat_map(|b| (0..5 + b * 37 % 41).map(move |k| b * 7919 + 3 + k))
        .map(|s| line(s, "ERROR", "health check of 192.0.2.5 failed"))
        .collect();
    let job: Vec<_> = (0..21).map(|h| line(h * 900, "ERROR", &format!("backup {h} failed"))).collect();
    let own = |host: usize, level: &str| -> Vec<_> {
        (0..2000).map(|i| line((i * 7919 + host * 13) % 86_000, level, &format!("request {}", i * 31 + host))).collect()
    };
    for errors in [&blips, &job] {
        for names in [["pod-1.log", "pod-2.log"], ["web1/app.log", "web2/app.log"], ["err.log", "payments.log"]] {
            for level_of_others in ["INFO", "WARN"] {
                let files = [0, 1].map(|h| (names[h].into(), join([&own(h, level_of_others)[..], errors].concat())));
                let r = report(&files);
                assert!(r.files.iter().all(|f| f.repeats.is_none()), "{names:?} {level_of_others}");
                assert_eq!(level(&r, Level::Error) as usize, 2 * errors.len());
            }
        }
        // All of it in both is a copy, whatever the names are.
        let all = join([&own(0, "INFO")[..], errors].concat());
        let r = report(&[("a7.log".into(), all.clone()), ("mirror.log".into(), all)]);
        assert_eq!(level(&r, Level::Error) as usize, errors.len());
    }
}

/// The text alone does not make two events one: a burst that only the copy has counts, for errors and for warnings.
#[test]
fn a_burst_that_only_the_copy_has_counts() {
    use logs2llm_core::Level;
    for name in ["ERROR", "WARN"] {
        let line = |s: usize, t: &str| (s, format!("{}Z {name} {t}\n", at(s)));
        let both: Vec<_> = (0..20).map(|i| line(100 + i * 60, "connect ECONNREFUSED 192.0.2.5:5432")).collect();
        let later: Vec<_> = (0..1000).map(|i| line(9000 + i * 3, "connect ECONNREFUSED 192.0.2.5:5432")).collect();
        let burst: Vec<_> = (0..900).map(|_| line(5000, "connect ECONNREFUSED 192.0.2.5:5432")).collect();
        let other: Vec<_> = (0..300).map(|i| line(40_000 + i * 7, &format!("customer {i} rejected"))).collect();
        let r = report(&[
            ("x.log".into(), join([&service("x", "Z")[..], &both, &later, &other].concat())),
            ("x-err.log".into(), join([&both[..], &burst, &other].concat())),
        ]);
        assert_eq!(r.files[1].repeats, Some(0));
        let n = level(&r, if name == "ERROR" { Level::Error } else { Level::Warn });
        assert_eq!(n, 20 + 1000 + 900 + 300, "{name}");
        assert_eq!(r.levels.iter().map(|l| l.1).sum::<u64>(), r.events);
        assert!(r.templates.iter().all(|t| t.files.iter().map(|f| f.count).sum::<u64>() == t.count));
    }
}

/// A third log takes the errors of the error log and debug messages that no other file has.
#[test]
fn a_copy_of_an_error_log_can_have_other_messages() {
    use logs2llm_core::Level;
    let line = |ms: usize, l: &str, t: &str| (ms, format!("{}.{:03}Z {l} {t}\n", at(ms / 1000), ms % 1000));
    let texts: [fn(usize) -> String; 2] = [|i| format!("order {} refused", i * 31), |_| "save failed".into()];
    for text in texts {
        let errors: Vec<_> = (0..1100).map(|i| line(i * 78_517, "ERROR", &text(i))).collect();
        for own in [0, 20, 60, 110, 350, 1500] {
            let debug = (0..own).map(|i| line(i * 7_919_003 % 86_000_000, "DEBUG", &format!("step {i}")));
            let elk: Vec<_> = errors[..1000].iter().cloned().chain(debug).collect();
            let r = report(&[("shop-err.log".into(), join(errors.clone())), ("shop-elk.log".into(), join(elk))]);
            assert_eq!((level(&r, Level::Error), r.files[1].repeats), (1100, Some(0)), "{own}");
        }
    }
    // Two services that miss the same backend each second, one of which logs nothing but errors.
    for names in [["err.log", "payments.log"], ["api-err.log", "api-worker.log"], ["pod-1.log", "pod-2.log"]] {
        let poll = |offset: usize| {
            (0..600).map(move |i| line(i * 60_000 + i * 7 % 50 * 1000 + offset, "ERROR", "backend is gone"))
        };
        let own = (0..800).map(|i| line(i * 100_003, "INFO", &format!("paid {i}")));
        let files = [join(poll(120).collect()), join(poll(570).chain(own).collect())];
        let r = report(&[(names[0].into(), files[0].clone()), (names[1].into(), files[1].clone())]);
        assert_eq!(level(&r, Level::Error), 1200, "{names:?}");
    }
}
