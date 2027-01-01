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
