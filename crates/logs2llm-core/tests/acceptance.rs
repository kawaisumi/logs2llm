//! The acceptance criteria of the project. These must never regress.

use logs2llm_core::{Analyzer, Change, Config, Format, Level, RenderOptions, Report, Side};
use std::fmt::Write;
use std::sync::LazyLock;
use tiktoken_rs::CoreBPE;

static EXACT: LazyLock<[CoreBPE; 2]> =
    LazyLock::new(|| [tiktoken_rs::cl100k_base().unwrap(), tiktoken_rs::o200k_base().unwrap()]);

fn real_tokens(s: &str) -> usize {
    EXACT.iter().map(|t| t.encode_ordinary(s).len()).max().unwrap()
}

fn analyze_with(log: &[u8], config: Config) -> Report {
    let mut a = Analyzer::new(config);
    a.feed(log).unwrap();
    a.finish()
}

fn analyze(log: &[u8]) -> Report {
    analyze_with(log, Config::default())
}

fn render(r: &Report, max_tokens: usize, format: Format) -> String {
    logs2llm_core::render(r, &RenderOptions { max_tokens, format, source: "app.log".into() })
}

fn diff(base: &str, incident: &str) -> Report {
    let mut a = Analyzer::new(Config::default());
    a.feed_side(base.as_bytes(), Side::Baseline).unwrap();
    a.feed_side(incident.as_bytes(), Side::Incident).unwrap();
    a.finish_diff()
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/../../testdata/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

const NEEDLES: [&str; 3] = [
    "2026-05-01 10:00:00 ERROR [exec-7] com.shop.Orders - could not reserve stock\ncom.shop.StockException: sku 77 locked\n\tat com.shop.Stock.reserve(Stock.java:61)\n\tat com.shop.Orders.place(Orders.java:19)\nCaused by: java.sql.SQLTransientException: lock wait timeout\n\tat com.shop.Db.query(Db.java:12)\n",
    "Traceback (most recent call last):\n  File \"/srv/app/billing.py\", line 44, in charge\n    gateway.capture(invoice)\n  File \"/srv/app/gateway.py\", line 9, in capture\n    raise GatewayError(\"signature mismatch\")\ngateway.GatewayError: signature mismatch\n",
    "panic: assignment to entry in nil map\n\ngoroutine 51 [running]:\nmain.(*Registry).add(0xc0000a4000, {0x1, 0x2})\n\t/srv/registry.go:27 +0x45\n",
];
const NEEDLE_LINES: [&str; 11] = [
    "could not reserve stock",
    "com.shop.StockException: sku 77 locked",
    "com.shop.Stock.reserve(Stock.java:61)",
    "Caused by: java.sql.SQLTransientException: lock wait timeout",
    "com.shop.Db.query(Db.java:12)",
    "gateway.GatewayError: signature mismatch",
    "/srv/app/gateway.py\", line 9",
    "/srv/app/billing.py\", line 44",
    "panic: assignment to entry in nil map",
    "main.(*Registry).add",
    "/srv/registry.go:27",
];

/// `noise(i)` gives one line of background.
fn haystack(lines: usize, noise: impl Fn(usize) -> String) -> String {
    let mut s = String::new();
    for i in 0..lines {
        for (k, n) in NEEDLES.iter().enumerate() {
            if i == lines * (2 * k + 1) / 7 + 13 {
                s.push_str(n);
            }
        }
        s.push_str(&noise(i));
        s.push('\n');
    }
    s
}

fn assert_needles(r: &Report, max: usize) {
    for format in [Format::Markdown, Format::Text] {
        let out = render(r, max, format);
        assert!(real_tokens(&out) < max, "{} tokens", real_tokens(&out));
        for want in NEEDLE_LINES {
            assert!(out.contains(want), "{want:?} missing in\n{out}");
        }
    }
}

#[test]
fn needle_in_a_haystack() {
    let log = haystack(500_000, |i| {
        if i % 2 == 0 {
            format!(
                "2026-05-01 10:00:{:02} INFO [exec-{}] com.shop.Health - check {} ok in {}ms",
                i % 60,
                i % 9,
                i,
                i % 40
            )
        } else {
            format!(
                "10.0.{}.{} - - [01/May/2026:10:00:{:02} +0000] \"GET /api/items/{i} HTTP/1.1\" 200 {}",
                i % 256,
                i % 250,
                i % 60,
                i % 5000
            )
        }
    });
    assert_needles(&analyze(log.as_bytes()), 2000);
}

/// Unique garbage fills every template slot before the errors arrive.
#[test]
fn needles_survive_a_full_template_table() {
    let word = |mut n: usize| {
        let mut w = String::new();
        for _ in 0..6 {
            w.push((b'g' + (n % 19) as u8) as char);
            n /= 19;
        }
        w
    };
    let log = haystack(60_000, |i| {
        let mut s = String::from("INFO");
        for k in 0..4 + i % 20 {
            let _ = write!(s, " {}", word(i * 7919 + k * 104_729));
        }
        s
    });
    let r = analyze(log.as_bytes());
    assert!(r.templates.len() <= 5000 + 7, "{}", r.templates.len());
    assert_needles(&r, 2000);
    let counted: u64 = r.templates.iter().map(|t| t.count).sum();
    assert_eq!(counted, r.events, "overflowing events must still be counted");
}

#[test]
fn stack_traces_stay_in_one_event() {
    // file, events, text expected in the head or stack of the error event
    let cases: [(&str, u64, &[&str]); 5] = [
        (
            "java.log",
            3,
            &["OrderException: payment", "Caused by: org.postgresql", "Detail: Process", "21 common frames"],
        ),
        ("python.log", 3, &["KeyError: 'user:42'", "During handling", "app.errors.ProfileMissing: 42"]),
        ("go.log", 3, &["[signal SIGSEGV", "goroutine 34", "handleOrder", "goroutine 1 [IO wait]", "exit status 2"]),
        (
            "node.log",
            3,
            &["orders.js:42", "TypeError: Cannot", "computeTotal", "code: 'E_TOTAL'", "cart is empty", "Node.js v22"],
        ),
        ("rust.log", 3, &["PoolTimedOut", "stack backtrace", "api::orders::create", "note: run with"]),
    ];
    for (file, events, wants) in cases {
        let r = analyze(&fixture(file));
        assert_eq!(r.events, events, "{file}: {:#?}", r.templates);
        let t = &r.templates[0];
        assert!(t.level >= Level::Error, "{file}");
        let all = format!("{}\n{}", t.sample, t.stack);
        for w in wants {
            assert!(all.contains(w), "{file}: {w:?} missing in\n{all}");
        }
    }
}

#[test]
fn other_languages_keep_their_traces() {
    let cases = [
        (
            "dotnet",
            "Unhandled exception. System.InvalidOperationException: no stock\n ---> System.TimeoutException: db\n   at Shop.Db.Query() in /src/Db.cs:line 12\n   --- End of inner exception stack trace ---\n   at Shop.Orders.Place() in /src/Orders.cs:line 40\n",
        ),
        (
            "ruby",
            "/app/order.rb:12:in `place': no stock (RuntimeError)\n\tfrom /app/order.rb:30:in `run'\n\tfrom /app/main.rb:3:in `<main>'\n",
        ),
        (
            "php",
            "PHP Fatal error:  Uncaught RuntimeException: no stock in /app/order.php:12\nStack trace:\n#0 /app/main.php(3): place()\n#1 {main}\n  thrown in /app/order.php on line 12\n",
        ),
    ];
    for (name, trace) in cases {
        let r = analyze(format!("INFO start\n{trace}INFO end\n").as_bytes());
        assert_eq!(r.events, 3, "{name}: {:#?}", r.templates);
        let t = &r.templates[0];
        assert!(t.level >= Level::Error, "{name}: {:?}", t.level);
        assert_eq!(1 + t.stack.lines().count(), trace.lines().count(), "{name}");
    }
}

/// Container runtimes stamp every physical line.
#[test]
fn stamped_stack_traces_stay_in_one_event() {
    let mut log = String::new();
    for (i, l) in String::from_utf8(fixture("java.log")).unwrap().lines().enumerate() {
        let _ = writeln!(log, "2026-05-01T10:00:00.{i:09}Z stderr F {l}");
    }
    let r = analyze(log.as_bytes());
    assert_eq!(r.events, 3, "{:#?}", r.templates);
    // kubectl logs --timestamps and GitHub Actions
    let r = analyze(log.replace("stderr F ", "").as_bytes());
    assert_eq!(r.events, 3, "{:#?}", r.templates);
    assert_eq!(r.templates[0].level, Level::Error);
}

#[test]
fn same_message_with_different_causes_is_two_templates() {
    let log = "2026-05-01 10:00:00 ERROR request failed\njava.io.IOException: a\n\tat a.B.c(B.java:1)\n2026-05-01 10:00:01 ERROR request failed\njava.lang.NullPointerException\n\tat a.B.d(B.java:9)\n";
    assert_eq!(analyze(log.as_bytes()).templates.len(), 2);
}

#[test]
fn diff_puts_new_and_surging_templates_first() {
    let mut base = String::new();
    let mut incident = String::new();
    for i in 0..5000 {
        let t = format!("2026-05-01 10:{:02}:{:02}", i / 60 % 60, i % 60);
        for s in [&mut base, &mut incident] {
            let _ = writeln!(s, "{t} INFO request {i} served");
            if i % 7 == 0 {
                let _ = writeln!(s, "{t} ERROR known flaky job {i} failed");
            }
            if i % 500 == 0 {
                let _ = writeln!(s, "{t} WARN connection pool exhausted, waiting {i} ms");
            }
        }
        if i < 490 {
            let _ = writeln!(incident, "{t} WARN connection pool exhausted, waiting {i} ms");
        }
        if i % 1000 == 3 {
            let _ = writeln!(incident, "{t} ERROR certificate for upstream expired");
        }
        if i == 4000 {
            let _ = writeln!(incident, "{t} ERROR replica lag exceeds limit");
        }
        if i % 10 == 0 {
            let _ = writeln!(incident, "{t} INFO feature flag refreshed");
        }
    }
    let r = diff(&base, &incident);
    let top: Vec<&str> = r.templates.iter().take(3).map(|t| t.template.as_str()).collect();
    for want in ["certificate", "replica lag", "pool exhausted"] {
        assert!(top.iter().any(|t| t.contains(want)), "{want} not in the top 3: {top:?}");
    }
    let surge = r.templates.iter().find(|t| t.template.contains("pool")).unwrap();
    assert!(matches!(surge.change, Some(Change::Surge(x)) if x > 45.0 && x < 55.0), "{:?}", surge.change);
    assert!(!r.templates.iter().any(|t| t.template.contains("flaky")), "unchanged errors are noise");
}

#[test]
fn identical_logs_have_no_diff() {
    let log = String::from_utf8(fixture("java.log")).unwrap();
    let r = diff(&log, &log);
    assert!(r.templates.is_empty());
    assert!(render(&r, 500, Format::Markdown).contains("No new or surging"));
    assert!(diff("", &log).is_diff);
}

/// The promise of --max-tokens, checked with real tokenizers.
#[test]
fn output_never_exceeds_the_budget() {
    let mut logs: Vec<(String, Vec<u8>)> = Vec::new();
    for f in [
        "java.log",
        "python.log",
        "go.log",
        "node.log",
        "rust.log",
        "app.ndjson",
        "syslog.log",
        "nginx.log",
        "broken-utf8.log",
    ] {
        logs.push((f.into(), fixture(f)));
    }
    let mut many = |name: &str, line: &dyn Fn(u64) -> String| {
        let body: Vec<String> = (0..400).map(line).collect();
        logs.push((name.into(), body.join("\n").into_bytes()));
    };
    let mix = |i: u64| i.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (i << 7);
    let word =
        move |i: u64| format!("{:x}", mix(i)).chars().map(|c| ((c as u8 % 26) + b'a') as char).collect::<String>();
    many("chinese", &|i| format!("ERROR 資料庫連線逾時：{} 使用者登入失敗，權限不足 {}", word(i), word(i * 3)));
    many("hex", &|i| format!("ERROR {} {:016x}{:016x}", word(i), mix(i), mix(i + 1)));
    many("symbols", &|i| format!("ERROR {} {{}}[]()<>!@#$%^&*~`|\\ ✅❌🚀 {}", word(i), "=-".repeat(i as usize % 30)));
    many("json", &|i| {
        format!(r#"{{"level":"error","msg":"{} fails","a":"{}","b":[1,2],"c":null}}"#, word(i), word(i + 9))
    });
    many("paths", &|i| format!("ERROR at C:\\Users\\{}\\x.dll /var/{}/{}.so", word(i), word(i + 1), word(i + 2)));
    for (name, log) in &logs {
        let r = analyze(log);
        for max in [0, 1, 10, 20, 50, 100, 300, 1000, 4000] {
            for format in [Format::Markdown, Format::Text, Format::Json] {
                let out = render(&r, max, format);
                let n = real_tokens(&out);
                assert!(n <= max, "{name} {format:?}: {n} > {max}\n{out}");
                if format == Format::Json && max >= 10 {
                    serde_json::from_str::<serde_json::Value>(&out)
                        .unwrap_or_else(|e| panic!("{name} {max}: {e}\n{out}"));
                }
            }
        }
    }
}

#[test]
fn budget_is_put_to_use() {
    let log: String = (0..3000)
        .map(|i| {
            format!(
                "ERROR {} broke\n",
                "abcdefghij".repeat(1 + i % 3).chars().skip(i % 11).step_by(1 + i % 7).collect::<String>()
            )
        })
        .collect();
    let r = analyze(log.as_bytes());
    let out = render(&r, 1500, Format::Markdown);
    assert!(real_tokens(&out) > 900, "only {} tokens", real_tokens(&out));
}

#[test]
fn json_fields_are_understood() {
    let r = analyze(&fixture("app.ndjson"));
    let find = |s: &str| r.templates.iter().find(|t| t.sample.contains(s)).unwrap_or_else(|| panic!("{s}"));
    let t = find("checkout failed");
    assert_eq!(t.level, Level::Error);
    assert!(t.sample.contains("card_declined") && t.stack.contains("pay.js:31") && t.fields.contains("orderId=991"));
    assert_eq!(find("slow query").level, Level::Warn);
    assert!(find("status=503").first_seen.is_some());
    assert_eq!(find("disk full").level, Level::Error);
    assert_eq!(find("cut off").level, Level::Error);
}

#[test]
fn min_level_filters() {
    let r = analyze_with(&fixture("app.ndjson"), Config { min_level: Some(Level::Warn), ..Config::default() });
    assert!(r.templates.iter().all(|t| t.level >= Level::Warn));
    assert_eq!(r.events, 6);
}

#[test]
fn bursts_are_located() {
    let mut log = String::new();
    for m in 0..60 {
        for s in 0..60 {
            let _ = writeln!(log, "2026-05-01 10:{m:02}:{s:02} INFO tick");
            if m == 42 {
                let _ = writeln!(log, "2026-05-01 10:{m:02}:{s:02} WARN queue is backing up");
            }
        }
    }
    let r = analyze(log.as_bytes());
    let t = &r.templates[0];
    assert!(t.template.contains("queue"));
    let (at, _) = t.peak.expect("a burst");
    let start = r.time_range.unwrap().0;
    assert!(((at - start) / 60_000 - 42).abs() <= 1);
}

/// An outage whose cause is an INFO event on one host shortly before it.
fn outage() -> String {
    let mut log = String::new();
    for i in 0..6000 {
        let t = format!("2026-05-01T10:{:02}:{:02}.{:03}Z", i / 300, i / 5 % 60, i % 5 * 200);
        let host = ["web-a", "web-b", "web-c"][i % 3];
        let (level, rest) = match i {
            1000 | 2000 => ("info", r#""msg":"config reloaded","changed":{}"#.to_string()),
            2990 => ("info", r#""msg":"config reloaded","changed":{"pool.max":{"from":50,"to":5}}"#.to_string()),
            3000.. if i % 3 == 0 => {
                ("error", format!(r#""msg":"pool timeout after {}ms","upstream":"db-2""#, i % 7 + 30))
            }
            _ => ("info", format!(r#""msg":"done","upstream":"db-{}","took_ms":{}"#, i % 5, 10 + i / 20)),
        };
        let _ = writeln!(log, r#"{{"time":"{t}","level":"{level}","host":"{host}",{rest}}}"#);
    }
    log
}

#[test]
fn the_change_before_an_outage_is_shown() {
    let r = analyze(outage().as_bytes());
    let t = &r.templates[1];
    assert!(t.before_onset.is_some() && t.template.contains("config reloaded"), "{t:?}");
    assert_eq!(r.onset.unwrap().rem_euclid(3_600_000), 600_000);
    for format in [Format::Markdown, Format::Text, Format::Json] {
        let out = render(&r, 800, format);
        assert!(out.contains("pool.max") && out.contains("line 2991"), "{out}");
    }
}

#[test]
fn concentration_and_trends_are_stated() {
    let out = render(&analyze(outage().as_bytes()), 2000, Format::Text);
    assert!(out.contains("all from host web-a (33% of all events)"), "{out}");
    assert!(out.contains("all from upstream db-2"), "{out}");
    assert!(out.contains("took_ms 10..") && out.contains("rising from avg"), "{out}");
    // Evenly spread values are no finding.
    let even =
        render(&analyze(outage().replace("web-a", "web-b").replace("web-c", "web-b").as_bytes()), 2000, Format::Text);
    assert!(!even.contains("from host"), "{even}");
}

#[test]
fn few_values_are_listed_and_many_become_a_range() {
    let log: String =
        (0..90).map(|i| format!("WARN retry {} of 3 for shard s{}, waited {}ms\n", i % 3 + 1, i % 2, i)).collect();
    let mut r = analyze(log.as_bytes());
    r.original = None;
    let out = render(&r, 2000, Format::Text);
    assert!(out.contains("retry 1 x30, 2 x30, 3 x30"), "{out}");
    assert!(out.contains("waited 0..89ms"), "{out}");
}

fn stamp(s: usize) -> String {
    format!("2026-05-01 {:02}:{:02}:{:02}", 10 + s / 3600, s / 60 % 60, s % 60)
}

/// Requests in plain text. One path takes `slow` milliseconds.
fn requests(slow: usize) -> String {
    let mut log = String::new();
    for i in 0..4000 {
        let path = ["/cart", "/reco", "/login"][i % 3];
        let ms = if path == "/reco" { slow } else { 30 } + i % 11;
        let _ = writeln!(log, "{} INFO [http-{}] Access - GET {path} 200 {ms}ms user={}", stamp(i), i % 9, i * 7919);
    }
    log
}

/// The same messages as often as before can still be the incident.
#[test]
fn diff_compares_values() {
    let r = diff(&requests(40), &requests(950));
    let s = &r.templates[0].shifts;
    assert!(s.len() == 1 && s[0].only.contains("/reco"), "{s:?}");
    assert!((40.0..52.0).contains(&s[0].baseline) && (940.0..970.0).contains(&s[0].incident), "{s:?}");
    for format in [Format::Markdown, Format::Text, Format::Json] {
        assert!(render(&r, 500, format).contains("(21x) for GET /reco"), "{}", render(&r, 500, format));
    }
    // JSON logs too, across units.
    let json = |ms: &str| format!("{{\"level\":\"info\",\"msg\":\"done\",\"took\":\"{ms}\"}}\n").repeat(50);
    let r = diff(&json("40ms"), &json("1.2s"));
    assert!(render(&r, 500, Format::Text).contains("took avg 40ms -> 1200ms (30x)"));
    // One slow request is not a trend, and neither is a different mix.
    let mut one = requests(40);
    one += &format!("{} INFO [http-1] Access - GET /cart 200 90000ms user=1\n", stamp(4000));
    assert!(diff(&requests(40), &one).templates.is_empty());
}

#[test]
fn diff_names_new_values() {
    let log = |key: &str, build: &str| {
        format!("INFO starting build {build}\n") + &format!("INFO signed with key={key} ok\n").repeat(200)
    };
    let out = render(&diff(&log("v6", "2026.4.1-2"), &log("v7", "2026.5.1-1")), 500, Format::Text);
    assert!(out.contains("key=v7 x200") && out.contains("2026.5.1-1 (was 2026.4.1-2)"), "{out}");
}

/// `tenant=t-733` is a name. A range of tenant numbers says nothing.
#[test]
fn logfmt_fields_are_broken_down() {
    let mut log = String::new();
    for i in 0..6000 {
        let (tenant, path, ms) = if i % 9 == 0 { (733, "/export", 6000) } else { (100 + i % 4, "/items", 20) };
        let _ = writeln!(
            log,
            "time={}Z level=info msg=request tenant=t-{tenant} path={path} dur={}ms",
            stamp(i).replace(' ', "T"),
            ms + i % 13
        );
    }
    let out = render(&analyze(log.as_bytes()), 600, Format::Text);
    assert!(out.contains("t-733 x667") && out.contains("tenant=t-733") && out.contains("ms otherwise"), "{out}");
    assert!(!out.contains("100..733"), "{out}");
}

#[test]
fn a_recurring_job_is_named() {
    let mut log = String::new();
    for i in 0..9000u64 {
        let id = if i % 400 == 200 { 7 } else { i.wrapping_mul(0x9E37_79B9_7F4A_7C15) };
        let _ = writeln!(
            log,
            "{} INFO Task render[{:08x}-55aa-4d0e-a1c3-{:012x}] received",
            stamp(i as usize),
            id >> 32,
            id & 0xffff_ffff
        );
    }
    let out = render(&analyze(log.as_bytes()), 600, Format::Text);
    assert!(out.contains("keeps coming back: 00000000-55aa-4d0e-a1c3-000000000007 x"), "{out}");
}

#[test]
fn tools_have_their_own_ways_to_say_error() {
    for (line, level) in [
        ("v0.ts(2,48): error TS2339: Property 'name' does not exist on type 'User'.", Level::Error),
        ("Foo.cs(12,5): error CS0103: The name 'x' does not exist [/src/a.csproj]", Level::Error),
        ("Foo.cs(12,5): warning CS0168: The variable 'e' is never used", Level::Warn),
        ("src/a.cpp:3:5: error: 'x' was not declared", Level::Error),
        ("./main.go:12:3: undefined: handler", Level::Error),
        ("make: *** [Makefile:5: m3.o] Error 1", Level::Error),
        ("make[2]: *** No rule to make target 'x'.  Stop.", Level::Error),
        ("make: Target 'app' not remade because of errors.", Level::Error),
        ("  12:5  error  'x' is not defined  no-undef", Level::Error),
        ("  12:5  warning  Unexpected console statement  no-console", Level::Warn),
        ("[2026-12-24 09:00:00,505: ERROR/MainProcess] Task failed", Level::Error),
        ("[2026-12-24 09:00:00,505: INFO/ForkPoolWorker-8] Task done", Level::Info),
        ("make: Nothing to be done for 'all'.", Level::Unknown),
        ("main.go:12: loaded fixture", Level::Unknown),
        ("GET /error/TS1: ok", Level::Unknown),
    ] {
        assert_eq!(analyze(line.as_bytes()).templates[0].level, level, "{line}");
    }
    // ESLint prints the file name once, above its findings.
    let lint = "/app/a.js\n  12:5  error  'x' is not defined  no-undef\n  14:5  error  Bad  no-undef\n";
    let r = analyze_with(lint.as_bytes(), Config { min_level: Some(Level::Error), ..Config::default() });
    assert_eq!(r.templates.iter().map(|t| t.count).sum::<u64>(), 2);
    assert!(r.templates[0].sample.starts_with("/app/a.js:12:5"), "{:?}", r.templates[0]);
}

/// Errors that were there all day are not the incident, and a panic is.
#[test]
fn background_noise_ranks_below_what_went_wrong() {
    let mut log = String::new();
    for i in 0..7200 {
        let _ = writeln!(log, "{} INFO tick", stamp(i));
        if i % 15 == 0 {
            let _ = writeln!(log, "{} ERROR statsd flush failed", stamp(i));
        }
        if i == 5000 {
            let _ = writeln!(log, "{} INFO applied remote config revision 418", stamp(i));
        }
        if i > 5400 && i % 40 == 0 {
            let _ = writeln!(log, "{} ERROR disk is read-only", stamp(i));
        }
        if i == 7000 {
            let _ = writeln!(log, "{} PANIC: could not write", stamp(i));
        }
    }
    let r = analyze(log.as_bytes());
    let order: Vec<&str> = r.templates.iter().map(|t| &t.sample[..]).collect();
    let at = |s: &str| order.iter().position(|o| o.contains(s)).unwrap_or(99);
    assert!(at("could not write") == 0, "{order:?}");
    assert!(at("read-only") < at("statsd") && at("revision 418") < at("statsd"), "{order:?}");
    let out = render(&r, 1000, Format::Markdown);
    assert!(out.contains("### 1. FATAL x1") && out.contains("7m20s before errors began"), "{out}");
}

#[test]
fn lists_of_different_lengths_are_one_template() {
    let list = |n: usize| (0..n).map(|i| (19_000 + i).to_string()).collect::<Vec<_>>().join(", ");
    let log: String =
        (2..22).map(|n| format!("ERROR Process holding the lock: 1. Wait queue: {}.\n", list(n))).collect();
    assert_eq!(analyze(log.as_bytes()).templates.len(), 1);
}

/// What the excerpt shows is not printed again below it, and passed tests stay out.
#[test]
fn ci_failures_are_shown_once() {
    let mut log = String::new();
    for i in 0..300 {
        let _ =
            writeln!(log, "=== RUN   TestCase{i}\n    a_test.go:3: loaded fixture {i}\n--- PASS: TestCase{i} (0.00s)");
    }
    log += "=== RUN   TestTotal\n    a_test.go:9: got 114, want 115\n--- FAIL: TestTotal (0.00s)\nFAIL\n";
    let out = render(&analyze(log.as_bytes()), 1000, Format::Text);
    assert_eq!(out.matches("got 114, want 115").count(), 1, "{out}");
    assert_eq!(out.matches("FAIL: TestTotal").count(), 1, "{out}");
    let excerpt = &out[..out.find("\n1. ").unwrap_or(out.len())];
    assert!(!excerpt.contains("loaded fixture") && !out.contains("REDACTED"), "{out}");
}

#[test]
fn the_time_zone_is_stated() {
    let text = |t: &str| render(&analyze(format!("{t} ERROR a\n").repeat(3000).as_bytes()), 400, Format::Text);
    assert!(text("2026-05-01T19:00:00+09:00").contains("2026-05-01 10:00:00 to 10:00:00 (UTC)"));
    assert!(text("2026-05-01 10:00:00,123").contains("(as written in the log, which names no time zone)"));
}

#[test]
fn small_logs_are_printed_as_they_are() {
    let log = "building\n  Compiling a v1\nerror[E0425]: cannot find value `x`\n --> src/a.rs:1:2\n  |\n1 | x\n  | ^ not found\ntoken=abcdef1\n";
    let r = analyze(log.as_bytes());
    assert_eq!(render(&r, 1000, Format::Text), log.replace("abcdef1", "<REDACTED>"));
    assert!(render(&r, 1000, Format::Json).contains("\"templates\""));
    // A filter asks for a selection.
    let warn = analyze_with(log.as_bytes(), Config { min_level: Some(Level::Error), ..Config::default() });
    assert!(!render(&warn, 1000, Format::Text).contains("building"));
}

/// The explanation of a build failure spans lines that carry no level.
#[test]
fn console_output_keeps_failures_whole_and_in_order() {
    let mut log: String = (0..3000).map(|i| format!("tests/test_a.py::test_{i} PASSED [{:3}%]\n", i / 30)).collect();
    let failure = "____ test_tax ____\n\n    def test_tax():\n>       assert tax(\"FR\") == 20\n\nE       KeyError: 'FR'\n\ntax.py:8: KeyError\n";
    log += "=== FAILURES ===\n";
    log += failure;
    log += "=== 1 failed, 3000 passed ===\n";
    for format in [Format::Markdown, Format::Json] {
        let out = render(&analyze(log.as_bytes()), 700, format);
        assert!(real_tokens(&out) <= 700);
        let mut at = 0;
        for want in
            ["FAILURES", "test_tax ____", "def test_tax", "assert tax(", "KeyError: 'FR'", "tax.py:8", "1 failed, 3000"]
        {
            at += out[at..].find(want).unwrap_or_else(|| panic!("{want} missing or out of order in\n{out}"));
        }
    }
}

#[test]
fn sections_are_numbered_in_reading_order() {
    let mut log = String::new();
    for i in 0..400 {
        let _ = writeln!(
            log,
            "2026-05-01 10:00:00 ERROR kind{} {} broke\n\tat a.b{}(c.java:1)",
            i % 40,
            "x".repeat(i % 40),
            i % 40
        );
    }
    let out = render(&analyze(log.as_bytes()), 1500, Format::Markdown);
    let numbers: Vec<usize> =
        out.lines().filter_map(|l| l.strip_prefix("### ")?.split('.').next()?.parse().ok()).collect();
    assert!(numbers.len() > 3);
    assert!(numbers.iter().copied().eq(1..=numbers.len()), "{numbers:?}");
}

#[test]
fn reports_name_the_file_when_there_are_several() {
    let mut a = Analyzer::new(Config::default());
    a.feed_named(&b"INFO ok\nERROR first\n"[..], Side::Incident, "a.log").unwrap();
    a.feed_named(&b"INFO ok\nINFO ok\nERROR second\n"[..], Side::Incident, "b.log").unwrap();
    let mut r = a.finish();
    r.original = None;
    let out = render(&r, 2000, Format::Text);
    assert!(out.contains("a.log:2") && out.contains("b.log:3"), "{out}");
}

/// The last event of an input has a time like any other.
#[test]
fn a_final_crash_inherits_the_time_of_the_line_before() {
    let r =
        analyze(b"2026-05-01 10:00:00 INFO ok\n2026-05-01 10:00:09 INFO ok\npanic: boom\n\ngoroutine 1 [running]:\n");
    assert!(r.templates.iter().any(|t| t.template.contains("boom") && t.first_seen == r.time_range.map(|x| x.1)));
}

/// Each writer has its own way to state time and level. A log that it does not
/// know must not look like a log without errors.
#[test]
fn log_writers_are_recognized() {
    type Line = fn(usize, &str, &str) -> String;
    fn at(s: usize) -> String {
        format!("{:02}:{:02}:{:02}", 10 + s / 3600, s / 60 % 60, s % 60)
    }
    let writers: [(&str, bool, Line); 16] = [
        ("laravel", true, |s, l, m| format!("[2026-05-01 {}] production.{l}: {m}", at(s))),
        ("ruby logger", true, |s, l, m| format!("{}, [2026-05-01T{}.123456 #41] {l:>5} -- : {m}", &l[..1], at(s))),
        ("mongodb", true, |s, l, m| {
            let head = format!("{{\"t\":{{\"$date\":\"2026-05-01T{}.123+00:00\"}},\"s\":\"{}\"", at(s), &l[..1]);
            format!("{head},\"c\":\"STORAGE\",\"id\":22943,\"ctx\":\"conn7\",\"msg\":\"{m}\"}}")
        }),
        ("redis", true, |s, l, m| {
            let sign = if l == "ERROR" { '#' } else { '*' };
            format!("1:M 01 May 2026 {}.123 {sign} {m}", at(s))
        }),
        ("apache 2.2", true, |s, l, m| {
            let l = if l == "INFO" { "notice" } else { "error" };
            format!("[Fri May 01 {} 2026] [{l}] {m}", at(s))
        }),
        ("apache 2.4", true, |s, l, m| {
            let l = if l == "INFO" { "mpm_event:notice" } else { "core:error" };
            format!("[Fri May 01 {}.123456 2026] [{l}] [pid 41:tid 7] {m}", at(s))
        }),
        ("process id", true, |s, l, m| format!("Fri May 01 {} 2026 [9001]:[{l}] {m}", at(s))),
        ("process id, apart", true, |s, l, m| format!("2026-05-01 {} [9001] [{l}] {m}", at(s))),
        ("logback", true, |s, l, m| format!("2026-05-01 {}.123 [main] {l:<5} shop.Svc - {m}", at(s))),
        ("node and thread", true, |s, l, m| format!("[2026-05-01T{}][node-1][http-nio-8][{l}] {m}", at(s))),
        ("lower case", true, |s, l, m| format!("2026-05-01 {} [pool 7]: [{}] {m}", at(s), l.to_lowercase())),
        // Nothing tells the day from the year, but the level is clear.
        ("spark", false, |s, l, m| format!("26/05/01 {} {l} shop.Svc: {m}", at(s))),
        ("hadoop, old", false, |s, l, m| format!("260501 {} 148 {l} shop.Svc: {m}", at(s).replace(':', ""))),
        ("android", true, |s, l, m| format!("05-01 {}.123  1412  1460 {} ShopSvc: {m}", at(s), &l[..1])),
        ("android, brief", false, |_, l, m| format!("{}/ShopSvc( 1412): {m}", &l[..1])),
        (".net", false, |_, l, m| format!("{}: Shop.Worker[0]\n      {m}", if l == "ERROR" { "fail" } else { "info" })),
    ];
    for (name, timed, line) in writers {
        let mut log = String::new();
        for i in 0..2000 {
            let _ = writeln!(log, "{}", line(i, "INFO", &format!("handled order {} in {} ms", i * 7919, i % 50)));
            if i > 1000 && i % 20 == 0 {
                let _ = writeln!(log, "{}", line(i, "ERROR", &format!("cannot save order: disk is full, sku {i}")));
            }
        }
        for min_level in [None, Some(Level::Error)] {
            let r = analyze_with(log.as_bytes(), Config { min_level, ..Config::default() });
            let errors = r.levels.iter().find(|l| l.0 == Level::Error).map_or(0, |l| l.1);
            assert_eq!(errors, 49, "{name}: {:?}", r.levels);
            assert_eq!(r.time_range.is_some(), timed, "{name}");
            assert!(r.excerpt.is_empty(), "{name} was taken for build output");
            assert!(r.templates[0].template.contains("disk is full"), "{name}: {:?}", r.templates[0]);
            assert!(!render(&r, 1000, Format::Text).contains("state no level"), "{name}");
        }
    }
}

#[test]
fn unknown_levels_are_admitted() {
    let log: String = (0..3000).map(|i| format!("[{i}] order {} was not saved to disk\n", i * 7919)).collect();
    let note = "3000 of 3000 events state no level";
    for min_level in [None, Some(Level::Error)] {
        let r = analyze_with(log.as_bytes(), Config { min_level, ..Config::default() });
        for format in [Format::Markdown, Format::Text, Format::Json] {
            assert!(render(&r, 1000, format).contains(note), "{}", render(&r, 1000, format));
        }
    }
    let known = analyze("2026-05-01 10:00:00 INFO fine\n".repeat(3000).as_bytes());
    assert!(!render(&known, 1000, Format::Text).contains("state no level"));
}

/// An access log entry has fields of its own at the end. The reason of a failure is often there.
#[test]
fn access_logs_keep_their_extra_fields() {
    let mut envoy = String::new();
    let mut nginx = String::new();
    for i in 0..2000 {
        let bad = i > 1200 && i % 10 == 0;
        let (status, flags) = match bad {
            true => ("503", "UF,URX upstream_reset_before_response_started{connection_timeout}"),
            false => ("200", "- via_upstream"),
        };
        let time = &stamp(i)[11..];
        let _ = writeln!(
            envoy,
            "[2026-05-01T{time}.118Z] \"POST /v2/reserve HTTP/2\" {status} {flags} - \"-\" 211 0 {} 1 \"10.8.0.166:8080\" zone=az{}",
            i % 90,
            if bad { 4 } else { i % 3 }
        );
        let _ = writeln!(
            nginx,
            "10.0.0.{} - - [01/May/2026:{time} +0000] \"GET /cart HTTP/1.1\" {status} 512 \"-\" \"Mozilla/5.0 (X11; Linux x86_64) {}\" \"{}\"",
            i % 250,
            "AppleWebKit/537.36 ".repeat(8),
            if bad { "cache-node-7" } else { "cache-node-1" }
        );
    }
    let out = render(&analyze(envoy.as_bytes()), 1000, Format::Text);
    for want in ["UF,URX", "upstream_reset_before_response_started{connection_timeout}", "zone=az4"] {
        assert!(out.contains(want), "{want} missing in {out}");
    }
    let out = render(&analyze(nginx.as_bytes()), 1000, Format::Text);
    assert!(out.contains("cache-node-7"), "{out}");
}

/// `seconds` of orders, one message per region and `every` seconds, and a nightly job.
fn shop(seconds: usize, every: usize, regions: &[&str], extra: &str) -> String {
    let mut log = format!("{} INFO db pool ready size=50 timeout=30s\n", stamp(0));
    for s in (0..seconds).step_by(every) {
        let (region, amount) = (regions[s / every % regions.len()], s * 7919 % 300);
        let _ = writeln!(log, "{} INFO order placed region={region} amount={amount}", stamp(s));
        if s % (every * 40) == 0 {
            let _ = writeln!(log, "{} WARN slow reply from cache after {} ms", stamp(s), 200 + amount);
        }
    }
    log + extra
}

/// What is missing can be the incident, and "nothing changed" is a claim.
#[test]
fn diff_sees_what_is_missing() {
    let regions = ["us", "eu", "jp"];
    let backup = format!("{} INFO backup finished chunks=60\n", stamp(3500));
    let base = shop(3600, 1, &regions, &backup);
    let text = |now: &str| render(&diff(&base, now), 1000, Format::Text);
    let quiet = "No new or surging templates";

    // As many regions and the same time, a twentieth of the orders.
    let out = text(&shop(3600, 20, &regions, &backup));
    assert!(out.contains("Traffic fell") && out.contains("DROP to 1/20 (baseline 3600)"), "{out}");
    let json = render(&diff(&base, &shop(3600, 20, &regions, &backup)), 1000, Format::Json);
    assert!(json.contains("Traffic fell") && json.contains("\"drop\""), "{json}");

    let out = text(&shop(3600, 1, &["us"], &backup));
    assert!(out.contains("region=eu gone (was x1200 of 3600)") && out.contains("region=jp gone"), "{out}");

    let out = text(&shop(3600, 1, &regions, ""));
    assert!(out.contains("GONE (baseline 1)") && out.contains("backup finished"), "{out}");

    let out = text(&shop(3600, 1, &regions, &backup).replace("size=50", "size=5"));
    assert!(out.contains("size=5 (was 50)"), "{out}");

    let out = text(&shop(3600, 1, &["us", "eu", "jp", "br"], &backup));
    assert!(out.contains("not in the baseline: region=br"), "{out}");

    // Nothing happened, or the second log is only shorter.
    for now in [base.clone(), shop(3600, 1, &["jp", "us", "eu"], &backup), shop(1200, 1, &regions, "")] {
        let out = text(&now);
        assert!(out.contains(quiet) && !out.contains("Traffic"), "{out}");
        assert!(out.contains("Not compared:"), "{out}");
    }
}

/// One line from another day must not turn into a statement about traffic.
#[test]
fn a_line_with_a_wrong_clock_does_not_change_the_traffic() {
    let regions = ["us", "eu", "jp"];
    let (full, few) = (shop(3600, 1, &regions, ""), shop(3600, 20, &regions, ""));
    for odd in ["2026-05-01 15:00:00", "2026-05-02 11:00:00", "2026-04-30 01:00:00"] {
        let with = |log: &str| {
            let line = format!("{odd} INFO order placed region=us amount=7\n");
            if odd < "2026-05" {
                line + log
            } else {
                log.to_string() + &line
            }
        };
        let out = render(&diff(&full, &with(&full)), 1000, Format::Text);
        assert!(
            !out.contains("Traffic") && out.contains("event of the incident log: an outage or a wrong clock"),
            "{out}"
        );
        for (a, b) in [(with(&full), few.clone()), (full.clone(), with(&few)), (with(&full), with(&few))] {
            let out = render(&diff(&a, &b), 1000, Format::Text);
            assert!(out.contains("Traffic fell") && out.contains("DROP to 1/20"), "{odd}: {out}");
        }
    }
}

/// Whether a clock was wrong or the system was down, the report must say what it
/// saw, and never that nothing disappeared. Each fix for one has broken the other.
#[test]
fn diff_never_hides_a_gap() {
    let regions = ["us", "eu", "jp"];
    let base = shop(3600, 1, &regions, "");
    let within = |from: usize, to: usize| -> String {
        let lines = base.lines().filter(|l| {
            let s = |r: std::ops::Range<usize>| l[r].parse::<usize>().unwrap();
            (from..to).contains(&((s(11..13) - 10) * 3600 + s(14..16) * 60 + s(17..19)))
        });
        lines.map(|l| format!("{l}\n")).collect()
    };
    let restart = |n: usize| within(3500, 3500 + n);
    for (name, log, want) in [
        (
            "down, a few lines after the restart",
            within(0, 300) + &restart(2),
            "before the last 2 events of the incident",
        ),
        ("down for most of the time", within(0, 300) + &restart(100), "Traffic fell"),
        ("down in the middle", within(0, 900) + &within(1800, 3600), "Nothing was logged for 15m"),
        ("down in the middle for a short time", within(0, 900) + &within(1200, 3600), "Nothing was logged for 5m"),
        ("down until the end", within(0, 300), "covers 4m59s, the baseline 59m59s"),
        ("one line, then down, then all", within(0, 1) + &within(3000, 3600), "after the first"),
    ] {
        for format in [Format::Text, Format::Markdown, Format::Json] {
            let out = render(&diff(&base, &log), 1000, format);
            assert!(out.contains(want), "{name}: {out}");
            assert!(!out.contains("none that dropped or disappeared"), "{name}: {out}");
        }
    }
    // The gap can be in the baseline, too, and an ordinary log has none.
    let out = render(&diff(&(within(0, 300) + &restart(2)), &base), 1000, Format::Text);
    assert!(out.contains("events of the baseline: an outage"), "{out}");
    let out = render(&diff(&base, &shop(3600, 1, &["jp", "us", "eu"], "")), 1000, Format::Text);
    assert!(out.contains("none that dropped") && !out.contains("Nothing was logged"), "{out}");
}

#[test]
fn a_moment_is_too_short_to_compare() {
    let now = format!("{} INFO order placed region=us amount=7\n", stamp(9)).repeat(60);
    let r = diff(&shop(3600, 1, &["us", "eu"], ""), &now);
    for format in [Format::Text, Format::Json] {
        let out = render(&r, 1000, format);
        assert!(!out.contains("infx") && !out.contains("\"ratio\": null") && !out.contains("SURGE"), "{out}");
        assert!(out.contains("cannot tell"), "{out}");
    }
}

/// Entries of one millisecond look like one message, and each can be an error.
#[test]
fn android_entries_of_one_millisecond_keep_their_level() {
    for start in ["- ", "\"", "'", "<", "} ", "] ", ") "] {
        let front = "05-01 10:00:00.123  1412  1460 E Shop: ";
        let log = format!("{front}first thing\n{front}{start}payment down\n");
        for min_level in [None, Some(Level::Error)] {
            let r = analyze_with(log.as_bytes(), Config { min_level, ..Config::default() });
            let t = r.templates.iter().find(|t| t.sample.contains("payment down")).expect(start);
            assert!(t.level == Level::Error && t.first_seen.is_some(), "{t:?}");
        }
    }
}

/// Without times, a shorter log and less traffic look the same.
#[test]
fn diff_does_not_guess_about_traffic_without_times() {
    let row = "INFO order placed\n";
    let out = render(&diff(&row.repeat(2000), &row.repeat(100)), 1000, Format::Text);
    assert!(out.contains("2000 baseline events, 100 incident events"), "{out}");
    assert!(!out.contains("Traffic") && out.contains("cannot tell"), "{out}");
}

/// A time without its date is useless in a log of several days.
#[test]
fn the_timeline_names_the_day() {
    let log = |minutes: u64| -> String {
        let mut s = String::new();
        for i in 0..2000 {
            let t = i * minutes * 60 / 2000 + 9 * 3600 + 420;
            let _ = write!(s, "2026-05-{:02} {:02}:{:02}:{:02} ", 1 + t / 86400, t / 3600 % 24, t / 60 % 60, t % 60);
            let _ = writeln!(s, "{}", if i % 40 == 0 { "ERROR disk full" } else { "INFO request served" });
        }
        s
    };
    let long = render(&analyze(log(4 * 24 * 60).as_bytes()), 4000, Format::Text);
    let line = long.lines().find(|l| l.starts_with("Errors per")).unwrap_or_else(|| panic!("{long}"));
    assert!(line.contains(": 05-01 09:07=") && line.contains(", 05-04 "), "{line}");
    let short = render(&analyze(log(180).as_bytes()), 4000, Format::Text);
    let line = short.lines().find(|l| l.starts_with("Errors per")).unwrap_or_else(|| panic!("{short}"));
    assert!(line.contains(": 09:07:00=") && !line.contains("05-01"), "{line}");
}

/// A pause is reported when nothing else in the log, or in the baseline, is like it.
#[test]
fn pauses_and_shorter_logs_are_reported() {
    let log = |skip: std::ops::Range<usize>, end: usize| -> String {
        let times = (0..end).step_by(7).filter(|t| !skip.contains(t));
        times.map(|t| format!("{} INFO request served in {}ms\n", stamp(t), t % 90)).collect()
    };
    let day = 13 * 3600;
    let (steady, down) = (log(0..0, day), log(30_000..30_900, day));
    for format in [Format::Markdown, Format::Text, Format::Json] {
        let out = render(&analyze(down.as_bytes()), 1000, format);
        assert!(out.contains("Nothing was logged for 15m"), "{out}");
        assert!(!render(&analyze(steady.as_bytes()), 1000, format).contains("Nothing was logged"));
        let out = render(&diff(&steady, &down), 1000, format);
        assert!(out.contains("Nothing was logged for 15m"), "{out}");
        let out = render(&diff(&steady, &log(0..0, day / 2)), 1000, format);
        assert!(out.contains("The incident log covers"), "{out}");
        assert!(!render(&diff(&steady, &log(0..0, day * 9 / 10)), 1000, format).contains("The incident log covers"));
    }
}

/// Two messages are 90% of the log, `errors` kinds of errors and 250 kinds of rare messages the rest.
fn service_log(events: usize, errors: usize) -> String {
    const WORDS: [&str; 16] = [
        "cache", "index", "shard", "lease", "queue", "batch", "image", "price", "stock", "order", "route", "coupon",
        "mirror", "ledger", "worker", "report",
    ];
    let word = |i: usize| WORDS[i % 16];
    let mut log = String::new();
    for i in 0..events {
        let _ = write!(log, "2026-05-01 {:02}:{:02}:{:02} ", 10 + i / 36_000, i / 600 % 60, i / 10 % 60);
        let _ = match i % 100 {
            0..45 => writeln!(log, "INFO inventory sync answered in {}ms", i * 7 % 90),
            45..90 => writeln!(log, "INFO heartbeat from node-{} accepted", i * 11 % 40),
            90 if i / 100 % 5 == 0 => {
                let k = i / 500 % errors.max(1);
                let level = if errors > 0 { "ERROR" } else { "INFO" };
                writeln!(
                    log,
                    "{level} {} {} cannot reach {} {}",
                    word(k),
                    word(k / 16 + 3),
                    word(k * 5 + 1),
                    word(k * 3)
                )
            }
            _ => {
                let k = (i / 100 * 9 + i % 100) % 250;
                let kind: String = (0..5).map(|n| word(k * (n * 2 + 1) + k / 16 * (n + 1)).to_string() + " ").collect();
                writeln!(log, "INFO {kind}{} moved in {i}us", ["now", "later", "early"][k % 3])
            }
        };
    }
    log
}

/// What most of the log consists of is in the report, but never instead of an error.
#[test]
fn bulk_messages_are_listed() {
    for (events, errors) in [(100_000, 8), (20_000, 40), (20_000, 0)] {
        let r = analyze(service_log(events, errors).as_bytes());
        let kinds = r.templates.iter().filter(|t| t.level == Level::Error).count();
        assert!(r.templates.len() > 200 && kinds == errors, "{} {kinds}", r.templates.len());
        for format in [Format::Markdown, Format::Text, Format::Json] {
            for max in [50, 200, 1000, 2000, 4000] {
                let out = render(&r, max, format);
                let n = real_tokens(&out);
                assert!(n <= max, "{n} > {max}: {out}");
                let bulk = out.contains("inventory sync answered") && out.contains("accepted");
                // Eight kinds fit into a thousand tokens together with the bulk. Forty do not.
                if max == 4000 || max >= 1000 && errors < 10 {
                    assert!(bulk, "{max} {errors}: {out}");
                }
                if max == 4000 {
                    let all: Vec<_> = r.templates.iter().filter(|t| t.level == Level::Error).collect();
                    assert!(all.iter().all(|t| out.contains(&t.template)), "{out}");
                }
            }
        }
    }
}

/// A long field is shortened or named. It never vanishes.
#[test]
fn long_json_fields_do_not_vanish() {
    let trace = format!("com.shop.OrderException: stock is gone\\n{}", "\\tat com.shop.A.b(A.java:1)\\n".repeat(30));
    let python = format!("Traceback (most recent call last):\\n{}KeyError: 'sku'", "  File x, line 1\\n".repeat(30));
    let list = format!("[{}1]", "1,".repeat(200));
    let line = |level: &str| {
        format!(
            r#"{{"level":"{level}","msg":"pay","order":7,"detail":"{trace}","py":"{python}","items":{list},"body":"{}"}}"#,
            "word ".repeat(100)
        )
    };
    for format in [Format::Markdown, Format::Text, Format::Json] {
        let mut r = analyze(line("error").as_bytes());
        (r.original, r.original_compact) = (None, None);
        let out = render(&r, 1000, format);
        for want in ["order=7", "OrderException: stock is gone …", "py=KeyError: 'sku' …", "word…", "not shown: items"]
        {
            assert!(out.contains(want), "{want}: {out}");
        }
        assert!(!out.contains("……") && !out.contains("… …"), "{out}");
        let mut r = analyze(line("info").as_bytes());
        (r.original, r.original_compact) = (None, None);
        let out = render(&r, 1000, format);
        assert!(out.contains("not shown: detail, py, items, body") && !out.contains("stock is gone"), "{out}");
    }
    // Many of them take no more than a line.
    let many: Vec<String> = (0..500).map(|i| format!("\"k{i}\":{list}")).collect();
    let r = analyze(format!("{{\"level\":\"error\",\"msg\":\"x\",{}}}", many.join(",")).as_bytes());
    let out = &r.templates[0].long_fields;
    assert!(out.contains("not shown: k0, k1,") && out.contains(" more") && out.len() < 200, "{out}");
}

/// The code of a reply says whether it failed, also when the reply is part of the message.
#[test]
fn values_of_json_in_the_message_are_counted() {
    let mut log = String::new();
    for i in 0..5000 {
        let (code, text) = match i % 100 {
            7 => (1170, "sold-out"),
            9 | 10 => (89, "expired"),
            _ => (0, "fine"),
        };
        let state = ["OPEN", "PAID"][i % 7 % 2];
        let _ = writeln!(
            log,
            r#"{} INFO [pool-{}] api - call order.pay returned {{"rc":{code},"note":"{text}","data":{{"state":"{state}","id":{}}}}} in {}ms"#,
            stamp(i / 10),
            i % 5,
            i * 7919,
            i % 90
        );
    }
    for format in [Format::Markdown, Format::Text, Format::Json] {
        let out = render(&analyze(log.as_bytes()), 1000, format);
        assert!(out.contains("rc 0 x4850, 89 x100, 1170 x50"), "{out}");
        assert!(out.contains("data.state OPEN x") && !out.contains("data.id"), "{out}");
    }
    // A diff sees a code that the baseline did not have.
    let calm: String = log.lines().filter(|l| !l.contains("1170")).map(|l| format!("{l}\n")).collect();
    let out = render(&diff(&calm.repeat(2), &log.replace(":89,", ":1170,")), 1000, Format::Text);
    assert!(out.contains("1170"), "{out}");
}

/// A report of the first few templates must not look like a report of the whole log.
#[test]
fn reports_say_how_much_they_cover() {
    let word =
        |i: usize| (0..6).map(|k| (b'a' + (i * 7919 + k * k * 31 + (i >> k)) as u8 % 26) as char).collect::<String>();
    let mut log = String::new();
    for i in 0..9000 {
        let k = if i % 2 == 0 { i / 2 % 40 } else { i % 300 };
        let _ = writeln!(
            log,
            "{} INFO {} {} {} {} moved {i}",
            stamp(i / 5),
            word(k),
            word(k + 7),
            word(k * 3),
            word(k * 5 + 2)
        );
    }
    let r = analyze(log.as_bytes());
    assert!(r.templates.len() > 100, "{}", r.templates.len());
    for max in [1000, 4000] {
        for format in [Format::Markdown, Format::Text] {
            let out = render(&r, max, format);
            let line = out.lines().find(|l| l.starts_with("This report covers")).unwrap_or_else(|| panic!("{out}"));
            // The number is what the omitted events leave.
            let left =
                out.split(" more templates (").nth(1).and_then(|s| s.split(' ').next()?.parse::<u64>().ok()).unwrap();
            let percent = (r.events - left) * 100 / r.events;
            assert!(line.contains(&format!("covers {percent}% of")), "{line} {left}");
            assert!(out.lines().position(|l| l == line).unwrap() < 5, "{out}");
        }
        let json: serde_json::Value = serde_json::from_str(&render(&r, max, Format::Json)).unwrap();
        let covered = json["covered_percent"].as_f64().unwrap();
        let left = json["omitted_events"].as_f64().unwrap();
        assert!((covered - (100.0 - left * 100.0 / r.events as f64)).abs() < 0.11, "{covered} {left}");
    }
    assert!(render(&r, 4000, Format::Text).contains(" The largest: INFO x"));
    // Everything is there, or it is a diff: nothing to say.
    let short = analyze("INFO request served in 5ms\n".repeat(9000).as_bytes());
    for out in [render(&short, 1000, Format::Text), render(&diff(&log, &log), 1000, Format::Text)] {
        assert!(!out.contains("This report covers"), "{out}");
    }
    // Errors that found no room are counted by kind.
    let errors = render(&analyze(service_log(20_000, 40).as_bytes()), 1000, Format::Text);
    assert!(errors.contains(" kinds of ERROR) did not fit"), "{errors}");
}

/// "Nothing was logged" is a claim about every line, also about those whose time is unknown.
#[test]
fn a_pause_with_lines_in_it_is_not_silence() {
    let line = |t: usize| format!("{} INFO request served\n", stamp(t));
    let log = |fill: &str| -> String {
        (0..5000).map(line).chain([fill.to_string()]).chain((6200..14_400).map(line)).collect()
    };
    let steady: String = (0..14_400).map(line).collect();
    let other: String =
        (0..900).map(|i| format!("01.05.2026 11:{:02}:{:02} INFO other\n", 24 + i / 60, i % 60)).collect();
    for (fill, count) in [("worker busy\n".repeat(900), 900), (other, 900), ("last words\n".into(), 1)] {
        for r in [analyze(log(&fill).as_bytes()), diff(&steady, &log(&fill))] {
            let out = render(&r, 1000, Format::Text);
            let want = format!("(lines without one: {count})");
            assert!(out.contains(&want) && !out.contains("Nothing was logged for"), "{out}");
        }
        // The newest line first, as cloud consoles export it.
        let newest: String = log(&fill).lines().rev().map(|l| format!("{l}\n")).collect();
        let out = render(&analyze(newest.as_bytes()), 1000, Format::Text);
        assert!(out.contains(&format!("(lines without one: {count})")), "{out}");
    }
    for r in [analyze(log("").as_bytes()), diff(&steady, &log(""))] {
        assert!(render(&r, 1000, Format::Text).contains("Nothing was logged for 20m"));
    }
}

/// A request and its reply can use the same names.
#[test]
fn two_objects_in_a_message_are_counted_apart() {
    let log: String = (0..1000).map(|i| format!("INFO req {{\"code\":1}} reply {{\"code\":{}}}\n", i % 2)).collect();
    let out = render(&analyze(log.as_bytes()), 1000, Format::Text);
    assert!(out.contains("code (2nd JSON) 0 x500, 1 x500") && !out.contains("x1500"), "{out}");
}

/// Words in brackets or capitals behind a time are not always a level.
#[test]
fn brackets_without_a_level_are_left_alone() {
    for text in [
        "[9001]: session closed",
        "[a][b][c][d][INFO] x",
        "[main] INFORM the user",
        "[9001] [info desk] closed",
        "[x[INFO] y",
    ] {
        let r = analyze(format!("2026-05-01 10:00:00 {text}\n").repeat(3000).as_bytes());
        assert_eq!(r.levels, [(Level::Unknown, 3000)], "{text}");
    }
    // What the line states counts more than its words.
    let r = analyze("2026-05-01 10:00:00 [7]:[INFO] retry failed jobs\n".repeat(3000).as_bytes());
    assert_eq!(r.levels, [(Level::Info, 3000)]);
}

#[test]
fn lua_traces_stay_with_their_message() {
    let mut log = String::new();
    for i in 0..3000 {
        let _ = writeln!(log, "2026-05-01 10:{:02}:{:02} [INFO] session {} opened", i / 60, i % 60, i * 7919);
        if i % 100 == 5 {
            let _ = writeln!(log, "2026-05-01 10:{:02}:{:02} [WARN] cannot revert {i}", i / 60, i % 60);
            log.push_str(
                "stack traceback:\n\t[C]: in function 'error'\n\t./service/wallet.lua:120: in function 'revert'\n",
            );
            log.push_str("\t./main.lua:44: in main chunk\n\t[C]: in ?\n");
        }
    }
    let r = analyze(log.as_bytes());
    assert_eq!(r.levels, [(Level::Warn, 30), (Level::Info, 3000)]);
    let t = &r.templates[0];
    assert!(t.count == 30 && t.stack.contains("wallet.lua:120"), "{t:?}");
    assert!(render(&r, 1000, Format::Text).contains("./service/wallet.lua:120: in function 'revert'"));
}
