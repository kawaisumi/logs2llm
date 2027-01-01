//! Nothing confidential may reach the report, wherever in a log it appears.
//! Every leak that is ever found gets a case here.

use logs2llm_core::{Analyzer, Config, Format, RenderOptions, Side};

/// (name, text around the secret with `@@` in its place, secret)
///
/// Secrets are assembled so that scanners do not flag this file.
fn cases() -> Vec<(&'static str, &'static str, String)> {
    let r = "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z";
    vec![
        ("password", "login failed password=@@", "hunter2-Zq".into()),
        ("base64 that begins with a sign", "encrypted \"+@@\" body", format!("{r}{r}7Q==")),
        (
            "last line of wrapped base64",
            r#"body "pLIix6MEOLeMa61EqJomTEI1JEzO3joOj37HyVaQXekW9LctXb03rEMU64yTY6Bz\n@@" sent"#,
            "zR4/tBq9Lw2X".into(),
        ),
        ("name and value in a list", "\"password\", \"@@\"", "hunter2-Zq".into()),
        ("quoted password", r#"config {"db": {"password": "@@"}}"#, "orchid velvet tango".into()),
        ("escaped json", r#"body {\"client_secret\":\"@@\"}"#, "qwertzuiop".into()),
        ("env", "env: AWS_SECRET_ACCESS_KEY=@@ REGION=x", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into()),
        ("bearer", "sent header Authorization: Bearer @@", "opaquetokenvalue".into()),
        ("basic", "curl -H \"Authorization: Basic @@\" failed", "dXNlcjpwYXNz".into()),
        ("cookie", "Cookie: theme=dark; sess=@@; a=b", "deadbeefcafe".into()),
        ("github", "clone with @@ failed", format!("ghp_{r}")),
        ("openai", "key @@ rejected", format!("sk-proj-{r}")),
        ("anthropic", "key @@ rejected", format!("sk-ant-api03-{r}")),
        ("slack", "post by @@ failed", format!("xoxb-{r}")),
        ("aws id", "caller @@ denied", format!("AKIA{}", "IOSFODNN7EXAMPLE")),
        ("google", "maps @@ quota", format!("AIza{r}x")),
        ("jwt", "token was @@", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dBjftJeZ4CVPmB92K27uhbUJU1p1r".into()),
        ("postgres url", "cannot connect to postgres://@@@db:5432/x", "app:s3cr3tpw".into()),
        ("odd url password", "redis://:@@@cache:6379 refused", "a/b@c".into()),
        ("query", "GET https://x.io/cb?access_token=@@&a=1 failed", "zxcvbnm123".into()),
        ("aws url", "GET https://b.s3/x?X-Amz-Signature=@@ expired", "0123456789abcdef0123456789abcdef".into()),
        ("oauth code", "GET /cb?code=@@ failed", "4slash0AfJoh".into()),
        ("flag", "exec: deploy --token @@ --force: exit 1", "plainvalue".into()),
        ("prose", "the password is @@", "letmein99".into()),
        ("sql", "syntax error near ALTER USER bob IDENTIFIED BY '@@'", "Tr0ub4dor".into()),
        ("email", "no account for @@", "jane.doe@example.com".into()),
        ("card", "charge of @@ declined", "4111 1111 1111 1111".into()),
        ("slack webhook", "POST https://hooks.slack.com/@@ 404", "services/T0/B0/xyzxyz".into()),
        ("telegram", "bot @@ blocked", "123456789:AAabcdefghijklmnopqrstuvwxyz0123456".into()),
        ("blob", "signing with @@", r.into()),
        ("api key header", "headers x-api-key: @@", "simplelowercase".into()),
        ("yaml", "loaded secretKey: @@", "justletters".into()),
        ("array", r#"headers {"cookie":["@@"]}"#, "sidvalue123".into()),
        ("ruby hash", r#"params {:password=>"@@"}"#, "rubypass".into()),
        ("python dict", "kwargs {'api_key': '@@'}", "pythonkey".into()),
        ("go struct", "cfg {Host:db Password:@@ Port:1}", "gopass".into()),
        ("connection string", "Server=db;User Id=sa;Password=@@;Encrypt=true", "msSql!pw".into()),
    ]
}

/// Every place where text from a log can enter a report.
fn wrap(line: &str) -> Vec<(&'static str, String)> {
    let json = serde_json::to_string(line).unwrap();
    let pad = "word ".repeat(4000);
    vec![
        ("message", format!("2026-05-01 10:00:00 ERROR {line}\n")),
        ("info message", format!("2026-05-01 10:00:00 INFO {line}\n")),
        ("no level", format!("{line}\n")),
        ("stack", format!("2026-05-01 10:00:00 ERROR x\njava.io.IOException: {line}\n\tat a.B.c(B.java:1)\n")),
        ("continuation", format!("2026-05-01 10:00:00 ERROR x\n    {line}\n")),
        ("json message", format!("{{\"level\":\"error\",\"msg\":{json}}}\n")),
        ("json field", format!("{{\"level\":\"error\",\"msg\":\"x\",\"detail\":{json}}}\n")),
        (
            "json error",
            format!("{{\"level\":\"error\",\"msg\":\"x\",\"err\":{{\"message\":{json},\"stack\":{json}}}}}\n"),
        ),
        ("long json field", format!("{{\"level\":\"error\",\"msg\":\"x\",\"detail\":{}}}\n", {
            serde_json::to_string(&format!("{line}\n{pad}")).unwrap()
        })),
        ("long json field over lines", format!("{{\"level\":\"error\",\"msg\":\"x\",\"detail\":{}}}\n", {
            serde_json::to_string(&format!("{}\n{pad}", line.replacen('=', "=\n", 1).replacen(": ", ":\n", 1))).unwrap()
        })),
        ("last line of a long json field", format!("{{\"level\":\"error\",\"msg\":\"x\",\"detail\":{}}}\n", {
            serde_json::to_string(&format!("Traceback (most recent call last):\n  {}\nE: {line}", &pad[..300])).unwrap()
        })),
        ("name of a long json field", format!("{{\"level\":\"error\",\"msg\":\"x\",{json}:[\"{pad}\"]}}\n")),
        ("json in the message", {
            let row = |i: usize| format!("ERROR call {i} returned {{\"code\":{},\"d\":{{\"m\":{json}}}}}\n", i % 3);
            (0..60).map(row).collect()
        }),
        ("json in the message, one of many", {
            let row = |i: usize| match i {
                50.. => format!("ERROR call {i} returned {{\"code\":1,\"d\":{{\"m\":{json}}}}}\n"),
                _ => format!("ERROR call {i} returned {{\"code\":0,\"d\":{{\"m\":\"fine\"}}}}\n"),
            };
            (0..60).map(row).collect()
        }),
        ("key of json in the message", {
            let key = serde_json::to_string(&format!("{line} seen")).unwrap();
            (0..60).map(|i| format!("ERROR call returned {{\"code\":{i},{key}:{}}}\n", i % 3)).collect()
        }),
        ("unknown json", format!("{{\"foo\":{json}}}\n")),
        ("docker", format!("{{\"log\":{json},\"stream\":\"stderr\"}}\n")),
        ("wildcard value", {
            // Same length, so the second line turns the words of the first into examples.
            let common = "same ".repeat(60);
            let other = "x ".repeat(line.split_whitespace().count());
            format!("ERROR {common}{other}\nERROR {common}{line}\n")
        }),
        ("repeated", format!("ERROR {line}\nERROR {line} again\nERROR {line} twice\n")),
        ("long line", format!("ERROR {pad}{line} {pad}\n")),
        ("ansi", format!("\x1b[31mERROR\x1b[0m {line}\n")),
        ("json message in color", {
            let color = serde_json::to_string(&line.replace([':', '='], "\x1b[0m$0\x1b[33m")).unwrap();
            let color = color.replacen("$0", if line.contains('=') { "=" } else { ":" }, 1).replace("$0", ":");
            format!("{{\"level\":\"error\",\"msg\":{color}}}\n")
        }),
        ("hidden characters", format!("ERROR {}\n", line.replace('e', "e\u{200B}\0"))),
        ("values that vary", {
            let id = |i: usize| format!("req {i} took {}ms", i * 7);
            (0..9).map(|i| format!("ERROR {} {line}\n", id(i))).collect()
        }),
        ("field that varies", {
            (0..9).map(|i| format!("{{\"level\":\"error\",\"msg\":\"x\",\"n\":{i},\"info\":{json}}}\n")).collect()
        }),
        ("logfmt field that goes with slow requests", {
            let row = |i: usize| match i % 4 {
                0 => format!("level=error msg=x detail={json} dur={}ms\n", 900 + i),
                _ => format!("level=error msg=x detail=fine dur={}ms\n", 20 + i % 7),
            };
            (0..80).map(row).collect()
        }),
        ("console output", format!("{}{line}\nerror: build failed\n{line}\n", "compiling part\n".repeat(300))),
        ("before errors began", {
            let at = |s: usize| format!("2026-05-01 10:{:02}:{:02}", s / 60, s % 60);
            let mut log: String = (0..1200).map(|s| format!("{} INFO tick\n", at(s))).collect();
            log += &format!("{} INFO reloaded {line}\n", at(1200));
            log += &(1201..1800).map(|s| format!("{} ERROR down\n", at(s))).collect::<String>();
            log
        }),
        ("laravel", format!("[2026-05-01 10:00:00] production.ERROR: {line}\n")),
        ("redis", format!("1:M 01 May 2026 10:00:00.123 # {line}\n")),
        ("android", format!("05-01 10:00:00.123  1412  1460 E ShopSvc: {line}\n").repeat(3)),
        ("ruby logger", format!("E, [2026-05-01T10:00:00.123456 #41] ERROR -- : {line}\n")),
        (".net console", format!("fail: Shop.Worker[0]\n      {line}\n")),
        (".net console, secret logger", format!("fail: Auth.Token[0]\n      {line}\n")),
        (
            "mongodb",
            format!(
                "{{\"t\":{{\"$date\":\"2026-05-01T10:00:00.123+00:00\"}},\"s\":\"E\",\"msg\":\"x\",\"attr\":{{\"error\":{{\"errmsg\":{json}}},\"doc\":{json}}}}}\n"
            ),
        ),
        (
            "extra access log fields",
            format!("10.0.0.1 - - [01/May/2026:10:00:00 +0000] \"GET /a HTTP/1.1\" 500 12 \"-\" \"curl\" {json} {line}\n"),
        ),
        ("envoy", format!("[2026-05-01T10:00:00.123Z] \"GET /a HTTP/1.1\" 503 UF {line} 0 1 2 \"{line}\"\n")),
        ("bad utf-8 nearby", format!("ERROR \u{FFFD}\u{0} {line}\n")),
    ]
}

fn reports(log: &str, redact: bool) -> Vec<String> {
    let mut out = Vec::new();
    for diff in [false, true] {
        let mut a = Analyzer::new(Config { redact, ..Config::default() });
        if diff {
            a.feed_side(&b"INFO start\n"[..], Side::Baseline).unwrap();
        }
        a.feed_side(log.as_bytes(), Side::Incident).unwrap();
        let mut r = if diff { a.finish_diff() } else { a.finish() };
        // The library API must be as clean as the rendered text.
        out.push(format!("{r:?}"));
        // A log that fits the budget is printed as it is. Look at the digest too.
        for original in [true, false] {
            for format in [Format::Markdown, Format::Text, Format::Json] {
                for max_tokens in [300, 100_000] {
                    out.push(logs2llm_core::render(&r, &RenderOptions { format, max_tokens, source: "a.log".into() }));
                }
            }
            if original {
                (r.original, r.original_compact) = (None, None);
            }
        }
    }
    out
}

#[test]
fn no_secret_reaches_any_output() {
    let mut leaks = Vec::new();
    for (name, text, secret) in cases() {
        for (place, log) in wrap(&text.replacen("@@", &secret, 1)) {
            for out in reports(&log, true) {
                if secret.split([' ', '/', ':', '@']).filter(|p| p.len() >= 4).any(|p| out.contains(p)) {
                    leaks.push(format!("{name} in {place}"));
                    break;
                }
            }
        }
    }
    assert!(leaks.is_empty(), "{} leaks:\n{}", leaks.len(), leaks.join("\n"));
}

/// A diff also shows what only the baseline has: messages and values that are gone.
#[test]
fn a_diff_hides_the_secrets_of_the_baseline() {
    let mut leaks = Vec::new();
    for (name, text, secret) in cases() {
        let line = text.replacen("@@", &secret, 1);
        let json = serde_json::to_string(&line).unwrap();
        let ok = "2026-05-01 10:00:00 INFO start\n2026-05-01 10:30:00 INFO tick region=eu\n".to_string();
        let row = |v: &str| format!("{{\"level\":\"info\",\"msg\":\"x\",\"info\":{v}}}\n");
        for (place, base, now) in [
            ("message", format!("{ok}2026-05-01 10:10:00 INFO backup finished {line}\n"), ok.clone()),
            ("value", (row(&json) + &row("\"a\"")).repeat(60), row("\"a\"").repeat(120)),
            ("setting", format!("INFO pool size=50 {line}\n"), format!("INFO pool size=5 {line}\n")),
        ] {
            let mut a = Analyzer::new(Config::default());
            a.feed_side(base.as_bytes(), Side::Baseline).unwrap();
            a.feed_side(now.as_bytes(), Side::Incident).unwrap();
            let r = a.finish_diff();
            let options = RenderOptions { format: Format::Json, max_tokens: 100_000, source: "a.log".into() };
            let out = format!("{r:?}{}", logs2llm_core::render(&r, &options));
            assert!(place == "setting" || !r.templates.is_empty(), "{name} in {place}");
            if secret.split([' ', '/', ':', '@']).filter(|p| p.len() >= 4).any(|p| out.contains(p)) {
                leaks.push(format!("{name} in {place}"));
            }
        }
    }
    assert!(leaks.is_empty(), "{} leaks:\n{}", leaks.len(), leaks.join("\n"));
}

#[test]
fn private_keys_in_plain_logs_are_removed() {
    let line = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj";
    for (head, stamp) in [("ERROR bad key ", ""), ("", ""), ("ERROR bad key ", "2026-05-01T10:00:00Z ")] {
        let mut log = format!("{stamp}{head}-----BEGIN {} KEY-----\n", "PRIVATE");
        for _ in 0..400 {
            log += &format!("{stamp}{line}\n");
        }
        log += &format!("{stamp}c2hvcnQ=\n{stamp}-----END {} KEY-----\nINFO after\n", "PRIVATE");
        for out in reports(&log, true) {
            assert!(!out.contains("MIIEv") && !out.contains("c2hvcnQ"), "{out}");
        }
        assert!(reports(&log, true)[1].contains("after"));
    }
}

#[test]
fn redaction_can_be_turned_off() {
    assert!(reports("ERROR password=hunter2\n", false)[0].contains("hunter2"));
}

/// A name that is itself given in a log or a file system is no safer.
#[test]
fn file_names_are_cleaned() {
    let name = "a\x1b]0;t\x07 password=LEAKname ![x](http://evil).log";
    let mut a = Analyzer::new(Config::default());
    for _ in 0..2 {
        a.feed_named(&b"ERROR x\n"[..], Side::Incident, name).unwrap();
    }
    let mut r = a.finish();
    for _ in 0..2 {
        for format in [Format::Markdown, Format::Text, Format::Json] {
            let out = logs2llm_core::render(&r, &RenderOptions { format, source: name.into(), ..Default::default() });
            assert!(!out.contains("LEAK") && !out.contains('\x1b'), "{out}");
        }
        (r.original, r.original_compact) = (None, None);
    }
}

/// An error that several files have in common is quoted next to the time of their failure.
#[test]
fn secrets_in_common_failures_are_hidden() {
    let mut leaks = Vec::new();
    for (name, text, secret) in cases() {
        let line = text.replacen("@@", &secret, 1);
        let mut a = Analyzer::new(Config::default());
        for file in ["a.log", "b.log", "c.log"] {
            let at = |m: usize| format!("2026-05-01 {:02}:{:02}:00", m / 60, m % 60);
            let mut log: String = (0..900).map(|m| format!("{} INFO tick\n", at(m))).collect();
            log += &format!("{} ERROR {line}\n", at(900)).repeat(20);
            log += &format!("{} INFO end\n", at(1400));
            a.feed_named(log.as_bytes(), Side::Incident, file).unwrap();
        }
        let r = a.finish();
        assert!(r.incidents.iter().any(|i| !i.shared.is_empty()), "{name}");
        let mut out = format!("{r:?}");
        for format in [Format::Markdown, Format::Text, Format::Json] {
            out += &logs2llm_core::render(&r, &RenderOptions { format, ..Default::default() });
        }
        if secret.split([' ', '/', ':', '@']).filter(|p| p.len() >= 4).any(|p| out.contains(p)) {
            leaks.push(name);
        }
    }
    assert!(leaks.is_empty(), "{leaks:?}");
}

#[test]
fn utf16_logs_are_redacted() {
    let log: Vec<u8> = "ERROR login password=LEAKzq failed\r\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut a = Analyzer::new(Config::default());
    a.feed(&log[..]).unwrap();
    let out = logs2llm_core::render(&a.finish(), &RenderOptions::default());
    assert!(out.contains("ERROR login password=<REDACTED> failed"), "{out}");
}

/// The cut of a long text must not separate a secret from its name.
#[test]
fn long_messages_are_redacted_before_they_are_cut() {
    for pad in (0..300).step_by(12) {
        let words = |n| format!("{}\n", "w".repeat(300)).repeat(n);
        let cookie: Vec<String> = (0..400).map(|i| format!("k{i}=LEAKzq{i}")).collect();
        let text = format!("x\n{}{}\nq {}Cookie: {}", words(20), "h".repeat(pad), words(25), cookie.join("; "));
        let mut a = Analyzer::new(Config::default());
        a.feed(format!("{{\"level\":\"error\",\"msg\":{}}}\n", serde_json::to_string(&text).unwrap()).as_bytes())
            .unwrap();
        assert!(!format!("{:?}", a.finish()).contains("LEAK"), "{pad}");
    }
}

/// A key that never ends, in a message and in plain console output.
#[test]
fn cut_off_private_keys_are_removed() {
    let key = format!("-----BEGIN OPENSSH {} KEY-----\nb3BlbnNzaC1rZXk\nQyNTUxOQ==\n", "PRIVATE");
    for log in [format!("ERROR bad {key}INFO after\n"), format!("reading\n{key}error: bad key\n")] {
        for out in reports(&log, true) {
            assert!(!out.contains("QyNTUxOQ") && !out.contains("b3Blbn"), "{out}");
        }
    }
}

/// A diff prints values next to the numbers that moved and lists new ones.
#[test]
fn values_compared_with_a_baseline_are_redacted() {
    let log = |detail: &str, ms: usize| -> String {
        (0..90)
            .map(|i| match i % 3 {
                0 => format!("level=info msg=x detail={detail} dur={}ms\n", ms + i % 9),
                _ => format!("level=info msg=x detail=fine dur={}ms\n", 20 + i % 7),
            })
            .collect()
    };
    for (name, text, secret) in cases() {
        let detail = serde_json::to_string(&text.replacen("@@", &secret, 1)).unwrap();
        for before in [&detail[..], "old"] {
            let mut a = Analyzer::new(Config::default());
            a.feed_side(log(before, 30).as_bytes(), Side::Baseline).unwrap();
            a.feed_side(log(&detail, 900).as_bytes(), Side::Incident).unwrap();
            let r = a.finish();
            let out = format!("{r:?}{}", logs2llm_core::render(&r, &RenderOptions::default()));
            let hit = secret.split([' ', '/', ':', '@']).filter(|p| p.len() >= 4).any(|p| out.contains(p));
            assert!(!hit, "{name}: {out}");
        }
    }
}

/// The name of a secret can stand on the line before it.
#[test]
fn secrets_on_the_next_line_are_removed() {
    for text in [
        "ERROR env\n  - name: DB_PASSWORD\n    value: LEAKzq\n",
        "ERROR run deploy \\\n  --password \\\n  LEAKzq\n",
        "ERROR cfg\n  \"secrets\": [\n    \"LEAKzq\"\n  ]\n",
        "ERROR cfg\n  password: | # x\n    LEAKzq\n",
    ] {
        for log in [text.to_string(), format!("{text}ERROR other\n").repeat(3)] {
            for out in reports(&log, true) {
                assert!(!out.contains("LEAK"), "{text}\n{out}");
            }
        }
    }
}

#[test]
fn yaml_blocks_are_removed() {
    let yaml = "db:\n  password: |\n    LEAKone\n    LEAKtwo\n  host: db1\n";
    for log in [format!("ERROR bad config\n  {}", yaml.replace('\n', "\n  ")), format!("{yaml}error: bad config\n")] {
        for out in reports(&log, true) {
            assert!(!out.contains("LEAK"), "{out}");
        }
        assert!(reports(&log, true)[2].contains("host: db1"));
    }
}

/// One line per way of writing a secret. Each contains LEAKnnx where the secret is.
#[test]
fn unusual_notations_are_covered() {
    let log = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/secret_notations.txt")).unwrap();
    let mut leaks = Vec::new();
    for line in log.lines() {
        assert!(line.contains("LEAK"), "{line}");
        if let Some(out) = reports(line, true).iter().find(|o| o.contains("LEAK")) {
            leaks.push(format!("{line}\n    -> {}", out.lines().find(|l| l.contains("LEAK")).unwrap()));
        }
    }
    assert!(leaks.is_empty(), "{}", leaks.join("\n"));
}

/// The core must not be able to send data anywhere or leave copies behind.
#[test]
fn core_has_no_network_file_or_process_access() {
    fn walk(dir: &std::path::Path, f: &mut impl FnMut(&str, &str)) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, f);
            } else {
                f(p.to_str().unwrap(), &std::fs::read_to_string(&p).unwrap());
            }
        }
    }
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    let mut seen = 0;
    walk(root.as_ref(), &mut |path, text| {
        seen += 1;
        for banned in ["std::net", "std::fs", "std::process", "std::env", "unsafe ", "File::"] {
            assert!(!text.contains(banned), "{path} uses {banned}");
        }
    });
    assert!(seen > 10);
}

/// The limit of a long field can fall on any character of a secret.
#[test]
fn a_long_field_is_redacted_before_it_is_cut() {
    for (at, (name, text, secret)) in (150..=200).flat_map(|at| cases().into_iter().map(move |c| (at, c))) {
        let text =
            format!("{} {} {}", &"some words ".repeat(20)[..at], text.replacen("@@", &secret, 1), "end ".repeat(60));
        let value = serde_json::to_string(&text).unwrap();
        let mut a = Analyzer::new(Config::default());
        a.feed_side(format!("{{\"level\":\"error\",\"msg\":\"x\",\"d\":{value}}}\n").as_bytes(), Side::Incident)
            .unwrap();
        let out = a.finish().templates[0].long_fields.clone();
        // Six characters are a piece of the secret, unless the text around it has them, too.
        let known = text.replacen(&secret, "", 1);
        for piece in secret.as_bytes().windows(6).filter_map(|p| std::str::from_utf8(p).ok()) {
            assert!(!out.contains(piece) || known.contains(piece), "{name} at {at}: {out}");
        }
    }
}
