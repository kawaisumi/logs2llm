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
        let r = if diff { a.finish_diff() } else { a.finish() };
        for format in [Format::Markdown, Format::Text, Format::Json] {
            for max_tokens in [300, 100_000] {
                out.push(logs2llm_core::render(&r, &RenderOptions { format, max_tokens, source: "a.log".into() }));
            }
        }
        // The library API must be as clean as the rendered text.
        out.push(format!("{r:?}"));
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
