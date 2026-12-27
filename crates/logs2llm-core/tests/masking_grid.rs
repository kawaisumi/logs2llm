//! Every way of writing a name, combined with every way of writing its value and
//! every way of spreading both over lines. Single cases kept missing the
//! neighbors of what they tested, so new forms belong in the lists below.

use logs2llm_core::{Analyzer, Config, Format, RenderOptions, Side};

const PREFIXES: &[&str] = &["", "_", "__", ".", "db_", "DB_", "x-", "spring.datasource.", "my", "_my_", "$", "@"];

const NAMES: &[&str] = &[
    "password",
    "Password",
    "PASSWORD",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apiKey",
    "API-KEY",
    "access_key",
    "client_secret",
    "authToken",
    "private_key",
    "passphrase",
    "credentials",
];

/// Names close to the ones above whose values have to stay.
const HARMLESS: &[&str] = &[
    "max_tokens",
    "token_count",
    "tokenizer",
    "author",
    "authority",
    "passed",
    "bypass",
    "secretary",
    "monkey",
    "keyboard",
    "key_count",
    "primary_key",
    "host",
    "user",
    "status",
    "_id",
    ".name_prefix",
    "_source",
    "compass",
    "oldpwd",
    "signal",
    "path",
    "rapid_key",
    "passenger",
];

/// How a name and a value are written. `K` is the name, `V` the value.
const STYLES: &[&str] = &[
    "K=V",
    "K = V",
    "K: V",
    "K:V",
    "K := V",
    "K => V",
    "K=\"V\"",
    "K='V'",
    "K: \"V\"",
    "{K=V}",
    "(K=V)",
    "[K=V]",
    "[K: V]",
    "{\"K\":\"V\"}",
    "{\"K\" : \"V\"}",
    "{'K': 'V'}",
    "{\"K\"=>\"V\"}",
    "{:K=>\"V\"}",
    "{`K`: `V`}",
    r#"{\"K\":\"V\"}"#,
    r#"{\"K\": \"V\"}"#,
    r#"{\\\"K\\\":\\\"V\\\"}"#,
    r"{\x22K\x22:\x22V\x22}",
    r"{\u0022K\u0022:\u0022V\u0022}",
    r"{\u0027K\u0027: \u0027V\u0027}",
    r"K\u003dV",
    r"K\x3DV",
    "{&quot;K&quot;:&quot;V&quot;}",
    "{&#34;K&#34;:&#34;V&#34;}",
    "{&#x22;K&#x22;:&#x22;V&#x22;}",
    "{&amp;quot;K&amp;quot;:&amp;quot;V&amp;quot;}",
    "%7B%22K%22%3A%22V%22%7D",
    "K%3DV",
    "GET /x?K=V&b=1",
    "GET /x?a=1&K=V",
    "<K>V</K>",
    "&lt;K&gt;V&lt;/K&gt;",
    "<add key=\"K\" value=\"V\"/>",
    "run --K V",
    "run --K=V",
    "run --K \"V\"",
    "run -K=V",
    "[\"--K\", \"V\"]",
    "[\"K\", \"V\"]",
    "('K', 'V')",
    "{\"name\":\"K\",\"value\":\"V\"}",
    "{\"value\":\"V\",\"name\":\"K\"}",
    "{\"key\":\"K\",\"type\":\"x\",\"value\":\"V\"}",
    "{\"K\":[\"V\"]}",
    "{\"K\":{\"value\":\"V\"}}",
    "a=1,K=V,b=2",
    "a=1;K=V;b=2",
    "a=1|K=V|b=2",
    "export K=V",
    "-DK=V",
    "-e K=V",
];

/// How a name and a value are spread over lines.
const LAYOUTS: &[&str] = &[
    "K: |\n  V",
    "K: >-\n  V",
    "K:\n  V",
    "K:\n  - V",
    "K:\n- V",
    "K:\n  - a\n  - V",
    "cfg:\n  K:\n    V",
    "K=\\\n  V",
    "run --K \\\n  V",
    "run \\\n  --K \\\n  V \\\n  --x",
    "\"K\":\n  \"V\"",
    "\"K\":\n\"V\"",
    "{\n  \"K\": \"V\"\n}",
    "{\n  \"K\":\n    \"V\"\n}",
    "{\n  \"K\": [\n    \"V\"\n  ]\n}",
    "{\n  \"K\": [\n    \"a\",\n    \"V\"\n  ]\n}",
    "{\n  \"name\": \"K\",\n  \"value\": \"V\"\n}",
    "{\n  \"name\": \"K\",\n  \"type\": \"string\",\n  \"value\": \"V\"\n}",
    "{\n  \"value\": \"V\",\n  \"name\": \"K\"\n}",
    "- name: K\n  value: V",
    "- name: K\n  type: string\n  value: \"V\"",
    "- value: V\n  name: K",
    "  - name: K\n    value: V",
    "[\n  \"--K\",\n  \"V\"\n]",
];

/// What a log writer or a container tool adds to each line.
const FRAMES: &[(&str, &str)] = &[
    ("", ""),
    ("", "\r"),
    ("    ", ""),
    ("api-1  | ", ""),
    ("web_1    | ", ""),
    ("[pod/api-7d9f/web] ", ""),
    ("2026-05-01T10:00:00.000000000Z ", ""),
];

/// Reports in every form: the library's own, as it is, as a summary, as a diff.
fn outputs(log: &str) -> Vec<String> {
    let mut out = Vec::new();
    for diff in [false, true] {
        let mut a = Analyzer::new(Config::default());
        if diff {
            a.feed_side(&b"INFO start\n"[..], Side::Baseline).unwrap();
        }
        a.feed_side(log.as_bytes(), Side::Incident).unwrap();
        let mut r = if diff { a.finish_diff() } else { a.finish() };
        out.push(format!("{r:?}"));
        for _ in 0..2 {
            for format in [Format::Text, Format::Json] {
                let o = RenderOptions { format, max_tokens: 100_000, source: "a.log".into() };
                out.push(logs2llm_core::render(&r, &o));
            }
            (r.original, r.original_compact) = (None, None);
        }
    }
    out
}

fn fill(form: &str, name: &str, value: &str) -> String {
    form.chars().fold(String::new(), |mut s, c| {
        match c {
            'K' => s.push_str(name),
            'V' => s.push_str(value),
            c => s.push(c),
        }
        s
    })
}

fn fail_on(leaks: Vec<String>, of: usize) {
    let shown: Vec<String> = leaks.iter().take(60).cloned().collect();
    assert!(leaks.is_empty(), "{} of {of} combinations are wrong:\n{}", leaks.len(), shown.join("\n"));
}

#[test]
fn every_name_in_every_style() {
    let mut leaks = Vec::new();
    let mut all = Vec::new();
    for style in STYLES {
        for prefix in PREFIXES {
            for name in NAMES {
                all.push(fill(style, &format!("{prefix}{name}"), &format!("leak{}zq", all.len())));
            }
        }
    }
    for (i, text) in all.iter().enumerate() {
        let clean = logs2llm_core::redact::redact(text.as_bytes());
        if String::from_utf8_lossy(&clean).contains(&format!("leak{i}zq")) {
            leaks.push(format!("{text}  ->  {}", String::from_utf8_lossy(&clean)));
        }
    }
    fail_on(leaks, all.len());
}

#[test]
fn ordinary_names_keep_their_values() {
    let mut lost = Vec::new();
    for style in STYLES {
        for name in HARMLESS {
            let text = fill(style, name, "eu-west");
            let clean = logs2llm_core::redact::redact(text.as_bytes());
            if clean != text.as_bytes() {
                lost.push(format!("{text}  ->  {}", String::from_utf8_lossy(&clean)));
            }
        }
    }
    fail_on(lost, STYLES.len() * HARMLESS.len());
}

/// The same through the whole program, with a sample of the names.
#[test]
fn every_style_in_every_report() {
    let mut leaks = Vec::new();
    let mut all = Vec::new();
    for (i, style) in STYLES.iter().enumerate() {
        for k in 0..6 {
            let name = format!("{}{}", PREFIXES[(i + k * 5) % PREFIXES.len()], NAMES[(i * 3 + k * 7) % NAMES.len()]);
            all.push(fill(style, &name, &format!("leak{}zq", all.len())));
        }
    }
    for place in ["2026-05-01 10:00:00 ERROR @", "ERROR @", "@", "INFO x\n  @", "{\"level\":\"error\",\"msg\":@}"] {
        let lines = all.iter().map(|t| match place.starts_with('{') {
            true => place.replace('@', &serde_json::to_string(t).unwrap()),
            false => place.replace('@', t),
        });
        let out = outputs(&(lines.collect::<Vec<_>>().join("\n") + "\n"));
        for (i, text) in all.iter().enumerate() {
            if out.iter().any(|o| o.contains(&format!("leak{i}zq"))) {
                leaks.push(format!("{place}: {text}"));
            }
        }
    }
    fail_on(leaks, all.len() * 5);
}

#[test]
fn every_layout_in_every_report() {
    let mut leaks = Vec::new();
    let mut n = 0;
    for (l, layout) in LAYOUTS.iter().enumerate() {
        for (f, (before, after)) in FRAMES.iter().enumerate() {
            for (h, head) in ["", "ERROR cfg\n", "2026-05-01 10:00:00 INFO cfg\n"].iter().enumerate() {
                let name = format!("{}{}", PREFIXES[(l + f + h) % 10], NAMES[(l * 3 + f + h * 5) % NAMES.len()]);
                let text = format!("{head}{}\nERROR done", fill(layout, &name, "leakzq"));
                let log: String = text.lines().map(|l| format!("{before}{l}{after}\n")).collect();
                n += 1;
                let out = outputs(&log);
                if let Some(k) = out.iter().position(|o| o.contains("leakzq")) {
                    leaks.push(format!("{log:?} in output {k}"));
                }
                assert!(out[1].contains("done") && out[3].contains("done"), "{log}\n{}", out[1]);
            }
        }
    }
    fail_on(leaks, n);
}

/// A line that looks like the first half of a secret must not blank the line below.
#[test]
fn no_half_secret_hides_the_next_line() {
    const HALVES: &[&str] = &[
        "K: |",
        "K:",
        "K=",
        "K=\"",
        "\"K\": \"",
        "\"K\": [",
        "K={",
        "--K \\",
        "--K",
        "<K>",
        "<K",
        "- name: K",
        "{\"name\":\"K\",\"value\":\"",
        "-----BEGIN PRIVATE KEY-----",
        "Authorization: Bearer",
        "K: >",
        "Cookie:",
    ];
    const NEXT: &[&str] = &[
        "2026-05-01 10:00:02 FATAL payment down",
        "2026-05-01T10:00:02Z ERROR payment down {}",
        "FATAL payment down",
        "ERROR: payment down",
        "[ERROR] payment down",
        "{\"level\":\"fatal\",\"msg\":\"payment down\"}",
        "level=error msg=\"payment down\"",
    ];
    let mut hidden = Vec::new();
    for half in HALVES {
        for name in ["password", "_authToken"] {
            for next in NEXT {
                for head in ["", "INFO ", "2026-05-01 10:00:01 INFO "] {
                    let log = format!("{head}{}\n{next}\nINFO bye\n", fill(half, name, ""));
                    let out = outputs(&log);
                    if let Some(k) = out.iter().position(|o| !o.contains("payment down")) {
                        hidden.push(format!("{log:?} in output {k}"));
                    }
                }
            }
        }
    }
    fail_on(hidden, HALVES.len() * 2 * NEXT.len() * 3);
}

/// Ordinary lines, alone and next to each other, come out as they went in.
#[test]
fn ordinary_lines_stay() {
    let text = include_str!("ordinary_lines.txt");
    for line in text.lines() {
        assert_eq!(String::from_utf8_lossy(&logs2llm_core::redact::redact(line.as_bytes())), line);
    }
    for frame in ["", "api-1  | "] {
        let log: String = text.lines().map(|l| format!("{frame}{l}\n")).collect();
        let mut a = Analyzer::new(Config::default());
        a.feed(log.as_bytes()).unwrap();
        let original = a.finish().original.unwrap();
        for (a, b) in original.lines().zip(log.lines()) {
            assert_eq!(a, b);
        }
        assert_eq!(original.lines().count(), log.lines().count());
    }
}
