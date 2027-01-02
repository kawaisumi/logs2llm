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
    // As long and as mixed as a random value.
    "x509V3TlsKeyStoreP12FilePassword",
    "cluster-A1b2C3d4E5f6G7h8-admin-password",
    "authToken",
    "private_key",
    "passphrase",
    "mnemonic",
    "seed_phrase",
    "credentials",
    "API_KEYS",
    "apiKeys",
    "access_tokens",
    "authTokens",
    "refreshtokens",
    "private_keys",
    "recovery_codes",
    "passphrases",
    "client_secrets",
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
    "tokens",
    "keys",
    "maxTokens",
    "prompt_tokens",
    "completion_tokens",
    "primary_keys",
    "foreign_keys",
    "status_codes",
    "bypasses",
];

/// How a name and a value are written. `K` is the name, `V` the value.
const STYLES: &[&str] = &[
    "K=V",
    "K=a,V",
    "{\"K\":[\"a\",\"V\"]}",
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
    r"K\x20=\x20V",
    r"{\x22K\x22:\x20\x22V\x22}",
    r"K=a\x20V",
    r"K=a\u0020V",
    "K: str = V",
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
    "K=V name=\"b\"",
    "K: V name = \"b\"",
    "K: V | b = 'c'",
    "K=V (\"b\")",
    "K: V, b: \"c\"",
    "Config { K: Some(\"V\") }",
    "K: Some(Secret(\"V\"))",
    "K: Secret(\"V\")",
    "K=Some(\\\"V\\\")",
    "K=b'V'",
    "K: Some( \"V\" )",
    "K: Some(\"a)V\")",
    "K: Password { inner: \"V\" }",
    "K: &'static str = \"V\"",
    "K: []byte(\"V\")",
    "K: []uint8{0x1, V}",
    "K = \"\"\"V\"\"\"",
    "K=V(\"x\")",
    "K=abc(d)V",
    "K=ab(c)-V",
    "K=[ab]V",
    "K=ab%26V&b=1",
    "K='ab''V'",
    "{k:'K',v:'V'}",
    "K: V.foo(\"a\")",
    "K=V(\")",
    "{'K': b'V'}",
    "K=u'V'",
    "K=r\"V\"",
    "K: r#\"V\"#",
    "K = f\"V\"",
    "K = new String(\"V\")",
    "K: str = 'V'",
    "K: Option<String> = Some(\"V\")",
    "K: string | null = \"V\"",
    "K: Optional[str] = 'V'",
    "K[]=V",
    "K[0]=V",
    "(K)=V",
    "{\"name\":\"K\",\"content\":\"V\"}",
    "{\"name\":\"K\",\"default\":\"V\"}",
    "{\"k\":\"K\",\"v\":\"V\"}",
    "<property name=\"K\">V</property>",
    "<property name='K' type='x'>V</property>",
    "<entry key=\"K\">V</entry>",
    "<Data Name=\"K\">V</Data>",
    "<property name = \"K\">V</property>",
    "<property name=\"K\"><![CDATA[V]]></property>",
    "<input value='V' id=\"K\">",
    "<input value=\"V\" name=\"K\">",
    "<input name=\"K\" type=\"text\" value=\"V\">",
    "<K><value>V</value></K>",
    "<bean><property name=\"K\"><value>V</value></property></bean>",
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
    "Generated admin K:\n  V",
    "Your K:\n    \"V\"",
    "root K =\n  V",
    "Config {\n    K: Some(\n        \"V\",\n    ),\n}",
    "Config {\n    K: Some(\n        Secret(\n            \"V\",\n        ),\n    ),\n    b: 1,\n}",
    "K: Password {\n    inner: \"V\",\n}",
    "K: Password {\n    a: 1,\n    inner: \"V\",\n}",
    "K: Password {\n    error: None,\n    inner: \"V\",\n}",
    "K: Password {\n    a: 1\n    inner: \"V\"\n}",
    "K: Password {\n    last_error: None\n    b: [\n        1\n    ]\n    inner: \"V\"\n}",
    "K: [\n    \"error: a\",\n    \"V\"\n]",
    "K: [\n  \"a\",\n  \"V\"\n]",
    "K: Password {\n    Error: nil,\n    inner: \"V\",\n}",
    "cfg:\n  K: Password {\n    error: None,\n    inner: \"V\",\n  }",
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
    "- name: K\n  value: |\n    V",
    "name: K\nvalue: V",
    "name: K\nvalue: |\n  V",
    "name: K\nvalue:\n  V",
    "- name: K\n  value: [\n    \"V\"\n  ]",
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
    ("05-01 10:00:00.123  1412  1460 E ShopSvc: ", ""),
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

/// A name and its value as two members of escaped text, behind what log writers put in front. The escape that follows
/// the name was once taken for a part of a path.
#[test]
fn pairs_in_escaped_text_stay_hidden() {
    let lists = [
        "- name: K\n  value: V\n",
        "- value: V\n  name: K\n",
        "env:\n  - name: LOG\n    value: debug\n  - name: K\n    value: V\n",
    ];
    // In braces or a tag of their own, they are found in any text.
    let members = [
        "{\"name\":\"K\",\n\"value\":\"V\"}",
        "{\"value\":\"V\",\"name\":\"K\"}",
        "{\"key\":\"K\",\"type\":\"x\",\"value\":\"V\"}",
        "{'value': 'V', 'name': 'K'}",
        "<input value=\"V\" name=\"K\">",
    ];
    let fronts = ["", "web-1  | ", "2026-03-01T00:00:01Z INFO ", "[pod/api-7d9f/web] ", "got "];
    let names = [
        "DB_PASSWORD",
        "api_token",
        "new_token",
        "/app/db_password",
        "C:\\app\\db_password",
        "C:\\new_token",
        "app%2Ftoken",
        "x509V3TlsKeyStoreP12FilePassword",
    ];
    let json = "{\"msg\":\"@\"}";
    let all_forms = [(json, 1), (json, 2), ("rendered: \"@\"", 1), ("rendered: \"@\"", 2)];
    let forms = lists.iter().map(|p| (p, &all_forms[..1])).chain(members.iter().map(|p| (p, &all_forms[..])));
    let line = |pair: &str, name: &str, value: &str, form: (&str, usize)| {
        let mut text = fill(pair, name, value);
        for _ in 0..form.1 {
            let quoted = serde_json::to_string(&text).unwrap();
            text = quoted[1..quoted.len() - 1].to_string();
        }
        form.0.replace('@', &text)
    };
    let (mut leaks, mut all) = (Vec::new(), 0);
    for (pair, forms) in forms {
        for (name, form) in names.iter().flat_map(|n| forms.iter().map(move |f| (n, f))) {
            for front in fronts {
                let value = format!("leak{all}zq");
                all += 1;
                let line = front.to_string() + &line(pair, name, &value, *form);
                if outputs(&format!("{line}\n{front}e\n")).iter().any(|o| o.contains(&value)) {
                    leaks.push(line);
                }
            }
        }
    }
    fail_on(leaks, all);
    // The names of other things, in the same places.
    for name in ["region", "/app/region", "C:\\app\\new_region", "app%2Fregion"] {
        for form in all_forms {
            let line = line(members[0], name, "eu-west-1", form);
            assert!(outputs(&format!("web-1  | {line}\n")).iter().all(|o| o.contains("eu-west-1")), "{line}");
        }
    }
}

/// A path, a URL or another value in front of the name. With a long name, all of it can look like one random value.
#[test]
fn a_name_at_the_end_of_a_path_keeps_its_value_hidden() {
    let fronts = [
        "/config/",
        "secret/data/",
        "https://h/",
        "https://h/a?b=c/",
        "env+",
        "a/b+",
        "x\\/",
        "\\/a\\/",
        "a%2F",
        "/a%252fB/",
        "%2Fa%2F",
        "key=/a/",
        "key: a/",
        "%22a/",
        "param%3D/a/",
        "/Config2/GetOrder1/",
        "/aB3-",
        "/aB3.",
        "x.y/",
        "@/",
        "http%3A%2F%2Fh%2F",
        "session=a+",
    ];
    let long = ["GetOrder1History2ById3ForUser4-password", "GetOrder1History2ById3ForUser4.client_secret"];
    let (mut leaks, mut all) = (Vec::new(), 0);
    // A tag holds no path, and a list of two texts names nothing when the first is a path.
    let tag_or_list = |s: &str| ["<K>", "&lt;K", "[\"", "('", "(K"].iter().any(|t| s.starts_with(t));
    for style in STYLES.iter().filter(|s| !tag_or_list(s)) {
        for front in fronts {
            if front.contains(' ') && style.contains("value") {
                continue;
            }
            for name in NAMES.iter().chain(&long) {
                let value = format!("leak{all}zq");
                all += 1;
                let text = fill(style, &format!("{front}{name}"), &value);
                let clean = String::from_utf8_lossy(&logs2llm_core::redact::redact(text.as_bytes())).into_owned();
                if clean.contains(&value) {
                    leaks.push(format!("{text}  ->  {clean}"));
                }
            }
        }
    }
    fail_on(leaks, all);
}

/// Values as password managers make them, from every printable symbol. All other
/// tests use letters and digits, and so missed that `&` ended a password.
#[test]
fn no_piece_of_a_random_password_stays() {
    // What cannot be told from the text around it: the quote of the notation, and
    // a separator followed by a name or a string, as in "a&b=c" and "a","b", and
    // a quote before the end of a tag or an escape.
    const FORMS: &[(&str, &str)] = &[
        ("password=V", ""),
        ("password=V next=1", ""),
        ("DB_PASSWORD=V", ""),
        ("password: V", ""),
        ("password = V", ""),
        ("login --password V -v", ""),
        ("login --password=V -v", ""),
        ("token: Bearer V", ""),
        ("- password: V", ""),
        ("password=\"V\" next=1", "\"\\"),
        ("password='V' next=1", "'\\"),
        ("{\"password\":\"V\",\"b\":1}", "\"\\"),
        ("{'password': 'V'}", "'\\"),
        ("{password: V, b: 1}", ""),
        ("GET /x?token=V&b=1", "&#%"),
        ("password: Some(\"V\")", "\"\\"),
        ("<password>V</password>", "<&"),
    ];
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 20) as usize % n
    };
    let printable: Vec<u8> = (b'!'..=b'~').collect();
    let common = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*(){}[],;".to_vec();
    let count = if cfg!(debug_assertions) { 400 } else { 4000 };
    let mut leaks = Vec::new();
    let mut all = Vec::new();
    for (form, not) in FORMS {
        for i in 0..count {
            let from = if i % 2 == 0 { &printable } else { &common };
            let mut value: Vec<u8> = Vec::new();
            while value.len() < 20 {
                let b = from[next(from.len())];
                let named = matches!(b, b'=' | b':') && value.iter().any(|b| b",;&".contains(b));
                let string = matches!(b, b'"' | b'\'' | b'`') && value.last() == Some(&b',');
                let quote = matches!(value.last(), Some(b'"' | b'\'' | b'`')) && matches!(b, b'>' | b'<' | b'\\');
                if !not.as_bytes().contains(&b) && !named && !string && !quote {
                    value.push(b);
                }
            }
            all.push((form.replace('V', std::str::from_utf8(&value).unwrap()), String::from_utf8(value).unwrap()));
        }
    }
    let shows = |out: &str, value: &str| (0..=value.len() - 5).any(|i| out.contains(&value[i..i + 5]));
    for (text, value) in &all {
        let clean = logs2llm_core::redact::redact(text.as_bytes());
        let clean = String::from_utf8_lossy(&clean);
        if shows(&clean, value) {
            leaks.push(format!("{text}  ->  {clean}"));
        }
    }
    // A sample through the whole program.
    for (text, value) in all.iter().step_by(count / 8 + 1) {
        for out in outputs(&format!("ERROR {text}\nINFO bye\n")) {
            if shows(&out, value) {
                leaks.push(format!("in a report: {text}"));
            }
        }
    }
    fail_on(leaks, all.len());
}

/// Whatever a line leaves open, the stack and the errors below it stay.
#[test]
fn nothing_hides_the_cause() {
    const OPEN: &[&str] = &[
        "K: f(",
        "K: Foo {",
        "K: x.decode( failed",
        "K: {",
        "K: [",
        "K: |",
        "K:",
        "K=\"",
        "K='",
        "K: Some(\"",
        "<K>",
        "--K \\",
        "K: Some(",
        "K = \"\"\"",
        "K={\"a\":",
    ];
    let java: String = (0..30).map(|i| format!("\tat com.shop.Pay{i}.run(Pay.java:{i})\n")).collect();
    let python = "  File \"/app/pay.py\", line 3, in run\n    charge()\n  File \"/app/pay.py\", line 9, in charge\n";
    let closed = format!("{java}}}\n");
    let mut hidden = Vec::new();
    for open in OPEN {
        for name in ["token", "bad password"] {
            for (below, keep) in [
                (&java[..], "com.shop.Pay"),
                (python, "pay.py"),
                ("  Error: disk full\n", "disk full"),
                ("  java.io.IOException: disk full\n", "disk full"),
                ("  FATAL disk full\n", "disk full"),
                // A bracket that closes later changes nothing here.
                ("  FATAL disk full\n}\n", "disk full"),
                ("  ERROR disk full\n)\n", "disk full"),
                (&closed, "com.shop.Pay"),
                ("Caused by: x.DiskException: disk full\n", "disk full"),
            ] {
                for head in ["ERROR ", "2026-05-01 10:00:01 ERROR java.lang.IllegalStateException: "] {
                    let log = format!("{head}{}\n{below}INFO bye\n", fill(open, name, ""));
                    // Some reports are too short for a stack, whatever stands above it.
                    let calm = outputs(&format!("{head}all fine\n{below}INFO bye\n"));
                    let mut pairs = calm.iter().zip(outputs(&log));
                    if let Some(k) = pairs.position(|(calm, o)| calm.contains(keep) && !o.contains(keep)) {
                        hidden.push(format!("{log:?} in output {k}"));
                    }
                }
            }
        }
    }
    fail_on(hidden, OPEN.len() * 36);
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

/// How a log writer begins an entry. What follows the first line of a message has
/// nothing in front, or as many spaces as the second value says.
const WRITERS: &[(&str, usize)] = &[
    ("2026-05-01 10:00:00 ERROR ", 0),
    ("2026-05-01T10:00:00.123Z ERROR shop::svc: ", 0),
    ("2026-05-01 10:00:00,123 - shop - ERROR - ", 0),
    ("ERROR:shop.svc:", 0),
    ("ERROR ", 0),
    ("[2026-05-01 10:00:00] production.ERROR: ", 0),
    ("[2026-05-01T10:00:00,123][ERROR][o.e.x.Svc     ] [node-1] ", 0),
    ("[2026-05-01 10:00:00,123: ERROR/MainProcess] ", 0),
    ("E, [2026-05-01T10:00:00.123456 #41] ERROR -- : ", 0),
    ("1:M 01 May 2026 10:00:00.123 # ", 0),
    ("05-01 10:00:00.123  1412  1460 E Shop: ", 0),
    ("E/Shop( 1412): ", 0),
    ("E0501 10:00:00.123456   41 main.go:12] ", 0),
    ("May  1 10:00:00 web1 shop[41]: ", 0),
    ("<131>1 2026-05-01T10:00:00.123Z web1 shop 41 - - ", 0),
    ("2026-05-01T10:00:00.123+09:00 ERROR 1 --- [shop] [main] c.a.Svc : ", 0),
    ("[Fri May 01 10:00:00 2026] [error] ", 0),
    ("[Fri May 01 10:00:00.123456 2026] [core:error] [pid 41] [client 192.0.2.1:5000] ", 0),
    ("Fri May 01 10:00:00 2026 [9001]:[ERROR] ", 0),
    ("2026-05-01 10:00:00.123 [main] INFO  shop.Svc - ", 0),
    ("26/05/01 10:00:00 ERROR shop.Svc: ", 0),
    ("260501 100000 41 ERROR shop.Svc: ", 0),
    ("fail: Shop.Worker[0]\n", 6),
    ("fail: Shop.Worker[0]\n", 0),
    ("crit: Shop.Auth.Token[14]\n", 6),
    ("fail: X.ApiKey[0]\n", 6),
];

/// Every form of a secret that spans lines, in every kind of log. A fix for one
/// writer has opened a leak in another more than once.
#[test]
fn every_layout_from_every_writer() {
    let mut leaks = Vec::new();
    for (l, layout) in LAYOUTS.iter().enumerate() {
        for (w, (front, indent)) in WRITERS.iter().enumerate() {
            for (c, container) in ["", "api-1  | ", "2026-05-01T10:00:00.000000000Z "].iter().enumerate() {
                let name = format!("{}{}", PREFIXES[(l + w + c) % 10], NAMES[(l * 3 + w + c * 5) % NAMES.len()]);
                let pad = format!("\n{}", " ".repeat(*indent));
                let entry = format!("{front}{}{}", &pad[1..], fill(layout, &name, "leakzq").replace('\n', &pad));
                let text = format!("{front}{}all fine\n{entry}\n{front}{}done\n", &pad[1..], &pad[1..]);
                let log: String = text.lines().map(|l| format!("{container}{l}\n")).collect();
                let out = outputs(&log);
                if let Some(k) = out.iter().position(|o| o.contains("leakzq")) {
                    leaks.push(format!("{layout:?} after {front:?} in {container:?}, output {k}"));
                }
                assert!(out[1].contains("done") && out[3].contains("done"), "{log}\n{}", out[1]);
            }
        }
    }
    fail_on(leaks, LAYOUTS.len() * WRITERS.len() * 3);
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
        "  FATAL payment down",
    ];
    const HEADS: &[&str] = &[
        "",
        "INFO ",
        "2026-05-01 10:00:01 INFO ",
        "[2026-05-01 10:00:01] production.INFO: ",
        "I, [2026-05-01T10:00:01.123456 #41]  INFO -- : ",
        "1:M 01 May 2026 10:00:01.123 * ",
        "05-01 10:00:01.123  1412  1460 I Shop: ",
        "info: Shop.Worker[0]\n      ",
        "info: X.ApiKey[0]\n      ",
    ];
    let mut hidden = Vec::new();
    for half in HALVES {
        for name in ["password", "_authToken"] {
            for next in NEXT {
                for head in HEADS {
                    let log = format!("{head}{}\n{next}\nINFO bye\n", fill(half, name, ""));
                    let out = outputs(&log);
                    if let Some(k) = out.iter().position(|o| !o.contains("payment down")) {
                        hidden.push(format!("{log:?} in output {k}"));
                    }
                }
            }
        }
    }
    fail_on(hidden, HALVES.len() * 2 * NEXT.len() * HEADS.len());
}

/// Encrypted parameters, keys and signatures whose name alone says little. What they look like does.
#[test]
fn random_values_without_a_secret_name() {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut dice = move |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    let set = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    // The length of base64, and its padding: 16, 32, 48 and 31 bytes.
    let forms = [(22, "=="), (43, "="), (64, ""), (42, "==")];
    const PLACES: &[&str] = &[
        "{\"param\":\"V\"}",
        "body {\\\"param\\\":\\\"V\\\"}",
        "param=V",
        "param=V ok",
        "param: V, next",
        "GET /a?shop=1&data=V&b=2 200",
        "GET /a?shop=1&data=V HTTP/1.1",
        "<param>V</param>",
        "got V from upstream",
        "url=http%3A%2F%2Fh%2F%3Fparam%3DV",
    ];
    let escape = |v: &str, how: usize| match how {
        0 => v.to_string(),
        1 => v.replace('/', "\\/"),
        2 => v.replace('/', "%2F").replace('+', "%2B").replace('=', "%3D"),
        3 => v.replace('/', "%2f").replace('+', "%2b").replace('=', "%3d"),
        _ => v.replace('/', "%252F").replace('+', "%252B").replace('=', "%253D"),
    };
    let (mut leaks, mut all) = (Vec::new(), 0);
    for (n, pad) in forms {
        for place in PLACES {
            for how in 0..5 {
                for _ in 0..40 {
                    let value: String = (0..n).map(|_| set[dice(64)] as char).collect::<String>() + pad;
                    let value = escape(&value, how);
                    let text = place.replace('V', &value);
                    let clean = String::from_utf8_lossy(&logs2llm_core::redact::redact(text.as_bytes())).into_owned();
                    all += 1;
                    // A sign in front of the value may stay, not a piece of it.
                    let pieces = value.as_bytes().windows(8).any(|w| clean.contains(std::str::from_utf8(w).unwrap()));
                    if pieces {
                        leaks.push(format!("{text}  ->  {clean}"));
                    }
                }
            }
        }
    }
    // About 1% of random text has few digits or capitals and looks like a name.
    assert!(leaks.len() * 50 < all, "{} of {all}\n{}", leaks.len(), leaks[..leaks.len().min(20)].join("\n"));

    // What is padded does not need the look of a random value: of 16 bytes, many have few changes between kinds of signs.
    let mut leaks = Vec::new();
    for _ in 0..4000 {
        let value: String = (0..22).map(|_| set[dice(64)] as char).collect::<String>() + "==";
        for place in ["{\"n\":1,\"param\":\"V\"}", "{\\\"param\\\":\\\"V\\\"}", "param=V", "?a=1&param=V&b"] {
            let text = place.replace('V', &value);
            let clean = logs2llm_core::redact::redact(text.as_bytes()).into_owned();
            if value.as_bytes().windows(8).any(|w| clean.windows(8).any(|c| c == w)) {
                leaks.push(text);
            }
        }
    }
    assert!(leaks.len() < 8, "{} of 16000\n{}", leaks.len(), leaks[..leaks.len().min(20)].join("\n"));
    assert!(logs2llm_core::redact::redact(b"{\"data\":\"WDKPTQavRhzMNBxkqvwtrs==\"}").ends_with(b"REDACTED>\"}"));

    // Shorter ones without padding need a name: one that says so, or a long one with `=`.
    let url = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let named = ["session=V", "webhook=V", "license=V ok", "?a=1&auth_code=V&b", "ticket_number=V"];
    let keyed = ["key=V", "sign=V", "{\"encrypt_data\":\"V\"}", "md5_key: V", "?sign=V&b=2"];
    for (places, shortest) in [(named, 22), (keyed, 16)] {
        for n in shortest..28 {
            let (mut leaks, mut all) = (Vec::new(), 0);
            for place in places {
                for _ in 0..300 {
                    let value: String = (0..n).map(|_| url[dice(64)] as char).collect();
                    let text = place.replace('V', &value);
                    let clean = logs2llm_core::redact::redact(text.as_bytes()).into_owned();
                    all += 1;
                    if value.as_bytes().windows(8).any(|w| clean.windows(8).any(|c| c == w)) {
                        leaks.push(text);
                    }
                }
            }
            // Of 16 signs, one in twenty looks like a name.
            assert!(leaks.len() * 16 < all, "{n}: {} of {all}\n{}", leaks.len(), leaks[..20].join("\n"));
        }
    }

    let hex = "0123456789abcdef0123456789abcdef";
    let values =
        [hex.to_string(), hex.to_uppercase(), hex.repeat(2), hex[6..14].repeat(5), "aB3dE5fG7hJ9kL1m".to_string()];
    let names = ["key", "Key", "KEY", "sign", "md5_key", "md5Key", "agentKey", "encrypt_data", "cipherText"];
    let styles = [
        "K=V",
        "K: V",
        "\"K\":\"V\"",
        "{\\\"K\\\":\\\"V\\\"}",
        "{\\\\\\\"K\\\\\\\":\\\\\\\"V\\\\\\\"}",
        "'K': 'V'",
        "K = 'V'",
        "a=1&K=V&b=2",
        "a%3D1%26K%3DV%26b",
        "<K>V</K>",
        "K:V,",
        "[K:V]",
        "K => V",
        "%22K%22%3A%22V%22",
    ];
    let mut leaks = Vec::new();
    for style in styles {
        for name in names {
            for value in &values {
                let text = style.replace('V', "\0").replace('K', name).replace('\0', value);
                let clean = String::from_utf8_lossy(&logs2llm_core::redact::redact(text.as_bytes())).into_owned();
                if clean.contains(&value[4..12]) {
                    leaks.push(format!("{text}  ->  {clean}"));
                }
            }
        }
    }
    fail_on(leaks, styles.len() * names.len() * values.len());
}

/// The time may grow with the input and no faster, for every notation, on one
/// line, inside JSON, and in lines that are searched together. An absolute limit
/// missed a search that was quadratic, because its input was not long enough.
#[test]
fn time_grows_linearly() {
    const TIMES: usize = 12;
    // The size is past the limits of the joined search, where other code takes over.
    // A debug build has time for every fifth case; CI runs all in a release build.
    let (small, step) = if cfg!(debug_assertions) { (20_000, 5) } else { (100_000, 1) };
    let extra = [
        "\"K\" ",
        "K: ",
        "K ",
        "--K \\",
        "value: ",
        "<",
        "Some(",
        "K: Some(",
        "name=\"",
        "K[",
        "K=a(",
        "K=a('",
        "K=A {",
        "K=\"\"\"",
        "K: Some(\"",
        "K: a b=",
        "K: |\\n  ",
        "K:\\n  - a",
        "\\nvalue: ",
        "\\n  value: a\\n  name: ",
        "- name: a\\n  value: |\\n    b\\n",
        "K: null\\n",
        "K=1}\\n",
        "auth: ok\\n",
        "K:\\na b",
        "K=a\\nb: ",
        "'K: a\\n",
        "b'a\\n' ",
        "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1eF3hJ5kL7nP9rS1uV3xY5zA7cD9fG1iK3m\\n",
        "&amp;",
        "\\x22",
    ];
    let places = [
        "ERROR @\n",
        "ERROR x\n- name: DB_PASSWORD\n  value: @\nERROR y\n",
        "{\"level\":\"error\",\"msg\":\"@\"}\n",
        "password:\n  \"@\n",
        "1.1.1.1 - - [01/May/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 500 1 \"-\" \"@\"\n",
        "fail: A.B[0]\n      @\n",
        "INFO got {\"a\":\"x\",\"b\":{\"c\":\"@\"}} in 3ms\n",
        "{\"level\":\"error\",\"msg\":\"x\",\"detail\":\"@\"}\n",
    ];
    let pem = ["BEGIN", "END"].map(|s| format!("-----{s} PRIVATE KEY----- "));
    // Each kind of name has rules of its own for where its value ends.
    let kinds = [
        "key",
        "encrypt_data",
        "authorization",
        "cookie",
        "seed phrase",
        "connection_string",
        "Bearer",
        "PWD",
        "pin",
        "sig",
        "pass",
        "_auth",
        "AUTH",
        "value",
    ];
    let ends = [
        "K=a, ",
        "K: a; ",
        "K=a\" ",
        "K: a b, ",
        "K: \"a ",
        "\"K: a ",
        "K: | # ",
        "K: the ",
        "K: null, ",
        "K: [a, ",
        "K={",
        "\"K\":{",
        "K=//\"[",
        "K://a\"=",
    ];
    let named = NAMES.iter().chain(&kinds).flat_map(|name| ends.iter().map(move |s| fill(s, name, "a")));
    let units = STYLES.iter().chain(&extra).map(|s| fill(s, "token", "a") + " ");
    // Without a space: a run that is no secret, and looks like the start of one at every sign.
    let solid = [
        "/Id",
        "/usr/share/Docs/Help",
        "get_User_Name_",
        "GetOrderHistoryByIDForUser2/list/",
        "Aa",
        "aB-",
        "a/",
        "/",
        "A%2F",
        "a=Ab",
        "/GetOrder1History2ById3ForUser4Password=",
        "a+GetOrder1History2ById3ForUser4Token=\"",
        "GetOrder1History2ById3ForUser4Password.",
        "{name:\\\\n%a",
        "name=\\a\\a\\a\\a\\a\\a\\a\\a\\avalue=",
        "key=/GetOrder1History2ById3ForUser4Cookie=\"a",
        "-eyJ=\"a =': [PWD://",
        "\"AUTH\"]:[(,",
        "\"auth\"]=>[Some(%3D'",
        "_auth==\n  - [>//#",
        "_auth=\"\"\"[",
        "<_auth><![CDATA[{",
        "PWD=/a/b'",
    ];
    let units: Vec<String> = units.chain(pem).chain(solid.map(String::from)).collect();
    let named: Vec<String> = named.collect();
    let jobs: Vec<(&str, &String)> = places.iter().flat_map(|p| units.iter().map(move |u| (*p, u))).collect();
    let more = [places[0], places[2]].into_iter().flat_map(|p| named.iter().map(move |u| (p, u)));
    let jobs: Vec<_> = jobs.into_iter().chain(more).step_by(step).collect();
    // Fixed lists missed twice what a few random pieces in a row find at once. Without a space, because that is
    // where one search ends in the middle of what the next one reads. `LOGS2LLM_SEED` looks elsewhere.
    let seed = std::env::var("LOGS2LLM_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(1u64);
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut dice = move |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    let signs = [
        "\n", "\n  ", "=", "==", "=\"", "='", ":", "://", "/", "%3D", "%3D%3D", "%2F", "%22", "&", "?", ",", ";", "@",
        "-", "--", "_", ".", "+", "{", "[", "(", "<", ">", "|", "\\", "\\\"", "\\n", "$", "#", "\"", "'", " ", "=\"a ",
        ": [",
    ];
    let fill_in = [
        "0123456789abcdefAB",
        "GetOrderHistory",
        "1234",
        "Aa",
        "x",
        "http",
        "user",
        "name",
        "value",
        "Bearer",
        "eyJ",
        "aGVsbG8gd29ybGQ",
        "deadbeef01",
        "Id",
        "the",
        "\u{e9}",
        "AKIA",
        "sk-",
        "ERROR",
        "null",
    ];
    let random = |_| {
        let mut unit = String::new();
        for _ in 0..2 + dice(6) {
            unit += match dice(5) {
                0 | 1 => signs[dice(signs.len())],
                2 => NAMES[dice(NAMES.len())],
                3 => kinds[dice(kinds.len())],
                _ => fill_in[dice(fill_in.len())],
            };
        }
        unit
    };
    let rows = if cfg!(debug_assertions) { 300 } else { 2500 };
    let mut random: Vec<String> = (0..rows).map(random).collect();
    // What is skipped between a name and its value, in any order. An object below `auth` was read to its end and then
    // rejected, and a fix for the plain notation left all of these.
    let opens = [
        "]",
        "[",
        "[",
        "(",
        "{",
        "=",
        ":",
        "=>",
        "\n  - ",
        "\"",
        "'",
        "\\",
        "Some(",
        "%3D",
        "\"\"\"",
        "<![CDATA[",
        ",",
        "#",
    ];
    let owners =
        ["_auth", "\"auth\"", "\"AUTH\"", "'auth'", "<_auth>", "<key>_auth</key><string>", "--_auth", "['_auth'"];
    random.extend((0..rows / 4).map(|k| {
        let name = if k % 4 == 0 { NAMES[dice(NAMES.len())] } else { owners[dice(owners.len())] };
        (0..2 + dice(5)).fold(name.to_string(), |unit, _| unit + opens[dice(opens.len())])
    }));
    // Escaped text is decoded first, and its line breaks are real then.
    let random = random.iter().enumerate().map(|(k, u)| (places[if k > rows && k % 2 == 0 { 2 } else { 0 }], u));
    let jobs: Vec<(&str, &String)> = jobs.into_iter().chain(random).collect();
    let n = jobs.len();
    let queue = std::sync::Mutex::new(jobs);
    let slow = std::sync::Mutex::new(Vec::new());
    let seconds = |place: &str, unit: &str, size: usize| {
        let mut text = unit.repeat(size / unit.len());
        if place.starts_with('{') {
            text = serde_json::to_string(&text).unwrap().trim_matches('"').to_string();
        }
        let log = place.replace('@', &text);
        let t = std::time::Instant::now();
        let mut a = Analyzer::new(Config::default());
        a.feed(log.as_bytes()).unwrap();
        a.finish();
        t.elapsed().as_secs_f64()
    };
    std::thread::scope(|s| {
        for _ in 0..3 {
            s.spawn(|| loop {
                let Some((place, unit)) = queue.lock().unwrap().pop() else { return };
                // Another program can disturb one measurement, not three.
                let grows = |_| {
                    let a = seconds(place, unit, small);
                    // A quarter first: the whole takes minutes if something is wrong.
                    let found = [TIMES / 4, TIMES].into_iter().map(|n| (n, seconds(place, unit, small * n)));
                    found.filter(|(n, b)| *b > 0.05 && *b > a * *n as f64 * 3.0).map(|(_, b)| (a, b)).next()
                };
                let all: Option<Vec<_>> = (0..3).map(grows).collect();
                if let Some(times) = all {
                    slow.lock().unwrap().push(format!("{unit:?} in {place:?}: {times:?}"));
                }
            });
        }
    });
    fail_on(slow.into_inner().unwrap(), n);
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

/// The log with lines too long to be handled as usual. What is added stands behind the text of a line, or in front.
fn long(log: &str, bytes: usize, behind: bool) -> String {
    let fill: String = (0..bytes / 6).map(|i| format!(" w{:04}", i % 10_000)).collect();
    log.lines().map(|l| if behind { format!("{l} #{fill}\n") } else { format!("{fill} {l}\n") }).collect()
}

/// Long runs of lines are searched in blocks. Wherever a pair stands in them, in both orders.
#[test]
fn a_block_never_ends_between_a_name_and_its_value() {
    let secret = ["Kx7", "vQ2mPz9"].concat();
    let pairs = [
        format!("- name: DB_PASSWORD\n  value: {secret}\n"),
        format!("- value: {secret}\n  name: DB_PASSWORD\n"),
        format!("password:\n  {secret}\n"),
    ];
    for pair in &pairs {
        for at in 0..140 {
            let log = format!("{}{pair}{}", "  - item: x\n".repeat(at), "  - item: y\n".repeat(20));
            for (i, out) in outputs(&log).iter().enumerate() {
                assert!(!out.contains(&secret), "{at} lines before {pair}output {i}:\n{out}");
            }
        }
    }
}

/// Long lines go through other limits than short ones, and they all have to keep a pair together.
#[test]
fn long_lines_keep_their_neighbors() {
    let secret = ["Kx7", "vQ2mPz9"].concat();
    let layouts = [
        "db_password:\n  \"V\"",
        "- name: DB_PASSWORD\n  value: V",
        "- value: V\n  name: DB_PASSWORD",
        "{\n \"password\":\n \"V\",\n \"x\": 1\n}",
        "export TOKEN=\\\nV",
    ];
    for bytes in [900, 1_500, 5_000, 17_000, 40_000] {
        for layout in layouts {
            for before in [0, 1, 15, 31, 32, 33, 47] {
                let log =
                    long(&format!("{}{}", "  - item: x\n".repeat(before), layout.replace('V', &secret)), bytes, true);
                // Only the line of the value is long, then all lines of the value and around it.
                let one: String = log
                    .lines()
                    .map(|l| match l.contains(&secret) {
                        true => format!("{l}\n"),
                        false => format!("{}\n", l.split(" #").next().unwrap()),
                    })
                    .collect();
                let around: String = log
                    .lines()
                    .map(|l| match l.contains("item") || l.contains(&secret) {
                        true => format!("{l}\n"),
                        false => format!("{}\n", l.split(" #").next().unwrap()),
                    })
                    .collect();
                for log in [one, around] {
                    for out in outputs(&log) {
                        assert!(!out.contains(&secret), "{bytes}, {before} lines before {layout}");
                    }
                }
            }
        }
    }
}

/// In a log too large to be printed whole, next to lines that look like a part of the secret and are none.
#[test]
fn every_layout_beside_ordinary_lines() {
    let (mut leaks, mut n) = (Vec::new(), 0);
    let fill_up = "w1 ".repeat(6000);
    for (l, layout) in LAYOUTS.iter().enumerate() {
        for (b, before) in
            ["", "key0: v\n", "value: 3\n", "name: x\n", "- name: LOG\n", "k = \"v\"\n"].iter().enumerate()
        {
            for after in ["", "value: 4\n", "},\n", "]\n"] {
                let name = format!("{}{}", PREFIXES[(l + b) % 10], NAMES[(l * 3 + b * 5) % NAMES.len()]);
                let log = format!("{before}{}\n{after}done {fill_up}\n", fill(layout, &name, "leakzq"));
                n += 1;
                if let Some(k) = outputs(&log).iter().position(|o| o.contains("leakzq")) {
                    leaks.push(format!("{before:?} {:?} {after:?} in output {k}", fill(layout, &name, "V")));
                }
            }
        }
    }
    fail_on(leaks, n);
}

/// A text with line breaks in one line, as JSON and debug output write it, with something in front or not.
#[test]
fn a_value_below_its_name_in_escaped_text() {
    let secret = ["Kx7", "vQ2mPz9"].concat();
    let (mut leaks, mut lost, mut n) = (Vec::new(), Vec::new(), 0);
    // A first word that looks like a secret is one, whatever follows. Without digits or signs, it may be a sentence.
    for line in [
        r#"web-1  | {"msg":"token:\nV expires in 3600"}"#,
        r#"{"msg":"password:\nV user: bob"}"#,
        r#"got "api_key:\r\nV region eu""#,
        r"password:\nV is the new one",
    ] {
        for value in [&secret, "ab$cdef", "a!b@cdef"] {
            let log = line.replace('V', value) + "\nINFO end\n";
            if outputs(&log).iter().any(|o| o.contains(value)) {
                leaks.push(log);
            }
        }
    }
    let layouts = [
        "K:\n  V",
        "K:\n  V\n",
        "K:\n  - V",
        "K:\n- V\n",
        "K:\n  - a\n  - V\nb: 1",
        "cfg:\n  K:\n    V\n  b: 1",
        "K:\n  \"V\"\nx",
        "K =\r\n  V",
        "K: |\n  V\n",
        "K: >-\n  a b\n  V\nb: 1",
        "- name: K\n  value: V",
        "- name: K\n  value: V\n",
        "- name: LOG\n  value: a\n- name: K\n  value: V\n- name: b\n  value: c\n",
        "env:\n  - name: K\n    type: a\n    value: \"V\"\n",
        "- value: V\n  name: K\n",
        "name: K\nvalue: V\n",
        "name: K\r\nvalue: V\r\n",
        "- name: K\n  value: |\n    V\n",
        "- name: K\n  value:\n    V\n",
    ];
    let fronts = ["", "web-1  | ", "2026-03-01T00:00:01Z INFO ", "ERROR got ", "x=1 "];
    let wraps = ["{\"msg\":@}", "rendered: @", "msg=@", "{\"a\":{\"b\":@},\"c\":1}", "[@, 1]"];
    for name in ["password", "DB_PASSWORD", "api_key", "secrets", "access_tokens"] {
        for layout in layouts {
            for front in fronts {
                for wrap in wraps {
                    for times in [1, 2] {
                        let write = |value: &str| {
                            let mut text = layout.replace('K', name).replace('V', value);
                            for _ in 0..times {
                                text = serde_json::to_string(&text).unwrap();
                            }
                            format!("{front}{}\n{front}done\n", wrap.replace('@', &text))
                        };
                        n += 1;
                        let log = write(&secret);
                        if let Some(k) = outputs(&log).iter().position(|o| o.contains(&secret)) {
                            leaks.push(format!("{log:?} in output {k}"));
                        }
                    }
                }
            }
        }
    }
    for text in [
        r#"ERROR x "invalid token:\n  try again later""#,
        r#"ERROR x "bad credentials:\n  user: bob""#,
        r#"ERROR x "token:\n  host: bob""#,
        r#"ERROR x "no api key:\nset one for bob""#,
        r#"ERROR x "Invalid token:\n    at bob.js:3""#,
        r#"ERROR x "- name: LOG\n  value: bob\n- name: DB_PASSWORD\n  value: a1\n""#,
        r#"ERROR x "- name: DB_PASSWORD\n  value: a1\n- name: LOG\n  value: bob\n""#,
        r#"ERROR x "- value: bob\n  name: LOG\n- value: a1\n  name: DB_PASSWORD\n""#,
    ] {
        if !outputs(text).iter().all(|o| o.contains("bob") || o.contains("try again later")) {
            lost.push(text.to_string());
        }
    }
    fail_on(leaks, n);
    fail_on(lost, 8);
}

/// Every dimension of this file with every other, drawn at random: the notations, one to four secrets next to each other
/// with harmless settings between them, how they are joined, what the text stands in, how often it is escaped, where in
/// a block it begins, and how long the lines beside it are. Each dimension alone had passed when a combination leaked.
/// The seed is fixed. `LOGS2LLM_SEED` looks elsewhere.
#[test]
fn combinations_of_everything_stay_hidden() {
    let seed = std::env::var("LOGS2LLM_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(1u64);
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut dice = move |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x % n as u64) as usize
    };
    let harmless =
        ["user: bob", "region = eu", "retries=3", "- name: LOG\n  value: debug", "{\"a\": 1}", "debug", "", "a b c"];
    let joins = ["\n", "\n", "\n", "\r\n", "\n\n", "\t", ", ", "; ", " "];
    let wraps = [
        "@",
        "{\"msg\":\"@\"}",
        "rendered: \"@\"",
        "config='@'",
        "[\"@\", 1]",
        "{\"a\":{\"b\":\"@\"},\"c\":1}",
        "got b'@'",
        "{'msg': '@', 'n': 1}",
    ];
    let (mut leaks, mut all) = (Vec::new(), if cfg!(debug_assertions) { 3_000 } else { 30_000 });
    let count = all;
    while all > 0 {
        all -= 1;
        let mut parts: Vec<String> = Vec::new();
        let secrets = 1 + dice(4);
        for k in 0..secrets {
            if dice(4) == 0 {
                parts.push(harmless[dice(harmless.len())].into());
            }
            let form = if dice(3) == 0 { LAYOUTS[dice(LAYOUTS.len())] } else { STYLES[dice(STYLES.len())] };
            let name = format!("{}{}", PREFIXES[dice(PREFIXES.len())], NAMES[dice(NAMES.len())]);
            parts.push(fill(form, &name, &format!("leak{k}zq")));
        }
        if dice(3) == 0 {
            parts.push(harmless[dice(harmless.len())].into());
        }
        // Without a line break, only what fits into one line can be joined.
        let mut text = parts.join(joins[dice(if parts.iter().any(|p| p.contains('\n')) { 5 } else { joins.len() })]);
        let wrap = wraps[dice(wraps.len())];
        // As Python does.
        let wrap = if text.contains('\'') { wrap.replace('\'', "\"") } else { wrap.to_string() };
        let times = if wrap == "@" { 0 } else { 1 + dice(3) };
        for k in 0..times {
            // Python leaves a `"` as it is between single quotes.
            let python = k + 1 == times && wrap.contains("'@'");
            text = match python {
                true => [("\\", "\\\\"), ("\n", "\\n"), ("\r", "\\r"), ("\t", "\\t")]
                    .iter()
                    .fold(text, |t, (from, to)| t.replace(from, to)),
                false => {
                    let quoted = serde_json::to_string(&text).unwrap();
                    quoted[1..quoted.len() - 1].to_string()
                }
            };
        }
        let text = wrap.replace('@', &text);
        let (before, after) =
            (["  - item: x\n", "key0: v\n", "INFO ok\n"][dice(3)].repeat([0, 0, 1, 7, 15, 33][dice(6)]), dice(6));
        let long = |n: usize| if n < 2 { format!("done {}\n", "w1 ".repeat([1_000, 7_000][n])) } else { String::new() };
        // A line with a time of its own is an entry of its own.
        let writer = if dice(2) == 0 { "" } else { WRITERS[dice(6)].0 };
        // The last frame is a log writer, too.
        let front = FRAMES[dice(FRAMES.len() - usize::from(!writer.is_empty()))].0;
        let log = format!("{before}{writer}{text}\n{}", long(after));
        let log: String = log.lines().map(|l| format!("{front}{l}\n")).collect();
        if let Some(k) = outputs(&log).iter().position(|o| (0..secrets).any(|k| o.contains(&format!("leak{k}zq")))) {
            let short: String = log.chars().take(400).collect();
            leaks.push(format!("{short:?} in output {k}"));
        }
    }
    fail_on(leaks, count);
}

/// The other direction: what stays in plain text stays when it is escaped, alone and beside a secret.
#[test]
fn ordinary_text_stays_when_it_is_escaped() {
    let redact = |s: &str| String::from_utf8_lossy(&logs2llm_core::redact::redact(s.as_bytes())).into_owned();
    let escape = |text: &str, times: usize| {
        (0..times).fold(text.to_string(), |t, _| {
            let quoted = serde_json::to_string(&t).unwrap();
            quoted[1..quoted.len() - 1].to_string()
        })
    };
    let wraps = ["{\"msg\":\"@\"}", "rendered: \"@\"", "msg=\"@\" n=1", "[\"@\", 1]"];
    let mut texts: Vec<String> = Vec::new();
    let lines: Vec<&str> = include_str!("ordinary_lines.txt").lines().collect();
    for (i, line) in lines.iter().enumerate() {
        texts.push(format!("{line}\n{}", lines[(i * 7 + 3) % lines.len()]));
        texts.push(format!("user: bob\n{line}\nregion = eu\n"));
    }
    for (i, form) in STYLES.iter().chain(LAYOUTS).enumerate() {
        for (k, name) in HARMLESS.iter().enumerate() {
            let next = STYLES[(i * 3 + k) % STYLES.len()];
            texts.push(format!("{}\n{}", fill(form, name, "eu-west"), fill(next, "region", "b1")));
        }
    }
    let (mut lost, mut n) = (Vec::new(), 0);
    // Behind a name at the very end, the quote that closes the text looks like one that opens a value. And a single
    // word may be a password that begins with a backslash.
    let unclear = |t: &str| t.ends_with(':') || t.contains("credentials:\nOLDPWD");
    for text in texts.iter().filter(|t| redact(t) == **t && !unclear(t)) {
        for wrap in wraps {
            for times in 1..4 {
                let line = wrap.replace('@', &escape(text, times));
                n += 1;
                let clean = redact(&line);
                if clean != line {
                    lost.push(format!("{line}  ->  {clean}"));
                }
            }
        }
    }
    // Beside a secret, in both orders. A value without quotes may take the next name with it, not its value.
    // A quote inside of a value that never closes takes the rest of its line, and that is the whole text here.
    for (i, form) in STYLES.iter().chain(LAYOUTS).enumerate().filter(|f| !f.1.contains("(\")")) {
        let secret = fill(form, NAMES[i % NAMES.len()], "leakzq");
        for text in
            [format!("host: db7\n{secret}\nregion: zurich\n"), format!("{secret}\n\nERROR disk zurich db7 is full")]
        {
            let plain = redact(&text);
            for word in ["db7", "zurich"].iter().filter(|w| plain.contains(**w)) {
                for wrap in wraps {
                    let line = wrap.replace('@', &escape(&text, 1));
                    n += 1;
                    let clean = redact(&line);
                    if !clean.contains(word) {
                        lost.push(format!("{word}: {line}  ->  {clean}"));
                    }
                }
            }
        }
    }
    fail_on(lost, n);
}

/// A log is many lines, and the lines beside a line are read with it. One long line does not show what that costs.
#[test]
fn many_lines_cost_no_more_than_one() {
    let mut slow = Vec::new();
    let extra =
        ["value:key=\"\\\\\\\\n{", "name: a value: b\\n", "K: a\\\\n'b' ", "value: {\\\"a\\\":\\n", "K:\\n- value: "];
    let all: Vec<String> = STYLES.iter().chain(&extra).map(|s| fill(s, "token", "a") + " ").collect();
    let step = if cfg!(debug_assertions) { 5 } else { 1 };
    for unit in all.iter().rev().step_by(step) {
        for length in [340, 6_800] {
            let line = unit.repeat(length / unit.len() + 1) + "\n";
            let log = line.repeat(100_000 / line.len() + 1);
            let seconds = || {
                let t = std::time::Instant::now();
                let mut a = Analyzer::new(Config::default());
                a.feed(log.as_bytes()).unwrap();
                a.finish();
                t.elapsed().as_secs_f64() * 1e6 / log.len() as f64
            };
            let best = (0..3).map(|_| seconds()).fold(f64::MAX, f64::min);
            println!("{best:.2} s for 1 MB of lines with {length} bytes: {unit}");
            if best > if cfg!(debug_assertions) { 40.0 } else { 2.5 } {
                slow.push(format!("{best:.1} s for 1 MB of lines with {length} bytes: {unit}"));
            }
        }
    }
    fail_on(slow, all.len() * 2);
}

/// A message that was hidden together with the lines below it still has fields that point into the original text.
#[test]
fn fields_of_a_hidden_message_stay_hidden() {
    let tag = "<property name='DB_PASSWORD' type='x'>leakzq</property>";
    for text in [
        format!("{tag} {{\"value\":\"leakzq\",\"name\":\"api_key\"}} {tag}"),
        format!("-D_secret=leakzq\n\n{tag}\n\n{{\"value\":\"leakzq\",\"name\":\"api_key\"}}\n\n{tag}\n\ndebug"),
    ] {
        for times in 1..4 {
            let text = (0..times).fold(text.clone(), |t, _| {
                let quoted = serde_json::to_string(&t).unwrap();
                quoted[1..quoted.len() - 1].to_string()
            });
            let line = format!("2026-05-01T10:00:00.123Z ERROR shop::svc: {{\"msg\":\"{text}\"}}");
            let log = format!("    key0: v\n    {line}\n    done {}\n", "w1 ".repeat(1_000));
            for (k, out) in outputs(&log).iter().enumerate() {
                assert!(!out.contains("leakzq"), "{line} in output {k}");
            }
        }
    }
}

/// Base64 ends with `=`, and the letters in front of it can be the name of a secret: `Zq8vR2/k=`. That name belongs to
/// the value. Long random values find the ends that nobody thought of.
#[test]
fn a_random_value_that_ends_like_a_name_stays_hidden() {
    let mut x = std::env::var("LOGS2LLM_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(7u64) << 1 | 1;
    let mut dice = move |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 8) as usize % n
    };
    let text = |dice: &mut dyn FnMut(usize) -> usize, n: usize, signs: &[u8; 2]| -> String {
        let all = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        (0..n).map(|_| dice(64)).map(|k| all.get(k).copied().unwrap_or_else(|| signs[k - 62]) as char).collect()
    };
    let ends = ["k", "K", "pw", "Pw", "pwd", "PWD", "key", "Key", "apiKey", "token", "value", "name", "secret", ""];
    let behind = ["&lang=en", " HTTP/1.1", "", "\n  at x", "\"", "', b", ", b=1", ": failed", "; a=1", ")", " key: a"];
    let mut wrong = Vec::new();
    let mut count = 0;
    for signs in [b"+/", b"-_"] {
        for end in ends {
            for joint in ["/", "+", "-", "_", ".", "", "@", "!", "%", "~"] {
                for pad in ["=", "==", ""] {
                    for rest in behind {
                        for front in ["GET /x?token=", "login password: ", "DB_PASSWORD="] {
                            let n = 8 + dice(24);
                            let value = format!("Zq8v{}{joint}{end}{pad}", text(&mut dice, n, signs));
                            let line = format!("{front}{value}{rest}");
                            let out = logs2llm_core::redact::redact(line.as_bytes());
                            let out = String::from_utf8_lossy(&out).replace("<REDACTED>", "\0");
                            count += 1;
                            // What is shown behind the mark begins with a sign that is not in the value.
                            let shown = out.strip_prefix(front).and_then(|o| o.strip_prefix('\0'));
                            if shown.is_none_or(|o| {
                                o.chars().next().is_some_and(|c| !rest.trim_start_matches(':').starts_with(c))
                            }) {
                                wrong.push(format!("{line:?} -> {out:?}"));
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} of {count} are wrong:\n{}", wrong.len(), wrong[..wrong.len().min(25)].join("\n"));
}
