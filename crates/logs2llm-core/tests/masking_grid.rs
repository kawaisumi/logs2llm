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
    ];
    let ends =
        ["K=a, ", "K: a; ", "K=a\" ", "K: a b, ", "K: \"a ", "\"K: a ", "K: | # ", "K: the ", "K: null, ", "K: [a, "];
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
    let random: Vec<String> = (0..if cfg!(debug_assertions) { 300 } else { 2500 }).map(random).collect();
    let jobs: Vec<(&str, &String)> = jobs.into_iter().chain(random.iter().map(|u| (places[0], u))).collect();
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
                    let (a, b) = (seconds(place, unit, small), seconds(place, unit, small * TIMES));
                    (b > 0.05 && b > a * TIMES as f64 * 3.0).then_some((a, b))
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
