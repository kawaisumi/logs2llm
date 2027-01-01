//! Understands stack traces well enough to keep the lines that matter:
//! exception headers, causes and application frames.

use crate::ingest::text::exception_header;

/// Frames from a language runtime or a well-known framework.
const LIBRARY: &[&str] = &[
    "node_modules/",
    "node:internal",
    "(internal/",
    "at java.",
    "at javax.",
    "at jakarta.",
    "at sun.",
    "at jdk.",
    "at kotlin.",
    "at scala.",
    "java.base/",
    "at org.springframework.",
    "at org.apache.",
    "at org.hibernate.",
    "at org.eclipse.jetty.",
    "at io.netty.",
    "at reactor.",
    "at com.zaxxer.",
    "at com.fasterxml.",
    "site-packages/",
    "dist-packages/",
    "/lib/python",
    "/usr/local/go/src/",
    "/go/pkg/mod/",
    "/libexec/src/",
    "at System.",
    "at Microsoft.",
    "/gems/",
    "/vendor/",
    "/rustc/",
    "core::",
    "std::",
    "tokio::",
    ".cargo/registry",
    "<frozen ",
    "at new Promise",
    "at process.",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Header,
    Frame { library: bool },
    Goroutine,
    Other,
}

struct Unit<'a> {
    kind: Kind,
    lines: Vec<&'a str>,
    python: bool,
}

fn header(line: &str) -> bool {
    let s = line.trim_start();
    let s = s.strip_prefix("Caused by: ").or(s.strip_prefix("Suppressed: ")).map_or(s, |r| {
        // "Caused by" is a header whatever follows it.
        if r.is_empty() {
            s
        } else {
            "Caused by"
        }
    });
    s == "Caused by"
        || s.starts_with("panic: ")
        || s.starts_with("fatal error: ")
        || s.starts_with("[signal ")
        || s.starts_with("[cause]: ")
        || s.starts_with("During handling of")
        || s.starts_with("The above exception")
        || line.starts_with(|c: char| c.is_alphabetic()) && exception_header(s.as_bytes()).is_some()
}

fn units(body: &str) -> Vec<Unit<'_>> {
    let mut out: Vec<Unit> = Vec::new();
    let mut lines = body.lines().peekable();
    let mut python = false;
    while let Some(line) = lines.next() {
        let s = line.trim_start();
        if s.is_empty() {
            continue;
        }
        let indented = s.len() < line.len();
        let mut taken = vec![line];
        let kind = if s.starts_with("goroutine ") {
            Kind::Goroutine
        } else if s.starts_with("Traceback (most recent call last)") {
            python = true;
            Kind::Other
        } else if header(line) {
            Kind::Header
        } else if s.starts_with("File \"") {
            python = true;
            let indent = line.len() - s.len();
            while let Some(next) = lines.next_if(|n| {
                let t = n.trim_start();
                n.len() - t.len() > indent && !t.starts_with("File \"")
            }) {
                taken.push(next);
            }
            Kind::Frame { library: false }
        } else if s.starts_with("at ") || s.starts_with("from ") && indented || s.starts_with('#') {
            Kind::Frame { library: false }
        } else if indented && lua_frame(s) {
            Kind::Frame { library: s.starts_with("[C]:") }
        } else if !indented && s.ends_with(')') || s.starts_with("created by ") {
            if let Some(next) = lines.next_if(|n| n.starts_with('\t')) {
                taken.push(next);
            }
            Kind::Frame { library: s.starts_with("runtime.") || s.starts_with("panic(") || s.starts_with("net/http.") }
        } else if indented && s.starts_with(|c: char| c.is_ascii_digit()) && s.contains(": ") {
            if let Some(next) = lines.next_if(|n| n.trim_start().starts_with("at ")) {
                taken.push(next);
            }
            Kind::Frame { library: false }
        } else {
            Kind::Other
        };
        let kind = match kind {
            Kind::Frame { library } => {
                Kind::Frame { library: library || taken.iter().any(|l| LIBRARY.iter().any(|p| l.contains(p))) }
            }
            k => k,
        };
        out.push(Unit { kind, lines: taken, python });
        if kind == Kind::Header {
            python = false;
        }
    }
    out
}

/// `./service/wallet.lua:120: in function 'refund'`, `[C]: in ?`
fn lua_frame(s: &str) -> bool {
    let near = clip(s, 300);
    near.split_once(": in ").is_some_and(|(at, _)| {
        at == "[C]" || at.rsplit_once(':').is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// Whether a single line is a stack frame of a runtime or framework.
pub fn is_library_frame(line: &str) -> bool {
    let s = line.trim_start();
    (s.starts_with("at ") || s.starts_with("File \"") || s.starts_with("... "))
        && (s.starts_with("... ") || LIBRARY.iter().any(|p| s.contains(p)))
}

/// Identifies where and why a trace was raised, ignoring numbers and addresses.
/// Returns 0 when `body` holds no trace.
pub fn signature(body: &str) -> u64 {
    if body.is_empty() {
        return 0;
    }
    let units = units(body);
    let mut key: Vec<u8> = Vec::new();
    let mut add = |line: &str, stop: &[char]| {
        let line = line.trim();
        let end = line.find(stop).unwrap_or(line.len());
        key.extend(line[..end].bytes().filter(|b| !b.is_ascii_digit()));
        key.push(b'\n');
    };
    for u in units.iter().filter(|u| u.kind == Kind::Header).take(4) {
        let l = u.lines[0].trim_start();
        add(l.strip_prefix("Caused by: ").unwrap_or(l), &[':', '(']);
    }
    let python = units.iter().any(|u| u.python);
    let is_frame = |u: &&Unit| matches!(u.kind, Kind::Frame { .. });
    let is_app = |u: &&Unit| u.kind == Kind::Frame { library: false };
    let site = if python {
        units.iter().rev().find(is_app).or_else(|| units.iter().rev().find(is_frame))
    } else {
        units.iter().find(is_app).or_else(|| units.iter().find(is_frame))
    };
    if let Some(u) = site {
        let anonymous = u.lines[0].trim_start().starts_with("at /") || python;
        add(u.lines[0], if anonymous { &['\n'] } else { &['('] });
    }
    if key.is_empty() {
        return 0;
    }
    crate::mask::hash_bytes(&key) | 1
}

/// The innermost exception of a trace, usually the root cause.
pub fn cause(body: &str) -> Option<&str> {
    body.lines().rev().find(|l| header(l) && !l.starts_with("During ") && !l.starts_with("The above ")).map(str::trim)
}

/// Shortens a trace. `full` keeps every application frame; otherwise only the
/// headers and the frames closest to each failure are kept.
pub fn fold(body: &str, full: bool) -> Vec<String> {
    let (max_lines, per_section, max_other) = if full { (60, usize::MAX, 24) } else { (24, 2, 4) };
    let mut units = units(body);
    let mut cut_goroutines = 0;
    let second = units.iter().enumerate().filter(|(_, u)| u.kind == Kind::Goroutine).nth(1).map(|x| x.0);
    if let Some(p) = second {
        cut_goroutines = units[p..].iter().filter(|u| u.kind == Kind::Goroutine).count();
        units.truncate(p);
    }
    let mut keep = vec![false; units.len()];
    let mut others = 0;
    let mut i = 0;
    while i < units.len() {
        match units[i].kind {
            Kind::Header | Kind::Goroutine => keep[i] = true,
            Kind::Other => {
                others += 1;
                keep[i] = others <= max_other;
            }
            Kind::Frame { .. } => {
                let end =
                    (i..units.len()).find(|&k| !matches!(units[k].kind, Kind::Frame { .. })).unwrap_or(units.len());
                let mut order: Vec<usize> = (i..end).collect();
                if units[i].python {
                    order.reverse();
                }
                keep[order[0]] = true;
                for &k in order.iter().filter(|&&k| units[k].kind == Kind::Frame { library: false }).take(per_section) {
                    keep[k] = true;
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    let mut out: Vec<String> = Vec::new();
    let mut skipped = 0;
    let note = |out: &mut Vec<String>, n: &mut usize| {
        if *n > 0 {
            out.push(format!("    ... {n} frames"));
            *n = 0;
        }
    };
    for (u, k) in units.iter().zip(&keep) {
        let important = u.kind == Kind::Header;
        if !k || out.len() >= max_lines && !important || out.len() >= 2 * max_lines {
            skipped += 1;
            continue;
        }
        note(&mut out, &mut skipped);
        for l in &u.lines {
            out.push(clip(&l.replace('\t', "    "), 240));
        }
    }
    note(&mut out, &mut skipped);
    if cut_goroutines > 0 {
        out.push(format!("... {cut_goroutines} more goroutines"));
    }
    out
}

/// Cuts `s` to at most `max` characters.
pub fn clip(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        None => s.to_string(),
        Some((p, _)) => format!("{}…", s[..p].trim_end()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JAVA: &str = "java.lang.IllegalStateException: order 1\n\tat org.springframework.a.B.c(B.java:1)\n\tat org.springframework.a.B.d(B.java:2)\n\tat com.shop.Order.pay(Order.java:42)\n\tat com.shop.Order.run(Order.java:50)\n\tat com.shop.Main.main(Main.java:5)\nCaused by: java.net.SocketTimeoutException: connect timed out\n\tat java.net.Socket.connect(Socket.java:1)\n\t... 12 more";

    #[test]
    fn key_lines_of_a_java_trace() {
        let out = fold(JAVA, false).join("\n");
        for want in
            ["IllegalStateException", "Order.pay", "Caused by: java.net.SocketTimeoutException", "Socket.connect"]
        {
            assert!(out.contains(want), "{want} missing in\n{out}");
        }
        assert!(!out.contains("Main.main"));
        assert!(fold(JAVA, true).join("\n").contains("Main.main"));
    }

    #[test]
    fn python_keeps_the_innermost_frame() {
        let mut body = String::from("Traceback (most recent call last):\n");
        for i in 0..9 {
            body += &format!("  File \"/app/m{i}.py\", line {i}, in f{i}\n    call{i}()\n");
        }
        body += "ValueError: bad";
        let out = fold(&body, false).join("\n");
        assert!(out.contains("m8.py") && out.contains("call8()") && out.contains("ValueError: bad"));
        assert!(!out.contains("m0.py"));
    }

    #[test]
    fn signature_ignores_numbers_but_not_types() {
        let a = signature(JAVA);
        assert_eq!(a, signature(&JAVA.replace("order 1", "order 2").replace(":42)", ":43)")));
        assert_ne!(a, signature(&JAVA.replace("SocketTimeout", "Bind")));
        assert_ne!(a, signature(&JAVA.replace("Order.pay", "Order.refund")));
        assert_eq!(signature(""), 0);
    }
}
