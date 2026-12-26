//! Writes a deterministic mixed log: NDJSON, Nginx access lines, application
//! text and stack traces.
//!
//! cargo run --release --example gen_log -- 100000000 > mixed.log

use std::io::{self, BufWriter, Write};

pub struct Rng(pub u64);

impl Rng {
    pub fn draw(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.draw() % n
    }
}

pub fn stamp(ms: u64) -> String {
    let s = ms / 1000;
    format!("2026-05-{:02}T{:02}:{:02}:{:02}.{:03}Z", 1 + s / 86400 % 28, s / 3600 % 24, s / 60 % 60, s % 60, ms % 1000)
}

pub fn mixed(out: &mut impl Write, bytes: usize) -> io::Result<()> {
    const PATHS: [&str; 8] = [
        "/healthz?t=",
        "/api/users/",
        "/api/orders/",
        "/static/app.js?v=",
        "/login?n=",
        "/api/cart/",
        "/metrics?n=",
        "/api/search?q=",
    ];
    const MSGS: [&str; 6] = [
        "request completed",
        "cache miss",
        "job scheduled",
        "user session refreshed",
        "payment authorized",
        "retrying upstream call",
    ];
    const CLASSES: [&str; 4] = ["PaymentService", "OrderRepository", "InventoryClient", "MailSender"];
    let mut r = Rng(0x2545_F491_4F6C_DD1D);
    let mut buf = Vec::with_capacity(1024);
    let (mut written, mut ms) = (0, 0u64);
    while written < bytes {
        buf.clear();
        ms += r.below(20);
        let t = stamp(ms);
        match r.below(100) {
            0..=39 => writeln!(
                buf,
                "{{\"level\":\"{}\",\"timestamp\":\"{t}\",\"msg\":\"{}\",\"service\":\"api\",\"request_id\":\"{:08x}-{:04x}-4{:03x}-a{:03x}-{:012x}\",\"duration_ms\":{},\"user\":{{\"id\":{},\"plan\":\"pro\"}}}}",
                if r.below(50) == 0 { "warn" } else { "info" },
                MSGS[r.below(6) as usize],
                r.draw() as u32, r.below(65536), r.below(4096), r.below(4096), r.draw() & 0xffff_ffff_ffff,
                r.below(900), r.below(100_000)
            )?,
            40..=74 => writeln!(
                buf,
                "10.{}.{}.{} - - [{:02}/May/2026:{}:{}:{} +0000] \"GET {}{} HTTP/1.1\" {} {} \"-\" \"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/12{}.0\"",
                r.below(256), r.below(256), r.below(256),
                &t[8..10], &t[11..13], &t[14..16], &t[17..19],
                PATHS[r.below(8) as usize], r.below(10_000),
                if r.below(200) == 0 { 502 } else { 200 },
                r.below(50_000), r.below(9)
            )?,
            75..=97 => writeln!(
                buf,
                "{} INFO [worker-{}] com.shop.{} - processed batch {} in {}ms from 10.0.{}.{}:{}",
                t.replace('T', " ").trim_end_matches('Z'),
                r.below(32), CLASSES[r.below(4) as usize], r.below(1_000_000), r.below(500), r.below(256), r.below(256), 1024 + r.below(60_000)
            )?,
            98 => {
                let c = CLASSES[r.below(4) as usize];
                writeln!(buf, "{} ERROR [worker-{}] com.shop.{c} - batch {} failed", t.replace('T', " ").trim_end_matches('Z'), r.below(32), r.below(1_000_000))?;
                writeln!(buf, "java.lang.IllegalStateException: could not process batch")?;
                for i in 0..12 {
                    writeln!(buf, "\tat com.shop.{c}.step{i}({c}.java:{})", 10 + i * 7)?;
                }
                writeln!(buf, "Caused by: java.net.SocketTimeoutException: Read timed out\n\tat java.net.SocketInputStream.read(SocketInputStream.java:210)\n\t... 12 more")?;
            }
            _ => writeln!(
                buf,
                "Traceback (most recent call last):\n  File \"/app/worker.py\", line {}, in run\n    handle(job)\n  File \"/app/jobs.py\", line 88, in handle\n    raise ValueError(f\"bad job {{job}}\")\nValueError: bad job {}",
                r.below(200), r.below(100_000)
            )?,
        }
        out.write_all(&buf)?;
        written += buf.len();
    }
    Ok(())
}

#[allow(dead_code)]
fn main() -> io::Result<()> {
    let bytes = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(100_000_000);
    let mut out = BufWriter::new(io::stdout().lock());
    mixed(&mut out, bytes)?;
    out.flush()
}
