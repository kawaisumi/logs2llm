//! Compares the token estimate with OpenAI's tokenizers on the given files.
//!
//! cargo run --example token_table -- testdata/*

use logs2llm_core::{HeuristicCounter, TokenCounter};

fn main() {
    let exact = [tiktoken_rs::cl100k_base().unwrap(), tiktoken_rs::o200k_base().unwrap()];
    println!("{:>8} {:>8} {:>8}  file", "estimate", "cl100k", "o200k");
    for path in std::env::args().skip(1) {
        let bytes = std::fs::read(&path).unwrap();
        let text = String::from_utf8_lossy(&bytes[..bytes.len().min(200_000)]);
        let est = HeuristicCounter.count(&text);
        let real = exact.each_ref().map(|t| t.encode_ordinary(&text).len());
        let worst = est as f64 / *real.iter().max().unwrap() as f64;
        println!("{est:>8} {:>8} {:>8}  {worst:.2}  {path}", real[0], real[1]);
    }
}
