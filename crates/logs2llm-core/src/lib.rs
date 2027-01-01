//! Core engine of [logs2llm](https://github.com/kawaisumi/logs2llm).
//!
//! ```
//! use logs2llm_core::{Analyzer, Config, RenderOptions};
//!
//! let log = b"2026-01-01T00:00:00Z INFO ok\n2026-01-01T00:00:01Z ERROR db timeout after 30s\n";
//! let mut analyzer = Analyzer::new(Config::default());
//! analyzer.feed(&log[..]).unwrap();
//! let report = analyzer.finish();
//! let text = logs2llm_core::render(&report, &RenderOptions::default());
//! assert!(text.contains("db timeout"));
//! ```
//!
//! The crate does no file access of its own: callers hand it any [`std::io::Read`].

pub mod budget;
pub mod diff;
pub mod drain;
pub mod ingest;
pub mod mask;
pub mod ranker;
pub mod redact;
pub mod render;

mod console;
mod engine;
mod files;
mod level;
mod slots;
mod stack;
mod timeline;

pub use budget::{HeuristicCounter, TokenCounter};
pub use console::ExcerptLine;
pub use diff::Change;
pub use engine::{Analyzer, Config, FieldReport, FieldValue, Report, Shift, Side, TemplateReport, Zone};
pub use files::{FileCount, FileReport, Incident, Member};
pub use level::Level;
pub use render::{render, render_with, Format, RenderOptions};

/// Makes text from outside, such as a file name, safe to print: without
/// secrets, line breaks, terminal controls and invisible characters.
pub fn sanitize(s: &str) -> String {
    engine::display(&String::from_utf8_lossy(&redact::redact(s.as_bytes()))).replace(['\n', '\t'], " ")
}
