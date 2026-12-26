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

mod engine;
mod level;
mod stack;
mod timeline;

pub use budget::{HeuristicCounter, TokenCounter};
pub use diff::Change;
pub use engine::{Analyzer, Config, Report, Side, TemplateReport};
pub use level::Level;
pub use render::{render, render_with, Format, RenderOptions};
