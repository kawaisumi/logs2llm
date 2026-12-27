use clap::{Args, Parser, Subcommand, ValueEnum};
use flate2::read::MultiGzDecoder;
use logs2llm_core::{
    sanitize, Analyzer, Config, Format, HeuristicCounter, Level, RenderOptions, Report, Side, TokenCounter,
};
use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Compress huge logs into an LLM-ready error report that fits a token budget.
///
///   logs2llm app.log
///   kubectl logs deploy/api --since=1h | logs2llm --max-tokens 3000
///   logs2llm diff before.log after.log
#[derive(Parser)]
#[command(version, verbatim_doc_comment, args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Log files, plain or gzip ("-" is standard input, also the default)
    files: Vec<PathBuf>,
    #[command(flatten)]
    options: Options,
}

#[derive(Subcommand)]
enum Command {
    /// Summarize one or more log files, the same as without a command
    Analyze {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        #[command(flatten)]
        options: Options,
    },
    /// Show what is new, surging or changed in an incident log
    Diff {
        baseline: PathBuf,
        incident: PathBuf,
        #[command(flatten)]
        options: Options,
    },
}

#[derive(Args)]
struct Options {
    /// Upper limit for the size of the report
    #[arg(long, default_value_t = 4000, value_name = "N", value_parser = clap::value_parser!(u32).range(50..))]
    max_tokens: u32,
    /// Output format
    #[arg(long, value_enum, default_value_t = OutputFormat::Md)]
    format: OutputFormat,
    /// Ignore events below this level
    #[arg(long, value_enum, value_name = "LEVEL")]
    min_level: Option<MinLevel>,
    /// Upper limit for templates kept in memory
    #[arg(long, default_value_t = 5000, value_name = "N", value_parser = clap::value_parser!(u32).range(1..=1_000_000))]
    max_clusters: u32,
    /// Show secrets, e-mail addresses and card numbers instead of masking them
    #[arg(long)]
    no_redact: bool,
    /// Do not print the size summary to standard error
    #[arg(long, short)]
    quiet: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Md,
    Text,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum MinLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        // The reader of our output went away, as in `logs2llm ... | head`.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("logs2llm: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> io::Result<()> {
    match cli.command {
        None => {
            let files = if !cli.files.is_empty() {
                cli.files
            } else if io::stdin().is_terminal() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "no input. Run `logs2llm FILE`, or pipe a log into logs2llm. See --help.",
                ));
            } else {
                vec!["-".into()]
            };
            analyze(&files, &cli.options)
        }
        Some(Command::Analyze { files, options }) => analyze(&files, &options),
        Some(Command::Diff { baseline, incident, options }) => {
            let mut a = analyzer(&options);
            a.feed_side(open(&baseline)?, Side::Baseline).map_err(|e| in_file(&baseline, e))?;
            a.feed_side(open(&incident)?, Side::Incident).map_err(|e| in_file(&incident, e))?;
            let title = format!("{} -> {}", name(&baseline), name(&incident));
            print(&a.finish_diff(), &title, &options)
        }
    }
}

fn analyze(files: &[PathBuf], options: &Options) -> io::Result<()> {
    let mut a = analyzer(options);
    let names: Vec<String> = files.iter().map(|f| name(f)).collect();
    for (f, name) in files.iter().zip(&names) {
        a.feed_named(open(f)?, Side::Incident, name).map_err(|e| in_file(f, e))?;
    }
    print(&a.finish(), &names.join(", "), options)
}

fn analyzer(o: &Options) -> Analyzer {
    Analyzer::new(Config {
        min_level: o.min_level.map(|l| match l {
            MinLevel::Trace => Level::Trace,
            MinLevel::Debug => Level::Debug,
            MinLevel::Info => Level::Info,
            MinLevel::Warn => Level::Warn,
            MinLevel::Error => Level::Error,
            MinLevel::Fatal => Level::Fatal,
        }),
        max_clusters: o.max_clusters as usize,
        redact: !o.no_redact,
        ..Config::default()
    })
}

/// Opens a log, unpacking gzip on the way.
fn open(path: &Path) -> io::Result<Box<dyn Read>> {
    let mut raw: Box<dyn Read> = if path.as_os_str() == "-" {
        Box::new(io::stdin().lock())
    } else {
        Box::new(File::open(path).map_err(|e| in_file(path, e))?)
    };
    let mut start = Vec::new();
    raw.by_ref().take(6).read_to_end(&mut start).map_err(|e| in_file(path, e))?;
    let other = match &start[..] {
        [0x1f, 0x8b, ..] => return Ok(Box::new(MultiGzDecoder::new(io::Cursor::new(start).chain(raw)))),
        [0x28, 0xb5, 0x2f, 0xfd, ..] => "zstd -dc",
        [0xfd, b'7', b'z', b'X', b'Z', ..] => "xz -dc",
        [b'B', b'Z', b'h', b'1'..=b'9', 0x31, 0x41] => "bzip2 -dc",
        [b'P', b'K', 3, 4, ..] => "unzip -p",
        _ => return Ok(Box::new(io::Cursor::new(start).chain(raw))),
    };
    let message = format!("compressed. Unpack it first: {other} FILE | logs2llm");
    Err(in_file(path, io::Error::new(io::ErrorKind::InvalidData, message)))
}

fn label(path: &Path) -> String {
    if path.as_os_str() == "-" {
        "stdin".into()
    } else {
        path.to_string_lossy().into_owned()
    }
}

fn in_file(path: &Path, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", sanitize(&label(path))))
}

/// Only the file name: directories can reveal user and customer names.
fn name(path: &Path) -> String {
    path.file_name()
        .map_or_else(|| "stdin".into(), |n| if n == "-" { "stdin".into() } else { n.to_string_lossy().into_owned() })
}

fn print(report: &Report, source: &str, o: &Options) -> io::Result<()> {
    let options = RenderOptions {
        format: match o.format {
            OutputFormat::Md => Format::Markdown,
            OutputFormat::Text => Format::Text,
            OutputFormat::Json => Format::Json,
        },
        max_tokens: o.max_tokens as usize,
        source: source.into(),
    };
    let text = logs2llm_core::render(report, &options);
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()?;
    if !o.quiet {
        eprintln!(
            "logs2llm: {} events, {:.1} MB -> about {} tokens",
            report.events + report.baseline_events,
            report.bytes as f64 / 1e6,
            HeuristicCounter.count(&text)
        );
    }
    Ok(())
}
