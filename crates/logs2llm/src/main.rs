mod inputs;

use clap::{Args, Parser, Subcommand, ValueEnum};
use flate2::read::MultiGzDecoder;
use inputs::{Filter, Input};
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
///   logs2llm logs/
///   kubectl logs deploy/api --since=1h | logs2llm --max-tokens 3000
///   logs2llm diff before.log after.log
#[derive(Parser)]
#[command(version, verbatim_doc_comment, args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Log files, plain or gzip, or folders of them ("-" is standard input, also the default)
    files: Vec<PathBuf>,
    #[command(flatten)]
    choice: Choice,
    #[command(flatten)]
    options: Options,
}

#[derive(Subcommand)]
enum Command {
    /// Summarize log files or folders, the same as without a command
    Analyze {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        #[command(flatten)]
        choice: Choice,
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
struct Choice {
    /// Read only the files of a folder whose name matches, such as '*.log'. Can be repeated
    #[arg(long, value_name = "PATTERN")]
    include: Vec<String>,
    /// Leave out the files of a folder whose name matches. Can be repeated
    #[arg(long, value_name = "PATTERN")]
    exclude: Vec<String>,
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
            analyze(&files, cli.choice, &cli.options)
        }
        Some(Command::Analyze { files, choice, options }) => analyze(&files, choice, &options),
        Some(Command::Diff { baseline, incident, options }) => {
            let mut a = analyzer(&options);
            a.feed_side(open(&baseline)?, Side::Baseline).map_err(|e| in_file(&baseline, e))?;
            a.feed_side(open(&incident)?, Side::Incident).map_err(|e| in_file(&incident, e))?;
            let title = format!("{} -> {}", name(&baseline), name(&incident));
            print(&a.finish_diff(), &title, &options)
        }
    }
}

fn analyze(paths: &[PathBuf], choice: Choice, options: &Options) -> io::Result<()> {
    let mut a = analyzer(options);
    let inputs = inputs::collect(paths, &Filter { include: choice.include, exclude: choice.exclude })?;
    let mut names = Vec::new();
    for (name, why) in &inputs.skipped {
        a.skip(name, why);
    }
    for Input { path, name, found } in &inputs.files {
        if !found {
            a.feed_named(open(path)?, Side::Incident, name).map_err(|e| in_file(path, e))?;
            names.push(&name[..]);
            continue;
        }
        // One bad file of a folder must not cost the report on all others.
        match open_found(path) {
            Err(e) => a.skip(name, &inputs::reason(&e)),
            Ok(reader) => {
                names.push(name);
                if let Err(e) = a.feed_named(reader, Side::Incident, name) {
                    a.cut(&inputs::reason(&e));
                }
            }
        }
    }
    if names.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "none of the files in the folder could be read"));
    }
    let source = if names.len() > 3 { format!("{} files", names.len()) } else { names.join(", ") };
    print(&a.finish(), &source, options)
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
    let raw: Box<dyn Read> = if path.as_os_str() == "-" {
        Box::new(io::stdin().lock())
    } else {
        Box::new(File::open(path).map_err(|e| in_file(path, e))?)
    };
    unpack(raw).map_err(|e| in_file(path, e))
}

fn unpack(mut raw: Box<dyn Read>) -> io::Result<Box<dyn Read>> {
    let mut start = Vec::new();
    raw.by_ref().take(6).read_to_end(&mut start)?;
    let other = match &start[..] {
        [0x1f, 0x8b, ..] => return Ok(Box::new(MultiGzDecoder::new(io::Cursor::new(start).chain(raw)))),
        [0x28, 0xb5, 0x2f, 0xfd, ..] => "zstd -dc",
        [0xfd, b'7', b'z', b'X', b'Z', ..] => "xz -dc",
        [b'B', b'Z', b'h', b'1'..=b'9', 0x31, 0x41] => "bzip2 -dc",
        [b'P', b'K', 3, 4, ..] => "unzip -p",
        _ => return Ok(Box::new(io::Cursor::new(start).chain(raw))),
    };
    let message = format!("compressed. Unpack it first: {other} FILE | logs2llm");
    Err(io::Error::new(io::ErrorKind::InvalidData, message))
}

/// Opens a file that was found in a folder, where not everything is a log.
fn open_found(path: &Path) -> io::Result<Box<dyn Read>> {
    let mut log = unpack(Box::new(inputs::open_found(path)?)).map_err(|e| match e.kind() {
        io::ErrorKind::InvalidData => io::Error::new(e.kind(), "compressed, but not with gzip"),
        _ => e,
    })?;
    let mut start = Vec::new();
    log.by_ref().take(8192).read_to_end(&mut start)?;
    let utf16 = matches!(start[..], [0xff, 0xfe, ..] | [0xfe, 0xff, ..]);
    if !utf16 && start.contains(&0) {
        return Err(io::Error::other("not text"));
    }
    Ok(Box::new(io::Cursor::new(start).chain(log)))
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
