# logs2llm-core

The engine of [logs2llm](https://github.com/kawaisumi/logs2llm), which turns a huge log into a short error report
that fits a token budget: multiline grouping, variable masking, Drain clustering, ranking, secret redaction and
rendering. It does no file, network or process access.

```rust
use logs2llm_core::{render, Analyzer, Config, RenderOptions};

let mut analyzer = Analyzer::new(Config::default());
analyzer.feed(std::io::stdin().lock())?;
println!("{}", render(&analyzer.finish(), &RenderOptions { max_tokens: 3000, ..Default::default() }));
```

Secret masking is best effort. See [SECURITY.md](https://github.com/kawaisumi/logs2llm/blob/main/SECURITY.md).
To use the command line tool, see the `logs2llm` crate.

## License

MIT or Apache 2.0, at your option.
