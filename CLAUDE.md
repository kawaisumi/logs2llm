# logs2llm

Rust workspace. `crates/logs2llm-core` is pure computation (no files, network, processes, environment
or `unsafe`; a test enforces this). `crates/logs2llm` is the CLI.

Pipeline: `ingest` (lines, JSON, timestamps, multiline) -> `mask` -> `drain` -> `ranker` / `diff`
-> `budget` -> `render`. `engine.rs` ties them together, `redact` guards everything that leaves.
`slots` records the values behind each variable, `console` keeps the original text of small logs and of build output.

## Before every commit

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace && cargo build --release -p logs2llm-core --example gen_log && scripts/bench.py
```

CI runs the same commands. Do not weaken, skip or loosen a test to make it pass.

## Rules

When the same mistake happens more than once, add a rule here and a test that fails without the fix.
Name the test in the rule. Each rule below came from a real bug.

1. **Redact before you cut.** A secret that lost its start or its key name is no longer recognizable.
   Text goes through `redact` before any truncation (`multiline::shorten`), and `clip_middle` / `mend` only cut at
   delimiters. Tests: `secrets.rs::no_secret_reaches_any_output` ("long line"),
   `secrets.rs::long_messages_are_redacted_before_they_are_cut`.
2. **Every string in a `Report` is redacted**, including template tokens, `<*>` example values and JSON
   fields. A new field that holds log text needs a new placement in `secrets.rs::wrap`.
3. **Every leak or crash that is found becomes a case** in `secrets.rs::cases`, `secret_notations.txt` or `hostile.rs`.
4. **The token estimate may be too high, never too low.** After touching `budget`, run the
   `token_table` example. Test: `acceptance.rs::output_never_exceeds_the_budget`, against real tokenizers.
5. **Errors never compete with noise for template slots.** Test: `needles_survive_a_full_template_table`.
6. **Rare is not the only interesting thing.** A failure that dominates the log must not be buried under
   one-off errors. Test: `ranker::tests::a_dominant_failure_is_not_buried`.
7. **No regex, no work per line that grows with the log, and no scan to the end of a run from every position in it.**
   Remember the end (`redact::Runs`) or look at a fixed window. Test it with many long lines, not one: long lines are cut.
   Tests: `hostile.rs::worst_cases_stay_fast`, `scripts/bench.py`.
8. **Do not use mmap.** Mapped pages count as resident memory and break the 150 MB limit.
9. **No real-looking credentials in the repository.** Assemble them at run time in tests, or push
   protection will reject the commit.
10. **Remove invisible characters before looking for secrets, not after.** `redact` does both in that order.
    Tests: `secrets.rs::no_secret_reaches_any_output` ("hidden characters", "json message in color").
11. **One line must not be able to swallow the lines after it.** A state that joins lines needs a strict check of every
    line and a limit. Test: `hostile.rs::one_line_cannot_hide_the_rest`.
12. **In Markdown, log text and file names are always code** (`code`, `fenced`). Test: `hostile.rs::log_text_is_always_code`.
13. **Nothing keyed by log content may grow without a limit**, tree nodes and JSON keys included.
    Test: `hostile.rs::distinct_traces_share_the_overflow`.
