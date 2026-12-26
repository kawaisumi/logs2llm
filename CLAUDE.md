# logs2llm

Rust workspace. `crates/logs2llm-core` is pure computation (no files, network, processes, environment
or `unsafe`; a test enforces this). `crates/logs2llm` is the CLI.

Pipeline: `ingest` (lines, JSON, timestamps, multiline) -> `mask` -> `drain` -> `ranker` / `diff`
-> `budget` -> `render`. `engine.rs` ties them together, `redact` guards everything that leaves.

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
   Text goes through `redact` before any truncation, and `clip_middle` / `mend` only cut at delimiters.
   Test: `secrets.rs::no_secret_reaches_any_output` ("long line").
2. **Every string in a `Report` is redacted**, including template tokens, `<*>` example values and JSON
   fields. A new field that holds log text needs a new placement in `secrets.rs::wrap`.
3. **Every leak or crash that is found becomes a case** in `secrets.rs::cases`, `secret_notations.txt` or `hostile.rs`.
4. **The token estimate may be too high, never too low.** After touching `budget`, run the
   `token_table` example. Test: `acceptance.rs::output_never_exceeds_the_budget`, against real tokenizers.
5. **Errors never compete with noise for template slots.** Test: `needles_survive_a_full_template_table`.
6. **Rare is not the only interesting thing.** A failure that dominates the log must not be buried under
   one-off errors. Test: `ranker::tests::a_dominant_failure_is_not_buried`.
7. **No regex, and no work per line that grows with the log.** Tests: `hostile.rs::worst_cases_stay_fast`,
   `scripts/bench.py`.
8. **Do not use mmap.** Mapped pages count as resident memory and break the 150 MB limit.
9. **No real-looking credentials in the repository.** Assemble them at run time in tests, or push
   protection will reject the commit.
