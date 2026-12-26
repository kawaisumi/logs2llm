# Security

## What logs2llm protects

- **Secrets in logs.** Credentials and personal identifiers are replaced before text is stored for the report. The list is
  in [`redact`](crates/logs2llm-core/src/redact/mod.rs), and [`secrets.rs`](crates/logs2llm-core/tests/secrets.rs) checks
  every kind of secret in every place where log text can reach the output.
- **Your machine.** Input is untrusted. Memory use is bounded per line, per event and in the number of templates. Terminal
  control characters and invisible Unicode are removed. The core crate contains no `unsafe` code and no file, network,
  process or environment access.
- **The AI that reads the report.** Log text is shown in code blocks that it cannot close, and is labelled as untrusted.
  A model can still be misled by what a log says, so do not let one act on a report without review.

## What it does not protect

- Secrets without a recognizable shape, name or context, such as a random word in a sentence.
- IP addresses, host names, user names, file paths and business data. These stay, because they are often the clue.
- Secrets broken across several log lines, except PEM private keys.
- Anything when you pass `--no-redact`.

## Reporting a problem

Please use [private vulnerability reporting](https://github.com/kawaisumi/logs2llm/security/advisories/new). A line of
text that leaks is enough; replace the real secret with a made-up one of the same shape.
