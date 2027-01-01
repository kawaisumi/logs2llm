# Security

## What logs2llm protects

- **Secrets in logs.** Credentials and personal identifiers are replaced before text is stored for the report. The list is
  in [`redact`](crates/logs2llm-core/src/redact/mod.rs), and [`secrets.rs`](crates/logs2llm-core/tests/secrets.rs) checks
  every kind of secret in every place where log text can reach the output.
- **Your machine.** Input is untrusted. Memory use is bounded per line, per event and in the number of templates, and
  time grows in proportion to the input; a small gzip file can still unpack to a very large log. Terminal control
  characters and invisible Unicode are removed, before secrets are searched for and also from file names. The core crate contains no `unsafe` code and no file, network,
  process or environment access.
- **What lies next to your logs.** In a folder, links are not followed and hidden files such as `.env` are not read. Every other text
  file is, so point logs2llm at a folder of logs or use `--include`. The report shows file names, not where the folder is.
- **The AI that reads the report.** In Markdown, log text is always inside code that it cannot close, so it cannot add links or
  images. Summaries label it as untrusted.
  A model can still be misled by what a log says, so do not let one act on a report without review.

## What it does not protect

Masking is best effort. It covers the usual notations of names and values and is tested against thousands of combinations,
but there is always one more way to write a secret. Treat a report like the log it came from, and read it before you share it.

- Secrets without a recognizable shape, name or context, such as a random word in a sentence.
- IP addresses, host names, user names, file paths and business data. These stay, because they are often the clue.
- Secrets broken across several log lines, unless the layout is a common one: PEM private keys, YAML and formatted JSON, a
  command continued with `\`, and an indented or quoted value right below its name. The layouts that are tested are listed in
  [`masking_grid.rs`](crates/logs2llm-core/tests/masking_grid.rs). Not covered, among others: a bare value below its name without
  indentation, several words below a name that ends a sentence (`bad credentials:`), a blank line or a line of another program
  between the two, a value that is itself split over lines, a line with its own time or level below the name (it is treated as a
  new log entry, so that nobody can hide an error that way), and more than 2,000 bytes or six lines between a name and its value.
- These layouts in particular: fields of an HTTP multipart form, names and values nested below a key such as `passwords:`,
  YAML tags (`!vault |`, `!!str`), lines that all start with `+`, `-` or `#` as in a diff or a commented file, JSON over several
  lines without indentation, an XML tag broken over lines, and the `data` of a Kubernetes `Secret`.
- The short last line of base64 that is wrapped over several log lines, often up to 20 characters of ciphertext. Inside one message
  or field it is hidden.
- A structure below the name of a secret (`password: Foo {`) that never closes, or that has more than 64 lines or 4,096 bytes: only
  its beginning is masked. The same goes for what follows a stack frame, or an indented line with a time or a level such as
  `ERROR`, inside it. If it does close, everything in it is masked, an error message included.
- Random values below an ordinary name. Base64 of 28 signs or more, or of 18 or more that ends in `=`, is hidden under any name,
  shorter ones and hexadecimal keys only below names such as `key`, `sign` or `encrypted`, or as `name=value` of 28 signs together. About one random value in a hundred has too few
  digits or capitals to be told from words. An ID or a checksum that looks like a key is hidden, too.
- Lists of `tokens` that consist of digits only, as in `access_tokens=123,456`, because they look like a count.
- The block below `password: |` when a comment of more than about 250 characters follows the `|`.
- Sentences that mention a secret and its value in their own words, such as `password was x`.
- The rest of a password without quotes that contains `&`, `,` or `;` followed by what looks like the next setting, as in
  `password=ab&cd=ef`.
- Numbers next to `pass` that look like the output of a test runner, such as `pass: 12, fail: 0`, unless a user, login or account
  is mentioned before them.
- Anything when you pass `--no-redact`.

## Reporting a problem

Please use [private vulnerability reporting](https://github.com/kawaisumi/logs2llm/security/advisories/new). A line of
text that leaks is enough; replace the real secret with a made-up one of the same shape.
