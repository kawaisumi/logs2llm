# logs2llm

Rust workspace. `crates/logs2llm-core` is pure computation (no files, network, processes, environment
or `unsafe`; a test enforces this). `crates/logs2llm` is the CLI.

Pipeline: `ingest` (lines, JSON, timestamps, multiline) -> `mask` -> `drain` -> `ranker` / `diff`
-> `budget` -> `render`. `engine.rs` ties them together, `redact` guards everything that leaves.
`files` keeps the errors per minute of each input and finds what failed at the same time, `render/inputs.rs` prints it. Only the CLI
(`inputs.rs`) walks folders.
`slots` records the values behind each variable, `console` keeps the original text of small logs and of build output.

## Before every commit

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace && cargo build --release -p logs2llm-core --example gen_log && scripts/bench.py
scripts/check-authors.sh origin/main..HEAD   # after committing, before pushing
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
   one-off errors. What makes up 5% of the log gets a line, taken from details and never from an error. Do not rank INFO
   and DEBUG messages by words such as "failed": they name normal things, too.
   Tests: `ranker::tests::a_dominant_failure_is_not_buried`, `acceptance.rs::bulk_messages_are_listed`,
   `budget::tests::bulk_never_replaces_what_matters`.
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
14. **A masking change must be tested in both directions.** Hiding too little leaks, hiding too much destroys the report, and
    each fix for one has caused the other. Add the new form to `secret_notations.txt` or `secrets.rs`, and the closest harmless
    text to `redact::tests::useful_text_survives`. An exception needs a form that a secret cannot take.
    Test: `redact::tests::a_test_verdict_does_not_open_a_leak`.
15. **A steady state is not an incident, and the same messages can be one.** Compare values, not only counts.
    Tests: `acceptance.rs::background_noise_ranks_below_what_went_wrong`, `acceptance.rs::diff_compares_values`.
16. **An average needs a significance test.** One outlier must not count as a change (`Sums::shift`).
    Test: `slots::tests::shifts_need_more_than_an_outlier`.
17. **Test masking as a grid, not case by case.** Four attack rounds each found the neighbor of a notation that had just been
    fixed. A new name form, quote, separator, line layout or line prefix goes into the lists of `masking_grid.rs`, where it is
    combined with all the others, and its harmless counterpart goes into `HARMLESS` or `ordinary_lines.txt`.
    Names include plurals (`API_KEYS`), whose harmless neighbors are counts (`prompt_tokens`).
    Test values need symbols, not only letters and digits: five rounds missed that `&` ended a password.
    A name can stand at the end of a path, and a long one looks like a random value: whatever hides a name must look at what follows.
    And a random value can end like a name (`/k=` in base64), so a name needs a separator in front and a value behind it.
    A sign that is allowed in a name can also end it: with `\` as a part of paths, `DB_PASSWORD\n` in escaped text was no name any more.
    When a masking change accepts more, compare the old and the new build on the whole grid, and nothing may show only in the new one.
    Tests: `masking_grid.rs::every_name_in_every_style`, `a_name_at_the_end_of_a_path_keeps_its_value_hidden`, `pairs_in_escaped_text_stay_hidden`, `every_layout_in_every_report`, `no_piece_of_a_random_password_stays`,
    `a_random_value_that_ends_like_a_name_stays_hidden`,
    `ordinary_names_keep_their_values`, `ordinary_lines_stay`, `redact::tests::neighbors_of_a_value_stay`.
18. **Text joined for the search of a secret may only lose what belongs to the secret.** A line with its own time or level is never
    joined to the one before, and a removal stops at a stack frame or an error (`redact::explains`), whatever was left open above.
    The one exception is a structure below a secret name that closes: all its members belong to it, whatever they are called, down
    to a stack frame. Three rounds of guessing the end from single lines each leaked or hid something.
    Tests: `masking_grid.rs::no_half_secret_hides_the_next_line`, `nothing_hides_the_cause`, `every_layout_in_every_report`.
19. **A new search is a new way to hang.** A quadratic search came back after it had been fixed, because its slow input was not in
    the list of slow inputs. Another was missed for five rounds, because only the name `token` was timed. Time is therefore checked
    by its growth, on one long line, for every notation of the grid in every place and for every kind of name with every end of a
    value (`kinds`, `ends`). A new place where text is searched goes into `places` of `masking_grid.rs::time_grows_linearly`.
    Scanning back to the start of a line counts as work that grows (see rule 7). So does reading a run to its end and then deciding
    that it is no secret: decide on the fixed window first. Runs without a space, such as `/Id/Id/Id`, are in `solid`.
    Decide it at every place where a value can begin, not only behind the plain `name=`: a bracket, a wrapper or the dash of a
    list can stand between (`opens`).
    Two rounds later the same again, so the test also draws random rows of names and signs (`LOGS2LLM_SEED` for others). Before a
    release, run it with some new seeds. What was read to its end is hidden whole or never read: a search that returns less than it
    read begins again at the next name.
    Time linear in the length can still be ten times too much: a line is read with the one before it. One long line does not show
    that, many lines do. Test: `masking_grid.rs::many_lines_cost_no_more_than_one`.
20. **Never say "nothing" about something that was not looked at.** A clean report is a claim: "no errors" for a log whose levels
    are unknown, "nothing changed" while traffic fell by 95%, an access log without its last fields. Recognize it, or say in the
    report that it was left out. Tests: `acceptance.rs::unknown_levels_are_admitted`, `log_writers_are_recognized`,
    `android_entries_of_one_millisecond_keep_their_level`, `access_logs_keep_their_extra_fields`,
    `diff_sees_what_is_missing`, `diff_does_not_guess_about_traffic_without_times`.
    What finds no room is counted or named, events, fields and kinds of errors: `reports_say_how_much_they_cover`,
    `long_json_fields_do_not_vanish`.
    The same holds for "traffic fell": one line with a wrong clock must not decide it (`diff::Length`). Test:
    `acceptance.rs::a_line_with_a_wrong_clock_does_not_change_the_traffic`. And for "nothing was logged": lines without a known
    time may stand in the gap. Test: `a_pause_with_lines_in_it_is_not_silence`.
21. **Search before you split.** A secret and its name can end up in two fields, lines or values. Test each new way to take a line
    apart in `secrets.rs::wrap` ("envoy", "android") and each new line front in `masking_grid.rs::FRAMES` and `WRITERS`.
22. **A fix is tested on its whole class and on what it undoes, not on the reported case.** Three rounds in a row, a fix opened the
    opposite bug: masking a line alone for one logger leaked what went on below it, and ignoring a wrong clock hid an outage.
    Before a fix, write down what the old code did right there and make that a case, too. For secrets the class is every layout
    from every log writer: `masking_grid.rs::every_layout_from_every_writer`, `no_half_secret_hides_the_next_line`. For time it is
    every gap, by a wrong clock or a real outage: `acceptance.rs::diff_never_hides_a_gap`,
    `a_line_with_a_wrong_clock_does_not_change_the_traffic`. When the times or the text allow two readings, report both.
    Run every script of past attack tests on the old and the new build before pushing.
23. **The owner is the author of every commit, and an AI is neither author nor co-author.** Before committing, set
    `user.name` to `kawaisumi` and `user.email` to `83573578+kawaisumi@users.noreply.github.com`, and end the message with
    `Assisted-by: Claude`, not `Co-Authored-By`, even where a default asks for it. The default of a cloud session is the
    assistant as author, which left the owner out of 17 commits. Test: the CI job `authors` (`scripts/check-authors.sh`).
    Commits up to 62d9bc5 keep their trailer.
24. **"At the same time" is a claim that needs a chance test.** Busy hours, steady errors and two unrelated schedules also
    coincide. Each way to call a moment `certain` needs a test with unrelated inputs that must not pass, and a real repetition
    that must. Tests: `files::tests::unrelated_repetition_is_not_linked`, `a_pair_that_always_fails_together_is_no_chance`,
    `a_common_failure_is_found_and_lone_ones_are_not`. How rare something is depends on how long the log is, and one line with a
    wrong clock makes it years long: use `FileStats::measure`, never the first and last time alone. Test:
    `files.rs::a_wrong_clock_does_not_link_files`.
25. **Several inputs are not one long log.** The time between two files is no pause of either but is named, a large file must not hide a small one, and
    clocks with and without a zone or a year are not compared. What was left out or not compared is said. Tests:
    `files.rs::the_time_between_two_files_is_no_pause`, `a_gap_between_two_files_is_named`,
    `files_that_fail_all_the_time_are_not_forgotten`, `a_large_file_does_not_hide_a_small_one`,
    `inputs_without_names_are_one_log`, `what_was_not_compared_is_admitted`, `unread_files_are_named_in_every_report`, `notations_of_time_do_not_matter`.
26. **One event in two files is one event.** Process managers and loggers write errors to a file of their own and to the one with
    everything. What proves a copy is the text at the same second, in varied moments, not equal counts and not a name: several
    machines with the same problem are no copies, and an error that only the copy has still counts, also when its text is in both files at
    other times. Unless the names say output and errors, a copy has next to nothing of its own: two pods each have their usual
    messages. Next to a log of nothing but errors, its other messages prove nothing, and the exact times decide. Warnings are copied, too. Tests:
    `files.rs::errors_in_two_files_count_once`, `machines_with_the_same_problem_are_no_copies`,
    `a_copy_can_hold_one_steady_kind_of_error`, `services_that_miss_the_same_backend_are_no_copies`,
    `a_copy_of_an_error_log_can_have_other_messages`, `machines_with_messages_of_their_own_are_no_copies`, `a_burst_that_only_the_copy_has_counts`.
27. **What comes back did not begin.** A burst that is no higher than an earlier one is not the moment when errors began, and a small one
    does not stand for the outage that follows. Test ranking with everything real logs have at once: steady errors, a job that
    fails every few hours, copies, hundreds of rare messages, and then the outage. Each part alone passed while the whole folder
    named the wrong moment. Tests: `files.rs::an_outage_is_not_hidden_by_what_fails_every_day`,
    `changes_and_warnings_are_named_among_rare_messages`, `a_new_version_is_named_when_processes_share_a_file`.
    A word that decides about a place in the report is matched as a whole word: `SetMemoryReleaseRate` took the place of a release.
    Test: `ranker::tests::changes_are_whole_words`.
28. **A random value needs no secret name.** Base64 under any name and hexadecimal under `key` reached a report from real logs. New
    encodings (`\/`, `%2F`, `%252F`) go into `masking_grid.rs::random_values_without_a_secret_name`, the closest harmless text, such as
    paths of an API, into `redact::tests::useful_text_survives`. Measure leaks on thousands of random values, each in an input of its
    own: 3.5% of short ones got through because of a leading `/`, and a report over all of them shows too few to notice.
29. **The dimensions of the masking grid are tested with each other, not only one by one.** Notation, layout, wrapper, neighbors and
    long lines had each passed alone. A new one goes into the lists, and the random test combines it with the rest. Before a
    release, run it with new seeds (`LOGS2LLM_SEED`).
    Escaped text needs no rules of its own: `redact::decoded` searches what it stands for with the same code as plain text. Do
    not write another `escaped_…` function for a notation. A test writes text the way the real program does: `"` replaced for
    `'` hid that Python leaves `"` as it is between single quotes. Tests: `masking_grid.rs::combinations_of_everything_stay_hidden`,
    `a_value_below_its_name_in_escaped_text`, and for the other direction `ordinary_text_stays_when_it_is_escaped`.
30. **A block of lines may not end where a name or a value is still open**, whatever limit ends it. Test lines longer than every limit, too.
    Tests: `masking_grid.rs::a_block_never_ends_between_a_name_and_its_value`, `long_lines_keep_their_neighbors`.
