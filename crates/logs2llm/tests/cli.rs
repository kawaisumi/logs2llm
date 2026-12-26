use std::io::Write;
use std::process::{Command, Output, Stdio};

fn run(args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_logs2llm"))
        .args(args)
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The program may exit before it reads its input.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    child.wait_with_output().unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8(b.to_vec()).unwrap()
}

#[test]
fn pipe_needs_no_command() {
    let o = run(&["--max-tokens", "500"], "INFO ok\nERROR boom\n");
    assert!(o.status.success());
    assert!(text(&o.stdout).contains("boom"));
    assert!(text(&o.stderr).contains("tokens"));
}

#[test]
fn analyze_takes_files_and_formats() {
    let o = run(&["analyze", "java.log", "go.log", "--format", "json", "--min-level", "warn", "-q"], "");
    assert!(o.status.success() && o.stderr.is_empty());
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["templates"].as_array().unwrap().len(), 2);
    assert_eq!(v["source"], "java.log, go.log");
}

#[test]
fn diff_reads_two_inputs() {
    let o = run(&["diff", "java.log", "-"], "ERROR brand new\n");
    assert!(o.status.success());
    assert!(text(&o.stdout).contains("NEW") && text(&o.stdout).contains("brand new"));
}

#[test]
fn failures_exit_with_2() {
    for args in [&["analyze", "missing.log"][..], &["analyze"], &["--format", "xml"], &["analyze", "."]] {
        let o = run(args, "");
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(!o.stderr.is_empty() && o.stdout.is_empty());
    }
}

#[test]
fn secrets_are_hidden_by_default() {
    let log = "ERROR password=hunter2\n";
    assert!(!text(&run(&[], log).stdout).contains("hunter2"));
    assert!(text(&run(&["--no-redact"], log).stdout).contains("hunter2"));
}
