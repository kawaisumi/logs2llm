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
fn files_need_no_command_and_are_named() {
    let o = run(&["java.log", "go.log", "--max-tokens", "400", "-q"], "");
    assert!(o.status.success());
    let out = text(&o.stdout);
    assert!(out.contains("java.log:2") && out.contains("go.log:"), "{out}");
}

#[test]
fn gzip_is_unpacked_and_other_formats_are_explained() {
    let dir = std::env::temp_dir().join(format!("logs2llm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = |n: &str| dir.join(n).to_str().unwrap().to_string();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(b"ERROR packed boom\n").unwrap();
    let bytes = gz.finish().unwrap();
    // Two members in one file, as log rotation can leave them.
    std::fs::write(path("a.log.gz"), [&bytes[..], &bytes].concat()).unwrap();
    std::fs::write(path("b.zst"), b"\x28\xb5\x2f\xfd1234").unwrap();
    std::fs::write(path("cut.gz"), &bytes[..bytes.len() - 9]).unwrap();
    let ok = run(&[&path("a.log.gz"), "-q"], "");
    assert_eq!(text(&ok.stdout).matches("packed boom").count(), 2);
    let zst = run(&[&path("b.zst")], "");
    assert!(text(&zst.stderr).contains("zstd -dc") && zst.status.code() == Some(2));
    assert_eq!(run(&[&path("cut.gz")], "").status.code(), Some(2));
    std::fs::remove_dir_all(&dir).unwrap();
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
