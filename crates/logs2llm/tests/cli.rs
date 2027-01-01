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
    for args in [&["analyze", "missing.log"][..], &["analyze"], &["--format", "xml"], &["analyze", "missing/"]] {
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

/// A folder for one test, removed at its end.
struct Folder(std::path::PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("logs2llm-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Folder(dir)
    }

    fn write(&self, name: &str, content: impl AsRef<[u8]>) {
        let path = self.0.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn read(&self, args: &[&str]) -> Output {
        run(&[&[self.0.to_str().unwrap(), "-q"], args].concat(), "")
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn gzip(text: &[u8]) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(text).unwrap();
    gz.finish().unwrap()
}

#[test]
fn a_folder_is_read_and_what_is_no_log_is_named() {
    let f = Folder::new("mixed");
    f.write("api/app.log", "ERROR api down\n");
    f.write("web/app.log", "ERROR web down\n");
    f.write("web/old.log.gz", gzip(b"ERROR old trouble\n"));
    f.write("utf16.log", "\u{feff}ERROR wide trouble\n".encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>());
    f.write("empty.log", "");
    f.write(".hidden", "ERROR hidden trouble\n");
    f.write("core.bin", b"\x7fELF\0\0\0");
    f.write("packed.zst", b"\x28\xb5\x2f\xfd1234");
    let cut = gzip("ERROR cut trouble\n".repeat(9000).as_bytes());
    f.write("cut.gz", &cut[..cut.len() - 9]);
    let o = f.read(&[]);
    assert!(o.status.success(), "{}", text(&o.stderr));
    let out = text(&o.stdout);
    for part in [
        "api/app.log",
        "web/app.log",
        "api down",
        "web down",
        "old trouble",
        "wide trouble",
        "cut trouble",
        "Read only in part: cut.gz",
        "core.bin (not text)",
        "packed.zst (compressed, but not with gzip)",
        "1 file (hidden)",
        "1 empty",
    ] {
        assert!(out.contains(part), "{part}\n{out}");
    }
    assert!(!out.contains("hidden trouble"));
    // Where the folder is stays private.
    assert!(!out.contains(f.0.file_name().unwrap().to_str().unwrap()), "{out}");
}

#[test]
fn patterns_choose_files_of_a_folder() {
    let f = Folder::new("patterns");
    f.write("a.log", "ERROR from a\n");
    f.write("debug-a.log", "ERROR from debug\n");
    f.write("sub/b.txt", "ERROR from b\n");
    let out = text(&f.read(&["--include", "*.log", "--exclude", "debug-*"]).stdout);
    assert!(out.contains("from a") && !out.contains("from debug") && !out.contains("from b"), "{out}");
    assert!(out.contains("2 files (left out by --include or --exclude)"), "{out}");
    let none = f.read(&["--include", "*.json"]);
    assert!(none.status.code() == Some(2) && text(&none.stderr).contains("left out by"));
}

#[test]
fn too_many_files_are_counted() {
    let f = Folder::new("many");
    (0..503).for_each(|i| f.write(&format!("{i:03}.log"), "ERROR x\n"));
    let out = text(&f.read(&["--format", "json"]).stdout);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(v["events"] == 500 && v["not_read"][0]["name"] == "3 files", "{out}");
}

/// A link can lead to any file of the computer, and a pipe blocks who opens it.
#[cfg(unix)]
#[test]
fn links_and_pipes_in_a_folder_are_not_opened() {
    let secret = Folder::new("outside");
    secret.write("private.txt", "ERROR outside\n");
    let f = Folder::new("links");
    f.write("a.log", "ERROR inside\n");
    std::os::unix::fs::symlink(secret.0.join("private.txt"), f.0.join("file")).unwrap();
    std::os::unix::fs::symlink(&secret.0, f.0.join("folder")).unwrap();
    std::os::unix::fs::symlink(&f.0, f.0.join("circle")).unwrap();
    assert!(Command::new("mkfifo").arg(f.0.join("pipe")).status().unwrap().success());
    let out = text(&f.read(&[]).stdout);
    assert!(out.contains("inside") && !out.contains("outside"), "{out}");
    assert!(out.contains("pipe (not a regular file)") && out.matches("(a link)").count() == 3, "{out}");
}
