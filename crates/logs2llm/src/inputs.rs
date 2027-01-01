//! Finds the logs in a folder and gives each input a name for the report.

use std::collections::HashMap;
use std::fs::{self, File, Metadata};
use std::io;
use std::path::{Component, Path, PathBuf};

/// Files of folders that are read.
const MAX_FILES: usize = 500;
/// Folder entries that are looked at, so that `logs2llm /` ends.
const MAX_ENTRIES: usize = 100_000;
const MAX_DEPTH: usize = 32;

pub struct Input {
    pub path: PathBuf,
    pub name: String,
    /// Found in a folder, not named by the user.
    pub found: bool,
}

#[derive(Default)]
pub struct Inputs {
    pub files: Vec<Input>,
    /// Name and reason.
    pub skipped: Vec<(String, String)>,
}

/// Which files of a folder to read, by name.
pub struct Filter {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

impl Filter {
    fn wants(&self, name: &str) -> bool {
        let any = |patterns: &[String]| patterns.iter().any(|p| matches(p, name));
        (self.include.is_empty() || any(&self.include)) && !any(&self.exclude)
    }
}

/// Replaces folders by the files in them.
pub fn collect(paths: &[PathBuf], filter: &Filter) -> io::Result<Inputs> {
    let mut all = Inputs::default();
    let mut entries = 0;
    let (mut hidden, mut filtered, mut over) = (0usize, 0usize, 0usize);
    let mut folders = 0;
    for path in paths {
        let is_dir = path.as_os_str() != "-" && fs::metadata(path).is_ok_and(|m| m.is_dir());
        if !is_dir {
            all.files.push(Input { path: path.clone(), name: String::new(), found: false });
            continue;
        }
        folders += 1;
        let mut waiting = vec![(path.clone(), 0)];
        while let Some((dir, depth)) = waiting.pop() {
            let list = match fs::read_dir(&dir) {
                Ok(list) => list,
                // The folder that the user named must be readable.
                Err(e) if depth == 0 => return Err(crate::in_file(path, e)),
                Err(e) => {
                    all.skipped.push((format!("{}/", last(&dir)), reason(&e)));
                    continue;
                }
            };
            let mut below = Vec::new();
            let mut here = Vec::new();
            for entry in list {
                let Ok(entry) = entry else { continue };
                entries += 1;
                if entries > MAX_ENTRIES {
                    break;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                // Does not follow links: they can lead out of the folder, or in circles.
                match entry.file_type() {
                    _ if name.starts_with('.') => hidden += 1,
                    Ok(t) if t.is_dir() && depth < MAX_DEPTH => below.push(entry.path()),
                    Ok(t) if t.is_dir() => all.skipped.push((format!("{name}/"), "too deep".into())),
                    _ if !filter.wants(&name) => filtered += 1,
                    Ok(t) if t.is_file() => here.push(entry.path()),
                    Ok(t) if t.is_symlink() => all.skipped.push((name, "a link".into())),
                    Ok(_) => all.skipped.push((name, "not a regular file".into())),
                    Err(e) => all.skipped.push((name, reason(&e))),
                }
            }
            here.sort();
            for path in here {
                if all.files.iter().filter(|f| f.found).count() < MAX_FILES {
                    all.files.push(Input { path, name: String::new(), found: true });
                } else {
                    over += 1;
                }
            }
            below.sort();
            waiting.extend(below.into_iter().rev().map(|d| (d, depth + 1)));
            if entries > MAX_ENTRIES {
                break;
            }
        }
    }
    for (n, what) in [(hidden, "hidden"), (filtered, "left out by --include or --exclude")] {
        if n > 0 {
            all.skipped.push((count(n), what.into()));
        }
    }
    if over > 0 {
        all.skipped.insert(0, (count(over), format!("more than {MAX_FILES} files")));
    }
    if entries > MAX_ENTRIES {
        all.skipped.insert(0, ("the rest of the folder".into(), format!("more than {MAX_ENTRIES} entries")));
    }
    if folders > 0 && all.files.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("no logs to read in {}", described(paths, &all))));
    }
    name(&mut all.files);
    Ok(all)
}

fn count(n: usize) -> String {
    if n == 1 {
        "1 file".into()
    } else {
        format!("{n} files")
    }
}

/// The folders, and why their files were not read.
fn described(paths: &[PathBuf], all: &Inputs) -> String {
    let paths: Vec<String> = paths.iter().map(|p| crate::label(p)).collect();
    let mut s = paths.join(", ");
    let why: Vec<String> = all.skipped.iter().take(5).map(|(n, r)| format!("{n}: {r}")).collect();
    if !why.is_empty() {
        s += &format!(" ({})", why.join("; "));
    }
    logs2llm_core::sanitize(&s)
}

pub fn reason(e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::PermissionDenied => "no permission".into(),
        io::ErrorKind::NotFound => "gone".into(),
        _ => e.to_string(),
    }
}

/// Opens a file that was found in a folder. Between the search and now, it must
/// not have become a link to somewhere else.
pub fn open_found(path: &Path) -> io::Result<File> {
    let before = fs::symlink_metadata(path)?;
    if !before.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let file = open(path)?;
    if !same(&before, &file.metadata()?) {
        return Err(io::Error::other("replaced while it was opened"));
    }
    Ok(file)
}

/// A pipe that took the place of the file must not make this wait for a writer.
#[cfg(unix)]
fn open(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    // O_NONBLOCK, which the standard library does not name. Regular files ignore it.
    let nonblock = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64" | "x86" | "aarch64" | "arm" | "riscv64" | "powerpc64" | "s390x") => 0o4000,
        ("macos" | "ios" | "freebsd" | "netbsd" | "openbsd" | "dragonfly", _) => 0x4,
        _ => 0,
    };
    fs::OpenOptions::new().read(true).custom_flags(nonblock).open(path)
}

#[cfg(not(unix))]
fn open(path: &Path) -> io::Result<File> {
    File::open(path)
}

#[cfg(unix)]
fn same(a: &Metadata, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

#[cfg(not(unix))]
fn same(_: &Metadata, b: &Metadata) -> bool {
    b.is_file()
}

fn last(path: &Path) -> String {
    path.file_name().map_or_else(|| "folder".into(), |n| n.to_string_lossy().into_owned())
}

/// Only the file name: folders can reveal the names of users and customers.
/// Files of the same name get as many folders in front as it takes.
fn name(files: &mut [Input]) {
    let parts: Vec<Vec<String>> = files
        .iter()
        .map(|f| {
            if f.path.as_os_str() == "-" {
                return vec!["stdin".into()];
            }
            let normal = f.path.components().filter_map(|c| match c {
                Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
                _ => None,
            });
            let mut parts: Vec<String> = normal.collect();
            parts.reverse();
            if parts.is_empty() {
                parts.push("input".into());
            }
            parts
        })
        .collect();
    let name = |i: usize, n: usize| {
        let mut p: Vec<&str> = parts[i].iter().take(n).map(String::as_str).collect();
        p.reverse();
        p.join("/")
    };
    let mut depth = vec![1usize; files.len()];
    loop {
        let mut same: HashMap<String, Vec<usize>> = HashMap::new();
        (0..files.len()).for_each(|i| same.entry(name(i, depth[i])).or_default().push(i));
        let mut longer = false;
        for i in same.into_values().filter(|all| all.len() > 1).flatten() {
            if depth[i] < parts[i].len() {
                depth[i] += 1;
                longer = true;
            }
        }
        if !longer {
            break;
        }
    }
    for (i, f) in files.iter_mut().enumerate() {
        f.name = name(i, depth[i]);
    }
}

/// `*` stands for any characters, `?` for one.
fn matches(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    let (mut i, mut k) = (0, 0);
    // Where to go on when the text after the last star does not fit.
    let mut star = None;
    while k < n.len() {
        if p.get(i) == Some(&'*') {
            star = Some((i, k));
            i += 1;
        } else if p.get(i).is_some_and(|c| *c == '?' || *c == n[k]) {
            i += 1;
            k += 1;
        } else if let Some((at, from)) = star {
            star = Some((at, from + 1));
            i = at + 1;
            k = from + 1;
        } else {
            return false;
        }
    }
    p[i..].iter().all(|c| *c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        for (p, n) in [("*.log", "a.log"), ("*", ""), ("a?c*", "abcd"), ("*a*b", "xaab"), ("錯*", "錯誤.log")] {
            assert!(matches(p, n), "{p} {n}");
        }
        for (p, n) in [("*.log", "a.log.1"), ("?", ""), ("a", "ab"), ("*a*b", "xaa"), ("", "a")] {
            assert!(!matches(p, n), "{p} {n}");
        }
        assert!(!matches(&"*a".repeat(50), &("a".repeat(200) + "b")));
    }

    #[test]
    fn equal_names_get_their_folder() {
        let named = |paths: &[&str]| {
            let input = |p: &&str| Input { path: p.into(), name: String::new(), found: true };
            let mut files: Vec<Input> = paths.iter().map(input).collect();
            name(&mut files);
            files.into_iter().map(|f| f.name).collect::<Vec<_>>()
        };
        assert_eq!(named(&["/srv/kim/a.log", "/srv/kim/b.log", "-"]), ["a.log", "b.log", "stdin"]);
        assert_eq!(named(&["x/api/app.log", "x/web/app.log", "x/z.log"]), ["api/app.log", "web/app.log", "z.log"]);
        assert_eq!(named(&["a.log", "x/a.log"]), ["a.log", "x/a.log"]);
        assert_eq!(named(&["a.log", "a.log"]), ["a.log", "a.log"]);
    }

    #[test]
    #[cfg(unix)]
    fn a_pipe_does_not_make_it_wait() {
        let path = std::env::temp_dir().join(format!("logs2llm-pipe-{}", std::process::id()));
        let made = std::process::Command::new("mkfifo").arg(&path).status().is_ok_and(|s| s.success());
        assert!(made);
        let (done, wait) = std::sync::mpsc::channel();
        let copy = path.clone();
        std::thread::spawn(move || done.send(open(&copy).is_ok()));
        let opened = wait.recv_timeout(std::time::Duration::from_secs(10));
        fs::remove_file(&path).unwrap();
        assert_eq!(opened, Ok(true));
    }
}
