use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;

/// Read at most this much per poll so a huge log file cannot stall detection.
const MAX_READ: u64 = 1 << 20;
/// A line longer than this (binary file, missing newline) is emitted lossily
/// instead of buffered forever.
const MAX_PARTIAL: usize = 64 << 10;

/// Follows a log file by polling. No inotify dependency: a stat every poll is
/// cheap, works on any filesystem and survives rotation.
pub struct Tailer {
    path: PathBuf,
    from_start: bool,
    offset: u64,
    ino: Option<u64>,
    partial: Vec<u8>,
    primed: bool,
}

impl Tailer {
    pub fn new(path: impl Into<PathBuf>, from_start: bool) -> Self {
        Self {
            path: path.into(),
            from_start,
            offset: 0,
            ino: None,
            partial: Vec::new(),
            primed: false,
        }
    }

    /// Return complete lines appended since the previous call.
    pub fn poll(&mut self) -> Vec<String> {
        let Ok(md) = fs::metadata(&self.path) else {
            return Vec::new();
        };
        let ino = ino_of(&md);

        if !self.primed {
            self.primed = true;
            self.ino = ino;
            self.offset = if self.from_start { 0 } else { md.len() };
        } else if ino != self.ino {
            // Log rotation: the path now points at a new file, read it whole.
            self.ino = ino;
            self.offset = 0;
            self.partial.clear();
        } else if md.len() < self.offset {
            // Truncation in place.
            self.offset = 0;
            self.partial.clear();
        }

        if md.len() <= self.offset {
            return Vec::new();
        }

        let Ok(mut file) = File::open(&self.path) else {
            return Vec::new();
        };
        if file.seek(SeekFrom::Start(self.offset)).is_err() {
            return Vec::new();
        }
        let mut buf = vec![0u8; MAX_READ as usize];
        let Ok(n) = file.read(&mut buf) else {
            return Vec::new();
        };
        self.offset += n as u64;
        self.partial.extend_from_slice(&buf[..n]);

        let mut lines = Vec::new();
        let mut start = 0;
        while let Some(rel) = self.partial[start..].iter().position(|&b| b == b'\n') {
            let end = start + rel;
            let line = String::from_utf8_lossy(&self.partial[start..end]);
            let line = line.trim_end_matches('\r');
            if !line.is_empty() {
                lines.push(line.to_string());
            }
            start = end + 1;
        }
        self.partial.drain(..start);

        if self.partial.len() > MAX_PARTIAL {
            let line = String::from_utf8_lossy(&self.partial).to_string();
            self.partial.clear();
            lines.push(line);
        }
        lines
    }
}

#[cfg(unix)]
fn ino_of(md: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(md.ino())
}

#[cfg(not(unix))]
fn ino_of(_: &fs::Metadata) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::Path;

    fn temp_file(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wazguard-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("app.log")
    }

    fn append(path: &Path, text: &str) {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        f.write_all(text.as_bytes()).unwrap();
    }

    #[test]
    fn reads_only_new_complete_lines() {
        let path = temp_file("basic");
        append(&path, "old line\n");
        let mut tail = Tailer::new(&path, false);
        assert!(
            tail.poll().is_empty(),
            "existing content skipped by default"
        );

        append(&path, "one\ntwo\npart");
        assert_eq!(tail.poll(), vec!["one", "two"]);
        append(&path, "ial\n");
        assert_eq!(tail.poll(), vec!["partial"]);
        assert!(tail.poll().is_empty());
    }

    #[test]
    fn from_start_reads_existing_content() {
        let path = temp_file("from-start");
        append(&path, "a\r\nb\n\n");
        let mut tail = Tailer::new(&path, true);
        assert_eq!(tail.poll(), vec!["a", "b"]);
    }

    #[test]
    fn handles_truncation() {
        let path = temp_file("truncate");
        append(&path, "start\n");
        let mut tail = Tailer::new(&path, false);
        assert!(tail.poll().is_empty());
        append(&path, "aaa\nbbb\n");
        assert_eq!(tail.poll(), vec!["aaa", "bbb"]);
        fs::write(&path, "c\n").unwrap();
        assert_eq!(tail.poll(), vec!["c"]);
    }

    #[test]
    fn handles_rotation() {
        let path = temp_file("rotate");
        append(&path, "start\n");
        let mut tail = Tailer::new(&path, false);
        assert!(tail.poll().is_empty());
        append(&path, "before\n");
        assert_eq!(tail.poll(), vec!["before"]);

        // Rotate: move the file aside and create a fresh one.
        fs::rename(&path, path.with_extension("log.1")).unwrap();
        append(&path, "after\n");
        assert_eq!(tail.poll(), vec!["after"]);
    }

    #[test]
    fn missing_file_is_not_an_error() {
        let path = temp_file("missing").with_extension("nope");
        let mut tail = Tailer::new(&path, true);
        assert!(tail.poll().is_empty());
        append(&path, "appeared\n");
        assert_eq!(tail.poll(), vec!["appeared"]);
    }

    #[test]
    fn oversized_line_is_emitted_lossily() {
        let path = temp_file("oversize");
        append(&path, &"x".repeat(MAX_PARTIAL + 10));
        let mut tail = Tailer::new(&path, true);
        let lines = tail.poll();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].len() > MAX_PARTIAL);
    }
}
