use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::Path;

/// A single detection. Serialized one-per-line to the alert file and rendered
/// as a human line on stdout.
#[derive(Debug, Serialize)]
pub struct Alert {
    pub ts: String,
    /// "rule" (signature match), "anomaly" (statistical spike) or "fim".
    pub kind: &'static str,
    pub severity: u8,
    pub rule_id: u32,
    pub name: String,
    /// File the event came from, or the changed path for FIM.
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Messages flowing from collectors (tail threads, FIM thread) to the single
/// detection thread.
pub enum Msg {
    Line {
        source: String,
        tags: Vec<String>,
        line: String,
    },
    Alert(Alert),
}

pub struct Sink {
    file: Option<BufWriter<File>>,
}

impl Sink {
    /// `alert_file` None means stdout only. The file is created 0600 because
    /// alerts contain log lines that may hold credentials or PII.
    pub fn new(alert_file: Option<&str>) -> io::Result<Self> {
        let file = match alert_file {
            None => None,
            Some(path) => {
                let mut opts = OpenOptions::new();
                opts.create(true).append(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                Some(BufWriter::new(opts.open(path)?))
            }
        };
        Ok(Self { file })
    }

    /// Persist only to `alert_file`; used by the TUI so stdout stays clean.
    pub fn write_file(&mut self, alert: &Alert) -> io::Result<()> {
        if let Some(f) = self.file.as_mut() {
            serde_json::to_writer(&mut *f, alert).map_err(|e| io::Error::other(e.to_string()))?;
            f.write_all(b"\n")?;
            // Flush every alert so a crash cannot silently swallow detections.
            f.flush()?;
        }
        Ok(())
    }

    pub fn write(&mut self, alert: &Alert) -> io::Result<()> {
        self.write_file(alert)?;
        // Console output is best-effort: a closed stdout (pipe to head, daemon
        // without a terminal) must not kill monitoring.
        let mut out = io::stdout().lock();
        let _ = writeln!(
            out,
            "{} [{:<8}] {} {} src={}{}",
            alert.ts,
            severity_label(alert.severity),
            alert.rule_id,
            alert.name,
            alert.source,
            alert
                .detail
                .as_deref()
                .map(|d| format!(" :: {d}"))
                .unwrap_or_default()
        );
        Ok(())
    }
}

pub fn severity_label(severity: u8) -> &'static str {
    match severity {
        0..=3 => "LOW",
        4..=7 => "MEDIUM",
        8..=11 => "HIGH",
        _ => "CRITICAL",
    }
}

/// Rule-level alert helper.
pub fn rule_alert(severity: u8, rule_id: u32, name: &str, source: &str, line: &str) -> Alert {
    Alert {
        ts: crate::util::iso8601(crate::util::now_secs()),
        kind: "rule",
        severity,
        rule_id,
        name: name.to_string(),
        source: source.to_string(),
        line: Some(line.to_string()),
        detail: None,
    }
}

/// FIM alert helper.
pub fn fim_alert(severity: u8, rule_id: u32, name: &str, path: &Path, detail: String) -> Alert {
    Alert {
        ts: crate::util::iso8601(crate::util::now_secs()),
        kind: "fim",
        severity,
        rule_id,
        name: name.to_string(),
        source: path.display().to_string(),
        line: None,
        detail: Some(detail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_labels() {
        assert_eq!(severity_label(0), "LOW");
        assert_eq!(severity_label(7), "MEDIUM");
        assert_eq!(severity_label(9), "HIGH");
        assert_eq!(severity_label(15), "CRITICAL");
    }

    #[test]
    fn alert_serializes_as_flat_json() {
        let a = rule_alert(9, 1001, "ssh", "/var/log/auth.log", "Failed password");
        let v = serde_json::to_value(&a).unwrap();
        assert_eq!(v["kind"], "rule");
        assert_eq!(v["rule_id"], 1001);
        assert_eq!(v["line"], "Failed password");
        assert!(v.get("detail").is_none());
    }
}
