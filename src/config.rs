use crate::rules::RuleDef;
use serde::Deserialize;
use std::fs;

#[derive(Debug, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub sources: Vec<Source>,
    #[serde(default)]
    pub rules: Vec<RuleDef>,
    #[serde(default)]
    pub fim: FimConfig,
    #[serde(default)]
    pub anomaly: AnomalyConfig,
    /// JSONL alert file. Omit to print alerts on stdout only.
    #[serde(default)]
    pub alert_file: Option<String>,
    #[serde(default = "default_min_severity")]
    pub min_severity: u8,
    #[serde(default = "default_poll_ms")]
    pub poll_interval_ms: u64,
}

#[derive(Debug, Deserialize)]
pub struct Source {
    pub path: String,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Read existing content on startup instead of only new lines.
    #[serde(default)]
    pub from_start: bool,
}

#[derive(Debug, Deserialize)]
pub struct FimConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default = "default_fim_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_fim_max_files")]
    pub max_files: usize,
}

impl Default for FimConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            paths: Vec::new(),
            interval_secs: default_fim_interval(),
            max_files: default_fim_max_files(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct AnomalyConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_z")]
    pub z: f64,
    /// Buckets of history required before a rule can be flagged.
    #[serde(default = "default_min_samples")]
    pub min_samples: u64,
    #[serde(default = "default_bucket_secs")]
    pub bucket_secs: i64,
}

impl Default for AnomalyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            z: default_z(),
            min_samples: default_min_samples(),
            bucket_secs: default_bucket_secs(),
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_z() -> f64 {
    3.0
}
fn default_min_samples() -> u64 {
    10
}
fn default_bucket_secs() -> i64 {
    60
}
fn default_min_severity() -> u8 {
    3
}
fn default_poll_ms() -> u64 {
    250
}
fn default_fim_interval() -> u64 {
    30
}
fn default_fim_max_files() -> usize {
    50_000
}

impl Config {
    pub fn load(path: &str) -> Result<Self, String> {
        // Default config also works when wazguard is launched from anywhere
        // (e.g. `sudo wazguard`): fall back to the system-wide config.
        let path = if path == "wazguard.json"
            && !std::path::Path::new(path).exists()
            && std::path::Path::new("/etc/wazguard/wazguard.json").exists()
        {
            "/etc/wazguard/wazguard.json"
        } else {
            path
        };
        let text = fs::read_to_string(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                format!(
                    "cannot read config {path}: {e}\n\
                     hint: cp config/wazguard.example.json wazguard.json (or pass --config <path>)"
                )
            } else {
                format!("cannot read config {path}: {e}")
            }
        })?;
        let cfg: Config =
            serde_json::from_str(&text).map_err(|e| format!("invalid config {path}: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.min_severity > 15 {
            return Err(format!(
                "min_severity {} out of range 0-15",
                self.min_severity
            ));
        }
        if self.poll_interval_ms < 10 {
            return Err("poll_interval_ms must be >= 10".into());
        }
        if !self.anomaly.z.is_finite() || self.anomaly.z <= 0.0 {
            return Err("anomaly.z must be a positive number".into());
        }
        if self.anomaly.min_samples < 2 {
            return Err("anomaly.min_samples must be >= 2".into());
        }
        if self.anomaly.bucket_secs < 5 {
            return Err("anomaly.bucket_secs must be >= 5".into());
        }
        if self.fim.enabled && self.fim.paths.is_empty() {
            return Err("fim.enabled is true but fim.paths is empty".into());
        }
        if self.fim.enabled && self.fim.max_files == 0 {
            return Err("fim.max_files must be > 0".into());
        }
        if self.fim.enabled && self.fim.interval_secs == 0 {
            return Err("fim.interval_secs must be >= 1".into());
        }
        for source in &self.sources {
            if source.path.trim().is_empty() {
                return Err("source with empty path".into());
            }
        }
        if self.sources.is_empty() && !self.fim.enabled {
            return Err("nothing to monitor: configure sources and/or fim".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(json: &str) -> Result<Config, String> {
        let cfg: Config = serde_json::from_str(json).map_err(|e| e.to_string())?;
        cfg.validate()?;
        Ok(cfg)
    }

    #[test]
    fn minimal_config_gets_safe_defaults() {
        let cfg = parse(r#"{"sources":[{"path":"/var/log/auth.log"}]}"#).unwrap();
        assert_eq!(cfg.min_severity, 3);
        assert_eq!(cfg.poll_interval_ms, 250);
        assert!(cfg.anomaly.enabled);
        assert_eq!(cfg.anomaly.bucket_secs, 60);
        assert!(!cfg.fim.enabled);
    }

    #[test]
    fn empty_config_is_rejected() {
        assert!(parse("{}").unwrap_err().contains("nothing to monitor"));
    }

    #[test]
    fn bad_values_are_rejected() {
        let cases = [
            (
                r#"{"sources":[{"path":"/x"}],"min_severity":20}"#,
                "min_severity",
            ),
            (
                r#"{"sources":[{"path":"/x"}],"poll_interval_ms":1}"#,
                "poll_interval_ms",
            ),
            (
                r#"{"sources":[{"path":"/x"}],"anomaly":{"z":0}}"#,
                "anomaly.z",
            ),
            (
                r#"{"sources":[{"path":"/x"}],"anomaly":{"min_samples":1}}"#,
                "min_samples",
            ),
            (
                r#"{"sources":[{"path":"/x"}],"anomaly":{"bucket_secs":1}}"#,
                "bucket_secs",
            ),
            (r#"{"fim":{"enabled":true}}"#, "fim.paths"),
            (
                r#"{"fim":{"enabled":true,"paths":["/x"],"interval_secs":0}}"#,
                "interval_secs",
            ),
            (r#"{"sources":[{"path":"  "}]}"#, "empty path"),
        ];
        for (json, needle) in cases {
            let err = parse(json).unwrap_err();
            assert!(err.contains(needle), "expected {needle:?} in {err:?}");
        }
    }
}
