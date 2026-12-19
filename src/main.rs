mod alert;
mod anomaly;
mod config;
mod engine;
mod fim;
mod rules;
mod tail;
mod tui;
mod util;

use alert::{Msg, Sink};
use config::Config;
use engine::Engine;
use rules::RuleSet;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::Duration;

const USAGE: &str = "\
wazguard 0.1.0 - lightweight security monitoring (log rules, anomaly detection, FIM)

USAGE:
    wazguard [--config <path>]        Open the TUI dashboard (default)
    wazguard run [--config <path>]    Run headless (for systemd/daemons)

OPTIONS:
    --config <path>    Config file (default: wazguard.json)
    -h, --help         Show this help

TUI keys: q quit · c clear · ↑↓ scroll · Enter details · t test log line · s status
`run` writes alerts to stdout and to `alert_file` (JSON lines) if configured.
`wazguard check` and `wazguard logtest <line>` are still available for scripts.
See README.md for the config reference and rule format.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(args: &[String]) -> Result<ExitCode, String> {
    let Some((first, rest)) = args.split_first() else {
        // No arguments: the TUI is the default entry point.
        let cfg = Config::load("wazguard.json")?;
        tui::run(&cfg)?;
        return Ok(ExitCode::SUCCESS);
    };
    if matches!(first.as_str(), "-h" | "--help" | "help") {
        print!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    // `wazguard --config x.json` (no subcommand) also opens the TUI.
    let (cmd, rest): (&str, &[String]) = if first.starts_with('-') {
        ("tui", args)
    } else {
        (first.as_str(), rest)
    };
    let (cfg_path, positional) = parse_args(rest)?;

    match cmd {
        "run" => {
            if !positional.is_empty() {
                return Err("run takes no positional arguments".into());
            }
            let cfg = Config::load(&cfg_path)?;
            run(cfg)?;
            Ok(ExitCode::SUCCESS)
        }
        "tui" => {
            if !positional.is_empty() {
                return Err("tui takes no positional arguments".into());
            }
            let cfg = Config::load(&cfg_path)?;
            tui::run(&cfg)?;
            Ok(ExitCode::SUCCESS)
        }
        "logtest" => {
            if positional.is_empty() {
                return Err(
                    "logtest needs a log line: wazguard logtest \"Failed password for root\"".into(),
                );
            }
            let cfg = Config::load(&cfg_path)?;
            logtest(&cfg, &positional.join(" "))?;
            Ok(ExitCode::SUCCESS)
        }
        "check" => {
            if !positional.is_empty() {
                return Err("check takes no positional arguments".into());
            }
            let cfg = Config::load(&cfg_path)?;
            check(&cfg)?;
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    }
}

/// Extract `--config <path>` / `--config=<path>` anywhere, return remaining
/// positional arguments in order.
fn parse_args(args: &[String]) -> Result<(String, Vec<String>), String> {
    let mut cfg_path = None;
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--config" {
            let Some(v) = args.get(i + 1) else {
                return Err("--config needs a path".into());
            };
            if cfg_path.replace(v.clone()).is_some() {
                return Err("--config given more than once".into());
            }
            i += 2;
        } else if let Some(v) = a.strip_prefix("--config=") {
            if v.is_empty() {
                return Err("--config needs a path".into());
            }
            if cfg_path.replace(v.to_string()).is_some() {
                return Err("--config given more than once".into());
            }
            i += 1;
        } else {
            positional.push(a.clone());
            i += 1;
        }
    }
    Ok((
        cfg_path.unwrap_or_else(|| "wazguard.json".into()),
        positional,
    ))
}

fn build_rules(cfg: &Config) -> Result<(RuleSet, usize), String> {
    let defaults = rules::default_rules()?;
    let builtin = defaults.len();
    let mut all = defaults;
    all.extend(cfg.rules.iter().cloned());
    Ok((RuleSet::build(all)?, builtin))
}

/// Start one tailer thread per source plus the FIM thread. Uses `tx` to feed
/// the detection loop; callers must drop their own `tx` clone afterwards.
pub fn spawn_collectors(cfg: &Config, tx: Sender<Msg>) -> Result<(), String> {
    for src in &cfg.sources {
        let path = src.path.clone();
        let tags = src.tags.clone();
        let from_start = src.from_start;
        let poll = Duration::from_millis(cfg.poll_interval_ms);
        let tx = tx.clone();
        let thread_name = format!("tail:{path}");
        let path_for_err = path.clone();
        thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                let mut tailer = tail::Tailer::new(&path, from_start);
                loop {
                    for line in tailer.poll() {
                        let msg = Msg::Line {
                            source: path.clone(),
                            tags: tags.clone(),
                            line,
                        };
                        if tx.send(msg).is_err() {
                            return;
                        }
                    }
                    thread::sleep(poll);
                }
            })
            .map_err(|e| format!("spawn tailer for {path_for_err}: {e}"))?;
    }

    if cfg.fim.enabled {
        let paths: Vec<PathBuf> = cfg.fim.paths.iter().map(PathBuf::from).collect();
        let interval = Duration::from_secs(cfg.fim.interval_secs);
        let max_files = cfg.fim.max_files;
        let tx = tx.clone();
        thread::Builder::new()
            .name("fim".into())
            .spawn(move || fim::run(paths, interval, max_files, tx))
            .map_err(|e| format!("spawn fim thread: {e}"))?;
    }
    Ok(())
}

fn run(cfg: Config) -> Result<(), String> {
    let (ruleset, _) = build_rules(&cfg)?;
    let mut engine = Engine::new(&cfg, ruleset);
    let (tx, rx) = mpsc::channel::<Msg>();
    spawn_collectors(&cfg, tx.clone())?;
    // Only collector threads keep the channel open; when they are gone the
    // loop below ends and the process exits.
    drop(tx);

    let mut sink =
        Sink::new(cfg.alert_file.as_deref()).map_err(|e| format!("open alert file: {e}"))?;

    for msg in rx {
        let now = util::now_secs();
        for alert in engine.handle(msg, now) {
            sink.write(&alert)
                .map_err(|e| format!("write alert: {e}"))?;
        }
    }
    Ok(())
}

fn logtest(cfg: &Config, line: &str) -> Result<(), String> {
    let (ruleset, _) = build_rules(cfg)?;
    // No source is specified, so a line may match any configured source tag.
    let tags: Vec<String> = cfg
        .sources
        .iter()
        .flat_map(|s| s.tags.iter().cloned())
        .collect();
    let matched = ruleset.matches(line, &tags);
    if matched.is_empty() {
        println!("no rules matched");
        return Ok(());
    }
    let ts = util::iso8601(util::now_secs());
    let out: Vec<serde_json::Value> = matched
        .iter()
        .map(|r| {
            serde_json::json!({
                "ts": ts,
                "kind": "rule",
                "severity": r.def.severity,
                "rule_id": r.def.id,
                "name": r.def.name,
                "line": line,
                "tags": r.def.tags,
            })
        })
        .collect();
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}

/// Config/status report shared by `wazguard check` and the TUI status popup.
pub fn check_report(cfg: &Config) -> Result<Vec<String>, String> {
    let (ruleset, builtin) = build_rules(cfg)?;
    let mut lines = vec![
        "config ok".to_string(),
        format!(
            "rules: {builtin} built-in + {} config = {}",
            cfg.rules.len(),
            ruleset.len()
        ),
        format!("sources: {}", cfg.sources.len()),
    ];
    for s in &cfg.sources {
        let status = if !std::path::Path::new(&s.path).exists() {
            "missing"
        } else if std::fs::File::open(&s.path).is_err() {
            "unreadable"
        } else {
            "ok"
        };
        lines.push(format!("  - {} tags={:?} [{status}]", s.path, s.tags));
    }
    if cfg.fim.enabled {
        lines.push(format!(
            "fim: enabled ({} paths, every {}s, max {} files)",
            cfg.fim.paths.len(),
            cfg.fim.interval_secs,
            cfg.fim.max_files
        ));
    } else {
        lines.push("fim: disabled".into());
    }
    if cfg.anomaly.enabled {
        lines.push(format!(
            "anomaly: enabled (z={}, min_samples={}, bucket={}s)",
            cfg.anomaly.z, cfg.anomaly.min_samples, cfg.anomaly.bucket_secs
        ));
    } else {
        lines.push("anomaly: disabled".into());
    }
    lines.push(format!(
        "alert_file: {}",
        cfg.alert_file.as_deref().unwrap_or("(stdout only)")
    ));
    Ok(lines)
}

fn check(cfg: &Config) -> Result<(), String> {
    for line in check_report(cfg)? {
        println!("{line}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn args_default_config_and_positionals() {
        let (cfg, pos) = parse_args(&s(&["hello", "world"])).unwrap();
        assert_eq!(cfg, "wazguard.json");
        assert_eq!(pos, s(&["hello", "world"]));
    }

    #[test]
    fn args_config_forms() {
        let (cfg, pos) = parse_args(&s(&["--config", "a.json", "x"])).unwrap();
        assert_eq!(cfg, "a.json");
        assert_eq!(pos, s(&["x"]));

        let (cfg, pos) = parse_args(&s(&["x", "--config=b.json"])).unwrap();
        assert_eq!(cfg, "b.json");
        assert_eq!(pos, s(&["x"]));

        assert!(parse_args(&s(&["--config"])).is_err());
        assert!(parse_args(&s(&["--config", "a", "--config", "b"])).is_err());
        assert!(parse_args(&s(&["--config="])).is_err());
    }
}
