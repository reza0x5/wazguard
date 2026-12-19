use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_wazguard");

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wazguard-e2e-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for(path: &Path, needle: &str, timeout: Duration) -> String {
    let start = Instant::now();
    loop {
        let text = fs::read_to_string(path).unwrap_or_default();
        if text.contains(needle) {
            return text;
        }
        if start.elapsed() > timeout {
            panic!(
                "timed out waiting for {needle:?} in {}; content:\n{text}",
                path.display()
            );
        }
        sleep(Duration::from_millis(50));
    }
}

fn append(path: &Path, text: &str) {
    use std::io::Write;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    f.write_all(text.as_bytes()).unwrap();
}

#[test]
fn end_to_end_rules_and_fim_alerts() {
    let dir = temp_dir("run");
    let log = dir.join("app.log");
    let watched = dir.join("watched");
    let alerts = dir.join("alerts.jsonl");
    fs::write(&log, "").unwrap();
    fs::create_dir_all(&watched).unwrap();
    fs::write(watched.join("app.conf"), "original").unwrap();

    let config = dir.join("config.json");
    fs::write(
        &config,
        format!(
            r#"{{
                "sources": [{{"path": "{}", "tags": ["auth"]}}],
                "fim": {{"enabled": true, "paths": ["{}"], "interval_secs": 1}},
                "alert_file": "{}",
                "poll_interval_ms": 20
            }}"#,
            log.display(),
            watched.display(),
            alerts.display()
        ),
    )
    .unwrap();

    let child = Command::new(BIN)
        .args(["run", "--config"])
        .arg(&config)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _guard = KillOnDrop(child);

    // Give the tailers a moment to prime before appending.
    sleep(Duration::from_millis(300));

    append(
        &log,
        "Failed password for root from 10.0.0.5 port 22 ssh2\n",
    );
    let text = wait_for(&alerts, "\"rule_id\":1006", Duration::from_secs(5));
    assert!(
        text.lines()
            .all(|l| serde_json::from_str::<serde_json::Value>(l).is_ok()),
        "every alert line must be valid JSON:\n{text}"
    );

    // FIM detects modification on the next 1s scan.
    fs::write(watched.join("app.conf"), "tampered").unwrap();
    wait_for(&alerts, "\"rule_id\":2002", Duration::from_secs(5));
}

#[test]
fn logtest_and_check_commands() {
    let dir = temp_dir("cli");
    let config = dir.join("config.json");
    fs::write(
        &config,
        r#"{"sources":[{"path":"/var/log/auth.log","tags":["auth"]}]}"#,
    )
    .unwrap();

    let out = Command::new(BIN)
        .args(["logtest", "--config"])
        .arg(&config)
        .arg("Failed password for root from 10.0.0.5 port 22")
        .output()
        .unwrap();
    assert!(out.status.success(), "logtest failed: {:?}", out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"rule_id\": 1006"), "stdout:\n{stdout}");
    assert!(stdout.contains("\"rule_id\": 1001"), "stdout:\n{stdout}");

    let clean = Command::new(BIN)
        .args(["logtest", "--config"])
        .arg(&config)
        .arg("everything is fine")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&clean.stdout).contains("no rules matched"));

    let check = Command::new(BIN)
        .args(["check", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    assert!(check.status.success());
    assert!(String::from_utf8_lossy(&check.stdout).contains("config ok"));
}

#[test]
fn check_reports_missing_sources() {
    let dir = temp_dir("check-missing");
    let config = dir.join("config.json");
    fs::write(
        &config,
        r#"{"sources":[{"path":"/nonexistent/wazguard-e2e.log","tags":["auth"]}]}"#,
    )
    .unwrap();
    let out = Command::new(BIN)
        .args(["check", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[missing]"), "stdout:\n{stdout}");
}

#[test]
fn tui_refuses_non_tty_without_hanging() {
    let dir = temp_dir("tui-notty");
    let config = dir.join("config.json");
    fs::write(
        &config,
        r#"{"sources":[{"path":"/var/log/auth.log","tags":["auth"]}]}"#,
    )
    .unwrap();
    // output() pipes stdout, so it is not a TTY: tui must fail fast, not hang.
    let out = Command::new(BIN)
        .args(["tui", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("interactive terminal"), "stderr:\n{err}");
}

#[test]
fn bad_config_exits_nonzero_with_message() {
    let dir = temp_dir("bad");
    let config = dir.join("config.json");
    fs::write(&config, r#"{"sources":[]}"#).unwrap();
    let out = Command::new(BIN)
        .args(["run", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("nothing to monitor"), "stderr:\n{err}");
}
