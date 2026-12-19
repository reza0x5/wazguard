# wazguard

A lightweight, Wazuh-style host security monitor written in Rust. One small binary (~3 MB), no
runtime, no database, no agent-server: **log monitoring + rule engine + anomaly detection + file
integrity monitoring (FIM)** in a single TUI. Built for small servers/VPSs, containers, or hosts
that do not want to run the full Wazuh stack (manager + indexer + dashboard, several GB of RAM).

![wazguard dashboard](docs/dashboard.svg)

## Features

| Feature | Description |
|---|---|
| TUI dashboard (default) | Just run `wazguard`: live color-coded alert feed, alert details, log tester, config status, severity breakdown, top rules, monitor status |
| Log monitoring | Tail log files via polling, survives rotation & truncation, multiple sources |
| Rule engine | Rust `regex` (linear-time, ReDoS-safe), severity 0–15, source tags, 12 built-in rules (SSH, sudo, web attacks, malware, firewall, accounts) + custom rules |
| Anomaly detection | Online statistical baseline per rule (Welford mean/variance, threshold `mean + z*stddev`) — the "AI" part; learns the host's normal rhythm without model files |
| FIM | Periodic path scans; detects added/modified/removed files via SHA-256 |
| Output | Alerts as JSON Lines to `alert_file` (mode 0600) + human-readable summary on stdout (in `run` mode) |
| Headless CLI | `wazguard run` for systemd/daemons/servers without a terminal |
| Utility CLI | `check` (validate config) and `logtest` (test one log line) for scripts |

**About the "AI":** the anomaly detector is adaptive statistics (EMA/variance), not a neural
network or LLM. That keeps it lightweight and deterministic; there is no model to train or update.

**About Wazuh:** wazguard is not a full Wazuh replacement. It does not include centralized agent
management, TLS, multi-format log decoders, MITRE mapping, a web dashboard, SIEM integrations, or
CDB lists. If you need all of that, use Wazuh. If you need a tiny, fast host guard, wazguard is
enough.

## Build & test

```sh
cargo build --release      # -> target/release/wazguard
cargo test                 # 37 unit tests + 5 end-to-end tests (tests/e2e.rs)
cargo clippy --all-targets
```

## Install & quick start

One-time setup so `wazguard` can be invoked from anywhere (requires `sudo`):

```sh
cargo build --release
sudo install -m755 target/release/wazguard /usr/local/bin/wazguard
sudo install -D -m644 wazguard.json /etc/wazguard/wazguard.json
```

After that, a single command is enough:

```sh
sudo wazguard
```

`sudo` is required when log sources are root-only (for example `/var/log/secure` and
`/var/log/httpd` on Fedora). Without `--config`, wazguard looks for `wazguard.json` in the current
working directory, then falls back to `/etc/wazguard/wazguard.json`. For another config:

```sh
sudo wazguard --config /path/wazguard.json
```

Headless mode (systemd/daemon/server without a terminal):

```sh
sudo wazguard run          # alerts to stdout + alert_file (JSONL)
```

Example `run` output:

```text
2026-12-16T14:18:22Z [HIGH    ] 1006 SSH root login failure src=/var/log/secure
2026-12-16T14:18:24Z [MEDIUM  ] 2001 File added to monitored path src=/etc/ssh/evil.sh :: sha256 7aa7a5359173d05b
```

Example alert JSONL:

```json
{"ts":"2026-12-16T14:18:22Z","kind":"rule","severity":10,"rule_id":1006,"name":"SSH root login failure","source":"/var/log/secure","line":"Failed password for root from 10.0.0.5 port 22 ssh2"}
{"ts":"2026-12-16T14:18:22Z","kind":"anomaly","severity":8,"rule_id":1002,"name":"Burst of rule 1002 (SSH login for unknown user)","source":"/var/log/secure","detail":"count=5 mean=0.60 stddev=0.49 z=3"}
{"ts":"2026-12-16T14:18:24Z","kind":"fim","severity":7,"rule_id":2001,"name":"File added to monitored path","source":"/etc/ssh/evil.sh","detail":"sha256 7aa7a5359173d05b"}
```

## TUI dashboard (`sudo wazguard`)

```text
╭ ◈ wazguard · security monitor ─────────────────────────────────────────────╮
│ ● LIVE  ·  8 alerts                       up 00:08 · 2 sources · 15 rules · fim on │
╰────────────────────────────────────────────────────────────────────────────╯
╭ Alerts 8 total ─────────────────────────────────────╮╭ Overview ───────────╮
│TIME     SEVERITY    KIND    RULE  NAME             ││ ● LOW      2  ██░░░░ │
│14:18:22 ● HIGH      rule    1006  SSH root login   ││ ● MEDIUM   3  █████░ │
│14:18:22 ● CRITICAL  rule    1010  Known attack ... ││ ● HIGH     2  ███░░░ │
│14:18:24 ● MEDIUM    fim     2001  File added ...   ││ ● CRITICAL 1  ██░░░░ │
╰─────────────────────────────────────────────────────╯╰──────────────────────╯
 q quit  c clear  ↑↓ scroll  Enter detail  t test  s status
```

- Requires an interactive terminal (TTY); if stdout is piped, `wazguard` fails fast with a clear
  message (use `wazguard run` for headless mode).
- Uses the same pipeline as `run` (tailer, rule engine, anomaly, FIM); if `alert_file` is set,
  alerts are also written there (JSONL, mode 0600), exactly like `run`.
- On-screen history is capped at the latest 10,000 alerts (in memory), but new alerts still go to
  `alert_file` when configured.
- Colors use truecolor (RGB); modern terminals (kitty, alacritty, wezterm, gnome-terminal,
  iTerm2, Windows Terminal) support it.

| Key | Action |
|---|---|
| `q`, `Esc`, `Ctrl-C` | Quit (terminal is restored automatically) |
| `c` | Clear feed and counters |
| `↑` / `k`, `↓` / `j` | Scroll one row (view stops following while scrolled) |
| `PgUp` / `PgDn` | Scroll 10 rows |
| `Home` | Jump to the oldest alert |
| `End` / `f` | Return to following the newest alert (`● LIVE`) |
| `Enter` | Alert details for the bottom row in view (full line/detail/source) |
| `t` | Test one log line against the rule engine; `Enter` runs it, `Esc` closes |
| `s` | Config status: source `ok/missing/unreadable`, rule count, FIM, anomaly |

Detail/status/logtest overlays close with `Esc` (`Enter` also closes detail/status).

## Config reference (`wazguard.json`)

```json
{
  "sources": [
    { "path": "/var/log/secure", "tags": ["auth", "ssh"] },
    { "path": "/var/log/httpd/access_log", "tags": ["web"], "from_start": false }
  ],
  "fim": {
    "enabled": true,
    "paths": ["/etc/ssh", "/etc/sudoers.d", "/usr/local/bin"],
    "interval_secs": 30,
    "max_files": 50000
  },
  "anomaly": { "enabled": true, "z": 3.0, "min_samples": 10, "bucket_secs": 60 },
  "alert_file": "/var/log/wazguard/alerts.jsonl",
  "min_severity": 3,
  "poll_interval_ms": 250,
  "rules": []
}
```

| Field | Default | Meaning |
|---|---|---|
| `sources[].path` | — | Log file to tail |
| `sources[].tags` | `[]` | Source tags; used by rules with `source_tag` |
| `sources[].from_start` | `false` | `true` = read existing file content at startup |
| `fim.paths` | `[]` | Files/directories to watch (recursive, symlinks skipped) |
| `fim.interval_secs` | `30` | Delay between scans |
| `fim.max_files` | `50000` | Max files per scan |
| `anomaly.z` | `3.0` | Deviation threshold (higher = fewer alerts) |
| `anomaly.min_samples` | `10` | Buckets of history required before a rule can be flagged |
| `anomaly.bucket_secs` | `60` | Time bucket size (minimum 5 seconds) |
| `alert_file` | none | JSONL path; created with mode 0600. Relative paths follow the working directory — use an absolute path for systemd |
| `min_severity` | `3` | Alerts below this level are not printed (anomaly & FIM are still computed) |
| `poll_interval_ms` | `250` | Tail polling interval (minimum 10 ms) |

Config is validated on load: out-of-range values, empty paths, or no sources at all fail fast
with a clear message.

## Rules

Built-in rules live in [`rules/default.json`](rules/default.json) and are always loaded; rules in
the config are added on top. Duplicate IDs or invalid patterns fail at startup.

```json
{
  "id": 5001,
  "name": "Custom: /etc/shadow read attempt",
  "pattern": "cat /etc/shadow|less /etc/shadow",
  "severity": 10,
  "tags": ["audit"],
  "source_tag": "auth",
  "ignore_case": true
}
```

- `pattern`: `regex` crate syntax. Lookarounds (`(?=...)`, `(?<=...)`) and backreferences are not
  supported. Regexes are compiled once at startup and run in linear time.
- `severity`: 0–15. Labels: 0–3 LOW, 4–7 MEDIUM, 8–11 HIGH, 12–15 CRITICAL.
- `source_tag`: optional; the rule only applies to sources carrying that tag.
- One line can match multiple rules (like Wazuh); all of them produce alerts.
- `logtest` (TUI or CLI) matches against the union of all configured source tags.

Built-in rules:

| ID | Name | Severity |
|---|---|---|
| 1001 | SSH authentication failure | 7 |
| 1002 | SSH login for unknown user | 6 |
| 1003 | SSH login accepted | 3 |
| 1004 | sudo authentication failure | 7 |
| 1005 | sudo command executed | 3 |
| 1006 | SSH root login failure | 10 |
| 1007 | Web scan for sensitive path | 6 |
| 1008 | SQL injection attempt | 9 |
| 1009 | Path traversal attempt | 8 |
| 1010 | Known attack tool or reverse shell | 12 |
| 1011 | User or group account change | 4 |
| 1012 | Firewall blocked traffic | 4 |

## Anomaly detection

For each rule, events are counted per bucket (`bucket_secs`). When a bucket ends, Welford updates
the mean/variance. Once the current bucket count exceeds `mean + z * max(stddev, 1)`, one
`kind: "anomaly"` alert is emitted (rule severity + 2, max 15). There is no training and memory is
O(1) per rule; it needs `min_samples` historical buckets first, so give it a few minutes after
startup before anomalies become active.

## Systemd (optional, headless)

Prepare the alert directory and config with an absolute `alert_file`:

```sh
sudo install -d -m755 /var/log/wazguard
sudo install -D -m644 wazguard.json /etc/wazguard/wazguard.json
# make sure "alert_file": "/var/log/wazguard/alerts.jsonl" is set in /etc/wazguard/wazguard.json
```

`/etc/systemd/system/wazguard.service`:

```ini
[Unit]
Description=wazguard security monitoring
After=network.target

[Service]
ExecStart=/usr/local/bin/wazguard run --config /etc/wazguard/wazguard.json
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/log/wazguard

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now wazguard
journalctl -u wazguard -f
```

The service runs as root so it can read `/var/log/secure` and root-only FIM files; the alert file
at `/var/log/wazguard/alerts.jsonl` is created with mode 0600.

## Limitations & security notes

- **Single host, no central component.** Alerts are local JSONL files; ship them to a SIEM with
  Filebeat/Vector/fluent-bit if needed.
- **TUI on-screen history is not persisted.** Alerts already written to `alert_file` remain on
  disk; only the on-screen history (capped at 10,000 alerts) is lost on exit.
- **FIM is polling-based with an in-memory baseline.** Changes while wazguard is stopped are not
  detected; restart = new baseline. Not a replacement for auditd/AIDE for forensics/compliance.
- **FIM only hashes readable files.** Files the process cannot read (root-only) are skipped
  silently. Run as the right user (root via `sudo`/systemd).
- **FIM caps `max_files`.** Scans are sorted for determinism, but changes beyond the cap are not
  monitored.
- **Tail only handles regular files.** `journald`, pipes, or files rotated via copytruncate are
  only detected through size changes/truncation.
- **The `line` field in alerts may contain sensitive data** (passwords in URLs, tokens). The
  alert file is 0600, but treat it as sensitive data; stdout follows the process permissions.
- **If `alert_file` cannot be written** (disk full, permissions), the process stops with an error
  instead of silently dropping alerts.
- **Running the TUI with `sudo`** makes a relative `alert_file` owned by root in the working
  directory; use an absolute path (for example `/var/log/wazguard/alerts.jsonl`) to keep it tidy.
- **No alert deduplication/rate limiting.** Overly broad rules will flood the output; use
  `min_severity` and specific patterns.
- **Timestamps are UTC**, RFC 3339 format.
- **Unix:** rotation is detected via inode. Non-Unix only detects truncation.
