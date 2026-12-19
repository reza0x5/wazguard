# aiwatch

Security monitoring ringan ala Wazuh, ditulis dalam Rust. Satu binary kecil (~3 MB), tanpa runtime,
tanpa database, tanpa agent-server: **log monitoring + rule engine + anomaly detection + file
integrity monitoring (FIM)** dalam satu TUI. Cocok untuk server kecil/VPS, container, atau host yang
tidak mau menjalankan Wazuh manager + indexer + dashboard (beberapa GB RAM).

![Dashboard aiwatch](docs/dashboard.svg)

## Fitur

| Fitur | Keterangan |
|---|---|
| TUI dashboard (default) | Jalankan `aiwatch` saja: feed alert live berwarna, detail alert, logtest, status config, breakdown severity, top rules, status monitor |
| Log monitoring | Tail file log (polling), tahan terhadap rotasi & truncate, multi-source |
| Rule engine | Regex Rust (`regex`, linear-time → aman dari ReDoS), severity 0–15, tag source, 12 rule built-in (SSH, sudo, web attack, malware, firewall, akun) + rule custom |
| Anomaly detection | Baseline statistik online per rule (Welford mean/variance, threshold `mean + z*stddev`) — bagian "AI"-nya; belajar ritme normal host tanpa file model |
| FIM | Scan periodik path, deteksi file added/modified/removed via SHA-256 |
| Output | Alert JSON Lines ke `alert_file` (izin 0600) + ringkasan manusia ke stdout (mode `run`) |
| Headless CLI | `aiwatch run` untuk systemd/daemon/server tanpa terminal |
| Utility CLI | `check` (validasi config) dan `logtest` (uji satu baris log) untuk script |

**Jujur soal "AI":** anomaly detector-nya adalah statistik adaptif (EMA/varians), bukan neural
network atau LLM. Itu yang membuatnya ringan dan deterministik; tidak ada model yang perlu
ditraining atau di-update.

**Jujur soal Wazuh:** aiwatch bukan pengganti penuh Wazuh. Yang tidak ada: manajemen agent
terpusat, TLS, decoder log multi-format, MITRE mapping, dashboard web, integrasi SIEM, dan CDB
list. Kalau butuh itu semua, pakai Wazuh. Kalau butuh penjaga host yang enteng dan cepat,
aiwatch cukup.

## Build & test

```sh
cargo build --release      # -> target/release/aiwatch
cargo test                 # 37 unit test + 5 test end-to-end (tests/e2e.rs)
cargo clippy --all-targets
```

## Install & mulai cepat

Sekali saja, agar `aiwatch` bisa dipanggil dari mana saja (butuh `sudo`):

```sh
cargo build --release
sudo install -m755 target/release/aiwatch /usr/local/bin/aiwatch
sudo install -D -m644 aiwatch.json /etc/aiwatch/aiwatch.json
```

Setelah itu cukup satu perintah:

```sh
sudo aiwatch
```

`sudo` diperlukan kalau sumber log hanya bisa dibaca root (mis. `/var/log/secure` dan
`/var/log/httpd` di Fedora). Tanpa `--config`, aiwatch mencari `aiwatch.json` di direktori kerja
lalu fallback ke `/etc/aiwatch/aiwatch.json`. Untuk config lain:

```sh
sudo aiwatch --config /path/aiwatch.json
```

Mode headless (systemd/daemon/server tanpa terminal):

```sh
sudo aiwatch run           # alert ke stdout + alert_file (JSONL)
```

Contoh output `run`:

```text
2026-12-16T14:18:22Z [HIGH    ] 1006 SSH root login failure src=/var/log/secure
2026-12-16T14:18:24Z [MEDIUM  ] 2001 File added to monitored path src=/etc/ssh/evil.sh :: sha256 7aa7a5359173d05b
```

Contoh alert JSONL:

```json
{"ts":"2026-12-16T14:18:22Z","kind":"rule","severity":10,"rule_id":1006,"name":"SSH root login failure","source":"/var/log/secure","line":"Failed password for root from 10.0.0.5 port 22 ssh2"}
{"ts":"2026-12-16T14:18:22Z","kind":"anomaly","severity":8,"rule_id":1002,"name":"Burst of rule 1002 (SSH login for unknown user)","source":"/var/log/secure","detail":"count=5 mean=0.60 stddev=0.49 z=3"}
{"ts":"2026-12-16T14:18:24Z","kind":"fim","severity":7,"rule_id":2001,"name":"File added to monitored path","source":"/etc/ssh/evil.sh","detail":"sha256 7aa7a5359173d05b"}
```

## TUI dashboard (`sudo aiwatch`)

```text
╭ ◈ aiwatch · security monitor ──────────────────────────────────────────────╮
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

- Butuh terminal interaktif (TTY); kalau stdout di-pipe, `aiwatch` gagal cepat dengan pesan jelas
  (gunakan `aiwatch run` untuk headless).
- Pipeline-nya sama dengan `run` (tailer, rule engine, anomaly, FIM); kalau `alert_file` diisi,
  alert juga ditulis ke file itu (JSONL, 0600) persis seperti `run`.
- Riwayat di layar dibatasi 10.000 alert terakhir (di memori), tapi alert baru tetap masuk ke
  `alert_file` bila dikonfigurasi.
- Warna pakai truecolor (RGB); terminal modern (kitty, alacritty, wezterm, gnome-terminal,
  iTerm2, Windows Terminal) mendukungnya.

| Tombol | Fungsi |
|---|---|
| `q`, `Esc`, `Ctrl-C` | Keluar (terminal dipulihkan otomatis) |
| `c` | Bersihkan feed dan counter |
| `↑` / `k`, `↓` / `j` | Scroll satu baris (view berhenti follow saat scroll) |
| `PgUp` / `PgDn` | Scroll 10 baris |
| `Home` | Lompat ke alert paling lama |
| `End` / `f` | Kembali follow alert terbaru (`● LIVE`) |
| `Enter` | Detail alert di baris paling bawah layar (line/detail/source lengkap) |
| `t` | Tes satu baris log ke rule engine; `Enter` jalankan tes, `Esc` tutup |
| `s` | Status config: sumber `ok/missing/unreadable`, jumlah rule, FIM, anomaly |

Overlay detail/status/logtest ditutup dengan `Esc` (atau `Enter` untuk detail/status).

## Referensi config (`aiwatch.json`)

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
  "alert_file": "/var/log/aiwatch/alerts.jsonl",
  "min_severity": 3,
  "poll_interval_ms": 250,
  "rules": []
}
```

| Field | Default | Arti |
|---|---|---|
| `sources[].path` | — | File log yang di-tail |
| `sources[].tags` | `[]` | Tag sumber; dipakai aturan `source_tag` |
| `sources[].from_start` | `false` | `true` = baca isi file yang sudah ada saat start |
| `fim.paths` | `[]` | File/direktori yang dipantau (rekursif, symlink dilewati) |
| `fim.interval_secs` | `30` | Jeda antar scan |
| `fim.max_files` | `50000` | Batas jumlah file per scan |
| `anomaly.z` | `3.0` | Ambang deviasi (makin besar makin jarang alert) |
| `anomaly.min_samples` | `10` | Jumlah bucket history sebelum rule boleh dianggap anomali |
| `anomaly.bucket_secs` | `60` | Ukuran jendela waktu (min 5 detik) |
| `alert_file` | tidak ada | Path JSONL; file dibuat dengan izin 0600. Path relatif mengikuti direktori kerja — pakai path absolut untuk systemd |
| `min_severity` | `3` | Alert di bawah level ini tidak dicetak (anomaly & FIM tetap dihitung) |
| `poll_interval_ms` | `250` | Interval polling tail (min 10 ms) |

Config divalidasi saat load: nilai di luar rentang, path kosong, atau tidak ada sumber sama
sekali → gagal cepat dengan pesan jelas.

## Rule

Aturan built-in ada di [`rules/default.json`](rules/default.json) dan selalu dimuat; rule di
config ditambahkan di atasnya. ID duplikat atau pattern invalid → error saat startup.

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

- `pattern`: sintaks `regex` crate. Lookaround (`(?=...)`, `(?<=...)`) dan backreference tidak
  didukung. Regex di-compile sekali saat start dan berjalan linear-time.
- `severity`: 0–15. Label: 0–3 LOW, 4–7 MEDIUM, 8–11 HIGH, 12–15 CRITICAL.
- `source_tag`: opsional; rule hanya berlaku untuk source yang punya tag tsb.
- Satu baris bisa cocok dengan beberapa rule (seperti Wazuh); semuanya di-alert.
- `logtest` (TUI atau CLI) mencocokkan terhadap gabungan semua tag source yang dikonfigurasi.

Rule built-in:

| ID | Nama | Severity |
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

Untuk tiap rule, jumlah event dihitung per bucket (`bucket_secs`). Saat bucket selesai, Welford
meng-update mean/varians. Begitu jumlah event di bucket berjalan melewati
`mean + z * max(stddev, 1)`, satu alert `kind: "anomaly"` dikeluarkan (severity rule + 2, maks
15). Tidak ada training dan memori O(1) per rule; butuh `min_samples` bucket historis dulu,
jadi setelah start beri waktu beberapa menit sebelum anomaly aktif.

## Systemd (opsional, headless)

Siapkan direktori alert dan config dengan `alert_file` absolut:

```sh
sudo install -d -m755 /var/log/aiwatch
sudo install -D -m644 aiwatch.json /etc/aiwatch/aiwatch.json
# pastikan "alert_file": "/var/log/aiwatch/alerts.jsonl" di /etc/aiwatch/aiwatch.json
```

`/etc/systemd/system/aiwatch.service`:

```ini
[Unit]
Description=aiwatch security monitoring
After=network.target

[Service]
ExecStart=/usr/local/bin/aiwatch run --config /etc/aiwatch/aiwatch.json
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/log/aiwatch

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now aiwatch
journalctl -u aiwatch -f
```

Service berjalan sebagai root agar bisa membaca `/var/log/secure` dan file FIM root-only; alert
file di `/var/log/aiwatch/alerts.jsonl` dibuat 0600.

## Batasan & catatan keamanan

- **Single-host, tanpa komponen pusat.** Alert adalah file JSONL lokal; kirim ke SIEM lewat
  Filebeat/Vector/fluent-bit kalau perlu.
- **Riwayat layar TUI tidak persist.** Alert yang sudah ditulis ke `alert_file` tetap ada di
  file; yang hilang saat keluar hanya riwayat di layar (dibatasi 10.000 alert).
- **FIM berbasis polling + baseline di memori.** Perubahan saat aiwatch mati tidak terdeteksi;
  restart = baseline baru. Bukan pengganti auditd/AIDE untuk kebutuhan forensik/komplain.
- **FIM meng-hash file yang bisa dibaca proses.** File yang tidak bisa dibaca (root-only)
  dilewati diam-diam. Jalankan dengan user yang tepat (root via `sudo`/systemd).
- **FIM membatasi `max_files`.** Scan diurutkan agar deterministik, tapi perubahan di luar batas
  tidak terpantau.
- **Tail hanya regular file.** `journald`, pipe, atau file yang di-rotasi dengan cara disalin
  (`copytruncate`) hanya terdeteksi lewat perubahan ukuran/truncate.
- **Tag `line` di alert bisa memuat data sensitif** (password di URL, token). File alert 0600,
  tapi perlakukan file-nya sebagai data sensitif; stdout mengikuti izin proses.
- **Jika `alert_file` gagal ditulis** (disk penuh, izin), proses berhenti dengan error daripada
  diam-diam membuang alert.
- **Menjalankan TUI dengan `sudo`** membuat `alert_file` relatif menjadi milik root di direktori
  kerja; gunakan path absolut (mis. `/var/log/aiwatch/alerts.jsonl`) bila ingin rapi.
- **Tidak ada deduplikasi/rate-limit alert.** Rule yang terlalu luas akan membanjiri output;
  gunakan `min_severity` dan pattern yang spesifik.
- **Timestamp UTC**, format RFC 3339.
- **Unix:** deteksi rotasi pakai inode. Non-Unix hanya deteksi truncate.
