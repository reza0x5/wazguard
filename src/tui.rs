use crate::alert::{Alert, Msg, Sink, severity_label};
use crate::config::Config;
use crate::engine::Engine;
use crate::rules::RuleSet;
use crate::{build_rules, check_report, spawn_collectors, util};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Cell, Clear, Paragraph, Row, Table, Wrap};
use std::collections::{HashMap, VecDeque};
use std::io::IsTerminal;
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

const ACCENT: Color = Color::Rgb(56, 189, 248);
const MUTED: Color = Color::Rgb(148, 163, 184);
const BORDER: Color = Color::Rgb(51, 65, 85);
const BG_BAR: Color = Color::Rgb(15, 23, 42);
const LOW: Color = Color::Rgb(148, 163, 184);
const MEDIUM: Color = Color::Rgb(250, 204, 21);
const HIGH: Color = Color::Rgb(251, 146, 60);
const CRITICAL: Color = Color::Rgb(248, 113, 113);
const GREEN: Color = Color::Rgb(74, 222, 128);
const VIOLET: Color = Color::Rgb(192, 132, 252);
const TEAL: Color = Color::Rgb(45, 212, 191);

const MAX_ALERTS: usize = 10_000;

#[derive(Debug, PartialEq)]
enum Overlay {
    None,
    Detail,
    Logtest {
        input: String,
        result: Option<Vec<String>>,
    },
    Status,
}

/// Dashboard state. Live alerts are capped in memory; when `alert_file` is
/// configured the TUI also appends every alert to it, same as `run`.
pub struct App {
    alerts: VecDeque<Alert>,
    total: u64,
    by_severity: [u64; 4],
    by_kind: [u64; 3],
    rule_hits: HashMap<u32, (String, u64)>,
    sources: Vec<String>,
    unreadable_sources: usize,
    rules_count: usize,
    fim_summary: String,
    anomaly_summary: String,
    started: Instant,
    scroll: usize,
    rules: RuleSet,
    line_tags: Vec<String>,
    check_lines: Vec<String>,
    overlay: Overlay,
}

#[derive(Debug, PartialEq)]
enum KeyOutcome {
    Continue,
    Quit,
}

impl App {
    pub fn new(cfg: &Config, rules: RuleSet) -> Self {
        let rules_count = rules.len();
        let line_tags: Vec<String> = cfg
            .sources
            .iter()
            .flat_map(|s| s.tags.iter().cloned())
            .collect();
        let check_lines =
            check_report(cfg).unwrap_or_else(|e| vec![format!("config error: {e}")]);
        let fim_summary = if cfg.fim.enabled {
            format!(
                "on · {} paths · {}s",
                cfg.fim.paths.len(),
                cfg.fim.interval_secs
            )
        } else {
            "off".into()
        };
        let anomaly_summary = if cfg.anomaly.enabled {
            format!(
                "z={} · {}s · min {}",
                cfg.anomaly.z, cfg.anomaly.bucket_secs, cfg.anomaly.min_samples
            )
        } else {
            "off".into()
        };
        Self {
            alerts: VecDeque::new(),
            total: 0,
            by_severity: [0; 4],
            by_kind: [0; 3],
            rule_hits: HashMap::new(),
            sources: cfg.sources.iter().map(|s| s.path.clone()).collect(),
            unreadable_sources: cfg
                .sources
                .iter()
                .filter(|s| std::fs::File::open(&s.path).is_err())
                .count(),
            rules_count,
            fim_summary,
            anomaly_summary,
            started: Instant::now(),
            scroll: 0,
            rules,
            line_tags,
            check_lines,
            overlay: Overlay::None,
        }
    }

    /// Alert at the bottom of the current viewport (the newest when following).
    fn selected_alert(&self) -> Option<&Alert> {
        let len = self.alerts.len();
        if len == 0 {
            return None;
        }
        let idx = len.saturating_sub(1).saturating_sub(self.scroll);
        self.alerts.get(idx)
    }

    pub fn push(&mut self, alert: Alert) {
        self.total += 1;
        self.by_severity[severity_bucket(alert.severity)] += 1;
        let kind_idx = match alert.kind {
            "anomaly" => 1,
            "fim" => 2,
            _ => 0,
        };
        self.by_kind[kind_idx] += 1;

        let entry = self
            .rule_hits
            .entry(alert.rule_id)
            .or_insert_with(|| (alert.name.clone(), 0));
        if alert.kind == "rule" {
            entry.0 = alert.name.clone();
        }
        entry.1 += 1;

        if self.alerts.len() >= MAX_ALERTS {
            self.alerts.pop_front();
        }
        self.alerts.push_back(alert);
    }

    fn clear(&mut self) {
        self.alerts.clear();
        self.total = 0;
        self.by_severity = [0; 4];
        self.by_kind = [0; 3];
        self.rule_hits.clear();
        self.scroll = 0;
    }

    fn scroll_up(&mut self, rows: usize) {
        let max = self.alerts.len().saturating_sub(1);
        self.scroll = (self.scroll + rows).min(max);
    }

    fn scroll_down(&mut self, rows: usize) {
        self.scroll = self.scroll.saturating_sub(rows);
    }

    fn follow(&mut self) {
        self.scroll = 0;
    }

    fn top_rules(&self, n: usize) -> Vec<(String, u64)> {
        let mut top: Vec<(String, u64)> = self
            .rule_hits
            .values()
            .map(|(name, hits)| (name.clone(), *hits))
            .collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top.truncate(n);
        top
    }
}

pub fn run(cfg: &Config) -> Result<(), String> {
    if !std::io::stdout().is_terminal() {
        return Err(
            "tui needs an interactive terminal (stdout is not a TTY); use `wazguard run` instead"
                .into(),
        );
    }
    let (ruleset, _) = build_rules(cfg)?;
    let mut engine = Engine::new(cfg, ruleset.clone());
    let mut sink =
        Sink::new(cfg.alert_file.as_deref()).map_err(|e| format!("open alert file: {e}"))?;
    let (tx, rx) = mpsc::channel::<Msg>();
    spawn_collectors(cfg, tx.clone())?;
    drop(tx);
    let mut app = App::new(cfg, ruleset);

    ratatui::run(|terminal| -> Result<(), String> {
        loop {
            while let Ok(msg) = rx.try_recv() {
                for alert in engine.handle(msg, util::now_secs()) {
                    sink.write_file(&alert)
                        .map_err(|e| format!("write alert: {e}"))?;
                    app.push(alert);
                }
            }
            terminal
                .draw(|frame| render(frame, &app))
                .map_err(|e| format!("draw failed: {e}"))?;
            if event::poll(Duration::from_millis(50)).map_err(|e| e.to_string())?
                && let Event::Key(key) = event::read().map_err(|e| e.to_string())?
                && key.kind == KeyEventKind::Press
                && handle_key(&mut app, key.code, key.modifiers) == KeyOutcome::Quit
            {
                return Ok(());
            }
        }
    })
}

fn handle_key(app: &mut App, code: KeyCode, mods: KeyModifiers) -> KeyOutcome {
    if mods.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('c') {
        return KeyOutcome::Quit;
    }
    if app.overlay != Overlay::None {
        match &mut app.overlay {
            Overlay::Detail | Overlay::Status => {
                if matches!(code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')) {
                    app.overlay = Overlay::None;
                }
            }
            Overlay::Logtest { input, result } => match code {
                KeyCode::Esc => app.overlay = Overlay::None,
                KeyCode::Enter => {
                    let matched = app.rules.matches(input, &app.line_tags);
                    *result = Some(if matched.is_empty() {
                        vec!["no rules matched".into()]
                    } else {
                        matched
                            .iter()
                            .map(|r| {
                                format!(
                                    "{:<5} {:<8} {}",
                                    r.def.id,
                                    severity_label(r.def.severity),
                                    r.def.name
                                )
                            })
                            .collect()
                    });
                }
                KeyCode::Backspace => {
                    input.pop();
                    *result = None;
                }
                KeyCode::Char(c) => {
                    input.push(c);
                    *result = None;
                }
                _ => {}
            },
            Overlay::None => {}
        }
        return KeyOutcome::Continue;
    }
    match code {
        KeyCode::Char('q') | KeyCode::Esc => KeyOutcome::Quit,
        KeyCode::Char('c') => {
            app.clear();
            KeyOutcome::Continue
        }
        KeyCode::Char('t') => {
            app.overlay = Overlay::Logtest {
                input: String::new(),
                result: None,
            };
            KeyOutcome::Continue
        }
        KeyCode::Char('s') => {
            app.overlay = Overlay::Status;
            KeyOutcome::Continue
        }
        KeyCode::Enter => {
            if app.selected_alert().is_some() {
                app.overlay = Overlay::Detail;
            }
            KeyOutcome::Continue
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.scroll_up(1);
            KeyOutcome::Continue
        }
        KeyCode::Down | KeyCode::Char('j') => {
            app.scroll_down(1);
            KeyOutcome::Continue
        }
        KeyCode::PageUp => {
            app.scroll_up(10);
            KeyOutcome::Continue
        }
        KeyCode::PageDown => {
            app.scroll_down(10);
            KeyOutcome::Continue
        }
        KeyCode::Home => {
            let max = app.alerts.len().saturating_sub(1);
            app.scroll_up(max);
            KeyOutcome::Continue
        }
        KeyCode::End | KeyCode::Char('f') => {
            app.follow();
            KeyOutcome::Continue
        }
        _ => KeyOutcome::Continue,
    }
}

fn severity_bucket(severity: u8) -> usize {
    match severity {
        0..=3 => 0,
        4..=7 => 1,
        8..=11 => 2,
        _ => 3,
    }
}

fn severity_color(severity: u8) -> Color {
    match severity_bucket(severity) {
        0 => LOW,
        1 => MEDIUM,
        2 => HIGH,
        _ => CRITICAL,
    }
}

fn fmt_uptime(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
    } else {
        format!("{:02}:{:02}", s / 60, s % 60)
    }
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    if max <= 1 {
        return "…".repeat(max);
    }
    let mut out: String = text.chars().take(max - 1).collect();
    out.push('…');
    out
}

fn short_source(source: &str) -> String {
    Path::new(source)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| source.to_string())
}

fn panel(title: Line<'static>) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(BORDER))
        .title(title)
}

fn render(frame: &mut Frame, app: &App) {
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(frame.area());
    render_header(frame, header, app);
    let sidebar_width = if body.width >= 100 { 38 } else { 32 };
    let [main, side] =
        Layout::horizontal([Constraint::Min(30), Constraint::Length(sidebar_width)]).areas(body);
    render_alerts(frame, main, app);
    render_sidebar(frame, side, app);
    render_footer(frame, footer, app);
    render_overlay(frame, app);
}

fn centered_area(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    }
}

fn render_overlay(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let (title, lines, width, height): (&str, Vec<Line<'static>>, u16, u16) = match &app.overlay {
        Overlay::None => return,
        Overlay::Detail => {
            let Some(a) = app.selected_alert() else {
                return;
            };
            let mut lines = vec![
                Line::from(vec![
                    Span::styled("time     ", Style::new().fg(MUTED)),
                    Span::raw(a.ts.clone()),
                ]),
                Line::from(vec![
                    Span::styled("severity ", Style::new().fg(MUTED)),
                    Span::styled(
                        format!(
                            "{} ({})",
                            severity_label(a.severity),
                            a.severity
                        ),
                        Style::new()
                            .fg(severity_color(a.severity))
                            .add_modifier(Modifier::BOLD),
                    ),
                ]),
                Line::from(vec![
                    Span::styled("kind     ", Style::new().fg(MUTED)),
                    Span::raw(a.kind.to_string()),
                ]),
                Line::from(vec![
                    Span::styled("rule     ", Style::new().fg(MUTED)),
                    Span::raw(format!("{} · {}", a.rule_id, a.name)),
                ]),
                Line::from(vec![
                    Span::styled("source   ", Style::new().fg(MUTED)),
                    Span::raw(a.source.clone()),
                ]),
            ];
            if let Some(line) = &a.line {
                lines.push(Line::from(Span::styled(
                    "line",
                    Style::new().fg(MUTED),
                )));
                lines.push(Line::from(Span::raw(line.clone())));
            }
            if let Some(detail) = &a.detail {
                lines.push(Line::from(Span::styled(
                    "detail",
                    Style::new().fg(MUTED),
                )));
                lines.push(Line::from(Span::raw(detail.clone())));
            }
            lines.push(Line::from(Span::styled(
                "Esc / Enter to close",
                Style::new().fg(MUTED),
            )));
            let height = (lines.len() as u16 + 2).clamp(5, area.height);
            (" Alert detail ", lines, area.width * 7 / 10, height)
        }
        Overlay::Status => {
            let mut lines: Vec<Line> = app
                .check_lines
                .iter()
                .map(|l| Line::from(Span::raw(l.clone())))
                .collect();
            lines.push(Line::from(Span::styled(
                "Esc / Enter to close",
                Style::new().fg(MUTED),
            )));
            let height = (lines.len() as u16 + 2).clamp(5, area.height);
            (" Config & status ", lines, area.width * 7 / 10, height)
        }
        Overlay::Logtest { input, result } => {
            let mut lines = vec![
                Line::from(Span::styled(
                    "Type a log line and press Enter:",
                    Style::new().fg(MUTED),
                )),
                Line::from(vec![
                    Span::styled("> ", Style::new().fg(ACCENT)),
                    Span::raw(input.clone()),
                    Span::styled("_", Style::new().fg(ACCENT)),
                ]),
                Line::from(""),
            ];
            match result {
                Some(rows) => {
                    for r in rows {
                        lines.push(Line::from(Span::raw(r.clone())));
                    }
                }
                None => lines.push(Line::from(Span::styled(
                    "Enter test · Esc close",
                    Style::new().fg(MUTED),
                ))),
            }
            let height = (lines.len() as u16 + 2).clamp(7, area.height);
            (" Test log line ", lines, area.width * 7 / 10, height)
        }
    };
    let rect = centered_area(
        area,
        width.max(30),
        height,
    );
    frame.render_widget(Clear, rect);
    let block = panel(Line::from(Span::styled(
        title,
        Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
    )))
    .style(Style::new().bg(BG_BAR));
    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        rect,
    );
}

fn render_header(frame: &mut Frame, area: Rect, app: &App) {
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(Color::Rgb(30, 41, 59)))
        .style(Style::new().bg(BG_BAR))
        .title(Line::from(vec![
            Span::styled(
                " ◈ wazguard ",
                Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled("· security monitor", Style::new().fg(MUTED)),
        ]));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let status = if app.scroll == 0 {
        Span::styled(
            "● LIVE",
            Style::new().fg(GREEN).add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            format!("◂ SCROLL -{}", app.scroll),
            Style::new().fg(MEDIUM).add_modifier(Modifier::BOLD),
        )
    };
    let sep = Span::styled("  ·  ", Style::new().fg(Color::Rgb(71, 85, 105)));
    let left = Line::from(vec![
        Span::raw(" "),
        status,
        sep.clone(),
        Span::styled(
            format!("{} alerts", app.total),
            Style::new().fg(Color::Rgb(226, 232, 240)),
        ),
    ]);
    let right = Line::from(vec![
        Span::styled(
            format!("up {}", fmt_uptime(app.started.elapsed())),
            Style::new().fg(MUTED),
        ),
        sep.clone(),
        Span::styled(
            format!("{} sources", app.sources.len()),
            Style::new().fg(MUTED),
        ),
        sep.clone(),
        Span::styled(format!("{} rules", app.rules_count), Style::new().fg(MUTED)),
        sep,
        Span::styled(
            format!(
                "fim {}",
                if app.fim_summary == "off" {
                    "off"
                } else {
                    "on"
                }
            ),
            Style::new().fg(MUTED),
        ),
        Span::raw(" "),
    ]);
    frame.render_widget(Paragraph::new(left), inner);
    frame.render_widget(Paragraph::new(right).alignment(Alignment::Right), inner);
}

fn alert_row(a: &Alert) -> Row<'static> {
    let time = a.ts.get(11..19).unwrap_or(&a.ts).to_string();
    let kind_color = match a.kind {
        "anomaly" => VIOLET,
        "fim" => TEAL,
        _ => ACCENT,
    };
    let name_style = if a.severity >= 8 {
        Style::new().add_modifier(Modifier::BOLD)
    } else {
        Style::new()
    };
    Row::new(vec![
        Cell::from(Span::styled(time, Style::new().fg(MUTED))),
        Cell::from(Span::styled(
            format!("● {}", severity_label(a.severity)),
            Style::new()
                .fg(severity_color(a.severity))
                .add_modifier(Modifier::BOLD),
        )),
        Cell::from(Span::styled(
            a.kind.to_string(),
            Style::new().fg(kind_color),
        )),
        Cell::from(Span::styled(a.rule_id.to_string(), Style::new().fg(MUTED))),
        Cell::from(Span::styled(a.name.clone(), name_style)),
        Cell::from(Span::styled(
            short_source(&a.source),
            Style::new().fg(MUTED),
        )),
    ])
}

fn render_alerts(frame: &mut Frame, area: Rect, app: &App) {
    let title = Line::from(vec![
        Span::styled(
            " Alerts ",
            Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!("{} total ", app.total), Style::new().fg(MUTED)),
    ]);
    let mut block = panel(title);
    if app.scroll > 0 {
        block = block.title_bottom(
            Line::from(Span::styled(
                format!(" ↕ scrolled {} rows — End to follow ", app.scroll),
                Style::new().fg(MEDIUM),
            ))
            .right_aligned(),
        );
    }
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if app.alerts.is_empty() {
        let mut lines = vec![
            Line::from(""),
            Line::from(Span::styled(
                "◌  No events yet — waiting for activity",
                Style::new().fg(MUTED),
            )),
            Line::from(Span::styled(
                format!("watching {} source(s)", app.sources.len()),
                Style::new().fg(MUTED),
            )),
        ];
        if app.unreadable_sources > 0 {
            lines.push(Line::from(Span::styled(
                format!(
                    "⚠  {} source(s) missing or unreadable — check config paths",
                    app.unreadable_sources
                ),
                Style::new().fg(MEDIUM),
            )));
        }
        frame.render_widget(Paragraph::new(lines).alignment(Alignment::Center), inner);
        return;
    }

    // 1 row for the column header + 1 row bottom margin.
    let visible = inner.height.saturating_sub(2).max(1) as usize;
    let len = app.alerts.len();
    let end = len.saturating_sub(app.scroll.min(len.saturating_sub(1)));
    let start = end.saturating_sub(visible);
    let rows: Vec<Row> = app
        .alerts
        .iter()
        .take(end)
        .skip(start)
        .map(alert_row)
        .collect();
    let header = Row::new(["TIME", "SEVERITY", "KIND", "RULE", "NAME", "SOURCE"])
        .style(Style::new().fg(MUTED).add_modifier(Modifier::BOLD))
        .bottom_margin(1);
    let widths = [
        Constraint::Length(8),
        Constraint::Length(11),
        Constraint::Length(7),
        Constraint::Length(5),
        Constraint::Fill(1),
        Constraint::Length(14),
    ];
    let table = Table::new(rows, widths).header(header).column_spacing(1);
    frame.render_widget(table, inner);
}

fn render_sidebar(frame: &mut Frame, area: Rect, app: &App) {
    let [overview_area, top_area, monitor_area] = Layout::vertical([
        Constraint::Length(7),
        Constraint::Min(4),
        Constraint::Length(7),
    ])
    .areas(area);

    // Overview: severity breakdown with mini bars.
    let block = panel(Line::from(Span::styled(
        " Overview ",
        Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
    )));
    let inner = block.inner(overview_area);
    frame.render_widget(block, overview_area);
    let max = app.by_severity.iter().copied().max().unwrap_or(0).max(1);
    let bar_width = (inner.width.saturating_sub(20)).clamp(4, 10) as usize;
    let mut lines: Vec<Line> = Vec::new();
    for (i, color) in [LOW, MEDIUM, HIGH, CRITICAL].iter().enumerate() {
        let label = ["LOW", "MEDIUM", "HIGH", "CRITICAL"][i];
        let count = app.by_severity[i];
        let filled = if count == 0 {
            0
        } else {
            ((count as f64 / max as f64) * bar_width as f64).ceil() as usize
        }
        .min(bar_width);
        let bar = format!("{}{}", "█".repeat(filled), "░".repeat(bar_width - filled));
        lines.push(Line::from(vec![
            Span::styled(
                format!(" ● {label:<8} {count:>4}  "),
                Style::new().fg(*color).add_modifier(Modifier::BOLD),
            ),
            Span::styled(bar, Style::new().fg(*color).add_modifier(Modifier::DIM)),
        ]));
    }
    lines.push(Line::from(Span::styled(
        format!(
            " rule {} · anomaly {} · fim {}",
            app.by_kind[0], app.by_kind[1], app.by_kind[2]
        ),
        Style::new().fg(MUTED),
    )));
    frame.render_widget(Paragraph::new(lines), inner);

    // Top rules by alert count.
    let block = panel(Line::from(Span::styled(
        " Top rules ",
        Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
    )));
    let inner = block.inner(top_area);
    frame.render_widget(block, top_area);
    let top = app.top_rules(inner.height as usize);
    let name_width = inner.width.saturating_sub(7) as usize;
    let lines: Vec<Line> = if top.is_empty() {
        vec![Line::from(Span::styled(" —", Style::new().fg(MUTED)))]
    } else {
        top.iter()
            .map(|(name, hits)| {
                Line::from(vec![
                    Span::styled(
                        format!(" {hits:>4} "),
                        Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(truncate(name, name_width), Style::new()),
                ])
            })
            .collect()
    };
    frame.render_widget(Paragraph::new(lines), inner);

    // Monitor config summary.
    let block = panel(Line::from(Span::styled(
        " Monitor ",
        Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
    )));
    let inner = block.inner(monitor_area);
    frame.render_widget(block, monitor_area);
    let width = inner.width as usize;
    let mut lines = vec![Line::from(vec![
        Span::styled(" sources ", Style::new().fg(MUTED)),
        Span::raw(truncate(
            &app.sources.first().cloned().unwrap_or_else(|| "—".into()),
            width.saturating_sub(10),
        )),
    ])];
    let extra = app.sources.len().saturating_sub(1);
    if extra > 0 {
        lines.push(Line::from(Span::styled(
            format!("         +{extra} more"),
            Style::new().fg(MUTED),
        )));
    }
    lines.push(Line::from(Span::styled(
        format!(" fim     {}", app.fim_summary),
        Style::new().fg(MUTED),
    )));
    lines.push(Line::from(Span::styled(
        format!(" anomaly {}", app.anomaly_summary),
        Style::new().fg(MUTED),
    )));
    lines.push(Line::from(vec![
        Span::styled(" rules   ", Style::new().fg(MUTED)),
        Span::raw(app.rules_count.to_string()),
    ]));
    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_footer(frame: &mut Frame, area: Rect, app: &App) {
    let key = |k: &'static str, desc: &'static str| -> Vec<Span<'static>> {
        vec![
            Span::styled(
                format!(" {k} "),
                Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
            ),
            Span::styled(desc, Style::new().fg(MUTED)),
        ]
    };
    let mut spans = Vec::new();
    spans.extend(key("q", "quit"));
    spans.extend(key("c", "clear"));
    spans.extend(key("↑↓", "scroll"));
    spans.extend(key("Enter", "detail"));
    spans.extend(key("t", "test"));
    spans.extend(key("s", "status"));
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
    let right = Line::from(Span::styled(
        format!(
            "wazguard 0.1.0 · {} ",
            if app.scroll == 0 {
                "following"
            } else {
                "paused view"
            }
        ),
        Style::new().fg(MUTED),
    ));
    frame.render_widget(
        Paragraph::new(right)
            .alignment(Alignment::Right)
            .style(Style::new().bg(BG_BAR)),
        area,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn test_config() -> Config {
        let cfg: Config = serde_json::from_str(
            r#"{
                "sources": [{"path": "/nonexistent/wazguard-test.log", "tags": ["auth"]}],
                "fim": {"enabled": true, "paths": ["/etc/ssh"]},
                "anomaly": {"z": 3.0, "bucket_secs": 60, "min_samples": 10}
            }"#,
        )
        .unwrap();
        cfg.validate().unwrap();
        cfg
    }

    fn app_for(cfg: &Config) -> App {
        let (ruleset, _) = crate::build_rules(cfg).unwrap();
        App::new(cfg, ruleset)
    }

    fn alert(kind: &'static str, severity: u8, rule_id: u32, name: &str, ts: &str) -> Alert {
        Alert {
            ts: ts.into(),
            kind,
            severity,
            rule_id,
            name: name.into(),
            source: "/var/log/auth.log".into(),
            line: None,
            detail: None,
        }
    }

    fn render_screen(app: &App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| render(frame, app)).unwrap();
        let buffer = terminal.backend().buffer();
        let area = buffer.area;
        let mut out = String::new();
        for y in area.top()..area.bottom() {
            for x in area.left()..area.right() {
                out.push_str(buffer[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn empty_state_renders_header_footer_and_hint() {
        let app = app_for(&test_config());
        let screen = render_screen(&app, 110, 30);
        assert!(screen.contains("wazguard"), "screen:\n{screen}");
        assert!(screen.contains("LIVE"), "screen:\n{screen}");
        assert!(screen.contains("No events yet"), "screen:\n{screen}");
        assert!(
            screen.contains("missing or unreadable"),
            "unreadable source warning missing:\n{screen}"
        );
        assert!(screen.contains("q quit"), "screen:\n{screen}");
        assert!(screen.contains("Top rules"), "screen:\n{screen}");
        assert!(screen.contains("12 rules"), "rules count missing:\n{screen}");
        assert!(screen.contains("t test"), "screen:\n{screen}");
        assert!(screen.contains("s status"), "screen:\n{screen}");
    }

    #[test]
    fn alerts_render_with_severity_and_counters() {
        let mut app = app_for(&test_config());
        app.push(alert(
            "rule",
            10,
            1006,
            "SSH root login failure",
            "2026-12-16T14:18:22Z",
        ));
        app.push(alert(
            "fim",
            5,
            2003,
            "File removed from monitored path",
            "2026-12-16T14:18:24Z",
        ));
        let screen = render_screen(&app, 110, 30);
        assert!(
            screen.contains("SSH root login failure"),
            "screen:\n{screen}"
        );
        assert!(screen.contains("File removed"), "screen:\n{screen}");
        assert!(screen.contains("CRITICAL"), "screen:\n{screen}");
        assert!(screen.contains("14:18:22"), "screen:\n{screen}");
        assert!(screen.contains("auth.log"), "screen:\n{screen}");
        assert!(screen.contains("2 alerts"), "screen:\n{screen}");
        // Top rules lists the matched rule with its hit count.
        assert!(screen.contains("SSH root login"), "screen:\n{screen}");
    }

    #[test]
    fn scrolling_shows_older_rows_and_marks_paused() {
        let mut app = app_for(&test_config());
        for i in 0..60 {
            app.push(alert(
                "rule",
                7,
                1001,
                "SSH authentication failure",
                &format!("2026-12-16T14:18:{i:02}Z"),
            ));
        }
        let live = render_screen(&app, 110, 20);
        assert!(live.contains("14:18:59"), "newest row missing:\n{live}");

        app.scroll_up(40);
        let scrolled = render_screen(&app, 110, 20);
        assert!(scrolled.contains("SCROLL -40"), "screen:\n{scrolled}");
        assert!(scrolled.contains("scrolled 40 rows"), "screen:\n{scrolled}");
        assert!(
            !scrolled.contains("14:18:59"),
            "newest row should be out of view:\n{scrolled}"
        );
        assert!(
            scrolled.contains("14:18:19"),
            "top visible row missing:\n{scrolled}"
        );

        app.follow();
        assert_eq!(app.scroll, 0);
    }

    #[test]
    fn tui_logtest_and_status_overlays() {
        let mut app = app_for(&test_config());
        handle_key(&mut app, KeyCode::Char('t'), KeyModifiers::NONE);
        for c in "Failed password for root".chars() {
            handle_key(&mut app, KeyCode::Char(c), KeyModifiers::NONE);
        }
        handle_key(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        let screen = render_screen(&app, 100, 30);
        assert!(screen.contains("1006"), "screen:\n{screen}");
        assert!(screen.contains("SSH root login failure"), "screen:\n{screen}");
        handle_key(&mut app, KeyCode::Esc, KeyModifiers::NONE);
        assert_eq!(app.overlay, Overlay::None);

        handle_key(&mut app, KeyCode::Char('s'), KeyModifiers::NONE);
        let screen = render_screen(&app, 100, 30);
        assert!(screen.contains("config ok"), "screen:\n{screen}");
        assert!(screen.contains("built-in"), "screen:\n{screen}");
        handle_key(&mut app, KeyCode::Esc, KeyModifiers::NONE);
    }

    #[test]
    fn detail_overlay_shows_alert_details() {
        let mut app = app_for(&test_config());
        app.push(alert(
            "rule",
            10,
            1006,
            "SSH root login failure",
            "2026-12-16T14:18:22Z",
        ));
        handle_key(&mut app, KeyCode::Enter, KeyModifiers::NONE);
        let screen = render_screen(&app, 110, 30);
        assert!(screen.contains("Alert detail"), "screen:\n{screen}");
        assert!(screen.contains("SSH root login failure"), "screen:\n{screen}");
        assert!(screen.contains("1006"), "screen:\n{screen}");
        handle_key(&mut app, KeyCode::Esc, KeyModifiers::NONE);
    }

    #[test]
    fn clear_and_key_handling() {
        let mut app = app_for(&test_config());
        app.push(alert(
            "rule",
            10,
            1006,
            "root login",
            "2026-12-16T14:18:22Z",
        ));
        assert_eq!(
            handle_key(&mut app, KeyCode::Char('c'), KeyModifiers::NONE),
            KeyOutcome::Continue
        );
        assert_eq!(app.total, 0);
        assert!(app.alerts.is_empty());

        assert_eq!(
            handle_key(&mut app, KeyCode::Char('q'), KeyModifiers::NONE),
            KeyOutcome::Quit
        );
        assert_eq!(
            handle_key(&mut app, KeyCode::Char('c'), KeyModifiers::CONTROL),
            KeyOutcome::Quit
        );
    }

    #[test]
    fn small_terminals_render_without_panicking() {
        let mut app = app_for(&test_config());
        app.push(alert(
            "rule",
            10,
            1006,
            "SSH root login failure",
            "2026-12-16T14:18:22Z",
        ));
        for (w, h) in [(40, 10), (60, 15), (80, 24), (200, 60)] {
            let screen = render_screen(&app, w, h);
            assert!(!screen.is_empty());
        }
        let empty = app_for(&test_config());
        let _ = render_screen(&empty, 40, 10);
    }

    #[test]
    fn uptime_and_truncate_helpers() {
        assert_eq!(fmt_uptime(Duration::from_secs(65)), "01:05");
        assert_eq!(fmt_uptime(Duration::from_secs(3661)), "1:01:01");
        assert_eq!(truncate("abcdef", 4), "abc…");
        assert_eq!(truncate("abc", 4), "abc");
    }
}
