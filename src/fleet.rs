//! `vigil fleet`: is it this server, or all of them?
//!
//! One table with the health of every host, without an agent: for each host
//! vigil runs `ssh HOST vigil report --format json` and shows what comes
//! back (status, badges, load, memory, fullest disk, the latest change).
//! Enter opens vigil on the selected host over the same SSH.
//!
//! SSH is the system's own `ssh`, so keys, jump hosts and names from
//! `~/.ssh/config` work as they do on the command line. It runs in batch
//! mode: nothing is ever typed for you, and a host that would ask for a
//! password or a host-key confirmation is reported as such.

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;

/// How vigil reaches the hosts: from `[fleet]` in the config and the flags.
#[derive(Clone, Debug)]
pub struct Settings {
    /// The SSH client and extra options for it (`-J bastion`, `-p 2222`, …).
    pub ssh: String,
    pub ssh_options: Vec<String>,
    /// How vigil is called on the far side (`vigil`, `/opt/bin/vigil`, …).
    pub remote: String,
    /// Run it with `sudo -n` there: root sees every socket and file.
    pub sudo: bool,
    pub timeout: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self { ssh: "ssh".into(), ssh_options: Vec::new(), remote: "vigil".into(), sudo: false, timeout: Duration::from_secs(25) }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Not asked yet.
    Pending,
    Healthy,
    Warning,
    Critical,
    /// Reached the host, but vigil isn't installed there (or is too old to report).
    NoVigil,
    /// SSH could not log in or connect.
    Unreachable,
}

/// What one host answered.
#[derive(Clone, Debug, Serialize)]
pub struct Row {
    /// As given on the command line: what `ssh` is called with.
    pub target: String,
    pub state: State,
    pub hostname: String,
    pub version: String,
    pub uptime_s: u64,
    pub cpu_pct: f64,
    pub load_per_core: f64,
    pub mem_pct: f64,
    /// The fullest filesystem: (mount point, percent).
    pub disk: Option<(String, f64)>,
    /// Header badges, as that host's vigil shows them.
    pub badges: Vec<String>,
    /// The most recent changes on that host: (when, kind, what).
    pub changes: Vec<(String, String, String)>,
    /// Why it could not be asked, in SSH's own words.
    pub error: String,
    pub took_ms: u64,
}

impl Row {
    pub fn new(target: &str) -> Self {
        Row { target: target.to_string(), state: State::Pending, hostname: String::new(), version: String::new(), uptime_s: 0, cpu_pct: 0.0, load_per_core: 0.0, mem_pct: 0.0, disk: None, badges: Vec::new(), changes: Vec::new(), error: String::new(), took_ms: 0 }
    }
}

/// Hosts from a file: one per line, `#` starts a comment, commas and blanks
/// also separate.
pub fn parse_hosts(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for l in text.lines() {
        let l = l.split('#').next().unwrap_or("");
        for h in l.split(|c: char| c == ',' || c.is_whitespace()).filter(|h| !h.is_empty()) {
            if !out.iter().any(|x| x == h) {
                out.push(h.to_string());
            }
        }
    }
    out
}

/// The command line for one host. `interactive` is the full-screen vigil
/// (needs a terminal); otherwise the JSON report.
pub fn ssh_args(s: &Settings, target: &str, interactive: bool) -> Vec<String> {
    let mut a: Vec<String> = Vec::new();
    if interactive {
        a.push("-t".into());
    } else {
        // Never prompt: a table of twenty hosts cannot answer twenty questions.
        a.extend(["-o", "BatchMode=yes", "-o", "ConnectTimeout=6"].map(String::from));
    }
    a.extend(s.ssh_options.iter().cloned());
    // "host:2222" is a port; an IPv6 address has more than one colon.
    match target.rsplit_once(':').filter(|(h, p)| !h.contains(':') && p.parse::<u16>().is_ok()) {
        Some((host, port)) => a.extend(["-p".to_string(), port.to_string(), host.to_string()]),
        None => a.push(target.to_string()),
    }
    let vigil = if s.sudo { format!("sudo -n {}", s.remote) } else { s.remote.clone() };
    a.push(if interactive { vigil } else { format!("{vigil} report --format json --sample-ms 500 || echo VIGIL_MISSING") });
    a
}

/// A report as JSON → the row. Reads by name, so an older or newer vigil on
/// the far side fills what it has.
pub fn parse_report(target: &str, json: &str) -> Option<Row> {
    let v: serde_json::Value = serde_json::from_str(json.trim()).ok()?;
    let mut r = Row::new(target);
    r.state = match v["status"].as_str()? {
        "critical" => State::Critical,
        "warning" => State::Warning,
        _ => State::Healthy,
    };
    let text = |x: &serde_json::Value| x.as_str().unwrap_or("").to_string();
    r.hostname = text(&v["host"]["hostname"]);
    r.version = text(&v["vigil_version"]);
    r.uptime_s = v["host"]["uptime_seconds"].as_u64().unwrap_or(0);
    r.cpu_pct = v["cpu"]["total_pct"].as_f64().unwrap_or(0.0);
    r.load_per_core = v["cpu"]["load_per_core"].as_f64().unwrap_or(0.0);
    r.mem_pct = v["memory"]["used_pct"].as_f64().unwrap_or(0.0);
    r.disk = v["filesystems"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|f| (text(&f["mount"]), f["used_pct"].as_f64().unwrap_or(0.0)))
        .max_by(|a, b| a.1.total_cmp(&b.1));
    r.badges = v["health"].as_array().into_iter().flatten().map(text).collect();
    r.changes = v["recent_changes"].as_array().into_iter().flatten().take(8).map(|c| (text(&c["when_utc"]), text(&c["kind"]), text(&c["what"]))).collect();
    Some(r)
}

/// What `ssh` printed for a host → the row.
pub fn interpret(target: &str, ok: bool, stdout: &str, stderr: &str) -> Row {
    if let Some(r) = stdout.find('{').and_then(|i| parse_report(target, &stdout[i..])) {
        return r;
    }
    let mut r = Row::new(target);
    // The last line of what SSH said is the reason ("Permission denied (publickey).").
    let reason = stderr.lines().rev().map(str::trim).find(|l| !l.is_empty() && !l.starts_with("Warning: Permanently added")).unwrap_or("");
    if stdout.contains("VIGIL_MISSING") || reason.contains("command not found") || reason.contains("not found") && ok {
        r.state = State::NoVigil;
        r.error = if reason.contains("sudo") { reason.to_string() } else { "vigil is not installed there (or not in the PATH of a non-interactive login)".into() };
    } else {
        r.state = State::Unreachable;
        r.error = if reason.is_empty() { "no answer".into() } else { reason.to_string() };
    }
    r
}

/// Ask one host. Never blocks longer than the timeout.
pub fn poll(s: &Settings, target: &str) -> Row {
    let t0 = Instant::now();
    let child = Command::new(&s.ssh).args(ssh_args(s, target, false)).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            let mut r = Row::new(target);
            (r.state, r.error) = (State::Unreachable, format!("cannot run {}: {e}", s.ssh));
            return r;
        }
    };
    // Read both pipes on their own threads so a chatty host can't fill one and stall.
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = String::new();
            if let Some(mut p) = pipe {
                let mut bytes = Vec::new();
                let _ = p.read_to_end(&mut bytes);
                buf = String::from_utf8_lossy(&bytes).into_owned();
            }
            buf
        })
    };
    let out = drain(child.stdout.take().map(|p| Box::new(p) as Box<dyn Read + Send>));
    let err = drain(child.stderr.take().map(|p| Box::new(p) as Box<dyn Read + Send>));
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if t0.elapsed() < s.timeout => std::thread::sleep(Duration::from_millis(40)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let mut r = match status {
        Some(st) => interpret(target, st.success(), &out.join().unwrap_or_default(), &err.join().unwrap_or_default()),
        // Cut off: the readers are left to finish on their own (a helper
        // process of ssh may still hold the pipes open).
        None => {
            let mut r = Row::new(target);
            (r.state, r.error) = (State::Unreachable, format!("no answer within {:.0} s", s.timeout.as_secs_f64().max(1.0)));
            r
        }
    };
    r.took_ms = t0.elapsed().as_millis() as u64;
    r
}

/// Ask every host at once (sixteen at a time) and store each answer as it arrives.
pub fn poll_all(s: &Settings, rows: &Arc<Mutex<Vec<Row>>>) {
    let targets: Vec<String> = rows.lock().map(|r| r.iter().map(|x| x.target.clone()).collect()).unwrap_or_default();
    for chunk in targets.chunks(16) {
        std::thread::scope(|scope| {
            for t in chunk {
                scope.spawn(|| {
                    let fresh = poll(s, t);
                    if let Ok(mut all) = rows.lock() {
                        if let Some(slot) = all.iter_mut().find(|x| x.target == *t) {
                            *slot = fresh;
                        }
                    }
                });
            }
        });
    }
}

/// Trouble first: unreachable, then critical, warning, no vigil, healthy.
pub fn order(rows: &mut [Row]) {
    let rank = |s: State| match s {
        State::Unreachable => 0,
        State::Critical => 1,
        State::Warning => 2,
        State::NoVigil => 3,
        State::Pending => 4,
        State::Healthy => 5,
    };
    rows.sort_by(|a, b| rank(a.state).cmp(&rank(b.state)).then_with(|| a.target.cmp(&b.target)));
}

pub fn state_label(s: State) -> &'static str {
    match s {
        State::Pending => "asking…",
        State::Healthy => "healthy",
        State::Warning => "warning",
        State::Critical => "critical",
        State::NoVigil => "no vigil",
        State::Unreachable => "unreachable",
    }
}

fn pct(v: f64) -> String {
    format!("{v:.0}%")
}

/// The plain table for `--once`, pipes and cron mail.
pub fn table(rows: &[Row]) -> String {
    let name_w = rows.iter().map(|r| r.target.chars().count()).max().unwrap_or(4).clamp(4, 32);
    let mut out = format!("{:<name_w$}  {:<11}  {:>4}  {:>5}  {:>4}  {:<14}  {:>6}  {}\n", "HOST", "STATE", "CPU", "LOAD", "MEM", "DISK", "UP", "HEALTH");
    for r in rows {
        let live = matches!(r.state, State::Healthy | State::Warning | State::Critical);
        let (cpu, load, mem, disk, up) = if live {
            (pct(r.cpu_pct), format!("{:.2}", r.load_per_core), pct(r.mem_pct), r.disk.as_ref().map_or("-".into(), |(m, p)| format!("{} {}", crate::util::truncate(m, 9), pct(*p))), crate::util::fmt_ago(r.uptime_s as i64))
        } else {
            ("-".into(), "-".into(), "-".into(), "-".into(), "-".into())
        };
        let health = if !r.error.is_empty() {
            r.error.clone()
        } else if r.badges.is_empty() {
            "no thresholds crossed".into()
        } else {
            r.badges.join(" · ")
        };
        out.push_str(&format!("{:<name_w$}  {:<11}  {cpu:>4}  {load:>5}  {mem:>4}  {disk:<14}  {up:>6}  {health}\n", crate::util::truncate(&r.target, name_w), state_label(r.state)));
    }
    out
}

/// `vigil fleet --once` / `--json`: ask, print, and say with the exit code
/// whether anything needs attention (0 all healthy, 1 warnings, 2 critical
/// or unreachable).
pub fn run_once(s: &Settings, hosts: &[String], json: bool) -> i32 {
    let rows = Arc::new(Mutex::new(hosts.iter().map(|h| Row::new(h)).collect::<Vec<_>>()));
    poll_all(s, &rows);
    let mut rows = rows.lock().map(|r| r.clone()).unwrap_or_default();
    order(&mut rows);
    if json {
        println!("{}", serde_json::to_string_pretty(&rows).unwrap_or_default());
    } else {
        print!("{}", table(&rows));
    }
    rows.iter()
        .map(|r| match r.state {
            State::Unreachable | State::Critical => 2,
            State::Warning | State::NoVigil => 1,
            _ => 0,
        })
        .max()
        .unwrap_or(0)
}

// ───────────────────────────── the live table ─────────────────────────────

mod tui {
    use super::*;
    use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
    use ratatui::layout::{Constraint, Layout};
    use ratatui::style::{Style, Stylize};
    use ratatui::text::{Line, Span};
    use ratatui::widgets::{Block, Cell, Paragraph, Row as TRow, Table, TableState, Wrap};
    use ratatui::Frame;

    use crate::theme;
    use crate::ui::widgets::{frame, panel};

    fn color(s: State) -> ratatui::style::Color {
        match s {
            State::Healthy => theme::green(),
            State::Warning => theme::orange(),
            State::Critical | State::Unreachable => theme::red(),
            State::NoVigil => theme::yellow(),
            State::Pending => theme::dim(),
        }
    }

    pub fn draw(f: &mut Frame, rows: &[Row], state: &mut TableState, refreshing: bool, interval: Duration, since: Duration, background: bool) {
        let area = f.area();
        if background && theme::bg() != ratatui::style::Color::Reset {
            f.render_widget(Block::new().style(Style::new().bg(theme::bg()).fg(theme::fg())), area);
        }
        let [head, list, detail, foot] = Layout::vertical([Constraint::Length(1), Constraint::Min(4), Constraint::Length(9.min(area.height / 3)), Constraint::Length(1)]).areas(area);
        let count = |s: &[State]| rows.iter().filter(|r| s.contains(&r.state)).count();
        let (bad, warn, ok) = (count(&[State::Critical, State::Unreachable]), count(&[State::Warning, State::NoVigil]), count(&[State::Healthy]));
        let mut top = vec![
            Span::styled(theme::sym(" ◆ vigil fleet ", " VIGIL FLEET "), Style::new().fg(theme::header_bg()).bg(theme::blue()).bold()),
            Span::styled(format!("  {} hosts  ", rows.len()), Style::new().fg(theme::fg())),
        ];
        for (n, label, c) in [(bad, "need attention", theme::red()), (warn, "warning", theme::orange()), (ok, "healthy", theme::green())] {
            if n > 0 {
                top.push(Span::styled(format!("{n} {label}  "), Style::new().fg(c).bold()));
            }
        }
        top.push(Span::styled(if refreshing { "asking…".to_string() } else { format!("asked {} ago, again every {} s", crate::util::fmt_ago(since.as_secs() as i64), interval.as_secs()) }, Style::new().fg(theme::dim())));
        f.render_widget(Paragraph::new(Line::from(top)).style(Style::new().bg(theme::header_bg())), head);

        let sel = state.selected().unwrap_or(0).min(rows.len().saturating_sub(1));
        state.select(Some(sel));
        let body: Vec<TRow> = rows
            .iter()
            .map(|r| {
                let live = matches!(r.state, State::Healthy | State::Warning | State::Critical);
                let dim = Style::new().fg(theme::dim());
                let num = |text: String, v: f64| Cell::from(Line::from(text).right_aligned()).style(Style::new().fg(theme::heat(v)));
                let health = if !r.error.is_empty() {
                    Cell::from(r.error.clone()).style(Style::new().fg(theme::muted()))
                } else if r.badges.is_empty() {
                    Cell::from(if live { "no thresholds crossed" } else { "" }).style(dim)
                } else {
                    Cell::from(r.badges.join(" · ")).style(Style::new().fg(color(r.state)))
                };
                TRow::new(vec![
                    Cell::from(r.target.clone()).style(Style::new().fg(theme::fg()).bold()),
                    Cell::from(state_label(r.state)).style(Style::new().fg(color(r.state)).bold()),
                    if live { num(pct(r.cpu_pct), r.cpu_pct) } else { Cell::from("") },
                    if live { num(format!("{:.2}", r.load_per_core), r.load_per_core * 60.0) } else { Cell::from("") },
                    if live { num(pct(r.mem_pct), r.mem_pct) } else { Cell::from("") },
                    match (&r.disk, live) {
                        (Some((m, p)), true) => Cell::from(format!("{} {}", crate::util::truncate(m, 10), pct(*p))).style(Style::new().fg(theme::heat(*p))),
                        _ => Cell::from(""),
                    },
                    Cell::from(Line::from(if live { crate::util::fmt_ago(r.uptime_s as i64) } else { String::new() }).right_aligned()).style(dim),
                    health,
                ])
            })
            .collect();
        let name_w = rows.iter().map(|r| r.target.chars().count()).max().unwrap_or(4).clamp(8, 30) as u16;
        let t = Table::new(body, [Constraint::Length(name_w), Constraint::Length(11), Constraint::Length(4), Constraint::Length(5), Constraint::Length(4), Constraint::Length(15), Constraint::Length(5), Constraint::Min(20)])
            .column_spacing(2)
            .header(TRow::new(["HOST", "STATE", " CPU", " LOAD", " MEM", "FULLEST DISK", "   UP", "HEALTH"]).style(Style::new().fg(theme::blue()).bold()))
            .block(panel("is it this server, or all of them?", theme::blue()))
            .row_highlight_style(Style::new().bg(theme::sel_bg()).bold())
            .highlight_symbol(theme::glyphs().select);
        f.render_stateful_widget(t, list, state);

        // The selected host: every badge, then what changed there most recently.
        let mut lines: Vec<Line> = Vec::new();
        if let Some(r) = rows.get(sel) {
            let title = if r.hostname.is_empty() || r.hostname == r.target { r.target.clone() } else { format!("{} ({})", r.target, r.hostname) };
            let version = if r.version.is_empty() { String::new() } else { format!("  vigil {}  answered in {} ms", r.version, r.took_ms) };
            lines.push(Line::from(vec![Span::styled(format!(" {title}"), Style::new().fg(theme::cyan()).bold()), Span::styled(version, Style::new().fg(theme::dim()))]));
            if !r.error.is_empty() {
                lines.push(Line::styled(format!(" {}", r.error), Style::new().fg(theme::red())));
                let hint = match r.state {
                    State::NoVigil => " install it there: curl -fsSL https://raw.githubusercontent.com/suleymenb/vigil/master/install.sh | sh",
                    _ => " try it by hand: ssh HOST  (keys, the host key and jump hosts must work without a prompt)",
                };
                lines.push(Line::styled(hint.replace("HOST", &r.target), Style::new().fg(theme::muted())));
            }
            if !r.badges.is_empty() {
                lines.push(Line::styled(format!(" {}", r.badges.join("   ")), Style::new().fg(color(r.state)).bold()));
            }
            for (when, kind, what) in &r.changes {
                lines.push(Line::from(vec![
                    Span::styled(format!(" {} ", when.trim_end_matches(" UTC")), Style::new().fg(theme::dim())),
                    Span::styled(format!("{kind:<8}"), Style::new().fg(theme::purple())),
                    Span::styled(what.clone(), Style::new().fg(theme::fg())),
                ]));
            }
        }
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(frame()), detail);

        let keys = [("↑↓", "select"), (theme::enter(), "open vigil there"), ("s", "shell there"), ("r", "ask again"), ("q", "quit")];
        let mut spans = vec![Span::raw(" ")];
        for (k, d) in keys {
            spans.push(Span::styled(k, Style::new().fg(theme::blue()).bold()));
            spans.push(Span::styled(format!(" {d}  "), Style::new().fg(theme::muted())));
        }
        f.render_widget(Paragraph::new(Line::from(spans)), foot);
    }

    /// Leave the screen and run SSH with the terminal; the caller takes the
    /// screen back afterwards. Returns what went wrong, if anything.
    fn open(s: &Settings, target: &str, shell: bool) -> String {
        ratatui::restore();
        let mut args = ssh_args(s, target, true);
        if shell {
            args.pop(); // no command: a login shell
        }
        match Command::new(&s.ssh).args(&args).status() {
            Ok(st) if st.success() => String::new(),
            Ok(st) => format!("ssh {target} ended with {st}"),
            Err(e) => format!("cannot run {}: {e}", s.ssh),
        }
    }

    pub fn run(s: &Settings, hosts: &[String], interval: Duration, background: bool) -> anyhow::Result<()> {
        let rows = Arc::new(Mutex::new(hosts.iter().map(|h| Row::new(h)).collect::<Vec<_>>()));
        let busy = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ask = |rows: &Arc<Mutex<Vec<Row>>>, busy: &Arc<std::sync::atomic::AtomicBool>| {
            use std::sync::atomic::Ordering;
            if busy.swap(true, Ordering::Relaxed) {
                return;
            }
            let (s, rows, busy) = (s.clone(), rows.clone(), busy.clone());
            crate::util::spawn_named("fleet", move || {
                poll_all(&s, &rows);
                busy.store(false, Ordering::Relaxed);
            });
        };
        let mut terminal = ratatui::init();
        let mut state = TableState::default().with_selected(0);
        // The host under the cursor: rows move as answers arrive, the cursor stays on its host.
        let mut cursor: Option<String> = None;
        let mut asked = Instant::now();
        ask(&rows, &busy);
        let res = loop {
            let mut view = rows.lock().map(|r| r.clone()).unwrap_or_default();
            order(&mut view);
            if let Some(i) = cursor.as_ref().and_then(|t| view.iter().position(|r| r.target == *t)) {
                state.select(Some(i));
            }
            let refreshing = busy.load(std::sync::atomic::Ordering::Relaxed);
            if let Err(e) = terminal.draw(|f| draw(f, &view, &mut state, refreshing, interval, asked.elapsed(), background)) {
                break Err(e.into());
            }
            if !refreshing && asked.elapsed() >= interval {
                asked = Instant::now();
                ask(&rows, &busy);
            }
            if !event::poll(Duration::from_millis(250))? {
                continue;
            }
            let Event::Key(k) = event::read()? else { continue };
            if k.kind != KeyEventKind::Press {
                continue;
            }
            let n = view.len();
            let sel = state.selected().unwrap_or(0);
            match k.code {
                KeyCode::Char('q') | KeyCode::Esc => break Ok(()),
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => break Ok(()),
                KeyCode::Down | KeyCode::Char('j') => state.select(Some((sel + 1).min(n.saturating_sub(1)))),
                KeyCode::Up | KeyCode::Char('k') => state.select(Some(sel.saturating_sub(1))),
                KeyCode::Home | KeyCode::Char('g') => state.select(Some(0)),
                KeyCode::End | KeyCode::Char('G') => state.select(Some(n.saturating_sub(1))),
                KeyCode::Char('r') => {
                    asked = Instant::now();
                    ask(&rows, &busy);
                }
                KeyCode::Enter | KeyCode::Char('s') => {
                    if let Some(r) = view.get(sel) {
                        let note = open(s, &r.target, k.code == KeyCode::Char('s'));
                        terminal = ratatui::init();
                        terminal.clear()?;
                        if !note.is_empty() {
                            if let Ok(mut all) = rows.lock() {
                                if let Some(slot) = all.iter_mut().find(|x| x.target == r.target) {
                                    slot.error = note;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            cursor = state.selected().and_then(|i| view.get(i)).map(|r| r.target.clone());
        };
        ratatui::restore();
        res
    }
}

pub use tui::run;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_lists() {
        let text = "# production\nweb1\nweb2  db1\ndeploy@10.0.0.5:2222, bastion   # the jump host\n\nweb1\n";
        assert_eq!(parse_hosts(text), ["web1", "web2", "db1", "deploy@10.0.0.5:2222", "bastion"]);
        assert!(parse_hosts("# nothing\n\n").is_empty());
    }

    #[test]
    fn ssh_command_lines() {
        let s = Settings::default();
        let a = ssh_args(&s, "web1", false);
        assert_eq!(a, ["-o", "BatchMode=yes", "-o", "ConnectTimeout=6", "web1", "vigil report --format json --sample-ms 500 || echo VIGIL_MISSING"]);
        // A port, options and sudo; the interactive call asks for a terminal and never forces batch mode.
        let s = Settings { ssh_options: vec!["-J".into(), "bastion".into()], sudo: true, remote: "/opt/bin/vigil".into(), ..Settings::default() };
        let a = ssh_args(&s, "deploy@db1:2222", true);
        assert_eq!(a, ["-t", "-J", "bastion", "-p", "2222", "deploy@db1", "sudo -n /opt/bin/vigil"]);
        // An IPv6 address is not host:port.
        assert_eq!(ssh_args(&Settings::default(), "2001:db8::5", true), ["-t", "2001:db8::5", "vigil"]);
    }

    #[test]
    fn answers() {
        let json = r#"{"generated_utc":"2026-12-02 12:00:00 UTC","vigil_version":"1.0.0","status":"warning","host":{"hostname":"web1.example","uptime_seconds":864000},"health":["DISK /var 91%","IOWAIT 34%"],"cpu":{"total_pct":42.5,"load_per_core":1.2},"memory":{"used_pct":63.0},"filesystems":[{"mount":"/","used_pct":40.0},{"mount":"/var","used_pct":91.2}],"recent_changes":[{"when_utc":"2026-12-02 11:40:00 UTC","kind":"package","level":"info","what":"upgraded 12 packages"}]}"#;
        let r = interpret("web1", true, &format!("motd banner\n{json}\n"), "Warning: Permanently added 'web1' (ED25519) to the list of known hosts.\n");
        assert_eq!((r.state, r.hostname.as_str(), r.version.as_str(), r.uptime_s), (State::Warning, "web1.example", "1.0.0", 864000));
        assert_eq!((r.cpu_pct, r.load_per_core, r.mem_pct, r.disk.clone()), (42.5, 1.2, 63.0, Some(("/var".to_string(), 91.2))));
        assert_eq!(r.badges, ["DISK /var 91%", "IOWAIT 34%"]);
        assert_eq!(r.changes, [("2026-12-02 11:40:00 UTC".to_string(), "package".to_string(), "upgraded 12 packages".to_string())]);
        // An older vigil without the newer sections still fills the basics.
        let old = interpret("old1", true, r#"{"status":"healthy","host":{"hostname":"old1"},"health":[]}"#, "");
        assert_eq!((old.state, old.badges.len(), old.disk.clone(), old.error.as_str()), (State::Healthy, 0, None, ""));

        let missing = interpret("new1", true, "VIGIL_MISSING\n", "bash: line 1: vigil: command not found\n");
        assert_eq!(missing.state, State::NoVigil);
        assert!(missing.error.contains("not installed"));
        let denied = interpret("db1", false, "", "deploy@db1: Permission denied (publickey).\n");
        assert_eq!((denied.state, denied.error.as_str()), (State::Unreachable, "deploy@db1: Permission denied (publickey)."));
        let silent = interpret("gone", false, "", "");
        assert_eq!((silent.state, silent.error.as_str()), (State::Unreachable, "no answer"));
    }

    #[test]
    fn live_table_renders_at_any_size() {
        use super::tui::draw as draw_table;
        use ratatui::backend::TestBackend;
        use ratatui::widgets::TableState;
        use ratatui::Terminal;
        let mut rows = vec![Row::new("db1"), Row::new("web1"), Row::new("new1")];
        (rows[0].state, rows[0].error) = (State::Unreachable, "ssh: connect to host db1 port 22: Connection timed out".into());
        rows[1] = parse_report("web1", r#"{"status":"critical","vigil_version":"1.0.0","host":{"hostname":"web1.example","uptime_seconds":864000},"health":["RAID md1","MEM 97%"],"cpu":{"total_pct":88.0,"load_per_core":2.5},"memory":{"used_pct":97.0},"filesystems":[{"mount":"/var","used_pct":91.2}],"recent_changes":[{"when_utc":"2026-12-02 11:40:00 UTC","kind":"package","what":"upgraded 12 packages"}]}"#).unwrap();
        rows[2].state = State::NoVigil;
        order(&mut rows);
        for (w, h) in [(140u16, 30u16), (80, 16), (30, 6)] {
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            let mut state = TableState::default().with_selected(1);
            term.draw(|f| draw_table(f, &rows, &mut state, false, Duration::from_secs(30), Duration::from_secs(4), true)).unwrap();
            let buf = term.backend().buffer();
            let text: String = (0..buf.area.height).flat_map(|y| (0..buf.area.width).map(move |x| (x, y))).map(|(x, y)| buf[(x, y)].symbol().to_string()).collect();
            if w >= 140 {
                for want in ["3 hosts", "2 need attention", "1 warning", "unreachable", "critical", "RAID md1", "web1.example", "upgraded 12 packages", "no vigil"] {
                    assert!(text.contains(want), "{want} missing at {w}x{h}");
                }
            }
        }
    }

    #[test]
    fn trouble_sorts_first_and_the_table_says_why() {
        let mk = |t: &str, s: State| Row { state: s, ..Row::new(t) };
        let mut rows = vec![mk("web1", State::Healthy), mk("db1", State::Unreachable), mk("web2", State::Warning), mk("app1", State::Critical), mk("new1", State::NoVigil), mk("app0", State::Critical)];
        rows[1].error = "Connection timed out".into();
        rows[2].badges = vec!["MEM 91%".into()];
        (rows[0].cpu_pct, rows[0].mem_pct, rows[0].uptime_s, rows[0].disk) = (12.0, 40.0, 3 * 86_400, Some(("/".into(), 55.0)));
        order(&mut rows);
        assert_eq!(rows.iter().map(|r| r.target.as_str()).collect::<Vec<_>>(), ["db1", "app0", "app1", "web2", "new1", "web1"]);
        let t = table(&rows);
        let lines: Vec<&str> = t.lines().collect();
        assert!(lines[0].starts_with("HOST") && lines[0].contains("HEALTH"));
        assert!(lines[1].starts_with("db1") && lines[1].contains("unreachable") && lines[1].ends_with("Connection timed out"), "{}", lines[1]);
        assert!(lines[4].contains("warning") && lines[4].ends_with("MEM 91%"));
        assert!(lines[6].contains("healthy") && lines[6].contains("12%") && lines[6].contains("/ 55%") && lines[6].contains("3d") && lines[6].ends_with("no thresholds crossed"), "{}", lines[6]);
    }

    /// End to end with a stand-in for ssh: a script that answers like a
    /// host with vigil, one without it, and one that refuses the login.
    #[cfg(unix)]
    #[test]
    fn asks_hosts_through_the_ssh_command() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("vigil-fleet-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fake = dir.join("ssh");
        std::fs::write(
            &fake,
            "#!/bin/sh\ncase \"$*\" in\n  *BatchMode=yes*) ;;\n  *) echo 'not in batch mode' >&2; exit 9 ;;\nesac\ncase \"$*\" in\n  *' good '*) echo '{\"status\":\"healthy\",\"vigil_version\":\"1.0.0\",\"host\":{\"hostname\":\"good\",\"uptime_seconds\":60},\"health\":[],\"cpu\":{\"total_pct\":3.0,\"load_per_core\":0.1},\"memory\":{\"used_pct\":20.0}}' ;;\n  *' bare '*) echo 'sh: vigil: command not found' >&2; echo VIGIL_MISSING ;;\n  *' slow '*) exec sleep 30 ;;\n  *) echo 'Permission denied (publickey).' >&2; exit 255 ;;\nesac\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let s = Settings { ssh: fake.to_string_lossy().into_owned(), timeout: Duration::from_millis(1500), ..Settings::default() };
        let rows = Arc::new(Mutex::new(["good", "bare", "locked", "slow"].iter().map(|h| Row::new(h)).collect::<Vec<_>>()));
        let t0 = Instant::now();
        poll_all(&s, &rows);
        assert!(t0.elapsed() < Duration::from_secs(10), "the slow host is cut off, and hosts are asked at the same time");
        let rows = rows.lock().unwrap().clone();
        let by = |t: &str| rows.iter().find(|r| r.target == t).unwrap().clone();
        assert_eq!((by("good").state, by("good").hostname.as_str(), by("good").cpu_pct), (State::Healthy, "good", 3.0));
        assert_eq!(by("bare").state, State::NoVigil);
        assert_eq!((by("locked").state, by("locked").error.as_str()), (State::Unreachable, "Permission denied (publickey)."));
        assert_eq!(by("slow").state, State::Unreachable);
        assert!(by("slow").error.contains("no answer within"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
