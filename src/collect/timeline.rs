//! "What changed?": the first question of every incident, answered from what
//! the system already wrote down. Package installs and upgrades, services
//! that restarted or failed, configuration files that were edited, who
//! logged in and what they ran with sudo, kernel events and reboots, merged
//! into one list, newest first.
//!
//! There is no daemon and no history of vigil's own: every source is a log
//! or a timestamp that exists anyway (dpkg/dnf/zypper/pacman logs, systemd,
//! the journal or auth.log, file modification times under /etc, the kernel
//! log). The parsers are plain functions over text and tested on every OS.

#![allow(dead_code)] // parsers for other platforms are unit-tested on every OS

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::util::{parse_syslog_stamp, parse_timestamp};

/// How far back the timeline looks.
pub const WINDOW_DAYS: i64 = 30;
const MAX_EVENTS: usize = 3000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Info,
    Warn,
    Bad,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    /// Unix seconds.
    pub at: i64,
    pub kind: &'static str,
    pub level: Level,
    pub text: String,
    /// What doesn't fit on the row: the full package list, where a command ran.
    pub detail: String,
}

/// The kinds of event, in the order the view cycles through them.
pub const KINDS: [&str; 7] = ["package", "service", "config", "sudo", "login", "kernel", "boot"];

#[derive(Default)]
pub struct TimelineStore {
    pub events: Arc<Vec<Event>>,
    /// Sources that could not be read, and why.
    pub notes: Vec<String>,
    pub updated: Option<Instant>,
    pub took: Duration,
    pub version: u64,
}

fn ev(at: i64, kind: &'static str, level: Level, text: impl Into<String>, detail: impl Into<String>) -> Event {
    Event { at, kind, level, text: text.into(), detail: detail.into() }
}

// ───────────────────────────── packages ─────────────────────────────

#[derive(Clone, Debug, PartialEq)]
pub struct PkgChange {
    pub at: i64,
    /// installed, upgraded, downgraded or removed.
    pub action: &'static str,
    pub name: String,
    pub from: String,
    pub to: String,
}

/// Debian / Ubuntu `/var/log/dpkg.log`:
/// `2026-11-27 10:15:01 upgrade openssl:amd64 3.0.2-15 3.0.2-16`.
pub fn parse_dpkg_log(text: &str, offset: i64) -> Vec<PkgChange> {
    let mut out = Vec::new();
    for l in text.lines() {
        let Some(at) = parse_timestamp(l, offset) else { continue };
        let mut f = l.get(20..).unwrap_or("").split(' ');
        let action = match f.next() {
            Some("install") => "installed",
            Some("upgrade") => "upgraded",
            Some("remove") | Some("purge") => "removed",
            _ => continue,
        };
        let (Some(pkg), Some(old), Some(new)) = (f.next(), f.next(), f.next()) else { continue };
        let name = pkg.split(':').next().unwrap_or(pkg).to_string();
        let ver = |v: &str| if v == "<none>" { String::new() } else { v.to_string() };
        // A purge after a remove is the same removal.
        if action == "removed" && out.last().is_some_and(|p: &PkgChange| p.action == "removed" && p.name == name && at - p.at < 300) {
            continue;
        }
        out.push(PkgChange { at, action, name, from: ver(old), to: ver(new) });
    }
    out
}

/// One apt transaction from `/var/log/apt/history.log`: when, the command
/// line and who asked for it.
#[derive(Clone, Debug, PartialEq)]
pub struct AptRun {
    pub start: i64,
    pub end: i64,
    pub command: String,
    pub by: String,
}

pub fn parse_apt_history(text: &str, offset: i64) -> Vec<AptRun> {
    let mut out = Vec::new();
    let mut cur: Option<AptRun> = None;
    // "Start-Date: 2026-11-27  10:15:01" (two spaces).
    let stamp = |v: &str| parse_timestamp(&v.split_whitespace().collect::<Vec<_>>().join(" "), offset);
    for l in text.lines() {
        if let Some(v) = l.strip_prefix("Start-Date:") {
            cur = stamp(v).map(|t| AptRun { start: t, end: t, command: String::new(), by: String::new() });
        } else if let Some(c) = cur.as_mut() {
            if let Some(v) = l.strip_prefix("Commandline:") {
                c.command = v.trim().to_string();
            } else if let Some(v) = l.strip_prefix("Requested-By:") {
                c.by = v.split_whitespace().next().unwrap_or("").to_string();
            } else if let Some(v) = l.strip_prefix("End-Date:") {
                c.end = stamp(v).unwrap_or(c.start);
                out.extend(cur.take());
            }
        }
    }
    out.extend(cur);
    out
}

/// `name-version-release.arch` → (name, version-release).
fn split_nevra(nevra: &str) -> (String, String) {
    let base = nevra.rsplit_once('.').map_or(nevra, |(b, arch)| if arch.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && arch.len() <= 8 { b } else { nevra });
    let mut parts = base.rsplitn(3, '-');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(rel), Some(ver), Some(name)) => (name.to_string(), format!("{ver}-{rel}")),
        _ => (base.to_string(), String::new()),
    }
}

/// Red Hat family: `/var/log/dnf.rpm.log`
/// (`2026-11-27T10:15:01+0100 SUBDEBUG Upgrade: openssl-libs-1:3.0.7-27.el9.x86_64`)
/// and the older `/var/log/yum.log` (`Nov 27 10:15:01 Updated: openssl-…`).
pub fn parse_rpm_log(text: &str, now: i64, offset: i64) -> Vec<PkgChange> {
    let mut out = Vec::new();
    for l in text.lines() {
        let (at, rest) = match parse_timestamp(l, offset) {
            Some(t) => (t, l.split_once(' ').map_or("", |x| x.1)),
            None => match parse_syslog_stamp(l, now, offset) {
                Some(t) => (t, l.get(16..).unwrap_or("")),
                None => continue,
            },
        };
        let rest = rest.trim_start().trim_start_matches("SUBDEBUG ").trim_start_matches("INFO ");
        let Some((word, nevra)) = rest.split_once(": ") else { continue };
        // "Upgraded" and "Cleanup" name the old package of an upgrade already counted.
        let action = match word {
            "Installed" | "Install" => "installed",
            "Upgrade" | "Updated" => "upgraded",
            "Downgrade" => "downgraded",
            "Erase" | "Erased" | "Removed" => "removed",
            _ => continue,
        };
        let (name, ver) = split_nevra(nevra.trim());
        let (from, to) = if action == "removed" { (ver, String::new()) } else { (String::new(), ver) };
        out.push(PkgChange { at, action, name, from, to });
    }
    out
}

/// SUSE `/var/log/zypp/history`: `2026-11-27 10:15:01|install|openssl|3.0.8-1|x86_64|root@host|repo|…`.
pub fn parse_zypp_history(text: &str, offset: i64) -> Vec<PkgChange> {
    let mut out = Vec::new();
    for l in text.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = l.split('|').collect();
        if f.len() < 4 {
            continue;
        }
        let Some(at) = parse_timestamp(f[0], offset) else { continue };
        let (action, from, to) = match f[1].trim() {
            "install" => ("installed", String::new(), f[3].to_string()),
            "remove" => ("removed", f[3].to_string(), String::new()),
            _ => continue,
        };
        out.push(PkgChange { at, action, name: f[2].to_string(), from, to });
    }
    out
}

/// Arch `/var/log/pacman.log`: `[2026-11-27T10:15:01+0100] [ALPM] upgraded openssl (3.1.0-1 -> 3.2.0-1)`.
pub fn parse_pacman_log(text: &str, offset: i64) -> Vec<PkgChange> {
    let mut out = Vec::new();
    for l in text.lines() {
        let Some(rest) = l.strip_prefix('[') else { continue };
        let Some((stamp, rest)) = rest.split_once("] [ALPM] ") else { continue };
        let Some(at) = parse_timestamp(stamp, offset) else { continue };
        let mut f = rest.splitn(2, ' ');
        let action = match f.next() {
            Some("installed") => "installed",
            Some("upgraded") => "upgraded",
            Some("downgraded") => "downgraded",
            Some("removed") => "removed",
            _ => continue,
        };
        let Some((name, vers)) = f.next().and_then(|r| r.split_once(" (")) else { continue };
        let vers = vers.trim_end_matches(')');
        let (from, to) = match vers.split_once(" -> ") {
            Some((a, b)) => (a.to_string(), b.to_string()),
            None if action == "removed" => (vers.to_string(), String::new()),
            None => (String::new(), vers.to_string()),
        };
        out.push(PkgChange { at, action, name: name.to_string(), from, to });
    }
    out
}

/// macOS `/Library/Receipts/InstallHistory.plist`: system updates and
/// installer packages, with the process that installed them.
pub fn parse_install_history(xml: &str) -> Vec<PkgChange> {
    let value = |dict: &str, key: &str, tag: &str| -> Option<String> {
        let after = &dict[dict.find(&format!("<key>{key}</key>"))?..];
        let open = format!("<{tag}>");
        let start = after.find(&open)? + open.len();
        let end = after[start..].find(&format!("</{tag}>"))?;
        Some(after[start..start + end].trim().to_string())
    };
    let mut out = Vec::new();
    for dict in xml.split("<dict>").skip(1) {
        let dict = dict.split("</dict>").next().unwrap_or("");
        let (Some(date), Some(name)) = (value(dict, "date", "date"), value(dict, "displayName", "string")) else { continue };
        let Some(at) = parse_timestamp(&date, 0) else { continue };
        // Background installers that only have an identifier for a name say nothing.
        if name.len() == 36 && name.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            continue;
        }
        let via = value(dict, "processName", "string").unwrap_or_default();
        out.push(PkgChange { at, action: "installed", name, from: via, to: value(dict, "displayVersion", "string").unwrap_or_default() });
    }
    out
}

/// Changes that happened together become one event: an `apt upgrade` of
/// forty packages is one line, with the forty in the detail.
pub fn group_packages(mut changes: Vec<PkgChange>, runs: &[AptRun], source: &str) -> Vec<Event> {
    changes.sort_by_key(|c| c.at);
    let mut out = Vec::new();
    let mut i = 0;
    while i < changes.len() {
        let mut j = i + 1;
        while j < changes.len() && changes[j].at - changes[j - 1].at <= 120 {
            j += 1;
        }
        let burst = &changes[i..j];
        let (start, end) = (burst[0].at, burst[j - i - 1].at);
        let describe = |c: &PkgChange| match (c.from.is_empty(), c.to.is_empty()) {
            (false, false) => format!("{} {} {} → {}", c.action, c.name, c.from, c.to),
            (true, false) => format!("{} {} {}", c.action, c.name, c.to),
            (false, true) => format!("{} {} {}", c.action, c.name, c.from),
            (true, true) => format!("{} {}", c.action, c.name),
        };
        let mut text = if burst.len() == 1 {
            describe(&burst[0])
        } else {
            let mut counts: Vec<String> = Vec::new();
            for a in ["upgraded", "installed", "removed", "downgraded"] {
                let n = burst.iter().filter(|c| c.action == a).count();
                if n > 0 {
                    counts.push(format!("{a} {n}"));
                }
            }
            let names: Vec<&str> = burst.iter().map(|c| c.name.as_str()).take(6).collect();
            let more = if burst.len() > 6 { format!(", +{}", burst.len() - 6) } else { String::new() };
            format!("{} packages: {}{more}", counts.join(", "), names.join(", "))
        };
        // The apt run this belongs to says who started it and how.
        let run = runs.iter().find(|r| r.start - 5 <= end && start <= r.end + 5);
        let how = match run {
            Some(r) if !r.command.is_empty() => {
                let cmd = r.command.trim_start_matches("/usr/bin/");
                if r.by.is_empty() {
                    cmd.to_string()
                } else {
                    format!("{cmd}, by {}", r.by)
                }
            }
            _ => source.to_string(),
        };
        if !how.is_empty() {
            text.push_str(&format!(" ({how})"));
        }
        let mut detail: Vec<String> = if burst.len() > 1 { burst.iter().map(describe).collect() } else { Vec::new() };
        if burst.iter().any(|c| c.action != "removed" && (c.name.starts_with("linux-image") || c.name == "kernel" || c.name == "kernel-core" || c.name == "linux")) {
            detail.push("a new kernel is used after the next reboot".into());
        }
        out.push(ev(start, "package", Level::Info, text, detail.join("\n")));
        i = j;
    }
    out
}

// ───────────────────────────── services ─────────────────────────────

/// `systemctl show '*.service'` blocks → services that started, were
/// restarted by systemd, stopped or failed after the boot settled.
/// `boot` is the Unix time of boot; the timestamps are microseconds after it.
pub fn service_events(text: &str, boot: i64) -> Vec<Event> {
    const GRACE_S: i64 = 180; // units started as part of booting are the boot, not a change
    let mut out = Vec::new();
    for block in text.split("\n\n") {
        let p: HashMap<&str, &str> = block.lines().filter_map(|l| l.split_once('=')).collect();
        let get = |k: &str| p.get(k).copied().unwrap_or("");
        let Some(name) = get("Id").strip_suffix(".service") else { continue };
        if name.starts_with("user@") || name.starts_with("user-runtime-dir@") || name.starts_with("systemd-") && name.contains('@') {
            continue;
        }
        let usec = |k: &str| get(k).parse::<i64>().unwrap_or(0) / 1_000_000;
        let (up, down) = (usec("ActiveEnterTimestampMonotonic"), usec("InactiveEnterTimestampMonotonic"));
        let restarts = get("NRestarts").parse::<u32>().unwrap_or(0);
        let oneshot = get("Type") == "oneshot";
        match get("ActiveState") {
            "failed" => {
                let status = get("ExecMainStatus");
                let why = match (get("Result"), status) {
                    ("", _) => String::new(),
                    (r, "" | "0") => format!(" ({r})"),
                    (r, s) => format!(" ({r}, exit status {s})"),
                };
                out.push(ev(boot + down.max(up), "service", Level::Bad, format!("service {name} failed{why}"), format!("journalctl -u {name} -e   shows why")));
            }
            "active" if !oneshot && up > GRACE_S => {
                if restarts > 0 {
                    out.push(ev(boot + up, "service", Level::Warn, format!("service {name} was restarted by systemd ({restarts}× since boot)"), "it exited or was killed and Restart= brought it back"));
                } else {
                    out.push(ev(boot + up, "service", Level::Info, format!("service {name} started"), ""));
                }
            }
            "inactive" if !oneshot && get("TriggeredBy").is_empty() && up > 0 && down > GRACE_S => {
                out.push(ev(boot + down, "service", Level::Info, format!("service {name} stopped"), ""));
            }
            _ => {}
        }
    }
    out
}

/// Boot times from `journalctl --list-boots`: the first timestamp on each line.
pub fn parse_list_boots(text: &str, offset: i64) -> Vec<i64> {
    let mut out = Vec::new();
    for l in text.lines() {
        let b = l.as_bytes();
        let hit = (0..b.len().saturating_sub(18)).find(|i| b[*i].is_ascii_digit() && b[i + 4] == b'-' && b[i + 7] == b'-' && b[i + 13] == b':');
        if let Some(t) = hit.and_then(|i| parse_timestamp(&l[i..i + 19], offset)) {
            out.push(t);
        }
    }
    out
}

// ───────────────────────────── configuration ─────────────────────────────

/// Paths whose change deserves a second look: access, name resolution,
/// what starts at boot, the firewall.
fn sensitive(path: &str) -> bool {
    ["sudoers", "/passwd", "/shadow", "/group", "ssh", "authorized_keys", "cron", "pam.d", "/hosts", "resolv.conf", "fstab", "nftables", "iptables", "firewalld", "ufw", "systemd/system", "netplan", "network/interfaces", "NetworkManager", "sysctl", "LaunchDaemons", "security/"]
        .iter()
        .any(|s| path.contains(s))
}

fn noise(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let p = path.to_string_lossy();
    matches!(name, "mtab" | "adjtime" | "ld.so.cache" | ".pwd.lock" | "printcap" | "subuid-" | "subgid-" | "passwd-" | "group-" | "shadow-" | "gshadow-")
        || name.ends_with('~')
        || name.ends_with(".swp")
        || ["/etc/alternatives", "/etc/ssl/certs", "/etc/ca-certificates", "/etc/pki/ca-trust/extracted", "/etc/cups", "/etc/lvm/archive", "/etc/lvm/backup", "/etc/apparmor.d/cache"].iter().any(|d| p.contains(d))
}

/// Files and directories under `root` modified since `since`: (mtime, path, is_dir).
pub fn scan_modified(root: &Path, since: i64, out: &mut Vec<(i64, String, bool)>, budget: &mut usize, depth: usize) {
    let Ok(rd) = std::fs::read_dir(root) else { return };
    for e in rd.flatten() {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let path = e.path();
        // Not following links: a link that was repointed is the change.
        let Ok(md) = std::fs::symlink_metadata(&path) else { continue };
        if noise(&path) {
            continue;
        }
        let mtime = md.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as i64);
        if mtime >= since {
            out.push((mtime, path.to_string_lossy().into_owned(), md.is_dir()));
        }
        if md.is_dir() && depth < 6 {
            scan_modified(&path, since, out, budget, depth + 1);
        }
    }
}

/// Modified files as events. Files written while packages were being
/// installed belong to that upgrade and are left out; many files changed in
/// one directory in the same minute become one line.
pub fn config_events(mut found: Vec<(i64, String, bool)>, package_times: &[(i64, i64)]) -> Vec<Event> {
    found.retain(|(t, _, _)| !package_times.iter().any(|(a, b)| *t >= a - 30 && *t <= b + 60));
    let parent = |p: &str| p.rsplit_once('/').map_or("", |x| x.0).to_string();
    // A directory whose own time changed without a file in it changing: something was removed or renamed.
    let files: Vec<(i64, String)> = found.iter().filter(|f| !f.2).map(|f| (f.0, f.1.clone())).collect();
    let mut out = Vec::new();
    for (t, dir, _) in found.iter().filter(|f| f.2) {
        if !files.iter().any(|(ft, fp)| parent(fp) == *dir && (ft - t).abs() <= 2) {
            let level = if sensitive(dir) { Level::Warn } else { Level::Info };
            out.push(ev(*t, "config", level, format!("{dir}: a file was removed, renamed or added"), ""));
        }
    }
    let mut groups: HashMap<(String, i64), Vec<(i64, String)>> = HashMap::new();
    for (t, p) in files {
        groups.entry((parent(&p), t / 60)).or_default().push((t, p));
    }
    for ((dir, _), mut g) in groups {
        g.sort();
        if g.len() >= 4 {
            let level = if g.iter().any(|(_, p)| sensitive(p)) { Level::Warn } else { Level::Info };
            let names: Vec<&str> = g.iter().map(|(_, p)| p.rsplit('/').next().unwrap_or(p)).collect();
            out.push(ev(g[0].0, "config", level, format!("{} files changed in {dir}", g.len()), names.join("\n")));
        } else {
            for (t, p) in g {
                let level = if sensitive(&p) { Level::Warn } else { Level::Info };
                out.push(ev(t, "config", level, format!("{p} changed"), ""));
            }
        }
    }
    out
}

// ───────────────────────────── logins and sudo ─────────────────────────────

/// sshd, sudo and su lines from the journal (`-o short-iso`) or from
/// auth.log / secure: who came in, and what was run as another user.
pub fn auth_events(text: &str, now: i64, offset: i64) -> Vec<Event> {
    let mut out: Vec<Event> = Vec::new();
    for l in text.lines() {
        // "<stamp> host program[pid]: message"
        let (at, rest) = match parse_timestamp(l, offset) {
            Some(t) => (t, l.split_once(' ').map_or("", |x| x.1)),
            None => match parse_syslog_stamp(l, now, offset) {
                Some(t) => (t, l.get(16..).unwrap_or("")),
                None => continue,
            },
        };
        let Some((_host, rest)) = rest.trim_start().split_once(' ') else { continue };
        let Some((prog, msg)) = rest.split_once(": ") else { continue };
        let prog = prog.split('[').next().unwrap_or(prog);
        let msg = msg.trim();
        let e = if prog == "sudo" {
            if let Some((user, fields)) = msg.split_once(" : ") {
                let field = |k: &str| fields.split(" ; ").find_map(|f| f.trim().strip_prefix(k)).unwrap_or("");
                let cmd = field("COMMAND=");
                if fields.contains("incorrect password") || fields.contains("NOT in sudoers") || fields.contains("command not allowed") {
                    let what = fields.split(" ; ").next().unwrap_or("").trim();
                    Some(ev(at, "sudo", Level::Warn, format!("sudo refused {}: {what}", user.trim()), if cmd.is_empty() { String::new() } else { format!("tried: {cmd}") }))
                } else if cmd.is_empty() {
                    None
                } else {
                    let target = field("USER=");
                    let who = if target.is_empty() || target == "root" { format!("{} ran", user.trim()) } else { format!("{} ran as {target}", user.trim()) };
                    let mut detail = Vec::new();
                    if !field("PWD=").is_empty() {
                        detail.push(format!("in {}", field("PWD=")));
                    }
                    if !field("TTY=").is_empty() {
                        detail.push(format!("on {}", field("TTY=")));
                    }
                    Some(ev(at, "sudo", Level::Info, format!("{who}: {cmd}"), detail.join(" · ")))
                }
            } else {
                None
            }
        } else if prog == "sshd" || prog == "sshd-session" {
            msg.strip_prefix("Accepted ").and_then(|m| {
                let mut f = m.split(' ');
                let method = f.next()?;
                let user = f.nth(1)?;
                let from = f.nth(1)?;
                let level = if user == "root" { Level::Warn } else { Level::Info };
                Some(ev(at, "login", level, format!("{user} logged in over SSH from {from} ({method})"), ""))
            })
        } else if prog == "su" {
            // "(to root) deploy on pts/0"
            msg.strip_prefix("(to ").and_then(|m| {
                let (target, rest) = m.split_once(") ")?;
                let user = rest.split(' ').next()?;
                Some(ev(at, "login", Level::Info, format!("{user} became {target} with su"), ""))
            })
        } else {
            None
        };
        let Some(e) = e else { continue };
        // The same command over and over (automation) is one line with a count.
        if let Some(last) = out.last_mut() {
            let base = last.text.split(" (×").next().unwrap_or("").to_string();
            if last.kind == e.kind && base == e.text && e.at - last.at < 3600 {
                let n = last.text.rsplit_once(" (×").and_then(|x| x.1.trim_end_matches(')').parse::<u32>().ok()).unwrap_or(1);
                last.text = format!("{base} (×{})", n + 1);
                last.at = e.at;
                continue;
            }
        }
        out.push(e);
    }
    out
}

// ───────────────────────────── collecting ─────────────────────────────

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(cmd).args(args).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

fn read(path: &str) -> Option<String> {
    std::fs::read(path).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// The end of a log that may be large.
fn read_tail(path: &str, max: u64) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    if len > max {
        f.seek(SeekFrom::Start(len - max)).ok()?;
    }
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    // Drop the line the seek landed in the middle of.
    Some(if len > max { text.split_once('\n').map_or(String::new(), |x| x.1.to_string()) } else { text })
}

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// Unix time at which the monotonic clock (systemd's timestamps) was zero.
fn monotonic_epoch() -> i64 {
    #[cfg(unix)]
    {
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        now_secs() - ts.tv_sec as i64
    }
    #[cfg(not(unix))]
    {
        now_secs() - sysinfo::System::uptime() as i64
    }
}

fn package_events(now: i64, offset: i64, notes: &mut Vec<String>) -> Vec<Event> {
    let mut out = Vec::new();
    let two = |base: &str| [read(&format!("{base}.1")), read(base)].into_iter().flatten().collect::<Vec<_>>().join("\n");
    let dpkg = two("/var/log/dpkg.log");
    if !dpkg.is_empty() {
        let runs = parse_apt_history(&two("/var/log/apt/history.log"), offset);
        out.extend(group_packages(parse_dpkg_log(&dpkg, offset), &runs, "dpkg"));
    }
    for (path, src) in [("/var/log/dnf.rpm.log", "dnf"), ("/var/log/yum.log", "yum")] {
        if let Some(t) = read_tail(path, 4 << 20) {
            out.extend(group_packages(parse_rpm_log(&t, now, offset), &[], src));
        }
    }
    if let Some(t) = read_tail("/var/log/zypp/history", 4 << 20) {
        out.extend(group_packages(parse_zypp_history(&t, offset), &[], "zypper"));
    }
    if let Some(t) = read_tail("/var/log/pacman.log", 4 << 20) {
        out.extend(group_packages(parse_pacman_log(&t, offset), &[], "pacman"));
    }
    if cfg!(target_os = "macos") {
        if let Some(t) = read("/Library/Receipts/InstallHistory.plist") {
            for c in parse_install_history(&t) {
                let via = if c.from.is_empty() { String::new() } else { format!(" ({})", c.from) };
                // "macOS 27.2.1" already carries its version.
                let version = if c.to.is_empty() || c.name.ends_with(&c.to) { String::new() } else { format!(" {}", c.to) };
                out.push(ev(c.at, "package", Level::Info, format!("installed {}{version}{via}", c.name), ""));
            }
        }
    }
    // Homebrew keeps no log; each installed version's receipt carries the time.
    let mut brew = Vec::new();
    for cellar in ["/opt/homebrew/Cellar", "/usr/local/Cellar", "/home/linuxbrew/.linuxbrew/Cellar"] {
        for formula in std::fs::read_dir(cellar).into_iter().flatten().flatten() {
            for version in std::fs::read_dir(formula.path()).into_iter().flatten().flatten() {
                let receipt = version.path().join("INSTALL_RECEIPT.json");
                let Some(at) = std::fs::metadata(&receipt).ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(UNIX_EPOCH).ok()) else { continue };
                brew.push(PkgChange { at: at.as_secs() as i64, action: "installed", name: formula.file_name().to_string_lossy().into_owned(), from: String::new(), to: version.file_name().to_string_lossy().into_owned() });
            }
        }
    }
    out.extend(group_packages(brew, &[], "brew"));
    if out.is_empty() && cfg!(target_os = "linux") {
        notes.push("no package log found (dpkg, dnf, zypper or pacman)".into());
    }
    out
}

fn auth_text(notes: &mut Vec<String>) -> String {
    if !cfg!(target_os = "linux") {
        return String::new();
    }
    let since = format!("--since=-{WINDOW_DAYS}d");
    let base = ["--no-pager", "-q", "-o", "short-iso", &since, "-n", "3000", "-t", "sudo", "-t", "sshd", "-t", "sshd-session", "-t", "su"];
    // Only the lines that matter: a bastion logs thousands of failed attempts a day.
    let mut grep = base.to_vec();
    grep.extend(["-g", r"Accepted |COMMAND=|incorrect password|NOT in sudoers|\(to "]);
    if let Some(t) = run("journalctl", &grep).filter(|t| !t.trim().is_empty()).or_else(|| run("journalctl", &base)) {
        if t.trim().is_empty() && !crate::util::is_root() {
            notes.push("logins and sudo: the journal shows nothing to this user (run as root, or join the adm / systemd-journal group)".into());
        }
        return t;
    }
    for path in ["/var/log/auth.log", "/var/log/secure"] {
        if let Some(t) = read_tail(path, 2 << 20) {
            return t;
        }
    }
    notes.push("logins and sudo: no journal and no auth.log readable (run as root)".into());
    String::new()
}

/// Everything, newest first. `kernel` are the events the kernel-log
/// collector already has: (Unix time, kind, text).
pub fn collect(kernel: &[(i64, &'static str, String)]) -> (Vec<Event>, Vec<String>) {
    let now = now_secs();
    let since = now - WINDOW_DAYS * 86_400;
    let offset = crate::util::utc_offset_secs();
    let mut notes = Vec::new();
    let mut out = package_events(now, offset, &mut notes);
    let package_times: Vec<(i64, i64)> = out.iter().map(|e| (e.at, e.at + 300)).collect();

    // Boots: this one from the clock, earlier ones from the journal.
    let boot = now - sysinfo::System::uptime() as i64;
    let kernel_version = sysinfo::System::kernel_version().unwrap_or_default();
    out.push(ev(boot, "boot", Level::Info, format!("system booted (kernel {kernel_version})"), ""));
    if cfg!(target_os = "linux") {
        for t in run("journalctl", &["--list-boots", "--no-pager", "-q"]).map(|t| parse_list_boots(&t, offset)).unwrap_or_default() {
            if (t - boot).abs() > 300 {
                out.push(ev(t, "boot", Level::Info, "system booted", ""));
            }
        }
        match run("systemctl", &["show", "*.service", "--no-pager", "-p", "Id", "-p", "Type", "-p", "ActiveState", "-p", "Result", "-p", "NRestarts", "-p", "ExecMainStatus", "-p", "TriggeredBy", "-p", "ActiveEnterTimestampMonotonic", "-p", "InactiveEnterTimestampMonotonic"]) {
            Some(t) => out.extend(service_events(&t, monotonic_epoch())),
            None => notes.push("services: systemctl not available".into()),
        }
    }

    let mut found = Vec::new();
    let roots: &[&str] = if cfg!(target_os = "macos") {
        &["/private/etc", "/Library/LaunchDaemons", "/Library/LaunchAgents"]
    } else if cfg!(windows) {
        &[]
    } else {
        &["/etc", "/var/spool/cron", "/usr/local/etc"]
    };
    let mut budget = 40_000;
    for r in roots {
        scan_modified(Path::new(r), since, &mut found, &mut budget, 0);
    }
    // Who may log in with a key is configuration too.
    // (On macOS /home is an automounter: listing it can hang for seconds.)
    let (homes, root_home) = if cfg!(target_os = "macos") { ("/Users", "/var/root") } else { ("/home", "/root") };
    for home in std::fs::read_dir(homes).into_iter().flatten().flatten().map(|e| e.path()).chain([std::path::PathBuf::from(root_home)]) {
        let keys = home.join(".ssh/authorized_keys");
        if let Some(t) = std::fs::metadata(&keys).ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(UNIX_EPOCH).ok()) {
            if t.as_secs() as i64 >= since {
                found.push((t.as_secs() as i64, keys.to_string_lossy().into_owned(), false));
            }
        }
    }
    out.extend(config_events(found, &package_times));

    out.extend(auth_events(&auth_text(&mut notes), now, offset));

    for (at, kind, text) in kernel {
        let level = if matches!(*kind, "OOM" | "IO" | "FS" | "HW" | "HUNG") { Level::Bad } else { Level::Warn };
        out.push(ev(*at, "kernel", level, format!("{kind}: {text}"), ""));
    }

    out.retain(|e| e.at >= since && e.at <= now + 3600);
    out.sort_by(|a, b| b.at.cmp(&a.at).then_with(|| a.text.cmp(&b.text)));
    out.dedup_by(|a, b| a.at == b.at && a.text == b.text);
    out.truncate(MAX_EVENTS);
    (out, notes)
}

fn kernel_events(kmsg: &Mutex<super::kmsg::KmsgStore>) -> Vec<(i64, &'static str, String)> {
    let Ok(k) = kmsg.lock() else { return Vec::new() };
    k.events.iter().map(|e| (e.at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64), e.kind, e.text.clone())).collect()
}

/// One synchronous collection (used by `vigil report`).
pub fn collect_once() -> (Vec<Event>, Vec<String>) {
    let kernel: Vec<(i64, &'static str, String)> = super::kmsg::read_existing().into_iter().map(|e| (e.at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64), e.kind, e.text)).collect();
    collect(&kernel)
}

/// Collects while the Timeline view is open (and once a minute after that);
/// `refresh` asks for a new pass right away.
pub fn spawn_worker(store: Arc<Mutex<TimelineStore>>, active: Arc<AtomicBool>, refresh: Arc<AtomicBool>, kmsg: Arc<Mutex<super::kmsg::KmsgStore>>) {
    crate::util::spawn_named("timeline", move || {
        let mut last: Option<Instant> = None;
        loop {
            let due = last.is_none_or(|t| t.elapsed() >= Duration::from_secs(60));
            if active.load(Ordering::Relaxed) && (due || refresh.swap(false, Ordering::Relaxed)) {
                let t0 = Instant::now();
                let (events, notes) = collect(&kernel_events(&kmsg));
                if let Ok(mut s) = store.lock() {
                    s.events = Arc::new(events);
                    s.notes = notes;
                    s.took = t0.elapsed();
                    s.updated = Some(Instant::now());
                    s.version += 1;
                }
                last = Some(Instant::now());
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-11-27 10:15:01 UTC
    const T: i64 = 1_795_774_501;

    #[test]
    fn dpkg_and_apt_become_one_line_per_run() {
        let dpkg = "2026-11-27 10:15:01 startup archives unpack\n2026-11-27 10:15:01 upgrade openssl:amd64 3.0.2-15 3.0.2-16\n2026-11-27 10:15:02 status half-configured openssl:amd64 3.0.2-15\n2026-11-27 10:15:03 upgrade libssl3:amd64 3.0.2-15 3.0.2-16\n2026-11-27 10:15:09 install nginx:amd64 <none> 1.24.0-2\n2026-11-27 12:00:00 remove telnet:amd64 0.17-44 <none>\n2026-11-27 12:00:01 purge telnet:amd64 0.17-44 <none>\n";
        let changes = parse_dpkg_log(dpkg, 0);
        assert_eq!(changes.len(), 4, "{changes:?}");
        assert_eq!(changes[0], PkgChange { at: T, action: "upgraded", name: "openssl".into(), from: "3.0.2-15".into(), to: "3.0.2-16".into() });
        assert_eq!((changes[2].action, changes[2].from.as_str(), changes[3].action), ("installed", "", "removed"));
        // Local time east of UTC is earlier in UTC.
        assert_eq!(parse_dpkg_log(dpkg, 3600)[0].at, T - 3600);

        let apt = "\nStart-Date: 2026-11-27  10:15:00\nCommandline: apt-get dist-upgrade\nRequested-By: deploy (1000)\nUpgrade: openssl:amd64 (3.0.2-15, 3.0.2-16)\nEnd-Date: 2026-11-27  10:15:10\n\nStart-Date: 2026-11-26  06:00:00\nCommandline: /usr/bin/unattended-upgrade\nEnd-Date: 2026-11-26  06:00:30\n";
        let runs = parse_apt_history(apt, 0);
        assert_eq!(runs.len(), 2);
        assert_eq!((runs[0].start, runs[0].end, runs[0].by.as_str()), (T - 1, T + 9, "deploy"));

        let events = group_packages(changes, &runs, "dpkg");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].text, "upgraded 2, installed 1 packages: openssl, libssl3, nginx (apt-get dist-upgrade, by deploy)");
        assert_eq!(events[0].detail.lines().count(), 3);
        assert!(events[0].detail.contains("upgraded openssl 3.0.2-15 → 3.0.2-16"));
        assert_eq!(events[1].text, "removed telnet 0.17-44 (dpkg)");
        // A kernel package says what it means for the running system.
        let k = group_packages(vec![PkgChange { at: T, action: "installed", name: "linux-image-6.8.0-50-generic".into(), from: String::new(), to: "6.8.0-50.51".into() }], &[], "dpkg");
        assert!(k[0].detail.contains("reboot"));
    }

    #[test]
    fn rpm_zypper_and_pacman_logs() {
        let dnf = "2026-11-27T10:15:01+0000 SUBDEBUG Upgrade: openssl-libs-1:3.0.7-27.el9.x86_64\n2026-11-27T10:15:02+0000 SUBDEBUG Upgraded: openssl-libs-1:3.0.7-25.el9.x86_64\n2026-11-27T10:15:03+0000 SUBDEBUG Installed: nginx-core-1.20.1-14.el9.x86_64\n2026-11-27T10:15:04+0000 SUBDEBUG Erase: telnet-0.17-85.el9.x86_64\n2026-11-27T10:15:05+0000 INFO --- logging initialized ---\n";
        let c = parse_rpm_log(dnf, T, 0);
        assert_eq!(c.len(), 3, "{c:?}");
        assert_eq!((c[0].action, c[0].name.as_str(), c[0].to.as_str()), ("upgraded", "openssl-libs", "1:3.0.7-27.el9"));
        assert_eq!((c[1].name.as_str(), c[2].action, c[2].from.as_str()), ("nginx-core", "removed", "0.17-85.el9"));
        let yum = parse_rpm_log("Nov 27 10:15:01 Updated: openssl-libs-1.0.2k-26.el7_9.x86_64\nNov 27 10:15:02 Erased: telnet-0.17-66.el7.x86_64\n", T + 100, 0);
        assert_eq!((yum.len(), yum[0].at, yum[0].action, yum[1].action), (2, T, "upgraded", "removed"));
        assert_eq!(split_nevra("python3-libs-3.9.18-3.el9_4.5.x86_64"), ("python3-libs".into(), "3.9.18-3.el9_4.5".into()));

        let z = parse_zypp_history("# comment\n2026-11-27 10:15:01|install|openssl|3.0.8-150500.5.42.1|x86_64|root@host|repo|abc|\n2026-11-27 10:15:02|remove |telnet|1.2-3|x86_64|root@host|\n2026-11-27 10:15:03|radd   |repo|\n", 0);
        assert_eq!((z.len(), z[0].name.as_str(), z[0].action, z[1].action, z[1].from.as_str()), (2, "openssl", "installed", "removed", "1.2-3"));

        let p = parse_pacman_log("[2026-11-27T10:15:01+0000] [PACMAN] Running 'pacman -Syu'\n[2026-11-27T10:15:01+0000] [ALPM] upgraded openssl (3.1.0-1 -> 3.2.0-1)\n[2026-11-27T10:15:02+0000] [ALPM] installed nginx (1.24.0-1)\n[2026-11-27T10:15:03+0000] [ALPM] removed telnet (0.17-1)\n", 0);
        assert_eq!(p.len(), 3);
        assert_eq!((p[0].from.as_str(), p[0].to.as_str(), p[1].to.as_str(), p[2].from.as_str()), ("3.1.0-1", "3.2.0-1", "1.24.0-1", "0.17-1"));
    }

    #[test]
    fn macos_install_history() {
        let xml = "<plist><array>\n<dict>\n<key>date</key>\n<date>2026-11-27T10:15:01Z</date>\n<key>displayName</key>\n<string>macOS 27.2.1</string>\n<key>displayVersion</key>\n<string>27.2.1</string>\n<key>processName</key>\n<string>softwareupdated</string>\n</dict>\n<dict>\n<key>date</key>\n<date>2026-11-20T08:00:00Z</date>\n<key>displayName</key>\n<string>Command Line Tools</string>\n<key>displayVersion</key>\n<string></string>\n</dict>\n</array></plist>";
        let c = parse_install_history(xml);
        assert_eq!(c.len(), 2);
        let unnamed = "<dict><key>date</key><date>2026-11-27T10:15:01Z</date><key>displayName</key><string>b1dc06d7-a23d-49bc-be8d-3ae4a18277dc</string></dict>";
        assert!(parse_install_history(unnamed).is_empty());
        assert_eq!((c[0].at, c[0].name.as_str(), c[0].to.as_str(), c[0].from.as_str()), (T, "macOS 27.2.1", "27.2.1", "softwareupdated"));
    }

    #[test]
    fn services_after_boot() {
        let show = "Type=notify\nNRestarts=0\nExecMainStatus=0\nResult=success\nId=nginx.service\nActiveState=active\nInactiveEnterTimestampMonotonic=0\nActiveEnterTimestampMonotonic=7200000000\nTriggeredBy=\n\nType=simple\nNRestarts=3\nResult=success\nId=api.service\nActiveState=active\nActiveEnterTimestampMonotonic=9000000000\n\nType=simple\nNRestarts=0\nExecMainStatus=203\nResult=exit-code\nId=backup.service\nActiveState=failed\nInactiveEnterTimestampMonotonic=5000000000\nActiveEnterTimestampMonotonic=0\n\nType=notify\nId=ssh.service\nActiveState=active\nActiveEnterTimestampMonotonic=12000000\n\nType=oneshot\nId=apt-daily.service\nActiveState=inactive\nTriggeredBy=apt-daily.timer\nInactiveEnterTimestampMonotonic=8000000000\nActiveEnterTimestampMonotonic=7999000000\n\nType=simple\nId=cups.service\nActiveState=inactive\nTriggeredBy=\nInactiveEnterTimestampMonotonic=6000000000\nActiveEnterTimestampMonotonic=20000000\n\nId=user@1000.service\nType=notify\nActiveState=active\nActiveEnterTimestampMonotonic=9900000000\n";
        let mut e = service_events(show, 1_000_000);
        e.sort_by_key(|x| x.at);
        let lines: Vec<(i64, Level, &str)> = e.iter().map(|x| (x.at - 1_000_000, x.level, x.text.as_str())).collect();
        assert_eq!(
            lines,
            [
                (5000, Level::Bad, "service backup failed (exit-code, exit status 203)"),
                (6000, Level::Info, "service cups stopped"),
                (7200, Level::Info, "service nginx started"),
                (9000, Level::Warn, "service api was restarted by systemd (3× since boot)"),
            ]
        );
    }

    #[test]
    fn boots_from_the_journal() {
        let text = " -1 3f6d2a8b9c0e4d1f8a7b6c5d4e3f2a1b Wed 2026-11-25 09:12:01 CET—Fri 2026-11-27 08:00:12 CET\n  0 9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d Fri 2026-11-27 10:15:01 CET—Fri 2026-11-27 12:00:00 CET\n";
        assert_eq!(parse_list_boots(text, 0), [T - 2 * 86_400 - 3780, T]);
        assert!(parse_list_boots("-- No entries --\n", 0).is_empty());
    }

    #[test]
    fn config_changes_are_grouped_and_package_writes_left_out() {
        let found = vec![
            (T, "/etc/nginx/nginx.conf".to_string(), false),
            (T, "/etc/nginx".to_string(), true), // the directory changed with its file: not a second line
            (T + 500, "/etc/ssh/sshd_config".to_string(), false),
            (T + 1000, "/etc/cron.d".to_string(), true), // a file was removed
            (T + 2000, "/etc/app/a.yml".to_string(), false),
            (T + 2001, "/etc/app/b.yml".to_string(), false),
            (T + 2002, "/etc/app/c.yml".to_string(), false),
            (T + 2003, "/etc/app/d.yml".to_string(), false),
            (T + 5000, "/etc/ld.so.conf.d/x.conf".to_string(), false), // written by a package upgrade
        ];
        let mut e = config_events(found, &[(T + 4990, T + 5010)]);
        e.sort_by_key(|x| x.at);
        let lines: Vec<(Level, &str)> = e.iter().map(|x| (x.level, x.text.as_str())).collect();
        assert_eq!(
            lines,
            [
                (Level::Info, "/etc/nginx/nginx.conf changed"),
                (Level::Warn, "/etc/ssh/sshd_config changed"),
                (Level::Warn, "/etc/cron.d: a file was removed, renamed or added"),
                (Level::Info, "4 files changed in /etc/app"),
            ]
        );
        assert_eq!(e[3].detail, "a.yml\nb.yml\nc.yml\nd.yml");
        assert!(noise(Path::new("/etc/ssl/certs/ca.pem")) && noise(Path::new("/etc/mtab")) && !noise(Path::new("/etc/hosts")));
    }

    #[test]
    fn scans_a_real_directory() {
        let dir = std::env::temp_dir().join(format!("vigil-timeline-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/app.conf"), "x").unwrap();
        std::fs::write(dir.join("notes~"), "x").unwrap();
        let (mut found, mut budget) = (Vec::new(), 100);
        scan_modified(&dir, now_secs() - 60, &mut found, &mut budget, 0);
        // (Windows separates with a backslash.)
        let names: Vec<&str> = found.iter().filter_map(|f| Path::new(&f.1).file_name()?.to_str()).collect();
        assert!(names.contains(&"app.conf") && names.contains(&"sub") && !names.contains(&"notes~"), "{names:?}");
        let (mut old, mut budget) = (Vec::new(), 100);
        scan_modified(&dir, now_secs() + 3600, &mut old, &mut budget, 0);
        assert!(old.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn logins_and_sudo() {
        let journal = "2026-11-27T10:15:01+0000 web1 sshd[812]: Accepted publickey for deploy from 10.0.0.5 port 51234 ssh2: ED25519 SHA256:abc\n2026-11-27T10:15:02+0000 web1 sshd[812]: pam_unix(sshd:session): session opened for user deploy(uid=1000) by (uid=0)\n2026-11-27T10:16:00+0000 web1 sudo[901]:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx\n2026-11-27T10:16:01+0000 web1 sudo[901]: pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=1000)\n2026-11-27T10:17:00+0000 web1 sudo[950]:   deploy : TTY=pts/0 ; PWD=/tmp ; USER=postgres ; COMMAND=/usr/bin/psql\n2026-11-27T10:18:00+0000 web1 sudo[960]:   guest : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow\n2026-11-27T10:19:00+0000 web1 su[970]: (to root) deploy on pts/0\n2026-11-27T10:20:00+0000 web1 sshd-session[990]: Accepted password for root from 203.0.113.7 port 40000 ssh2\n2026-11-27T10:21:00+0000 web1 sudo[991]:   ansible : TTY=unknown ; PWD=/ ; USER=root ; COMMAND=/bin/true\n2026-11-27T10:21:05+0000 web1 sudo[992]:   ansible : TTY=unknown ; PWD=/ ; USER=root ; COMMAND=/bin/true\n2026-11-27T10:21:09+0000 web1 sudo[993]:   ansible : TTY=unknown ; PWD=/ ; USER=root ; COMMAND=/bin/true\n";
        let e = auth_events(journal, T + 10_000, 0);
        let lines: Vec<(&str, Level, &str)> = e.iter().map(|x| (x.kind, x.level, x.text.as_str())).collect();
        assert_eq!(
            lines,
            [
                ("login", Level::Info, "deploy logged in over SSH from 10.0.0.5 (publickey)"),
                ("sudo", Level::Info, "deploy ran: /usr/bin/systemctl restart nginx"),
                ("sudo", Level::Info, "deploy ran as postgres: /usr/bin/psql"),
                ("sudo", Level::Warn, "sudo refused guest: 3 incorrect password attempts"),
                ("login", Level::Info, "deploy became root with su"),
                ("login", Level::Warn, "root logged in over SSH from 203.0.113.7 (password)"),
                ("sudo", Level::Info, "ansible ran: /bin/true (×3)"),
            ]
        );
        assert_eq!((e[0].at, e[1].detail.as_str(), e[3].detail.as_str(), e[6].at), (T, "in /home/deploy · on pts/0", "tried: /usr/bin/cat /etc/shadow", T + 368));
        // auth.log with classic stamps.
        let classic = auth_events("Nov 27 10:15:01 web1 sudo:   deploy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id\n", T + 60, 0);
        assert_eq!((classic.len(), classic[0].at, classic[0].text.as_str()), (1, T, "deploy ran: /usr/bin/id"));
    }

    /// The real thing on this machine: it must run, be sorted and know the boot.
    #[test]
    fn collects_on_this_machine() {
        let (events, notes) = collect(&[(now_secs() - 10, "OOM", "Out of memory: Killed process 42 (java)".to_string())]);
        assert!(events.windows(2).all(|w| w[0].at >= w[1].at), "newest first");
        assert!(events.iter().any(|e| e.kind == "boot" && e.text.starts_with("system booted")) || sysinfo::System::uptime() as i64 > WINDOW_DAYS * 86_400, "{notes:?}");
        let oom = events.iter().find(|e| e.kind == "kernel").expect("the kernel event is merged in");
        assert_eq!((oom.level, oom.text.as_str()), (Level::Bad, "OOM: Out of memory: Killed process 42 (java)"));
        assert!(events.iter().all(|e| KINDS.contains(&e.kind) && !e.text.is_empty()));
    }
}
