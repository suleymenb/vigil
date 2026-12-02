//! What breaks silently underneath a server: a bond running on one leg, a
//! RAID array that lost a disk, a filesystem the kernel remounted read-only,
//! a disk whose SMART counters are rising, an NFS server that stopped
//! answering, packets dropped before any socket saw them.
//!
//! Everything here is a small file under /proc (bonding, mdstat, mounts,
//! mountstats, softnet_stat) read every ten seconds, plus `smartctl` and
//! `zpool` where they are installed, every half hour. Linux only, apart
//! from SMART. The parsers are plain functions, tested on every OS.

#![allow(dead_code)] // parsers for other platforms are unit-tested on every OS

use std::collections::HashMap;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ───────────────────────────── bonding ─────────────────────────────

#[derive(Clone, Debug, Default, PartialEq)]
pub struct BondMember {
    pub name: String,
    pub up: bool,
    pub speed: String,
    pub failures: u32,
    pub aggregator: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Bond {
    pub name: String,
    /// "802.3ad", "active-backup", "balance-rr" …
    pub mode: String,
    pub up: bool,
    pub members: Vec<BondMember>,
    /// active-backup: the member carrying traffic.
    pub active: Option<String>,
    /// 802.3ad: the aggregator in use and the switch's MAC.
    pub aggregator: Option<u32>,
    pub partner: Option<String>,
    /// Empty when the bond is whole.
    pub problems: Vec<String>,
}

impl Bond {
    pub fn up_members(&self) -> usize {
        self.members.iter().filter(|m| m.up).count()
    }
}

/// One `/proc/net/bonding/<name>`.
pub fn parse_bond(name: &str, text: &str) -> Bond {
    let mut b = Bond { name: name.to_string(), ..Default::default() };
    let mut member: Option<BondMember> = None;
    let mut in_active_aggregator = false;
    for raw in text.lines() {
        let Some((k, v)) = raw.trim().split_once(':') else { continue };
        let v = v.trim();
        match (k.trim(), member.as_mut()) {
            ("Bonding Mode", _) => {
                b.mode = if v.contains("802.3ad") {
                    "802.3ad".into()
                } else {
                    // "fault-tolerance (active-backup)" → the name in brackets.
                    v.rsplit_once('(').map_or(v, |x| x.1.trim_end_matches(')')).to_string()
                }
            }
            ("Slave Interface", _) => {
                b.members.extend(member.take());
                member = Some(BondMember { name: v.to_string(), ..Default::default() });
            }
            ("MII Status", Some(m)) => m.up = v == "up",
            ("MII Status", None) => b.up = v == "up",
            ("Speed", Some(m)) => m.speed = v.replace(" Mbps", "M").replace("Unknown", "?"),
            ("Link Failure Count", Some(m)) => m.failures = v.parse().unwrap_or(0),
            ("Aggregator ID", Some(m)) => m.aggregator = v.parse().ok(),
            ("Aggregator ID", None) if in_active_aggregator => b.aggregator = v.parse().ok(),
            ("Active Aggregator Info", None) => in_active_aggregator = true,
            ("Partner Mac Address", None) => b.partner = Some(v.to_string()),
            ("Currently Active Slave", None) => b.active = Some(v.to_string()).filter(|s| s != "None"),
            _ => {}
        }
    }
    b.members.extend(member);

    let total = b.members.len();
    if !b.up {
        b.problems.push("the bond itself is down: no member has link".into());
    }
    for m in b.members.iter().filter(|m| !m.up) {
        b.problems.push(format!("{} has no link ({} of {total} members up)", m.name, b.up_members()));
    }
    if b.mode == "802.3ad" {
        if b.partner.as_deref() == Some("00:00:00:00:00:00") {
            b.problems.push("no LACP partner: the switch ports are not configured as an LACP group".into());
        }
        if let Some(agg) = b.aggregator {
            for m in b.members.iter().filter(|m| m.up && m.aggregator.is_some_and(|a| a != agg)) {
                b.problems.push(format!("{} has link but is outside the active aggregator: its switch port is not in the same LAG", m.name));
            }
        }
    }
    if total == 1 {
        b.problems.push("only one member: no redundancy".into());
    }
    b
}

// ───────────────────────────── md raid ─────────────────────────────

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Raid {
    pub name: String,
    pub level: String,
    /// Devices the array should have, and has.
    pub want: u32,
    pub have: u32,
    pub failed: Vec<String>,
    /// "recovery 12.6% finish=1.2min" while rebuilding.
    pub progress: Option<String>,
    pub problem: Option<String>,
}

/// `/proc/mdstat`.
pub fn parse_mdstat(text: &str) -> Vec<Raid> {
    let mut out: Vec<Raid> = Vec::new();
    for l in text.lines() {
        if let Some((name, rest)) = l.split_once(" : ").filter(|(n, _)| n.starts_with("md")) {
            let mut f = rest.split_whitespace();
            let state = f.next().unwrap_or("");
            let mut r = Raid { name: name.to_string(), ..Default::default() };
            for tok in f {
                if tok.starts_with("raid") || tok == "linear" || tok == "multipath" {
                    r.level = tok.to_string();
                } else if tok.contains("(F)") {
                    r.failed.push(tok.split('[').next().unwrap_or(tok).to_string());
                }
            }
            if state == "inactive" {
                r.problem = Some("inactive: the array did not assemble".into());
            }
            out.push(r);
        } else if let Some(r) = out.last_mut() {
            let t = l.trim();
            // "… [3/2] [UU_]"
            if let Some(counts) = t.split_whitespace().find(|w| w.starts_with('[') && w.contains('/') && w.ends_with(']')) {
                let mut n = counts.trim_matches(|c| c == '[' || c == ']').split('/').map(|x| x.parse::<u32>().unwrap_or(0));
                (r.want, r.have) = (n.next().unwrap_or(0), n.next().unwrap_or(0));
            }
            for word in ["recovery", "resync", "reshape", "check"] {
                if let Some(i) = t.find(&format!("{word} =")) {
                    let pct = t[i..].split_whitespace().nth(2).unwrap_or("");
                    let finish = t.split_whitespace().find(|w| w.starts_with("finish=")).unwrap_or("");
                    r.progress = Some(format!("{word} {pct} {finish}").trim().to_string());
                }
            }
        }
    }
    for r in &mut out {
        if r.problem.is_none() && (r.have < r.want || !r.failed.is_empty()) {
            let failed = if r.failed.is_empty() { String::new() } else { format!(", {} failed", r.failed.join(" ")) };
            let rebuild = r.progress.as_ref().filter(|p| !p.starts_with("check")).map_or(String::new(), |p| format!(", {p}"));
            r.problem = Some(format!("degraded: {} of {} devices{failed}{rebuild}", r.have, r.want));
        }
    }
    out
}

// ───────────────────────────── read-only filesystems ─────────────────────────────

/// Filesystems that /etc/fstab mounts read-write but that are read-only
/// now: the kernel does that after an I/O or metadata error
/// (`errors=remount-ro`). Returns (mount point, type).
pub fn readonly_mounts(mounts: &str, fstab: &str) -> Vec<(String, String)> {
    let has = |opts: &str, o: &str| opts.split(',').any(|x| x == o);
    let wanted_rw: HashMap<&str, bool> = fstab
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 4).then(|| (f[1], !has(f[3], "ro")))
        })
        .collect();
    mounts
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let real = f.len() >= 4 && matches!(f[2], "ext2" | "ext3" | "ext4" | "xfs" | "btrfs" | "f2fs" | "jfs" | "reiserfs");
            (real && has(f[3], "ro") && wanted_rw.get(f[1]) == Some(&true)).then(|| (f[1].to_string(), f[2].to_string()))
        })
        .collect()
}

// ───────────────────────────── NFS ─────────────────────────────

/// Cumulative counters of one NFS mount from `/proc/self/mountstats`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NfsRaw {
    pub export: String,
    pub mount: String,
    pub fstype: String,
    pub ops: u64,
    pub transmissions: u64,
    pub timeouts: u64,
    pub rtt_ms: u64,
    pub exe_ms: u64,
    pub sends: u64,
    pub recvs: u64,
}

pub fn parse_mountstats(text: &str) -> Vec<NfsRaw> {
    let mut out: Vec<NfsRaw> = Vec::new();
    let mut in_ops = false;
    for l in text.lines() {
        if let Some(rest) = l.strip_prefix("device ") {
            in_ops = false;
            // "server:/export mounted on /mnt with fstype nfs4 statvers=1.1"
            let Some((export, rest)) = rest.split_once(" mounted on ") else { continue };
            let Some((mount, rest)) = rest.split_once(" with fstype ") else { continue };
            let fstype = rest.split_whitespace().next().unwrap_or("");
            if fstype.starts_with("nfs") && fstype != "nfsd" {
                out.push(NfsRaw { export: export.to_string(), mount: mount.to_string(), fstype: fstype.to_string(), ..Default::default() });
            } else {
                // Not NFS: ignore its lines.
                out.push(NfsRaw::default());
            }
            continue;
        }
        let Some(cur) = out.last_mut().filter(|c| !c.fstype.is_empty()) else { continue };
        let t = l.trim();
        if let Some(x) = t.strip_prefix("xprt:") {
            // tcp: port bind_count connect_count connect_time idle_time sends recvs …
            // udp: port bind_count sends recvs …
            let f: Vec<&str> = x.split_whitespace().collect();
            let (s, r) = if f.first() == Some(&"udp") { (3, 4) } else { (6, 7) };
            cur.sends += f.get(s).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            cur.recvs += f.get(r).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        } else if t == "per-op statistics" {
            in_ops = true;
        } else if in_ops {
            // "READ: ops transmissions timeouts bytes_sent bytes_recv queue_ms rtt_ms execute_ms"
            let Some((_, nums)) = t.split_once(':') else { continue };
            let n: Vec<u64> = nums.split_whitespace().map(|v| v.parse().unwrap_or(0)).collect();
            if n.len() >= 8 {
                cur.ops += n[0];
                cur.transmissions += n[1];
                cur.timeouts += n[2];
                cur.rtt_ms += n[6];
                cur.exe_ms += n[7];
            }
        }
    }
    out.retain(|m| !m.fstype.is_empty());
    out
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct NfsMount {
    pub export: String,
    pub mount: String,
    pub fstype: String,
    pub ops_per_s: f64,
    /// Average round trip of a request to the server, and the time the
    /// caller waited in total (queueing included), ms.
    pub rtt_ms: f64,
    pub exe_ms: f64,
    pub retrans_per_s: f64,
    pub timeouts: u64,
    /// Requests went out and nothing came back in the last interval.
    pub silent: bool,
}

pub fn nfs_rates(prev: &NfsRaw, cur: &NfsRaw, dt: f64) -> NfsMount {
    let d = |a: u64, b: u64| a.saturating_sub(b) as f64;
    let ops = d(cur.ops, prev.ops);
    let retrans = d(cur.transmissions, prev.transmissions) - ops;
    NfsMount {
        export: cur.export.clone(),
        mount: cur.mount.clone(),
        fstype: cur.fstype.clone(),
        ops_per_s: ops / dt,
        rtt_ms: if ops > 0.0 { d(cur.rtt_ms, prev.rtt_ms) / ops } else { 0.0 },
        exe_ms: if ops > 0.0 { d(cur.exe_ms, prev.exe_ms) / ops } else { 0.0 },
        retrans_per_s: retrans.max(0.0) / dt,
        timeouts: cur.timeouts.saturating_sub(prev.timeouts),
        silent: cur.sends > prev.sends && cur.recvs == prev.recvs,
    }
}

// ───────────────────────────── SMART ─────────────────────────────

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SmartDisk {
    pub dev: String,
    pub model: String,
    pub passed: Option<bool>,
    pub temp_c: Option<i64>,
    /// "5 reallocated", "wear 93%", …
    pub notes: Vec<String>,
    pub problem: Option<String>,
}

/// The JSON of `smartctl -H -A -i -j /dev/X`.
pub fn parse_smart(dev: &str, json: &str) -> Option<SmartDisk> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let mut d = SmartDisk {
        dev: dev.trim_start_matches("/dev/").to_string(),
        model: v["model_name"].as_str().or(v["scsi_model_name"].as_str()).unwrap_or("").to_string(),
        passed: v["smart_status"]["passed"].as_bool(),
        temp_c: v["temperature"]["current"].as_i64(),
        ..Default::default()
    };
    // A virtual disk answers with neither a verdict nor attributes.
    if d.passed.is_none() && v["ata_smart_attributes"].is_null() && v["nvme_smart_health_information_log"].is_null() {
        return None;
    }
    let mut worn = false;
    for a in v["ata_smart_attributes"]["table"].as_array().into_iter().flatten() {
        let raw = a["raw"]["value"].as_u64().unwrap_or(0);
        let label = match a["id"].as_u64() {
            Some(5) => "reallocated sectors",
            Some(187) => "reported uncorrectable",
            Some(197) => "pending sectors",
            Some(198) => "offline uncorrectable",
            _ => continue,
        };
        if raw > 0 {
            d.notes.push(format!("{raw} {label}"));
            worn = true;
        }
    }
    let nvme = &v["nvme_smart_health_information_log"];
    if let Some(used) = nvme["percentage_used"].as_u64() {
        d.notes.push(format!("wear {used}%"));
        worn |= used >= 90;
    }
    if let Some(n) = nvme["media_errors"].as_u64().filter(|n| *n > 0) {
        d.notes.push(format!("{n} media errors"));
        worn = true;
    }
    let critical = nvme["critical_warning"].as_u64().unwrap_or(0) != 0;
    d.problem = if d.passed == Some(false) || critical {
        Some("SMART says this disk is failing: replace it".into())
    } else if worn {
        Some(format!("wearing out: {}", d.notes.join(", ")))
    } else {
        None
    };
    Some(d)
}

/// Pools that are not healthy, from `zpool status -x`: (pool, state).
pub fn parse_zpool_status(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut pool = String::new();
    for l in text.lines() {
        let t = l.trim();
        if let Some(p) = t.strip_prefix("pool:") {
            pool = p.trim().to_string();
        } else if let Some(s) = t.strip_prefix("state:") {
            if !pool.is_empty() && s.trim() != "ONLINE" {
                out.push((std::mem::take(&mut pool), s.trim().to_string()));
            }
        }
    }
    out
}

/// Packets dropped because a CPU's backlog queue was full, summed over
/// CPUs, from `/proc/net/softnet_stat` (hex columns: processed, dropped, …).
pub fn parse_softnet_dropped(text: &str) -> u64 {
    text.lines().filter_map(|l| l.split_whitespace().nth(1)).filter_map(|h| u64::from_str_radix(h, 16).ok()).sum()
}

// ───────────────────────────── collecting ─────────────────────────────

#[derive(Clone, Default)]
pub struct HostCheck {
    pub bonds: Vec<Bond>,
    pub raids: Vec<Raid>,
    pub readonly: Vec<(String, String)>,
    pub nfs: Vec<NfsMount>,
    pub smart: Vec<SmartDisk>,
    pub zfs: Vec<(String, String)>,
    pub softnet_drops_per_s: f64,
    /// Why something could not be checked.
    pub notes: Vec<String>,
    pub version: u64,
}

impl HostCheck {
    /// Every problem as (badge word, subject, description): for the header,
    /// the views and the report.
    pub fn problems(&self) -> Vec<(&'static str, String, String)> {
        let mut out = Vec::new();
        for b in &self.bonds {
            for p in &b.problems {
                out.push(("BOND", b.name.clone(), p.clone()));
            }
        }
        for r in &self.raids {
            if let Some(p) = &r.problem {
                out.push(("RAID", r.name.clone(), p.clone()));
            }
        }
        for (pool, state) in &self.zfs {
            out.push(("RAID", pool.clone(), format!("ZFS pool is {state}")));
        }
        for (mount, fs) in &self.readonly {
            out.push(("READONLY", mount.clone(), format!("{fs} is mounted read-only although /etc/fstab says read-write: the kernel remounted it after an error")));
        }
        for d in &self.smart {
            if let Some(p) = &d.problem {
                out.push(("SMART", d.dev.clone(), p.clone()));
            }
        }
        for n in &self.nfs {
            if n.silent {
                out.push(("NFS", n.mount.clone(), format!("{} is not answering: requests are waiting", n.export)));
            } else if n.timeouts > 0 || n.retrans_per_s > 0.0 {
                out.push(("NFS", n.mount.clone(), format!("{}: {} timeouts, {:.1} retransmits/s", n.export, n.timeouts, n.retrans_per_s)));
            }
        }
        out
    }
}

fn read(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(cmd).args(args).output().ok()?;
    // smartctl sets exit bits for a failing disk and still prints its JSON.
    (!o.stdout.is_empty()).then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// Whole disks worth asking: sd*, nvme*n*, hd*, vd* without partitions.
fn smart_candidates() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir("/sys/block")
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("sd") || n.starts_with("nvme") || n.starts_with("hd"))
        .map(|n| format!("/dev/{n}"))
        .collect();
    if cfg!(target_os = "macos") {
        v.push("/dev/disk0".into());
    }
    v.sort();
    v
}

fn collect_slow(notes: &mut Vec<String>) -> (Vec<SmartDisk>, Vec<(String, String)>) {
    let mut smart = Vec::new();
    let has = |cmd: &str| Command::new(cmd).arg("--version").output().is_ok();
    if has("smartctl") {
        for dev in smart_candidates() {
            // -n standby: don't spin up a sleeping disk for this.
            if let Some(d) = run("smartctl", &["-H", "-A", "-i", "-j", "-n", "standby", &dev]).and_then(|j| parse_smart(&dev, &j)) {
                smart.push(d);
            }
        }
        if smart.is_empty() && !crate::util::is_root() && !smart_candidates().is_empty() {
            notes.push("SMART: needs root".into());
        }
    } else if cfg!(target_os = "linux") && !smart_candidates().is_empty() {
        notes.push("SMART: install smartmontools to check the disks".into());
    }
    let zfs = if cfg!(unix) { run("zpool", &["status", "-x"]).map(|t| parse_zpool_status(&t)).unwrap_or_default() } else { Vec::new() };
    (smart, zfs)
}

/// One synchronous collection (used by `vigil report`): no rates.
pub fn collect_once() -> HostCheck {
    let mut c = HostCheck::default();
    collect_fast(&mut c, &mut HashMap::new(), &mut None);
    let (smart, zfs) = collect_slow(&mut c.notes);
    (c.smart, c.zfs) = (smart, zfs);
    c
}

fn collect_fast(c: &mut HostCheck, nfs_prev: &mut HashMap<String, NfsRaw>, softnet_prev: &mut Option<(Instant, u64)>) {
    if !cfg!(target_os = "linux") {
        return;
    }
    c.bonds = std::fs::read_dir("/proc/net/bonding")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            read(&e.path().to_string_lossy()).map(|t| parse_bond(&name, &t))
        })
        .collect();
    c.bonds.sort_by(|a, b| a.name.cmp(&b.name));
    c.raids = read("/proc/mdstat").map(|t| parse_mdstat(&t)).unwrap_or_default();
    c.readonly = match (read("/proc/mounts"), read("/etc/fstab")) {
        (Some(m), Some(f)) => readonly_mounts(&m, &f),
        _ => Vec::new(),
    };
    let now = Instant::now();
    let raws = read("/proc/self/mountstats").map(|t| parse_mountstats(&t)).unwrap_or_default();
    let dt = softnet_prev.map_or(10.0, |(t, _)| now.duration_since(t).as_secs_f64().max(0.5));
    c.nfs = raws.iter().map(|r| nfs_rates(nfs_prev.get(&r.mount).unwrap_or(r), r, dt)).collect();
    *nfs_prev = raws.into_iter().map(|r| (r.mount.clone(), r)).collect();
    if let Some(dropped) = read("/proc/net/softnet_stat").map(|t| parse_softnet_dropped(&t)) {
        c.softnet_drops_per_s = softnet_prev.map_or(0.0, |(_, p)| dropped.saturating_sub(p) as f64 / dt);
        *softnet_prev = Some((now, dropped));
    }
}

pub fn spawn_worker(store: Arc<Mutex<HostCheck>>) {
    crate::util::spawn_named("host-check", move || {
        let mut nfs_prev = HashMap::new();
        let mut softnet_prev = None;
        let mut slow_at: Option<Instant> = None;
        let (mut smart, mut zfs, mut slow_notes) = (Vec::new(), Vec::new(), Vec::new());
        loop {
            let mut c = HostCheck::default();
            collect_fast(&mut c, &mut nfs_prev, &mut softnet_prev);
            if slow_at.is_none_or(|t| t.elapsed() >= Duration::from_secs(1800)) {
                slow_notes.clear();
                (smart, zfs) = collect_slow(&mut slow_notes);
                slow_at = Some(Instant::now());
            }
            (c.smart, c.zfs, c.notes) = (smart.clone(), zfs.clone(), slow_notes.clone());
            if let Ok(mut s) = store.lock() {
                c.version = s.version + 1;
                *s = c;
            }
            std::thread::sleep(Duration::from_secs(10));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const LACP: &str = "Ethernet Channel Bonding Driver: v6.8.0\n\nBonding Mode: IEEE 802.3ad Dynamic link aggregation\nTransmit Hash Policy: layer3+4 (1)\nMII Status: up\nMII Polling Interval (ms): 100\n\n802.3ad info\nLACP active: on\nLACP rate: fast\nSystem MAC address: aa:bb:cc:dd:ee:ff\nActive Aggregator Info:\n\tAggregator ID: 1\n\tNumber of ports: 2\n\tActor Key: 15\n\tPartner Key: 32768\n\tPartner Mac Address: 00:11:22:33:44:55\n\nSlave Interface: eth0\nMII Status: up\nSpeed: 10000 Mbps\nDuplex: full\nLink Failure Count: 0\nPermanent HW addr: aa:bb:cc:dd:ee:01\nAggregator ID: 1\nActor Churn State: none\ndetails partner lacp pdu:\n    system mac address: 00:11:22:33:44:55\n\nSlave Interface: eth1\nMII Status: up\nSpeed: 10000 Mbps\nLink Failure Count: 3\nAggregator ID: 1\n";

    #[test]
    fn healthy_lacp_bond() {
        let b = parse_bond("bond0", LACP);
        assert_eq!((b.mode.as_str(), b.up, b.aggregator, b.partner.as_deref()), ("802.3ad", true, Some(1), Some("00:11:22:33:44:55")));
        assert_eq!(b.members.len(), 2);
        assert_eq!(b.members[0], BondMember { name: "eth0".into(), up: true, speed: "10000M".into(), failures: 0, aggregator: Some(1) });
        assert_eq!((b.members[1].failures, b.up_members()), (3, 2));
        assert!(b.problems.is_empty(), "{:?}", b.problems);
    }

    #[test]
    fn bond_problems() {
        // One leg lost link.
        let down = parse_bond("bond0", &LACP.replacen("Slave Interface: eth1\nMII Status: up", "Slave Interface: eth1\nMII Status: down", 1));
        assert_eq!(down.problems, ["eth1 has no link (1 of 2 members up)"]);
        // Link is up but the switch port isn't in the LAG: a different aggregator.
        let split = parse_bond("bond0", &LACP.replacen("Link Failure Count: 3\nAggregator ID: 1", "Link Failure Count: 3\nAggregator ID: 2", 1));
        assert_eq!(split.problems.len(), 1);
        assert!(split.problems[0].starts_with("eth1 has link but is outside the active aggregator"));
        // The switch doesn't speak LACP at all.
        let alone = parse_bond("bond0", &LACP.replace("Partner Mac Address: 00:11:22:33:44:55", "Partner Mac Address: 00:00:00:00:00:00"));
        assert!(alone.problems[0].starts_with("no LACP partner"));

        let ab = parse_bond("bond1", "Bonding Mode: fault-tolerance (active-backup)\nPrimary Slave: None\nCurrently Active Slave: eno1\nMII Status: up\n\nSlave Interface: eno1\nMII Status: up\nSpeed: 1000 Mbps\nLink Failure Count: 0\n\nSlave Interface: eno2\nMII Status: down\nSpeed: Unknown\nLink Failure Count: 1\n");
        assert_eq!((ab.mode.as_str(), ab.active.as_deref(), ab.members[1].speed.as_str()), ("active-backup", Some("eno1"), "?"));
        assert_eq!(ab.problems, ["eno2 has no link (1 of 2 members up)"]);
        let dead = parse_bond("bond2", "Bonding Mode: load balancing (round-robin)\nMII Status: down\n\nSlave Interface: eth5\nMII Status: down\n");
        assert_eq!((dead.mode.as_str(), dead.problems.len()), ("round-robin", 3));
    }

    #[test]
    fn mdstat() {
        let text = "Personalities : [raid1] [raid6] [raid5] [raid4]\nmd0 : active raid1 sdb1[1] sda1[0]\n      1046528 blocks super 1.2 [2/2] [UU]\n\nmd1 : active raid5 sdd1[3](F) sdc1[1] sdb1[0]\n      2093056 blocks super 1.2 level 5, 512k chunk, algorithm 2 [3/2] [UU_]\n      [==>..................]  recovery = 12.6% (132096/1046528) finish=1.2min speed=12000K/sec\n\nmd2 : active raid1 sdf1[1] sde1[0]\n      1046528 blocks super 1.2 [2/2] [UU]\n      [=>...................]  check =  8.0% (84000/1046528) finish=0.5min speed=30000K/sec\n\nmd3 : inactive sdg1[0](S)\n      1046528 blocks super 1.2\n\nunused devices: <none>\n";
        let r = parse_mdstat(text);
        assert_eq!(r.len(), 4);
        assert_eq!((r[0].name.as_str(), r[0].level.as_str(), r[0].want, r[0].have, r[0].problem.clone()), ("md0", "raid1", 2, 2, None));
        assert_eq!(r[1].problem.as_deref(), Some("degraded: 2 of 3 devices, sdd1 failed, recovery 12.6% finish=1.2min"));
        // A scrub is not a problem.
        assert_eq!((r[2].progress.as_deref(), r[2].problem.clone()), (Some("check 8.0% finish=0.5min"), None));
        assert_eq!(r[3].problem.as_deref(), Some("inactive: the array did not assemble"));
        assert!(parse_mdstat("Personalities : \nunused devices: <none>\n").is_empty());
    }

    #[test]
    fn readonly_only_where_fstab_wanted_readwrite() {
        let fstab = "# /etc/fstab\nUUID=aa / ext4 errors=remount-ro 0 1\nUUID=bb /data xfs defaults 0 2\nUUID=cc /archive ext4 ro,noatime 0 2\n/dev/sr0 /media iso9660 ro 0 0\n";
        let mounts = "/dev/sda1 / ext4 ro,relatime,errors=remount-ro 0 0\n/dev/sdb1 /data xfs rw,relatime 0 0\n/dev/sdc1 /archive ext4 ro,noatime 0 0\n/dev/loop3 /snap/core/1 squashfs ro,nodev 0 0\n/dev/sdd1 /mnt/usb ext4 ro 0 0\ntmpfs /run tmpfs rw 0 0\n";
        assert_eq!(readonly_mounts(mounts, fstab), [("/".to_string(), "ext4".to_string())]);
        assert!(readonly_mounts(&mounts.replace("ext4 ro,relatime", "ext4 rw,relatime"), fstab).is_empty());
    }

    #[test]
    fn nfs_mountstats() {
        let stats = |read: &str, sends: u64, recvs: u64| format!("device /dev/sda1 mounted on / with fstype ext4\ndevice filer1:/vol/data mounted on /mnt/data with fstype nfs4 statvers=1.1\n\topts:\trw,vers=4.2\n\tage:\t1000\n\txprt:\ttcp 0 0 1 0 0 {sends} {recvs} 0 5 0 2 0 0\n\tper-op statistics\n\t        NULL: 1 1 0 44 24 0 0 0 0\n\t        READ: {read}\n\t       WRITE: 50 50 0 8000 4000 10 100 120 0\ndevice sunrpc mounted on /var/lib/nfs/rpc_pipefs with fstype rpc_pipefs\n");
        let a = parse_mountstats(&stats("100 100 0 13600 6412345 5 250 260 0", 151, 151));
        assert_eq!(a.len(), 1);
        assert_eq!((a[0].export.as_str(), a[0].mount.as_str(), a[0].fstype.as_str()), ("filer1:/vol/data", "/mnt/data", "nfs4"));
        assert_eq!((a[0].ops, a[0].transmissions, a[0].timeouts, a[0].rtt_ms, a[0].exe_ms, a[0].sends), (151, 151, 0, 350, 380, 151));
        // Ten seconds later: 200 more reads, 4 of them sent twice, one timed out, 2 ms each.
        let b = parse_mountstats(&stats("300 304 1 40000 19000000 15 650 700 0", 355, 351));
        let m = nfs_rates(&a[0], &b[0], 10.0);
        assert_eq!((m.ops_per_s, m.rtt_ms, m.exe_ms, m.retrans_per_s, m.timeouts, m.silent), (20.0, 2.0, 2.2, 0.4, 1, false));
        // Requests go out, nothing comes back: the server is gone.
        let hung = nfs_rates(&b[0], &parse_mountstats(&stats("300 310 3 40000 19000000 15 650 700 0", 361, 351))[0], 10.0);
        assert!(hung.silent && hung.timeouts == 2 && hung.ops_per_s == 0.0);
    }

    #[test]
    fn smart_json() {
        let ok = r#"{"model_name":"Samsung SSD 870","smart_status":{"passed":true},"temperature":{"current":34},"ata_smart_attributes":{"table":[{"id":5,"name":"Reallocated_Sector_Ct","raw":{"value":0}},{"id":9,"raw":{"value":12000}},{"id":197,"raw":{"value":0}}]}}"#;
        let d = parse_smart("/dev/sda", ok).unwrap();
        assert_eq!((d.dev.as_str(), d.model.as_str(), d.passed, d.temp_c, d.problem.clone()), ("sda", "Samsung SSD 870", Some(true), Some(34), None));
        let worn = parse_smart("/dev/sdb", &ok.replace(r#""id":5,"name":"Reallocated_Sector_Ct","raw":{"value":0}"#, r#""id":5,"raw":{"value":8}"#)).unwrap();
        assert_eq!(worn.problem.as_deref(), Some("wearing out: 8 reallocated sectors"));
        let failing = parse_smart("/dev/sdc", &ok.replace("\"passed\":true", "\"passed\":false")).unwrap();
        assert!(failing.problem.unwrap().contains("failing"));
        let nvme = parse_smart("/dev/nvme0n1", r#"{"model_name":"WD SN850","smart_status":{"passed":true},"temperature":{"current":41},"nvme_smart_health_information_log":{"critical_warning":0,"percentage_used":93,"media_errors":0}}"#).unwrap();
        assert_eq!((nvme.notes.clone(), nvme.problem.as_deref()), (vec!["wear 93%".to_string()], Some("wearing out: wear 93%")));
        // A virtual disk has nothing to say; garbage is not a disk.
        assert!(parse_smart("/dev/vda", r#"{"smartctl":{"exit_status":4},"device":{"name":"/dev/vda"}}"#).is_none());
        assert!(parse_smart("/dev/sda", "not json").is_none());
    }

    #[test]
    fn zfs_softnet_and_the_problem_list() {
        assert!(parse_zpool_status("all pools are healthy\n").is_empty());
        let z = parse_zpool_status("  pool: tank\n state: DEGRADED\nstatus: One or more devices could not be used\n  pool: fast\n state: ONLINE\n");
        assert_eq!(z, [("tank".to_string(), "DEGRADED".to_string())]);
        assert_eq!(parse_softnet_dropped("0000a1b2 00000003 00000001 00000000\n00001000 0000000a 00000000\n"), 13);

        let mut c = HostCheck::default();
        assert!(c.problems().is_empty());
        c.bonds = vec![parse_bond("bond0", &LACP.replacen("Slave Interface: eth1\nMII Status: up", "Slave Interface: eth1\nMII Status: down", 1))];
        c.raids = parse_mdstat("md1 : active raid5 sdd1[3](F) sdc1[1] sdb1[0]\n      2093056 blocks [3/2] [UU_]\n");
        c.readonly = vec![("/".into(), "ext4".into())];
        c.zfs = z;
        c.nfs = vec![NfsMount { export: "filer1:/vol".into(), mount: "/mnt/data".into(), silent: true, ..Default::default() }];
        let words: Vec<&str> = c.problems().iter().map(|p| p.0).collect();
        assert_eq!(words, ["BOND", "RAID", "RAID", "READONLY", "NFS"]);
    }

    /// Runs for real on Linux CI: /proc/mounts and mountstats parse, nothing
    /// is flagged read-only on a healthy runner.
    #[test]
    fn collects_on_this_machine() {
        let c = collect_once();
        assert!(c.readonly.is_empty(), "{:?}", c.readonly);
        assert!(c.bonds.iter().all(|b| !b.name.is_empty()));
        assert!(c.softnet_drops_per_s == 0.0);
    }
}
