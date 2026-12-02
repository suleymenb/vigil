//! Flows: who is talking through this machine, and what does NAT do to it?
//!
//! The socket views show connections that end on this host. A router, a
//! firewall, a NAT gateway or a container host mostly carries traffic for
//! others, and that is only visible in the kernel's connection tracking
//! table. This reads it (`/proc/net/nf_conntrack`, or `conntrack -L`) twice,
//! two seconds apart, and shows the busiest sources, destinations and flows,
//! every address translation, and flows that never got an answer.
//!
//! Linux, as root. Byte counters need `net.netfilter.nf_conntrack_acct=1`;
//! without them flows are counted instead of measured.

use std::collections::HashMap;
use std::process::Command;
use std::time::{Duration, Instant};

use super::Tone;
use crate::util::{fmt_bytes, fmt_rate};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Flow {
    pub proto: String,
    /// TCP state ("ESTABLISHED"), empty for other protocols.
    pub state: String,
    pub src: String,
    pub dst: String,
    pub sport: u16,
    pub dport: u16,
    /// The reply direction as the kernel expects it: differs from the
    /// original when an address or port was translated.
    pub reply_src: String,
    pub reply_dst: String,
    pub reply_sport: u16,
    pub reply_dport: u16,
    /// Bytes in the original and the reply direction (0 without accounting).
    pub bytes_out: u64,
    pub bytes_back: u64,
    pub unreplied: bool,
}

impl Flow {
    pub fn bytes(&self) -> u64 {
        self.bytes_out + self.bytes_back
    }

    /// Source NAT: the reply is addressed to something other than the sender.
    pub fn snat(&self) -> Option<String> {
        (self.reply_dst != self.src || self.reply_dport != self.sport).then(|| format!("{}:{}", self.reply_dst, self.reply_dport))
    }

    /// Destination NAT: the reply comes from something other than the address that was called.
    pub fn dnat(&self) -> Option<String> {
        (self.reply_src != self.dst || self.reply_sport != self.dport).then(|| format!("{}:{}", self.reply_src, self.reply_sport))
    }

    fn key(&self) -> (String, String, String, u16, u16) {
        (self.proto.clone(), self.src.clone(), self.dst.clone(), self.sport, self.dport)
    }

    pub fn describe(&self) -> String {
        let mut s = format!("{} {}:{} → {}:{}", self.proto, self.src, self.sport, self.dst, self.dport);
        if let Some(to) = self.dnat() {
            s.push_str(&format!("  forwarded to {to}"));
        }
        if let Some(as_) = self.snat() {
            s.push_str(&format!("  leaves as {as_}"));
        }
        s
    }
}

/// One line of `/proc/net/nf_conntrack` or `conntrack -L`.
pub fn parse_flow(line: &str) -> Option<Flow> {
    let mut f = Flow::default();
    let mut tuple = 0; // 0 = original direction, 1 = reply
    let mut words = line.split_whitespace().peekable();
    // "ipv4 2 tcp 6 431999 ESTABLISHED …" (procfs) or "tcp 6 431999 ESTABLISHED …" (conntrack)
    let first = words.next()?;
    f.proto = if first.starts_with("ipv") {
        words.next()?;
        words.next()?.to_string()
    } else {
        first.to_string()
    };
    for w in words {
        if let Some((k, v)) = w.split_once('=') {
            match (k, tuple) {
                ("src", 0) if f.src.is_empty() => f.src = v.to_string(),
                ("src", _) => {
                    tuple = 1;
                    f.reply_src = v.to_string();
                }
                ("dst", 0) => f.dst = v.to_string(),
                ("dst", _) => f.reply_dst = v.to_string(),
                ("sport", 0) => f.sport = v.parse().unwrap_or(0),
                ("sport", _) => f.reply_sport = v.parse().unwrap_or(0),
                ("dport", 0) => f.dport = v.parse().unwrap_or(0),
                ("dport", _) => f.reply_dport = v.parse().unwrap_or(0),
                ("bytes", 0) => f.bytes_out = v.parse().unwrap_or(0),
                ("bytes", _) => f.bytes_back = v.parse().unwrap_or(0),
                _ => {}
            }
        } else if w == "[UNREPLIED]" {
            f.unreplied = true;
        } else if w.chars().all(|c| c.is_ascii_uppercase() || c == '_') && w.len() > 3 && f.src.is_empty() {
            f.state = w.to_string();
        }
    }
    (!f.src.is_empty() && !f.reply_src.is_empty()).then_some(f)
}

pub fn parse_table(text: &str) -> Vec<Flow> {
    text.lines().filter_map(parse_flow).collect()
}

/// The report: summary, busiest sources / destinations / flows, NAT, and
/// what got no answer. `prev` is the table `dt` seconds earlier, for rates.
pub fn report(prev: &[Flow], cur: &[Flow], dt: f64, filter: &str, limit: Option<(u64, u64)>) -> Vec<(Tone, String)> {
    let mut out = Vec::new();
    let needle = filter.trim().to_lowercase();
    let matches = |f: &Flow| needle.is_empty() || needle == "nat" && (f.snat().is_some() || f.dnat().is_some()) || f.describe().to_lowercase().contains(&needle);
    let flows: Vec<&Flow> = cur.iter().filter(|f| matches(f)).collect();
    let accounted = cur.iter().any(|f| f.bytes() > 0);

    let count = |p: &str| flows.iter().filter(|f| f.proto == p).count();
    let nat = flows.iter().filter(|f| f.snat().is_some() || f.dnat().is_some()).count();
    let unreplied = flows.iter().filter(|f| f.unreplied).count();
    let usage = limit.filter(|(_, max)| *max > 0).map_or(String::new(), |(n, max)| format!("  ·  table {n} of {max} ({:.0}%)", n as f64 / max as f64 * 100.0));
    let scope = if needle.is_empty() { String::new() } else { format!(" matching \"{}\"", filter.trim()) };
    out.push((Tone::Head, format!("{} flows{scope}: {} tcp, {} udp, {} other  ·  {nat} translated  ·  {unreplied} unanswered{usage}", flows.len(), count("tcp"), count("udp"), flows.len() - count("tcp") - count("udp"))));
    if let Some((n, max)) = limit.filter(|(n, max)| *max > 0 && *n as f64 >= *max as f64 * 0.8) {
        out.push((Tone::Warn, format!("the table is {:.0}% full: when it fills, new connections are dropped (raise net.netfilter.nf_conntrack_max)", n as f64 / max as f64 * 100.0)));
    }
    if !accounted && !cur.is_empty() {
        out.push((Tone::Dim, "byte counters are off, so flows are counted, not measured: sysctl -w net.netfilter.nf_conntrack_acct=1 (applies to new flows)".into()));
    }
    if flows.is_empty() {
        return out;
    }

    // Busiest sources and destinations.
    let top = |key: &dyn Fn(&Flow) -> String| -> Vec<(String, usize, u64)> {
        let mut m: HashMap<String, (usize, u64)> = HashMap::new();
        for f in &flows {
            let e = m.entry(key(f)).or_default();
            e.0 += 1;
            e.1 += f.bytes();
        }
        let mut v: Vec<(String, usize, u64)> = m.into_iter().map(|(k, (n, b))| (k, n, b)).collect();
        v.sort_by(|a, b| if accounted { b.2.cmp(&a.2) } else { b.1.cmp(&a.1) }.then_with(|| a.0.cmp(&b.0)));
        v.truncate(8);
        v
    };
    for (title, list) in [("Busiest sources", top(&|f| f.src.clone())), ("Busiest destinations", top(&|f| format!("{}:{} {}", f.dst, f.dport, f.proto)))] {
        out.push((Tone::Head, title.to_string()));
        for (who, n, bytes) in list {
            let volume = if accounted { format!("  {:>8}", fmt_bytes(bytes)) } else { String::new() };
            out.push((Tone::Normal, format!("  {who:<34} {n:>5} flows{volume}")));
        }
    }

    // What moves right now: bytes since the first reading.
    if accounted && !prev.is_empty() {
        let before: HashMap<_, u64> = prev.iter().map(|f| (f.key(), f.bytes())).collect();
        let mut live: Vec<(f64, &Flow)> = flows.iter().filter_map(|f| before.get(&f.key()).map(|b| (f.bytes().saturating_sub(*b) as f64 / dt, *f))).filter(|(r, _)| *r > 0.0).collect();
        live.sort_by(|a, b| b.0.total_cmp(&a.0));
        if !live.is_empty() {
            out.push((Tone::Head, "Busiest flows right now".into()));
            for (rate, f) in live.iter().take(10) {
                out.push((Tone::Normal, format!("  {:>10}  {}", fmt_rate(*rate), f.describe())));
            }
        }
    }

    // Address translation.
    let translated: Vec<&&Flow> = flows.iter().filter(|f| f.snat().is_some() || f.dnat().is_some()).collect();
    if !translated.is_empty() {
        out.push((Tone::Head, format!("Address translation ({} flows)", translated.len())));
        for f in translated.iter().take(if needle.is_empty() { 12 } else { 60 }) {
            out.push((Tone::Normal, format!("  {}", f.describe())));
        }
        if needle.is_empty() && translated.len() > 12 {
            out.push((Tone::Dim, format!("  … {} more: `flows nat` lists them, `flows 10.0.0.5` follows one address", translated.len() - 12)));
        }
    }

    // Destinations that never answer.
    let mut silent: HashMap<String, usize> = HashMap::new();
    for f in flows.iter().filter(|f| f.unreplied) {
        *silent.entry(format!("{}:{} {}", f.dst, f.dport, f.proto)).or_default() += 1;
    }
    let mut silent: Vec<(String, usize)> = silent.into_iter().filter(|(_, n)| *n >= 5).collect();
    silent.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    for (dst, n) in silent.iter().take(5) {
        out.push((Tone::Warn, format!("{n} flows to {dst} never got an answer: it is down, filtered, or the reply takes another path")));
    }

    // A filter lists the flows themselves.
    if !needle.is_empty() && needle != "nat" {
        out.push((Tone::Head, "Flows".into()));
        for f in flows.iter().take(60) {
            let state = if f.unreplied { "UNREPLIED".to_string() } else { f.state.clone() };
            let volume = if accounted { format!("  {} out, {} back", fmt_bytes(f.bytes_out), fmt_bytes(f.bytes_back)) } else { String::new() };
            out.push((if f.unreplied { Tone::Warn } else { Tone::Normal }, format!("  {}  {state}{volume}", f.describe())));
        }
    }
    out
}

fn read_table() -> Result<String, String> {
    if let Ok(t) = std::fs::read_to_string("/proc/net/nf_conntrack") {
        return Ok(t);
    }
    let tracking = std::path::Path::new("/proc/sys/net/netfilter/nf_conntrack_count").exists();
    match Command::new("conntrack").args(["-L", "-o", "extended"]).output() {
        Ok(o) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout).into_owned()),
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).lines().last().unwrap_or("conntrack failed").trim().to_string()),
        Err(_) if !crate::util::is_root() => Err("the connection tracking table is only readable by root".into()),
        // Newer kernels no longer list flows under /proc.
        Err(_) if tracking => Err("install the conntrack tool to read the table on this kernel (apt install conntrack · dnf install conntrack-tools)".into()),
        Err(_) => Err("no connection tracking here: nothing on this host does NAT or stateful filtering (the nf_conntrack module is not loaded)".into()),
    }
}

/// Read the table twice and report. Returns the number of flows.
pub fn run(filter: &str, emit: &dyn Fn(Tone, String)) -> Result<usize, String> {
    if !cfg!(target_os = "linux") {
        return Err("flows reads Linux connection tracking: run it on the router, firewall or container host".into());
    }
    let first = parse_table(&read_table()?);
    let t0 = Instant::now();
    let accounted = first.iter().any(|f| f.bytes() > 0);
    if accounted {
        emit(Tone::Dim, "measuring for two seconds…".into());
        std::thread::sleep(Duration::from_secs(2));
    }
    let cur = if accounted { parse_table(&read_table()?) } else { first.clone() };
    let num = |p: &str| std::fs::read_to_string(p).ok().and_then(|t| t.trim().parse::<u64>().ok());
    let limit = num("/proc/sys/net/netfilter/nf_conntrack_count").zip(num("/proc/sys/net/netfilter/nf_conntrack_max"));
    for (tone, line) in report(&first, &cur, t0.elapsed().as_secs_f64().max(0.5), filter, limit) {
        emit(tone, line);
    }
    Ok(cur.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = "ipv4     2 tcp      6 431999 ESTABLISHED src=10.0.0.5 dst=93.184.216.34 sport=51234 dport=443 packets=10 bytes=1500 src=93.184.216.34 dst=203.0.113.7 sport=443 dport=51234 packets=8 bytes=9000 [ASSURED] mark=0 zone=0 use=2\nipv4     2 udp      17 29 src=10.0.0.5 dst=8.8.8.8 sport=5353 dport=53 packets=1 bytes=70 [UNREPLIED] src=8.8.8.8 dst=203.0.113.7 sport=53 dport=5353 packets=0 bytes=0 mark=0 use=2\nipv4     2 tcp      6 100 SYN_SENT src=198.51.100.9 dst=203.0.113.7 sport=40000 dport=8080 packets=1 bytes=60 [UNREPLIED] src=172.17.0.2 dst=198.51.100.9 sport=80 dport=40000 packets=0 bytes=0 mark=0 use=2\nipv6     10 tcp      6 300 ESTABLISHED src=2001:db8::5 dst=2001:db8::9 sport=50000 dport=22 packets=5 bytes=500 src=2001:db8::9 dst=2001:db8::5 sport=22 dport=50000 packets=5 bytes=800 [ASSURED] mark=0 use=1\nipv4     2 icmp     1 20 src=10.0.0.5 dst=1.1.1.1 type=8 code=0 id=7 packets=1 bytes=84 src=1.1.1.1 dst=10.0.0.5 type=0 code=0 id=7 packets=1 bytes=84 mark=0 use=1\n";

    #[test]
    fn parses_both_formats_and_sees_nat() {
        let t = parse_table(TABLE);
        assert_eq!(t.len(), 5);
        let web = &t[0];
        assert_eq!((web.proto.as_str(), web.state.as_str(), web.src.as_str(), web.sport, web.dst.as_str(), web.dport), ("tcp", "ESTABLISHED", "10.0.0.5", 51234, "93.184.216.34", 443));
        assert_eq!((web.bytes_out, web.bytes_back, web.unreplied), (1500, 9000, false));
        // Leaves with the gateway's address: source NAT.
        assert_eq!((web.snat().as_deref(), web.dnat()), (Some("203.0.113.7:51234"), None));
        assert_eq!(web.describe(), "tcp 10.0.0.5:51234 → 93.184.216.34:443  leaves as 203.0.113.7:51234");
        // A published port: destination NAT to the container.
        let fwd = &t[2];
        assert_eq!((fwd.dnat().as_deref(), fwd.snat(), fwd.unreplied, fwd.state.as_str()), (Some("172.17.0.2:80"), None, true, "SYN_SENT"));
        assert_eq!(fwd.describe(), "tcp 198.51.100.9:40000 → 203.0.113.7:8080  forwarded to 172.17.0.2:80");
        // No translation on the IPv6 and ICMP flows.
        assert!(t[3].snat().is_none() && t[3].dnat().is_none() && t[4].snat().is_none() && t[4].dnat().is_none());
        assert_eq!((t[4].proto.as_str(), t[4].bytes()), ("icmp", 168));

        // `conntrack -L` drops the first two columns; without accounting there are no byte fields.
        let c = parse_flow("tcp      6 431999 ESTABLISHED src=10.0.0.5 dst=93.184.216.34 sport=51234 dport=443 src=93.184.216.34 dst=10.0.0.5 sport=443 dport=51234 [ASSURED] mark=0 use=1").unwrap();
        assert_eq!((c.proto.as_str(), c.state.as_str(), c.bytes(), c.snat(), c.dnat()), ("tcp", "ESTABLISHED", 0, None, None));
        assert!(parse_flow("conntrack v1.4.6 (conntrack-tools): 5 flow entries have been shown.").is_none());
        assert!(parse_flow("").is_none());
    }

    #[test]
    fn report_shows_talkers_rates_nat_and_silence() {
        let prev = parse_table(TABLE);
        // Two seconds later the web flow moved 20 kB more; five more unanswered DNS queries appeared.
        let mut text = TABLE.replace("bytes=9000", "bytes=29000");
        for i in 0..5 {
            text.push_str(&format!("ipv4     2 udp      17 29 src=10.0.0.{} dst=8.8.8.8 sport=4000 dport=53 packets=1 bytes=70 [UNREPLIED] src=8.8.8.8 dst=10.0.0.{} sport=53 dport=4000 packets=0 bytes=0 mark=0 use=2\n", 20 + i, 20 + i));
        }
        let cur = parse_table(&text);
        let lines = report(&prev, &cur, 2.0, "", Some((9000, 10000)));
        let all: Vec<&str> = lines.iter().map(|l| l.1.as_str()).collect();
        assert_eq!(all[0], "10 flows: 3 tcp, 6 udp, 1 other  ·  3 translated  ·  7 unanswered  ·  table 9000 of 10000 (90%)");
        assert!(lines[1].0 == Tone::Warn && all[1].contains("90% full"));
        let after = |title: &str| all.iter().position(|l| *l == title).map(|i| all[i + 1]).unwrap_or("");
        assert!(after("Busiest sources").trim_start().starts_with("10.0.0.5") && after("Busiest sources").contains("3 flows"), "{}", after("Busiest sources"));
        assert!(after("Busiest destinations").contains("93.184.216.34:443 tcp"));
        assert!(after("Busiest flows right now").contains("10.0.0.5:51234 → 93.184.216.34:443"), "{all:?}");
        assert!(all.iter().any(|l| l.starts_with("Address translation (3 flows)")));
        assert!(lines.iter().any(|l| l.0 == Tone::Warn && l.1.starts_with("6 flows to 8.8.8.8:53 udp never got an answer")));

        // A filter narrows everything and lists the flows.
        let one = report(&prev, &cur, 2.0, "198.51.100.9", None);
        assert!(one[0].1.starts_with("1 flows matching \"198.51.100.9\": 1 tcp"));
        assert!(one.iter().any(|l| l.0 == Tone::Warn && l.1.contains("forwarded to 172.17.0.2:80") && l.1.contains("UNREPLIED")));
        assert_eq!(report(&prev, &cur, 2.0, "nat", None)[0].1.split(':').next(), Some("3 flows matching \"nat\""));

        // Without byte counters: counted, not measured, and it says how to switch them on.
        let plain = parse_table(&TABLE.replace(" bytes=", " x="));
        let lines = report(&[], &plain, 2.0, "", None);
        assert!(lines.iter().any(|l| l.0 == Tone::Dim && l.1.contains("nf_conntrack_acct=1")));
        assert!(!lines.iter().any(|l| l.1 == "Busiest flows right now"));
        assert_eq!(report(&[], &[], 2.0, "", None).len(), 1);
    }
}
