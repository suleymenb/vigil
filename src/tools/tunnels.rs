//! Tunnels: is the VPN really up, and does traffic flow both ways?
//!
//! "The tunnel is up but nothing gets through" is the classic. This reads
//! what the kernel knows: WireGuard peers (`wg show all dump`: last
//! handshake, bytes each way), IPsec security associations (`ip -s xfrm
//! state`: packets per direction, when each SA was last used) and the
//! kernel's IPsec error counters, and says which side to look at.
//!
//! Keys are never shown: the private and preshared keys of WireGuard and the
//! key material of an SA are dropped while parsing.

use std::collections::BTreeMap;
use std::process::Command;

use super::Tone;
use crate::util::{fmt_ago, fmt_bytes};

// ───────────────────────────── WireGuard ─────────────────────────────

#[derive(Clone, Debug, Default, PartialEq)]
pub struct WgPeer {
    /// First characters of the public key: enough to recognise it.
    pub key: String,
    pub endpoint: String,
    pub allowed: String,
    /// Unix time of the last handshake; 0 = never.
    pub handshake: i64,
    pub rx: u64,
    pub tx: u64,
    pub keepalive: u32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct WgIface {
    pub name: String,
    pub port: u16,
    pub peers: Vec<WgPeer>,
}

/// `wg show all dump`: tab-separated, one line per interface (5 fields) and
/// per peer (9 fields).
pub fn parse_wg_dump(text: &str) -> Vec<WgIface> {
    let mut out: Vec<WgIface> = Vec::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        match f.len() {
            // interface, private key, public key, listen port, fwmark
            5 => out.push(WgIface { name: f[0].to_string(), port: f[3].parse().unwrap_or(0), peers: Vec::new() }),
            // interface, public key, preshared key, endpoint, allowed ips, handshake, rx, tx, keepalive
            9 => {
                let peer = WgPeer {
                    key: format!("{}…", f[1].chars().take(8).collect::<String>()),
                    endpoint: f[3].to_string(),
                    allowed: f[4].to_string(),
                    handshake: f[5].parse().unwrap_or(0),
                    rx: f[6].parse().unwrap_or(0),
                    tx: f[7].parse().unwrap_or(0),
                    keepalive: f[8].parse().unwrap_or(0),
                };
                if let Some(i) = out.iter_mut().find(|i| i.name == f[0]) {
                    i.peers.push(peer);
                }
            }
            _ => {}
        }
    }
    out
}

/// What is wrong with a peer, if anything: (tone, text).
pub fn wg_verdict(p: &WgPeer, now: i64) -> (Tone, String) {
    if p.handshake == 0 {
        let why = if p.endpoint == "(none)" { "no endpoint is known: this side waits for the peer to connect first" } else { "wrong key on one side, the endpoint unreachable, or its UDP port filtered" };
        return (Tone::Bad, format!("never completed a handshake: {why}"));
    }
    let age = now - p.handshake;
    if p.tx > 0 && p.rx == 0 {
        return (Tone::Bad, "packets go out and nothing comes back: the far side drops them (allowed-ips, firewall) or has no route back".into());
    }
    // A tunnel carrying traffic rekeys every two minutes.
    if age > 180 {
        let hint = if p.keepalive > 0 { "with keepalive set, the peer is gone or the path is blocked" } else { "idle, or the peer is gone (set PersistentKeepalive to keep NAT mappings open)" };
        return (Tone::Warn, format!("last handshake {} ago: {hint}", fmt_ago(age)));
    }
    (Tone::Good, format!("handshake {} ago", fmt_ago(age)))
}

// ───────────────────────────── IPsec (xfrm) ─────────────────────────────

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sa {
    pub src: String,
    pub dst: String,
    pub proto: String,
    pub spi: String,
    pub mode: String,
    pub bytes: u64,
    pub packets: u64,
    /// "2026-11-27 10:15:01", or "-" when never used.
    pub added: String,
    pub used: String,
    pub replay_failed: u64,
}

/// `ip -s xfrm state`. Lines with key material (auth, enc, aead) are skipped.
pub fn parse_xfrm_state(text: &str) -> Vec<Sa> {
    let mut out: Vec<Sa> = Vec::new();
    for l in text.lines() {
        let t = l.trim();
        let w: Vec<&str> = t.split_whitespace().collect();
        if !l.starts_with(char::is_whitespace) && w.len() >= 4 && w[0] == "src" && w[2] == "dst" {
            out.push(Sa { src: w[1].to_string(), dst: w[3].to_string(), added: "-".into(), used: "-".into(), ..Default::default() });
            continue;
        }
        let Some(sa) = out.last_mut() else { continue };
        let after = |key: &str| w.iter().position(|x| *x == key).and_then(|i| w.get(i + 1)).copied();
        if w.first() == Some(&"proto") {
            sa.proto = after("proto").unwrap_or("").to_string();
            sa.spi = after("spi").unwrap_or("").split('(').next().unwrap_or("").to_string();
            sa.mode = after("mode").unwrap_or("").to_string();
        } else if t.ends_with("(packets)") {
            // "123456(bytes), 789(packets)"
            let num = |s: &str| s.split('(').next().and_then(|n| n.parse::<u64>().ok()).unwrap_or(0);
            sa.bytes = w.first().map_or(0, |s| num(s));
            sa.packets = w.get(1).map_or(0, |s| num(s));
        } else if w.first() == Some(&"add") {
            // "add 2026-11-27 10:15:01 use 2026-11-27 10:15:05" (use - when never)
            sa.added = w.get(1..3).map_or("-".into(), |x| x.join(" "));
            sa.used = match w.iter().position(|x| *x == "use") {
                Some(i) if w.get(i + 1) != Some(&"-") => w.get(i + 1..i + 3).map_or("-".into(), |x| x.join(" ")),
                _ => "-".into(),
            };
        } else if w.first() == Some(&"replay-window") && w.contains(&"failed") {
            sa.replay_failed = after("failed").and_then(|v| v.parse().ok()).unwrap_or(0);
        }
    }
    out
}

/// Non-zero counters of `/proc/net/xfrm_stat` with what they mean.
pub fn xfrm_errors(text: &str) -> Vec<(String, u64, &'static str)> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let (name, n) = (f.next()?, f.next()?.parse::<u64>().ok()?);
            let meaning = match name {
                "XfrmInNoStates" => "packets arrived for an SA this side doesn't have: the peer still uses an old SA (rekey lost, or this side restarted)",
                "XfrmInStateProtoError" => "decryption or authentication failed: keys or algorithms differ",
                "XfrmInStateSeqError" => "replayed or badly reordered packets",
                "XfrmInStateExpired" => "packets arrived for an expired SA",
                "XfrmInTmplMismatch" | "XfrmInNoPols" | "XfrmInPolBlock" => "decrypted packets did not match a policy: traffic selectors differ between the two sides",
                "XfrmOutNoStates" => "traffic matched a policy but no SA exists: the tunnel is not established",
                "XfrmOutPolBlock" | "XfrmOutPolError" => "outgoing packets blocked by policy",
                "XfrmInError" | "XfrmOutError" | "XfrmInBufferError" | "XfrmOutBundleGenError" => "internal errors (memory, bundle)",
                _ => return None,
            };
            (n > 0).then(|| (name.to_string(), n, meaning))
        })
        .collect()
}

fn one_way(from: &str, to: &str) -> String {
    format!("  packets flow {from} → {to} and nothing flows back: {to} drops them, has no route back into the tunnel, or its traffic selectors don't match")
}

/// SAs grouped into tunnels (both directions between two addresses), with a verdict each.
pub fn ipsec_report(sas: &[Sa], policies: usize) -> Vec<(Tone, String)> {
    let mut out = Vec::new();
    let mut pairs: BTreeMap<(String, String), Vec<&Sa>> = BTreeMap::new();
    for sa in sas {
        let key = if sa.src <= sa.dst { (sa.src.clone(), sa.dst.clone()) } else { (sa.dst.clone(), sa.src.clone()) };
        pairs.entry(key).or_default().push(sa);
    }
    if sas.is_empty() && policies > 0 {
        out.push((Tone::Bad, format!("{policies} IPsec policies are installed but there is no security association: IKE did not complete (check the IKE daemon's log: proposals, pre-shared key or certificate, peer reachable on UDP 500/4500)")));
    }
    for ((a, b), list) in pairs {
        let dir = |from: &str| list.iter().filter(|s| s.src == from).map(|s| (s.packets, s.bytes)).fold((0u64, 0u64), |x, y| (x.0 + y.0, x.1 + y.1));
        let (ab, ba) = (dir(&a), dir(&b));
        out.push((Tone::Head, format!("{a} <-> {b}  ({} SAs, {})", list.len(), list.first().map_or("", |s| s.mode.as_str()))));
        out.push((Tone::Normal, format!("  {a} → {b}: {} packets, {}", ab.0, fmt_bytes(ab.1))));
        out.push((Tone::Normal, format!("  {b} → {a}: {} packets, {}", ba.0, fmt_bytes(ba.1))));
        let verdict = match (ab.0 > 0, ba.0 > 0) {
            (true, true) => (Tone::Good, "  traffic flows in both directions".to_string()),
            (false, false) => (Tone::Warn, "  established, but no packet has used it yet: nothing is routed into the tunnel (check the traffic selectors and the routes)".to_string()),
            (true, false) => (Tone::Bad, one_way(&a, &b)),
            (false, true) => (Tone::Bad, one_way(&b, &a)),
        };
        out.push(verdict);
        let replay: u64 = list.iter().map(|s| s.replay_failed).sum();
        if replay > 0 {
            out.push((Tone::Warn, format!("  {replay} packets failed the replay check: reordering on the path (QoS, ECMP) or a duplicate SA")));
        }
    }
    out
}

// ───────────────────────────── running ─────────────────────────────

fn run_cmd(cmd: &str, args: &[&str]) -> Result<String, String> {
    match Command::new(cmd).args(args).output() {
        Ok(o) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout).into_owned()),
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).lines().next().unwrap_or("failed").trim().to_string()),
        Err(_) => Err(format!("{cmd} is not installed")),
    }
}

/// Tunnel-like interfaces from /sys: (name, kind, state, mtu).
fn tunnel_ifaces() -> Vec<(String, String, String, String)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir("/sys/class/net").into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let rd = |f: &str| std::fs::read_to_string(e.path().join(f)).unwrap_or_default();
        let devtype = rd("uevent").lines().find_map(|l| l.strip_prefix("DEVTYPE=").map(str::to_string)).unwrap_or_default();
        let kind = if matches!(devtype.as_str(), "wireguard" | "vxlan" | "geneve" | "gre" | "gretap" | "ipip" | "sit" | "ip6tnl" | "vti" | "xfrm") {
            devtype
        } else if e.path().join("tun_flags").exists() {
            "tun/tap".to_string()
        } else {
            continue;
        };
        out.push((name, kind, rd("operstate").trim().to_string(), rd("mtu").trim().to_string()));
    }
    out.sort();
    out
}

/// Everything about the tunnels on this host. Returns the number of problems found.
pub fn run(emit: &dyn Fn(Tone, String)) -> usize {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    let root = crate::util::is_root();
    let mut problems = 0;
    let mut found = false;

    let ifaces = tunnel_ifaces();
    if !ifaces.is_empty() {
        found = true;
        emit(Tone::Head, "Tunnel interfaces".into());
        for (name, kind, state, mtu) in &ifaces {
            emit(Tone::Normal, format!("  {name:<14} {kind:<10} {state:<8} MTU {mtu}"));
        }
        emit(Tone::Dim, "  a tunnel's MTU must fit inside the path: `vigil mtu HOST` through the tunnel shows the largest packet that passes".into());
    }

    // WireGuard
    match run_cmd("wg", &["show", "all", "dump"]) {
        Ok(text) => {
            let wg = parse_wg_dump(&text);
            for i in &wg {
                found = true;
                emit(Tone::Head, format!("WireGuard {}  (UDP {}, {} peers)", i.name, i.port, i.peers.len()));
                for p in &i.peers {
                    let (tone, verdict) = wg_verdict(p, now);
                    problems += usize::from(matches!(tone, Tone::Bad | Tone::Warn));
                    emit(Tone::Normal, format!("  peer {}  endpoint {}  allowed {}", p.key, p.endpoint, p.allowed));
                    emit(Tone::Normal, format!("    received {}, sent {}", fmt_bytes(p.rx), fmt_bytes(p.tx)));
                    emit(tone, format!("    {verdict}"));
                }
            }
        }
        Err(e) if ifaces.iter().any(|i| i.1 == "wireguard") => {
            emit(Tone::Warn, format!("WireGuard: {e}{}", if root { "" } else { " (the peers are only visible to root)" }));
        }
        Err(_) => {}
    }

    // IPsec
    if cfg!(target_os = "linux") {
        let state = run_cmd("ip", &["-s", "xfrm", "state"]);
        let policies = run_cmd("ip", &["xfrm", "policy"]).map(|t| t.lines().filter(|l| l.starts_with("src ")).count()).unwrap_or(0);
        match state {
            Ok(text) => {
                let sas = parse_xfrm_state(&text);
                if !sas.is_empty() || policies > 0 {
                    found = true;
                    emit(Tone::Head, format!("IPsec  ({} security associations, {policies} policies)", sas.len()));
                    for (tone, line) in ipsec_report(&sas, policies) {
                        problems += usize::from(matches!(tone, Tone::Bad | Tone::Warn));
                        emit(tone, line);
                    }
                } else if !root {
                    emit(Tone::Dim, "IPsec: security associations are only visible to root".into());
                }
            }
            Err(e) => emit(Tone::Dim, format!("IPsec: {e}")),
        }
        let errors = std::fs::read_to_string("/proc/net/xfrm_stat").map(|t| xfrm_errors(&t)).unwrap_or_default();
        if !errors.is_empty() {
            emit(Tone::Head, "IPsec error counters (since boot)".into());
            for (name, n, meaning) in errors {
                emit(Tone::Warn, format!("  {name} {n}: {meaning}"));
            }
        }
    }

    if !found {
        emit(Tone::Normal, "No tunnels here: no WireGuard, IPsec, VXLAN, GRE or tun/tap interface.".into());
    } else if problems == 0 {
        emit(Tone::Good, "Every tunnel has handshakes or traffic in both directions.".into());
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_795_774_501;

    #[test]
    fn wireguard_dump_never_keeps_keys() {
        let dump = format!(
            "wg0\tPRIVATEKEYAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\tPUBLICKEYBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\t51820\toff\nwg0\tpeerAAAAkeykeykeykeykeykeykeykeykeykeykeykey=\tPRESHAREDSECRETCCCCCCCCCCCCCCCCCCCCCCCCCCCC=\t203.0.113.9:51820\t10.8.0.2/32,192.168.50.0/24\t{}\t1048576\t2097152\t25\nwg0\tpeerBBBBkeykeykeykeykeykeykeykeykeykeykeykey=\t(none)\t(none)\t10.8.0.3/32\t0\t0\t0\toff\nwg1\tPRIVATEKEYDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=\tPUBLICKEYEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE=\t51821\toff\n",
            NOW - 40
        );
        let wg = parse_wg_dump(&dump);
        assert_eq!((wg.len(), wg[0].name.as_str(), wg[0].port, wg[0].peers.len(), wg[1].peers.len()), (2, "wg0", 51820, 2, 0));
        let p = &wg[0].peers[0];
        assert_eq!((p.key.as_str(), p.endpoint.as_str(), p.allowed.as_str(), p.rx, p.tx, p.keepalive), ("peerAAAA…", "203.0.113.9:51820", "10.8.0.2/32,192.168.50.0/24", 1048576, 2097152, 25));
        let shown = format!("{wg:?}");
        assert!(!shown.contains("PRIVATEKEY") && !shown.contains("PRESHAREDSECRET"), "keys must not be kept");
    }

    #[test]
    fn wireguard_verdicts() {
        let peer = |handshake: i64, rx: u64, tx: u64, endpoint: &str, keepalive: u32| WgPeer { handshake, rx, tx, endpoint: endpoint.into(), keepalive, ..Default::default() };
        let v = |p: WgPeer| wg_verdict(&p, NOW);
        assert_eq!(v(peer(NOW - 40, 100, 100, "1.2.3.4:51820", 25)), (Tone::Good, "handshake 40s ago".into()));
        let (t, text) = v(peer(0, 0, 500, "1.2.3.4:51820", 0));
        assert!(t == Tone::Bad && text.contains("never completed a handshake") && text.contains("UDP port"));
        assert!(v(peer(0, 0, 0, "(none)", 0)).1.contains("waits for the peer"));
        let (t, text) = v(peer(NOW - 60, 0, 9000, "1.2.3.4:51820", 25));
        assert!(t == Tone::Bad && text.contains("nothing comes back"));
        let (t, text) = v(peer(NOW - 900, 100, 100, "1.2.3.4:51820", 25));
        assert!(t == Tone::Warn && text.starts_with("last handshake 15m ago") && text.contains("peer is gone"));
        assert!(v(peer(NOW - 900, 100, 100, "1.2.3.4:51820", 0)).1.contains("PersistentKeepalive"));
    }

    const XFRM: &str = "src 203.0.113.1 dst 198.51.100.2\n\tproto esp spi 0xc1234567(3240314215) reqid 1(0x00000001) mode tunnel\n\treplay-window 0 seq 0x00000000 flag af-unspec (0x00100000)\n\taead rfc4106(gcm(aes)) 0xSECRETKEYMATERIAL00112233445566778899 (160 bits) 128\n\tanti-replay context: seq 0x0, oseq 0x1f4, bitmap 0x00000000\n\tlifetime config:\n\t  limit: soft (INF)(bytes), hard (INF)(bytes)\n\t  limit: soft (INF)(packets), hard (INF)(packets)\n\t  expire add: soft 3060(sec), hard 3600(sec)\n\t  expire use: soft 0(sec), hard 0(sec)\n\tlifetime current:\n\t  52000(bytes), 500(packets)\n\t  add 2026-11-27 10:15:01 use 2026-11-27 10:15:05\n\tstats:\n\t  replay-window 0 replay 0 failed 0\nsrc 198.51.100.2 dst 203.0.113.1\n\tproto esp spi 0xc7654321(3345367841) reqid 1(0x00000001) mode tunnel\n\tauth-trunc hmac(sha256) 0xANOTHERSECRET 128\n\tenc cbc(aes) 0xYETANOTHERSECRET\n\tlifetime current:\n\t  0(bytes), 0(packets)\n\t  add 2026-11-27 10:15:01 use -\n\tstats:\n\t  replay-window 0 replay 0 failed 3\n";

    #[test]
    fn ipsec_state_without_key_material() {
        let sas = parse_xfrm_state(XFRM);
        assert_eq!(sas.len(), 2);
        assert_eq!(sas[0], Sa { src: "203.0.113.1".into(), dst: "198.51.100.2".into(), proto: "esp".into(), spi: "0xc1234567".into(), mode: "tunnel".into(), bytes: 52000, packets: 500, added: "2026-11-27 10:15:01".into(), used: "2026-11-27 10:15:05".into(), replay_failed: 0 });
        assert_eq!((sas[1].packets, sas[1].used.as_str(), sas[1].replay_failed), (0, "-", 3));
        assert!(!format!("{sas:?}").contains("SECRET"));

        let lines = ipsec_report(&sas, 2);
        let text: Vec<&str> = lines.iter().map(|l| l.1.as_str()).collect();
        assert_eq!(text[0], "198.51.100.2 <-> 203.0.113.1  (2 SAs, tunnel)");
        assert!(text.contains(&"  203.0.113.1 → 198.51.100.2: 500 packets, 50.8K") || text.iter().any(|t| t.starts_with("  203.0.113.1 → 198.51.100.2: 500 packets")), "{text:?}");
        let bad = lines.iter().find(|l| l.0 == Tone::Bad).expect("one direction is silent");
        assert!(bad.1.contains("packets flow 203.0.113.1 → 198.51.100.2 and nothing flows back"), "{}", bad.1);
        assert!(lines.iter().any(|l| l.0 == Tone::Warn && l.1.contains("3 packets failed the replay check")));

        // Policies without any SA: IKE never came up.
        let none = ipsec_report(&[], 4);
        assert!(none[0].0 == Tone::Bad && none[0].1.contains("IKE did not complete"));
        assert!(ipsec_report(&[], 0).is_empty());
        // Both directions carry traffic.
        let mut both = sas.clone();
        both[1].packets = 480;
        assert!(ipsec_report(&both, 2).iter().any(|l| l.0 == Tone::Good));
    }

    #[test]
    fn ipsec_error_counters() {
        let e = xfrm_errors("XfrmInError                \t0\nXfrmInNoStates             \t12\nXfrmInStateProtoError      \t3\nXfrmOutNoStates            \t0\nXfrmAcquireError           \t9\n");
        assert_eq!(e.len(), 2);
        assert_eq!((e[0].0.as_str(), e[0].1), ("XfrmInNoStates", 12));
        assert!(e[1].2.contains("keys or algorithms differ"));
    }

    /// Runs for real: on a machine without tunnels it says so, and never fails.
    #[test]
    fn runs_on_this_machine() {
        let lines = std::sync::Mutex::new(Vec::new());
        let problems = run(&|tone, text| lines.lock().unwrap().push((tone, text)));
        let lines = lines.into_inner().unwrap();
        assert!(!lines.is_empty());
        assert!(lines.iter().all(|l| !l.1.contains("PRIVATE")));
        let _ = problems;
    }
}
