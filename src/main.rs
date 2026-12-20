// wireguard-manager-rust: kernel WireGuard manager with colorful English TUI.
// Zero external crates. Data path = Linux kernel WireGuard via wg/wg-quick.
mod x25519;

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const VERSION: &str = "0.1.0";
const MARKER: &str = "wireguard-manager-rust";

// ---------- colors ----------
fn color() -> bool { env::var("WGM_NO_COLOR").is_err() }
fn c(code: &str, s: &str) -> String {
    if color() { format!("\x1b[{}m{}\x1b[0m", code, s) } else { s.to_string() }
}
fn cyan(s: &str) -> String { c("1;36", s) }
fn green(s: &str) -> String { c("1;32", s) }
fn yellow(s: &str) -> String { c("1;33", s) }
fn red(s: &str) -> String { c("1;31", s) }
fn magenta(s: &str) -> String { c("1;35", s) }
fn dim(s: &str) -> String { c("2", s) }
fn bold(s: &str) -> String { c("1", s) }

// ---------- env / paths ----------
fn dry_run() -> bool { env::var("WGM_DRY_RUN").map(|v| v == "1").unwrap_or(false) }
fn is_root() -> bool {
    fs::read_to_string("/proc/self/status").map(|s| {
        s.lines().any(|l| l.starts_with("Uid:") && l.split_whitespace().nth(1) == Some("0"))
    }).unwrap_or(false)
}
fn state_dir() -> PathBuf {
    if let Ok(d) = env::var("WGM_STATE_DIR") { return PathBuf::from(d); }
    if is_root() { PathBuf::from("/etc/wireguard-manager") }
    else {
        let home = env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join(".config/wireguard-manager")
    }
}
fn wg_dir() -> PathBuf {
    if let Ok(d) = env::var("WGM_WG_DIR") { return PathBuf::from(d); }
    if env::var("WGM_STATE_DIR").is_ok() { return state_dir().join("wireguard"); }
    PathBuf::from("/etc/wireguard")
}
fn systemd_dir() -> PathBuf {
    if let Ok(d) = env::var("WGM_SYSTEMD_DIR") { return PathBuf::from(d); }
    if env::var("WGM_STATE_DIR").is_ok() { return state_dir().join("systemd"); }
    PathBuf::from("/etc/systemd/system")
}
fn sysctl_file() -> PathBuf {
    if let Ok(d) = env::var("WGM_SYSCTL_FILE") { return PathBuf::from(d); }
    if env::var("WGM_STATE_DIR").is_ok() { return state_dir().join("99-wireguard-manager.conf"); }
    PathBuf::from("/etc/sysctl.d/99-wireguard-manager.conf")
}
fn state_file() -> PathBuf { state_dir().join("state.txt") }
fn forward_sysctl_file() -> PathBuf {
    if env::var("WGM_STATE_DIR").is_ok() { state_dir().join("99-wireguard-manager-forward.conf") }
    else { PathBuf::from("/etc/sysctl.d/99-wireguard-manager-forward.conf") }
}
/// Read a sysctl value. Test hook: WGM_FAKE_SYSCTL="key=value;key=value".
fn sysctl_get(key: &str) -> Option<String> {
    if let Ok(fake) = env::var("WGM_FAKE_SYSCTL") {
        for entry in fake.split(';') {
            if let Some((k, v)) = entry.split_once('=') {
                if k.trim() == key { return Some(v.trim().to_string()); }
            }
        }
    }
    run_capture("sysctl", &["-n", key]).map(|v| v.trim().to_string())
}
fn now_epoch() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

// ---------- base64 ----------
const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
fn b64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        out.push(B64[(b[0] >> 2) as usize] as char);
        out.push(B64[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 { B64[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64[(b[2] & 63) as usize] as char } else { '=' });
    }
    out
}
fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    }
    buf
}
fn gen_keypair() -> (String, String) {
    // Prefer wg genkey when available (canonical), else pure-Rust X25519.
    if let Some(privk) = run_capture("wg", &["genkey"]) {
        let privk = privk.trim().to_string();
        if privk.len() == 44 {
            if let Some(pubk) = run_capture_stdin("wg", &["pubkey"], &privk) {
                return (privk, pubk.trim().to_string());
            }
        }
    }
    let mut raw = random_bytes(32);
    raw[0] &= 248; raw[31] &= 63; raw[31] |= 64;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    let pubk = x25519::public_from_private(&arr);
    (b64_encode(&raw), b64_encode(&pubk))
}
fn gen_psk() -> String { b64_encode(&random_bytes(32)) }

// ---------- command running ----------
fn run_capture(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).output().ok()?;
    if out.status.success() { Some(String::from_utf8_lossy(&out.stdout).to_string()) } else { None }
}
fn run_capture_stdin(cmd: &str, args: &[&str], input: &str) -> Option<String> {
    let mut child = Command::new(cmd).args(args)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().ok()?;
    child.stdin.as_mut()?.write_all(input.as_bytes()).ok()?;
    let out = child.wait_with_output().ok()?;
    if out.status.success() { Some(String::from_utf8_lossy(&out.stdout).to_string()) } else { None }
}
/// Run a system-changing command. In dry-run, only print it.
fn run_cmd(cmd: &str, args: &[&str]) -> bool {
    if dry_run() {
        println!("{} {} {}", dim("[dry-run]"), cmd, args.join(" "));
        return true;
    }
    match Command::new(cmd).args(args).status() {
        Ok(s) => s.success(),
        Err(e) => { eprintln!("{} {}: {}", red("Failed to run"), cmd, e); false }
    }
}
fn run_shell(script: &str) -> bool { run_cmd("sh", &["-c", script]) }
fn which(cmd: &str) -> bool {
    env::var("PATH").unwrap_or_default().split(':')
        .any(|d| Path::new(d).join(cmd).exists())
}

// ---------- data model ----------
#[derive(Clone, Default)]
struct Iface {
    name: String,
    port: u16,
    subnet4: String,      // 10.8.0.0/24
    server4: String,      // 10.8.0.1
    ipv6: bool,
    subnet6: String,      // fd00:8::/64
    server6: String,      // fd00:8::1
    dns: String,
    mtu: u32,             // 0 = auto (wg-quick default)
    keepalive: u32,
    allowed_ips: String,  // client-side default
    preshared: bool,
    table: String,        // auto / off / number
    save_config: bool,
    endpoint: String,     // public host clients connect to
    egress: String,       // outgoing interface for NAT
    privkey: String,
    pubkey: String,
    prev_ip_forward: String,
}
#[derive(Clone, Default)]
struct Client {
    iface: String,
    name: String,
    ip4: String,
    ip6: String,
    privkey: String,
    pubkey: String,
    psk: String,
    enabled: bool,
    created: i64,
    expire_days: u64,     // 0 = unlimited
    quota_gb: f64,        // 0 = unlimited
    used_rx: u64,         // accumulated bytes received by server from client (upload)
    used_tx: u64,         // accumulated bytes sent by server to client (download)
    last_rx: u64,         // last raw wg counter
    last_tx: u64,
    last_handshake: i64,
    disabled_reason: String,
}
#[derive(Clone, Default)]
struct Forward {
    iface: String,
    ext_port: u16,
    client_ip: String,
    int_port: u16,
    proto: String, // tcp/udp/both
}
#[derive(Default)]
struct State {
    ifaces: Vec<Iface>,
    clients: Vec<Client>,
    forwards: Vec<Forward>,
    tuning_applied: bool,
    orig_ip_forward: String,   // recorded before first change, restored when last iface removed
    orig_ip6_forward: String,
    tuning_prev: Vec<(String, String)>, // live sysctl values before speed tuning
}

fn esc(s: &str) -> String { s.replace('|', "%7C").replace('\n', " ") }
fn unesc(s: &str) -> String { s.replace("%7C", "|") }

fn save_state(st: &State) -> io::Result<()> {
    let dir = state_dir();
    fs::create_dir_all(&dir)?;
    let mut out = String::new();
    out.push_str(&format!("# {} state v1 - contains private keys, keep secret\n", MARKER));
    out.push_str(&format!("tuning|{}\n", if st.tuning_applied { 1 } else { 0 }));
    if !st.orig_ip_forward.is_empty() || !st.orig_ip6_forward.is_empty() {
        out.push_str(&format!("origforward|{}|{}\n", esc(&st.orig_ip_forward), esc(&st.orig_ip6_forward)));
    }
    for (k, v) in &st.tuning_prev {
        out.push_str(&format!("tuningprev|{}|{}\n", esc(k), esc(v)));
    }
    for i in &st.ifaces {
        out.push_str(&format!("iface|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
            esc(&i.name), i.port, esc(&i.subnet4), esc(&i.server4), i.ipv6 as u8,
            esc(&i.subnet6), esc(&i.server6), esc(&i.dns), i.mtu, i.keepalive,
            esc(&i.allowed_ips), i.preshared as u8, esc(&i.table), i.save_config as u8,
            esc(&i.endpoint), esc(&i.egress), esc(&i.privkey), esc(&i.pubkey)));
        out.push_str(&format!("ifaceprev|{}|{}\n", esc(&i.name), esc(&i.prev_ip_forward)));
    }
    for cl in &st.clients {
        out.push_str(&format!("client|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
            esc(&cl.iface), esc(&cl.name), esc(&cl.ip4), esc(&cl.ip6),
            esc(&cl.privkey), esc(&cl.pubkey), esc(&cl.psk), cl.enabled as u8,
            cl.created, cl.expire_days, cl.quota_gb, cl.used_rx, cl.used_tx,
            cl.last_rx, cl.last_tx, cl.last_handshake, esc(&cl.disabled_reason)));
    }
    for f in &st.forwards {
        out.push_str(&format!("forward|{}|{}|{}|{}|{}\n",
            esc(&f.iface), f.ext_port, esc(&f.client_ip), f.int_port, esc(&f.proto)));
    }
    let path = state_file();
    fs::write(&path, out)?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    Ok(())
}

fn load_state() -> State {
    let mut st = State::default();
    let content = match fs::read_to_string(state_file()) { Ok(c) => c, Err(_) => return st };
    parse_state(&content, &mut st);
    st
}
fn parse_state(content: &str, st: &mut State) {
    for line in content.lines() {
        if line.starts_with('#') || line.trim().is_empty() { continue; }
        let p: Vec<&str> = line.split('|').collect();
        match p[0] {
            "tuning" if p.len() >= 2 => st.tuning_applied = p[1] == "1",
            "origforward" if p.len() >= 3 => {
                st.orig_ip_forward = unesc(p[1]);
                st.orig_ip6_forward = unesc(p[2]);
            }
            "tuningprev" if p.len() >= 3 => st.tuning_prev.push((unesc(p[1]), unesc(p[2]))),
            "iface" if p.len() >= 19 => st.ifaces.push(Iface {
                name: unesc(p[1]), port: p[2].parse().unwrap_or(51820),
                subnet4: unesc(p[3]), server4: unesc(p[4]), ipv6: p[5] == "1",
                subnet6: unesc(p[6]), server6: unesc(p[7]), dns: unesc(p[8]),
                mtu: p[9].parse().unwrap_or(0), keepalive: p[10].parse().unwrap_or(25),
                allowed_ips: unesc(p[11]), preshared: p[12] == "1", table: unesc(p[13]),
                save_config: p[14] == "1", endpoint: unesc(p[15]), egress: unesc(p[16]),
                privkey: unesc(p[17]), pubkey: unesc(p[18]), prev_ip_forward: String::new(),
            }),
            "ifaceprev" if p.len() >= 3 => {
                if let Some(i) = st.ifaces.iter_mut().find(|i| i.name == unesc(p[1])) {
                    i.prev_ip_forward = unesc(p[2]);
                }
            }
            "client" if p.len() >= 18 => st.clients.push(Client {
                iface: unesc(p[1]), name: unesc(p[2]), ip4: unesc(p[3]), ip6: unesc(p[4]),
                privkey: unesc(p[5]), pubkey: unesc(p[6]), psk: unesc(p[7]),
                enabled: p[8] == "1", created: p[9].parse().unwrap_or(0),
                expire_days: p[10].parse().unwrap_or(0), quota_gb: p[11].parse().unwrap_or(0.0),
                used_rx: p[12].parse().unwrap_or(0), used_tx: p[13].parse().unwrap_or(0),
                last_rx: p[14].parse().unwrap_or(0), last_tx: p[15].parse().unwrap_or(0),
                last_handshake: p[16].parse().unwrap_or(0), disabled_reason: unesc(p[17]),
            }),
            "forward" if p.len() >= 6 => st.forwards.push(Forward {
                iface: unesc(p[1]), ext_port: p[2].parse().unwrap_or(0),
                client_ip: unesc(p[3]), int_port: p[4].parse().unwrap_or(0), proto: unesc(p[5]),
            }),
            _ => {}
        }
    }
}

// ---------- IP helpers ----------
fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 { return None; }
    let mut out = [0u8; 4];
    for (i, p) in parts.iter().enumerate() { out[i] = p.parse().ok()?; }
    Some(out)
}
fn ipv4_to_u32(ip: [u8; 4]) -> u32 { u32::from_be_bytes(ip) }
fn u32_to_ipv4(v: u32) -> String { let b = v.to_be_bytes(); format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]) }
/// Returns (network, prefix, server_ip) for a CIDR like 10.8.0.0/24
fn parse_cidr4(s: &str) -> Option<(String, u32, String)> {
    let (ip, prefix) = s.split_once('/')?;
    let ip = parse_ipv4(ip.trim())?;
    let prefix: u32 = prefix.trim().parse().ok()?;
    if !(8..=30).contains(&prefix) { return None; }
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    let net = ipv4_to_u32(ip) & mask;
    Some((format!("{}/{}", u32_to_ipv4(net), prefix), prefix, u32_to_ipv4(net + 1)))
}
fn next_client_ip4(st: &State, iface: &Iface) -> Option<String> {
    let (net_str, prefix, _) = parse_cidr4(&iface.subnet4)?;
    let net = ipv4_to_u32(parse_ipv4(net_str.split('/').next()?)?);
    let size = 1u32 << (32 - prefix);
    let used: Vec<String> = st.clients.iter().filter(|c| c.iface == iface.name).map(|c| c.ip4.clone()).collect();
    for host in 2..size - 1 {
        let cand = u32_to_ipv4(net + host);
        if !used.contains(&cand) { return Some(cand); }
    }
    None
}
fn client_ip6(iface: &Iface, ip4: &str) -> String {
    // derive host number from IPv4 last octet-ish offset
    if !iface.ipv6 || iface.subnet6.is_empty() { return String::new(); }
    let base = iface.subnet6.split('/').next().unwrap_or("").trim_end_matches(':').to_string();
    let host = ip4.rsplit('.').next().unwrap_or("2");
    // subnet6 like fd00:8::  -> fd00:8::2 ; fd00:8:0:0:: similar
    format!("{}::{}", base.trim_end_matches(':'), host)
}
fn valid_iface_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 15 && s.chars().all(|ch| ch.is_ascii_alphanumeric() || "_=+.-".contains(ch))
}
fn valid_client_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.chars().all(|ch| ch.is_ascii_alphanumeric() || "_-.".contains(ch))
}
fn default_egress() -> String {
    if let Some(out) = run_capture("ip", &["route", "show", "default"]) {
        let parts: Vec<&str> = out.split_whitespace().collect();
        if let Some(pos) = parts.iter().position(|&x| x == "dev") {
            if let Some(dev) = parts.get(pos + 1) { return dev.to_string(); }
        }
    }
    "eth0".to_string()
}
fn iface_mtu(dev: &str) -> Option<u32> {
    fs::read_to_string(format!("/sys/class/net/{}/mtu", dev)).ok()?.trim().parse().ok()
}
/// Auto MTU: egress MTU minus 80 (IPv6 outer header 40 + UDP 8 + WG 32).
/// Optionally probe path MTU with DF ping toward 1.1.1.1 (real runs only).
fn auto_mtu(egress: &str, probe: bool) -> u32 {
    let base = iface_mtu(egress).unwrap_or(1500);
    let mut mtu = base.saturating_sub(80).max(1280);
    // Test hook: WGM_FAKE_PING_MAX=<bytes> = largest path packet that passes.
    let fake_ping_max: Option<u32> = env::var("WGM_FAKE_PING_MAX").ok().and_then(|v| v.parse().ok());
    if probe && (fake_ping_max.is_some() || (!dry_run() && which("ping"))) {
        // Binary search largest path packet that passes DF ping;
        // payload+28 = packet. hi is exclusive (base+1) so a full-size
        // base packet is actually tested: 1500 path -> 1420 WG MTU,
        // not 1419.
        let (mut lo, mut hi) = (1200u32, base + 1);
        while lo + 1 < hi {
            let mid = (lo + hi) / 2;
            let ok = if let Some(max) = fake_ping_max {
                mid <= max
            } else {
                let size = mid.saturating_sub(28).to_string();
                Command::new("ping")
                    .args(["-c", "1", "-W", "2", "-M", "do", "-s", &size, "1.1.1.1"])
                    .stdout(Stdio::null()).stderr(Stdio::null())
                    .status().map(|s| s.success()).unwrap_or(false)
            };
            if ok { lo = mid; } else { hi = mid; }
        }
        mtu = lo.saturating_sub(80).max(1280);
    }
    mtu
}

// ---------- config generation ----------
fn iptables_rules(iface: &Iface, forwards: &[Forward], add: bool) -> Vec<String> {
    let a = if add { "-A" } else { "-D" };
    let mut r = vec![
        format!("iptables -t nat {} POSTROUTING -s {} -o {} -j MASQUERADE", a, iface.subnet4, iface.egress),
        format!("iptables {} FORWARD -i {} -j ACCEPT", a, iface.name),
        format!("iptables {} FORWARD -o {} -j ACCEPT", a, iface.name),
        // MSS clamping for WireGuard (both directions)
        format!("iptables -t mangle {} FORWARD -i {} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", a, iface.name),
        format!("iptables -t mangle {} FORWARD -o {} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", a, iface.name),
    ];
    if iface.ipv6 {
        r.push(format!("ip6tables -t nat {} POSTROUTING -s {} -o {} -j MASQUERADE", a, iface.subnet6, iface.egress));
        r.push(format!("ip6tables {} FORWARD -i {} -j ACCEPT", a, iface.name));
        r.push(format!("ip6tables {} FORWARD -o {} -j ACCEPT", a, iface.name));
        r.push(format!("ip6tables -t mangle {} FORWARD -i {} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", a, iface.name));
        r.push(format!("ip6tables -t mangle {} FORWARD -o {} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", a, iface.name));
    }
    for f in forwards.iter().filter(|f| f.iface == iface.name) {
        let protos: Vec<&str> = if f.proto == "both" { vec!["tcp", "udp"] } else { vec![f.proto.as_str()] };
        for proto in protos {
            r.push(format!("iptables -t nat {} PREROUTING -p {} --dport {} -j DNAT --to-destination {}:{}",
                a, proto, f.ext_port, f.client_ip, f.int_port));
            r.push(format!("iptables {} FORWARD -p {} -d {} --dport {} -j ACCEPT",
                a, proto, f.client_ip, f.int_port));
        }
    }
    r
}

fn server_config(st: &State, iface: &Iface) -> String {
    let prefix4 = iface.subnet4.split('/').nth(1).unwrap_or("24");
    let mut addr = format!("{}/{}", iface.server4, prefix4);
    if iface.ipv6 && !iface.server6.is_empty() {
        let prefix6 = iface.subnet6.split('/').nth(1).unwrap_or("64");
        addr.push_str(&format!(", {}/{}", iface.server6, prefix6));
    }
    let mut s = String::new();
    s.push_str(&format!("# Created by {} - do not edit by hand, use the menu\n", MARKER));
    s.push_str("[Interface]\n");
    s.push_str(&format!("PrivateKey = {}\n", iface.privkey));
    s.push_str(&format!("Address = {}\n", addr));
    s.push_str(&format!("ListenPort = {}\n", iface.port));
    if iface.mtu > 0 { s.push_str(&format!("MTU = {}\n", iface.mtu)); }
    if iface.table != "auto" { s.push_str(&format!("Table = {}\n", iface.table)); }
    s.push_str(&format!("SaveConfig = {}\n", iface.save_config));
    for rule in iptables_rules(iface, &st.forwards, true) {
        s.push_str(&format!("PostUp = {}\n", rule));
    }
    for rule in iptables_rules(iface, &st.forwards, false) {
        s.push_str(&format!("PostDown = {}\n", rule));
    }
    for cl in st.clients.iter().filter(|c| c.iface == iface.name && c.enabled) {
        s.push_str(&format!("\n[Peer]\n# client: {}\n", cl.name));
        s.push_str(&format!("PublicKey = {}\n", cl.pubkey));
        if iface.preshared && !cl.psk.is_empty() {
            s.push_str(&format!("PresharedKey = {}\n", cl.psk));
        }
        let mut allowed = format!("{}/32", cl.ip4);
        if iface.ipv6 && !cl.ip6.is_empty() { allowed.push_str(&format!(", {}/128", cl.ip6)); }
        s.push_str(&format!("AllowedIPs = {}\n", allowed));
    }
    s
}

fn client_config(iface: &Iface, cl: &Client) -> String {
    let prefix4 = iface.subnet4.split('/').nth(1).unwrap_or("24");
    let mut addr = format!("{}/{}", cl.ip4, prefix4);
    if iface.ipv6 && !cl.ip6.is_empty() {
        let prefix6 = iface.subnet6.split('/').nth(1).unwrap_or("64");
        addr.push_str(&format!(", {}/{}", cl.ip6, prefix6));
    }
    let mut s = String::new();
    s.push_str("[Interface]\n");
    s.push_str(&format!("PrivateKey = {}\n", cl.privkey));
    s.push_str(&format!("Address = {}\n", addr));
    if !iface.dns.is_empty() { s.push_str(&format!("DNS = {}\n", iface.dns)); }
    if iface.mtu > 0 { s.push_str(&format!("MTU = {}\n", iface.mtu)); }
    s.push_str("\n[Peer]\n");
    s.push_str(&format!("PublicKey = {}\n", iface.pubkey));
    if iface.preshared && !cl.psk.is_empty() {
        s.push_str(&format!("PresharedKey = {}\n", cl.psk));
    }
    s.push_str(&format!("Endpoint = {}:{}\n", iface.endpoint, iface.port));
    s.push_str(&format!("AllowedIPs = {}\n", iface.allowed_ips));
    if iface.keepalive > 0 {
        s.push_str(&format!("PersistentKeepalive = {}\n", iface.keepalive));
    }
    s
}

fn write_server_config(st: &State, iface: &Iface) -> io::Result<PathBuf> {
    let dir = wg_dir();
    fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{}.conf", iface.name));
    fs::write(&path, server_config(st, iface))?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    Ok(path)
}

/// Apply peer changes to a running interface without dropping others.
fn sync_interface(st: &State, iface: &Iface) {
    if dry_run() {
        println!("{} wg syncconf {} (from generated config)", dim("[dry-run]"), iface.name);
        return;
    }
    let conf = wg_dir().join(format!("{}.conf", iface.name));
    if let Some(stripped) = run_capture("wg-quick", &["strip", &conf.to_string_lossy()]) {
        let tmp = state_dir().join(format!("{}.strip.conf", iface.name));
        if fs::write(&tmp, stripped).is_ok() {
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
            run_cmd("wg", &["syncconf", &iface.name, &tmp.to_string_lossy()]);
            let _ = fs::remove_file(&tmp);
        }
    }
    let _ = st;
}

// ---------- speed tuning ----------
const TUNING_CONTENT: &str = "\
# Created by wireguard-manager-rust (speed tuning)
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
";
const TUNING_KEYS: [&str; 4] = ["net.core.default_qdisc", "net.ipv4.tcp_congestion_control",
    "net.core.rmem_max", "net.core.wmem_max"];
fn apply_tuning(st: &mut State) {
    // Record live values before first apply so remove can restore them.
    // Re-applying while already applied must not overwrite the originals
    // with the tuned values.
    if st.tuning_prev.is_empty() {
        for key in TUNING_KEYS {
            if let Some(val) = sysctl_get(key) {
                if !val.is_empty() { st.tuning_prev.push((key.to_string(), val)); }
            }
        }
    }
    let path = sysctl_file();
    if let Some(parent) = path.parent() { let _ = fs::create_dir_all(parent); }
    match fs::write(&path, TUNING_CONTENT) {
        Ok(_) => println!("{} wrote {}", green("OK"), path.display()),
        Err(e) => { println!("{} {}", red("Failed:"), e); return; }
    }
    run_cmd("sysctl", &["-p", &path.to_string_lossy()]);
    st.tuning_applied = true;
    let _ = save_state(st);
    show_tuning();
}
fn show_tuning() {
    for key in TUNING_KEYS {
        let val = sysctl_get(key).unwrap_or_else(|| "?".into());
        println!("  {} = {}", key, bold(val.trim()));
    }
    let avail = run_capture("sysctl", &["-n", "net.ipv4.tcp_available_congestion_control"]).unwrap_or_default();
    if !avail.trim().is_empty() {
        println!("  {} {}", dim("available congestion control:"), avail.trim());
        if !avail.contains("bbr") {
            println!("  {}", yellow("Warning: BBR not available in this kernel; fq + buffers still applied."));
        }
    }
}
fn remove_tuning(st: &mut State) {
    let path = sysctl_file();
    if path.exists() {
        let _ = fs::remove_file(&path);
        println!("{} removed {}", green("OK"), path.display());
    } else {
        println!("No tuning file found.");
    }
    // Restore live values recorded before tuning was applied, not just
    // delete the file (which would leave bbr/fq/16MB until reboot).
    if st.tuning_prev.is_empty() {
        if st.tuning_applied {
            println!("{}", yellow("No pre-tuning values were recorded (old state); live values left as-is."));
        }
    } else {
        for (key, val) in st.tuning_prev.clone() {
            run_cmd("sysctl", &["-w", &format!("{}={}", key, val)]);
            println!("  restored {} = {}", key, val);
        }
        st.tuning_prev.clear();
    }
    st.tuning_applied = false;
    let _ = save_state(st);
}

// ---------- usage / limits checker ----------
fn wg_transfer(iface: &str) -> BTreeMap<String, (u64, u64)> {
    let mut map = BTreeMap::new();
    // Test hook: WGM_FAKE_WG_TRANSFER="pubkey rx tx;pubkey rx tx"
    if let Ok(fake) = env::var("WGM_FAKE_WG_TRANSFER") {
        for entry in fake.split(';') {
            let p: Vec<&str> = entry.split_whitespace().collect();
            if p.len() == 3 {
                map.insert(p[0].to_string(), (p[1].parse().unwrap_or(0), p[2].parse().unwrap_or(0)));
            }
        }
        return map;
    }
    if let Some(out) = run_capture("wg", &["show", iface, "transfer"]) {
        for line in out.lines() {
            let p: Vec<&str> = line.split_whitespace().collect();
            if p.len() == 3 {
                map.insert(p[0].to_string(), (p[1].parse().unwrap_or(0), p[2].parse().unwrap_or(0)));
            }
        }
    }
    map
}
fn wg_handshakes(iface: &str) -> BTreeMap<String, i64> {
    let mut map = BTreeMap::new();
    if let Ok(fake) = env::var("WGM_FAKE_WG_HANDSHAKES") {
        for entry in fake.split(';') {
            let p: Vec<&str> = entry.split_whitespace().collect();
            if p.len() == 2 { map.insert(p[0].to_string(), p[1].parse().unwrap_or(0)); }
        }
        return map;
    }
    if let Some(out) = run_capture("wg", &["show", iface, "latest-handshakes"]) {
        for line in out.lines() {
            let p: Vec<&str> = line.split_whitespace().collect();
            if p.len() == 2 { map.insert(p[0].to_string(), p[1].parse().unwrap_or(0)); }
        }
    }
    map
}

/// Accumulate usage from wg counters (survives interface restart via delta
/// logic) and disable expired / over-quota clients. Returns actions taken.
fn check_limits(st: &mut State) -> Vec<String> {
    let mut actions = Vec::new();
    let now = now_epoch();
    let iface_names: Vec<String> = st.ifaces.iter().map(|i| i.name.clone()).collect();
    for name in &iface_names {
        let transfer = wg_transfer(name);
        let handshakes = wg_handshakes(name);
        for cl in st.clients.iter_mut().filter(|c| &c.iface == name) {
            if let Some(&(rx, tx)) = transfer.get(&cl.pubkey) {
                let drx = if rx >= cl.last_rx { rx - cl.last_rx } else { rx };
                let dtx = if tx >= cl.last_tx { tx - cl.last_tx } else { tx };
                cl.used_rx += drx;
                cl.used_tx += dtx;
                cl.last_rx = rx;
                cl.last_tx = tx;
            }
            if let Some(&hs) = handshakes.get(&cl.pubkey) {
                if hs > 0 { cl.last_handshake = hs; }
            }
        }
    }
    // enforce limits
    let mut to_disable: Vec<(String, String, String)> = Vec::new(); // iface, pubkey, reason
    for cl in st.clients.iter_mut() {
        if !cl.enabled { continue; }
        let mut reason = String::new();
        if cl.expire_days > 0 && now > cl.created + (cl.expire_days as i64) * 86400 {
            reason = format!("expired ({} days)", cl.expire_days);
        }
        let used_gb = (cl.used_rx + cl.used_tx) as f64 / 1073741824.0;
        if cl.quota_gb > 0.0 && used_gb >= cl.quota_gb {
            reason = format!("quota reached ({} / {})", fmt_gb(cl.used_rx + cl.used_tx), fmt_quota_gb(cl.quota_gb));
        }
        if !reason.is_empty() {
            cl.enabled = false;
            cl.disabled_reason = reason.clone();
            to_disable.push((cl.iface.clone(), cl.pubkey.clone(), reason));
            actions.push(format!("Disabled client {} on {}: {}", cl.name, cl.iface, cl.disabled_reason));
        }
    }
    let _ = save_state(st);
    // apply to running interfaces + configs
    for (iface_name, pubkey, _) in &to_disable {
        run_cmd("wg", &["set", iface_name, "peer", pubkey, "remove"]);
    }
    if !to_disable.is_empty() {
        let ifaces = st.ifaces.clone();
        for iface in &ifaces {
            let _ = write_server_config(st, iface);
        }
    }
    actions
}

/// Bytes as GB, but small amounts in MB/KB so tiny quotas stay readable
/// (0.001 GB quota used to display as "0.00 GB").
fn fmt_gb(bytes: u64) -> String {
    let gb = bytes as f64 / 1073741824.0;
    if gb >= 0.01 || bytes == 0 { format!("{:.2} GB", gb) }
    else if bytes >= 1024 { format!("{:.2} MB", bytes as f64 / 1048576.0) }
    else { format!("{} B", bytes) }
}
fn fmt_quota_gb(gb: f64) -> String {
    if gb >= 0.01 { format!("{} GB", gb) }
    else if gb * 1024.0 >= 1.0 { format!("{:.3} GB ({:.2} MB)", gb, gb * 1024.0) }
    else { format!("{:.6} GB ({:.1} KB)", gb, gb * 1048576.0) }
}
fn days_used(cl: &Client) -> f64 { ((now_epoch() - cl.created).max(0) as f64) / 86400.0 }
fn client_status(cl: &Client) -> String {
    if !cl.enabled {
        return if cl.disabled_reason.is_empty() { red("disabled") } else { red(&format!("disabled ({})", cl.disabled_reason)) };
    }
    if cl.last_handshake > 0 && now_epoch() - cl.last_handshake <= 180 {
        green("online")
    } else {
        dim("offline")
    }
}
fn fmt_handshake(cl: &Client) -> String {
    if cl.last_handshake == 0 { return "never".to_string(); }
    let ago = (now_epoch() - cl.last_handshake).max(0);
    if ago < 60 { format!("{}s ago", ago) }
    else if ago < 3600 { format!("{}m ago", ago / 60) }
    else if ago < 86400 { format!("{}h ago", ago / 3600) }
    else { format!("{}d ago", ago / 86400) }
}

// ---------- install helpers ----------
fn install_tools() {
    if which("wg") && which("wg-quick") {
        println!("{} wireguard-tools already installed.", green("OK"));
        return;
    }
    println!("Installing wireguard-tools, iptables, iproute2 via apt...");
    run_cmd("apt-get", &["update"]);
    run_cmd("apt-get", &["install", "-y", "wireguard-tools", "iptables", "iproute2"]);
}
fn enable_ip_forward(st: &mut State, iface: &mut Iface) {
    // Record the ORIGINAL values once, in global state, before the first
    // change. Per-interface recording broke delete+recreate: the recreated
    // interface saw ip_forward=1 (left by the deleted one) as "previous",
    // so uninstall never restored the true original.
    if st.orig_ip_forward.is_empty() {
        st.orig_ip_forward = sysctl_get("net.ipv4.ip_forward").unwrap_or_else(|| "0".into());
    }
    if st.orig_ip6_forward.is_empty() {
        st.orig_ip6_forward = sysctl_get("net.ipv6.conf.all.forwarding").unwrap_or_else(|| "0".into());
    }
    if iface.prev_ip_forward.is_empty() {
        iface.prev_ip_forward = st.orig_ip_forward.clone();
    }
    run_cmd("sysctl", &["-w", "net.ipv4.ip_forward=1"]);
    if iface.ipv6 { run_cmd("sysctl", &["-w", "net.ipv6.conf.all.forwarding=1"]); }
    // persist
    let path = forward_sysctl_file();
    let mut content = "net.ipv4.ip_forward = 1\n".to_string();
    if iface.ipv6 { content.push_str("net.ipv6.conf.all.forwarding = 1\n"); }
    let _ = fs::write(&path, content);
}
/// Restore ip_forward to the recorded original and drop the persistence
/// file. Call only when no managed interface remains (or on uninstall).
fn restore_ip_forward(st: &State) {
    let orig4 = if !st.orig_ip_forward.is_empty() { st.orig_ip_forward.clone() }
        else { st.ifaces.first().map(|i| i.prev_ip_forward.clone()).unwrap_or_default() };
    if !orig4.is_empty() {
        run_cmd("sysctl", &["-w", &format!("net.ipv4.ip_forward={}", orig4)]);
        println!("  restored net.ipv4.ip_forward = {}", orig4);
    }
    if !st.orig_ip6_forward.is_empty() {
        run_cmd("sysctl", &["-w", &format!("net.ipv6.conf.all.forwarding={}", st.orig_ip6_forward)]);
        println!("  restored net.ipv6.conf.all.forwarding = {}", st.orig_ip6_forward);
    }
    let path = forward_sysctl_file();
    if path.exists() { let _ = fs::remove_file(&path); }
}
fn open_firewall(port: u16) {
    if which("ufw") {
        let status = run_capture("ufw", &["status"]).unwrap_or_default();
        if status.contains("Status: active") {
            run_cmd("ufw", &["allow", &format!("{}/udp", port)]);
            return;
        }
    }
    run_cmd("iptables", &["-I", "INPUT", "-p", "udp", "--dport", &port.to_string(),
        "-m", "comment", "--comment", MARKER, "-j", "ACCEPT"]);
}
fn close_firewall(port: u16) {
    if which("ufw") {
        let status = run_capture("ufw", &["status"]).unwrap_or_default();
        if status.contains("Status: active") {
            run_cmd("ufw", &["delete", "allow", &format!("{}/udp", port)]);
            return;
        }
    }
    run_cmd("iptables", &["-D", "INPUT", "-p", "udp", "--dport", &port.to_string(),
        "-m", "comment", "--comment", MARKER, "-j", "ACCEPT"]);
}
fn install_checker_service() {
    let exe = env::current_exe().map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| "/usr/local/bin/wireguard-manager-rust".into());
    let dir = systemd_dir();
    let _ = fs::create_dir_all(&dir);
    let service = format!("[Unit]\nDescription=WireGuard Manager limit checker\nAfter=network.target\n\n[Service]\nType=oneshot\nExecStart={} --check-limits\n", exe);
    let timer = "[Unit]\nDescription=Run WireGuard Manager limit checker every minute\n\n[Timer]\nOnBootSec=1min\nOnUnitActiveSec=1min\n\n[Install]\nWantedBy=timers.target\n";
    let _ = fs::write(dir.join("wireguard-manager-check.service"), service);
    let _ = fs::write(dir.join("wireguard-manager-check.timer"), timer);
    println!("{} checker service + timer written to {}", green("OK"), dir.display());
    run_cmd("systemctl", &["daemon-reload"]);
    run_cmd("systemctl", &["enable", "--now", "wireguard-manager-check.timer"]);
}

// ---------- backup / restore ----------
fn do_backup(path: &Path) -> bool {
    let state_content = match fs::read_to_string(state_file()) {
        Ok(c) => c,
        Err(_) => { println!("{}", red("Nothing to back up yet (no state).")); return false; }
    };
    let backup = format!("# {} backup v1 - CONTAINS PRIVATE KEYS, keep secret\n{}", MARKER, state_content);
    match fs::write(path, backup) {
        Ok(_) => {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            println!("{} backup written to {} {}", green("OK"), path.display(),
                yellow("(contains private keys - keep it secret)"));
            true
        }
        Err(e) => { println!("{} {}", red("Backup failed:"), e); false }
    }
}
fn do_restore(path: &Path) -> bool {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) => { println!("{} {}", red("Cannot read backup:"), e); return false; }
    };
    if !content.contains(&format!("{} backup", MARKER)) && !content.contains(&format!("{} state", MARKER)) {
        println!("{}", red("This file is not a wireguard-manager-rust backup."));
        return false;
    }
    let mut st = State::default();
    parse_state(&content, &mut st);
    if save_state(&st).is_err() {
        println!("{}", red("Failed to write restored state."));
        return false;
    }
    for iface in &st.ifaces.clone() {
        let _ = write_server_config(&st, iface);
        println!("  restored interface {} (port {}, {} clients)", iface.name, iface.port,
            st.clients.iter().filter(|c| c.iface == iface.name).count());
        // Sync peers into the RUNNING interface so restored clients can
        // connect immediately (previously they only appeared after a
        // later client create triggered syncconf).
        let running = dry_run() || run_capture("wg", &["show", &iface.name]).is_some();
        if running {
            sync_interface(&st, iface);
            println!("  synced peers to running interface {}", iface.name);
        } else {
            println!("  {} interface {} is not running; start it from the menu", dim("note:"), iface.name);
        }
    }
    println!("{} restore complete.", green("OK"));
    true
}

// ---------- uninstall ----------
fn do_uninstall(st: &mut State, remove_tools: bool) {
    println!("{}", bold("Removing everything wireguard-manager-rust created..."));
    // interfaces: down + disable + remove only our configs (tracked in state)
    for iface in st.ifaces.clone() {
        run_cmd("systemctl", &["disable", "--now", &format!("wg-quick@{}", iface.name)]);
        run_cmd("wg-quick", &["down", &iface.name]);
        close_firewall(iface.port);
        let conf = wg_dir().join(format!("{}.conf", iface.name));
        if conf.exists() {
            // safety: only remove if it carries our marker
            let content = fs::read_to_string(&conf).unwrap_or_default();
            if content.contains(MARKER) {
                let _ = fs::remove_file(&conf);
                println!("  removed {}", conf.display());
            } else {
                println!("  {} {} has no our marker, left untouched", yellow("kept"), conf.display());
            }
        }
    }
    // ip_forward back to the recorded ORIGINAL (not a per-interface value
    // that delete+recreate may have poisoned), and speed-tuning live
    // values back to their pre-tuning state.
    restore_ip_forward(st);
    if st.tuning_applied || !st.tuning_prev.is_empty() {
        remove_tuning(st);
    }
    // checker service
    run_cmd("systemctl", &["disable", "--now", "wireguard-manager-check.timer"]);
    for unit in ["wireguard-manager-check.service", "wireguard-manager-check.timer"] {
        let p = systemd_dir().join(unit);
        if p.exists() { let _ = fs::remove_file(&p); println!("  removed {}", p.display()); }
    }
    run_cmd("systemctl", &["daemon-reload"]);
    // sysctl files we created
    for p in [sysctl_file(), forward_sysctl_file()] {
        if p.exists() { let _ = fs::remove_file(&p); println!("  removed {}", p.display()); }
    }
    // state files (clients, usage, keys) - only files we created;
    // the directory itself is removed only if it becomes empty, so
    // anything else a user kept there (or a wg dir inside it) survives.
    let sd = state_dir();
    if sd.exists() {
        for f in ["state.txt", "99-wireguard-manager.conf", "99-wireguard-manager-forward.conf"] {
            let p = sd.join(f);
            if p.exists() { let _ = fs::remove_file(&p); }
        }
        if let Ok(entries) = fs::read_dir(&sd) {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.ends_with(".strip.conf") { let _ = fs::remove_file(e.path()); }
            }
        }
        for sub in ["systemd", "wireguard"] {
            let _ = fs::remove_dir(sd.join(sub)); // only succeeds if empty
        }
        match fs::remove_dir(&sd) {
            Ok(_) => println!("  removed state {}", sd.display()),
            Err(_) => println!("  removed our state files in {} (other files kept)", sd.display()),
        }
    }
    if remove_tools {
        run_cmd("apt-get", &["remove", "-y", "wireguard-tools"]);
    }
    // binary last
    if dry_run() || env::var("WGM_KEEP_BINARY").is_ok() {
        println!("  {} binary removal skipped (dry-run/test)", dim("[skip]"));
    } else if let Ok(exe) = env::current_exe() {
        let _ = fs::remove_file(&exe);
        println!("  removed binary {}", exe.display());
    }
    println!("{}", green("Uninstall complete. Pre-existing WireGuard configs were not touched."));
}

// ---------- input ----------
struct Input { reader: Box<dyn BufRead> }
impl Input {
    fn new() -> Input {
        if io::stdin().is_terminal() || env::var("WGM_USE_STDIN").is_ok() {
            Input { reader: Box::new(io::BufReader::new(io::stdin())) }
        } else if let Ok(tty) = fs::File::open("/dev/tty") {
            Input { reader: Box::new(io::BufReader::new(tty)) }
        } else {
            Input { reader: Box::new(io::BufReader::new(io::stdin())) }
        }
    }
    fn line(&mut self) -> String {
        let mut s = String::new();
        let _ = self.reader.read_line(&mut s);
        s.trim().to_string()
    }
    fn ask(&mut self, label: &str, explain: &str, default: &str) -> String {
        println!("{} {}", bold(label), dim(&format!("- {}", explain)));
        print!("  {} [{}]: ", cyan(">"), default);
        let _ = io::stdout().flush();
        let v = self.line();
        if v.is_empty() { default.to_string() } else { v }
    }
    fn ask_yes_no(&mut self, label: &str, explain: &str, default_yes: bool) -> bool {
        let d = if default_yes { "yes" } else { "no" };
        loop {
            let v = self.ask(label, explain, d).to_lowercase();
            match v.as_str() {
                "y" | "yes" => return true,
                "n" | "no" => return false,
                _ => println!("{}", yellow("Please answer yes or no.")),
            }
        }
    }
    fn ask_num<T: std::str::FromStr>(&mut self, label: &str, explain: &str, default: T) -> T
    where T: std::fmt::Display + Copy {
        loop {
            let v = self.ask(label, explain, &default.to_string());
            if let Ok(n) = v.parse::<T>() { return n; }
            println!("{}", yellow("Please enter a number."));
        }
    }
}

fn banner() {
    println!();
    println!("{}", cyan("╔══════════════════════════════════════════════════╗"));
    println!("{}", cyan("║") .to_string() + &bold("   WireGuard Manager (Rust) - kernel WireGuard   ") + &cyan("║"));
    println!("{}", cyan("╚══════════════════════════════════════════════════╝"));
    if dry_run() { println!("{}", yellow("DRY-RUN mode: system commands are printed, not executed.")); }
}
fn menu_item(n: &str, label: &str, explain: &str) {
    println!("  {} {} {}", magenta(&format!("[{}]", n)), bold(label), dim(&format!("- {}", explain)));
}

// ---------- interface menu ----------
fn pick_iface(inp: &mut Input, st: &State) -> Option<usize> {
    if st.ifaces.is_empty() {
        println!("{}", yellow("No interfaces yet. Create one first."));
        return None;
    }
    for (i, iface) in st.ifaces.iter().enumerate() {
        let clients = st.clients.iter().filter(|c| c.iface == iface.name).count();
        println!("  {} {} port {} subnet {} clients {}", magenta(&format!("[{}]", i + 1)),
            bold(&iface.name), iface.port, iface.subnet4, clients);
    }
    let n: usize = inp.ask_num("Choose interface number", "0 to cancel", 0);
    if n == 0 || n > st.ifaces.len() { None } else { Some(n - 1) }
}

fn create_interface(inp: &mut Input, st: &mut State) {
    println!("\n{}", cyan("== Create WireGuard interface =="));
    if !which("wg") {
        if inp.ask_yes_no("Install wireguard-tools now?", "needed for kernel WireGuard (wg / wg-quick)", true) {
            install_tools();
        }
    }
    let default_name = format!("wg{}", st.ifaces.len());
    let name = loop {
        let n = inp.ask("Interface name", "Linux interface name, max 15 chars", &default_name);
        if !valid_iface_name(&n) { println!("{}", yellow("Invalid name.")); continue; }
        if st.ifaces.iter().any(|i| i.name == n) { println!("{}", yellow("Already exists.")); continue; }
        break n;
    };
    let port: u16 = loop {
        let p: u16 = inp.ask_num("ListenPort (UDP)", "port clients connect to; 51820 standard, 53/443 pass filters easier", 51820);
        if p == 0 { println!("{}", yellow("Port cannot be 0.")); continue; }
        if st.ifaces.iter().any(|i| i.port == p) { println!("{}", yellow("Port already used by another interface.")); continue; }
        break p;
    };
    let (subnet4, server4) = loop {
        let s = inp.ask("IPv4 subnet", "private tunnel network, server takes first address", "10.8.0.0/24");
        match parse_cidr4(&s) {
            Some((net, _, server)) => break (net, server),
            None => println!("{}", yellow("Invalid subnet, example: 10.8.0.0/24")),
        }
    };
    let ipv6 = inp.ask_yes_no("Enable IPv6?", "clients also get an IPv6 tunnel address", false);
    let (subnet6, server6) = if ipv6 {
        let s = inp.ask("IPv6 subnet", "unique-local tunnel network", "fd00:8::/64");
        let base = s.split('/').next().unwrap_or("fd00:8::").trim_end_matches(':').to_string();
        (s, format!("{}::1", base))
    } else { (String::new(), String::new()) };
    let endpoint = inp.ask("Public endpoint", "public IP or domain of this server that clients connect to", "");
    let dns = inp.ask("DNS for clients", "comma separated, empty = none", "1.1.1.1, 1.0.0.1");
    let egress = inp.ask("Egress interface", "outgoing interface for NAT masquerade", &default_egress());
    // MTU
    let suggested = auto_mtu(&egress, false);
    println!("{} auto-detected MTU suggestion: {} (egress MTU - 80 overhead)", cyan("MTU:"), bold(&suggested.to_string()));
    let mtu_choice = inp.ask("MTU", "auto = wg-quick default, probe = path-MTU check with DF ping, or type a number", "auto");
    let mtu: u32 = match mtu_choice.to_lowercase().as_str() {
        "auto" => 0,
        "probe" => { let m = auto_mtu(&egress, true); println!("  probed MTU: {}", bold(&m.to_string())); m }
        other => match other.parse::<u32>() {
            Ok(m) if (576..=9000).contains(&m) => m,
            _ => { println!("{}", yellow("Invalid MTU, using auto.")); 0 }
        },
    };
    let keepalive: u32 = inp.ask_num("PersistentKeepalive (seconds)", "keeps NAT mapping open for clients; 25 recommended, 0 = off", 25);
    let allowed_default = if ipv6 { "0.0.0.0/0, ::/0" } else { "0.0.0.0/0" };
    let allowed_ips = inp.ask("AllowedIPs (client side)", "what traffic goes through tunnel; 0.0.0.0/0 = everything", allowed_default);
    let preshared = inp.ask_yes_no("PresharedKey per client?", "extra symmetric key layer on top of WireGuard keys", false);
    let table = inp.ask("Table", "routing table for wg-quick routes: auto, off, or number", "auto");
    let save_config = inp.ask_yes_no("SaveConfig?", "wg-quick rewrites config on down (can overwrite menu changes)", false);

    let (privkey, pubkey) = gen_keypair();
    let mut iface = Iface {
        name: name.clone(), port, subnet4, server4, ipv6, subnet6, server6,
        dns, mtu, keepalive, allowed_ips, preshared, table, save_config,
        endpoint, egress, privkey, pubkey, prev_ip_forward: String::new(),
    };
    enable_ip_forward(st, &mut iface);
    st.ifaces.push(iface);
    let idx = st.ifaces.len() - 1;
    match write_server_config(st, &st.ifaces[idx].clone()) {
        Ok(p) => println!("{} config written: {}", green("OK"), p.display()),
        Err(e) => println!("{} {}", red("Config write failed:"), e),
    }
    open_firewall(port);
    let _ = save_state(st);
    if inp.ask_yes_no("Start interface now?", "systemctl enable --now wg-quick@<name> (starts on boot too)", true) {
        run_cmd("systemctl", &["enable", "--now", &format!("wg-quick@{}", name)]);
    }
    println!("\n{}", green("Interface created."));
    println!("  name: {}  port: {}/udp  subnet: {}  server IP: {}", bold(&name), port,
        st.ifaces[idx].subnet4, st.ifaces[idx].server4);
    println!("  MTU: {}  keepalive: {}s  IPv6: {}", if mtu == 0 { "auto".into() } else { mtu.to_string() },
        keepalive, if ipv6 { "yes" } else { "no" });
}

fn interface_menu(inp: &mut Input, st: &mut State) {
    loop {
        println!("\n{}", cyan("== Interfaces =="));
        menu_item("1", "Create interface", "new wg0/wg1... with all parameters");
        menu_item("2", "List interfaces", "port, subnet, clients, status");
        menu_item("3", "Start interface", "wg-quick up + enable on boot");
        menu_item("4", "Stop interface", "wg-quick down");
        menu_item("5", "Restart interface", "apply config changes");
        menu_item("6", "Delete interface", "removes its config and clients");
        menu_item("0", "Back", "");
        match inp.ask("Choice", "", "0").as_str() {
            "1" => create_interface(inp, st),
            "2" => {
                if st.ifaces.is_empty() { println!("No interfaces yet."); }
                for iface in &st.ifaces {
                    let clients = st.clients.iter().filter(|c| c.iface == iface.name).count();
                    let up = run_capture("wg", &["show", &iface.name]).is_some();
                    println!("  {} port {}/udp subnet {} server {} clients {} {}",
                        bold(&iface.name), iface.port, iface.subnet4, iface.server4, clients,
                        if up { green("UP") } else { dim("down") });
                }
            }
            "3" => if let Some(i) = pick_iface(inp, st) {
                let name = st.ifaces[i].name.clone();
                run_cmd("systemctl", &["enable", "--now", &format!("wg-quick@{}", name)]);
            },
            "4" => if let Some(i) = pick_iface(inp, st) {
                let name = st.ifaces[i].name.clone();
                run_cmd("systemctl", &["stop", &format!("wg-quick@{}", name)]);
            },
            "5" => if let Some(i) = pick_iface(inp, st) {
                let name = st.ifaces[i].name.clone();
                run_cmd("systemctl", &["restart", &format!("wg-quick@{}", name)]);
            },
            "6" => if let Some(i) = pick_iface(inp, st) {
                let iface = st.ifaces[i].clone();
                if inp.ask_yes_no(&format!("Delete interface {} and its clients?", iface.name), "cannot be undone", false) {
                    run_cmd("systemctl", &["disable", "--now", &format!("wg-quick@{}", iface.name)]);
                    close_firewall(iface.port);
                    let conf = wg_dir().join(format!("{}.conf", iface.name));
                    let content = fs::read_to_string(&conf).unwrap_or_default();
                    if content.contains(MARKER) { let _ = fs::remove_file(&conf); }
                    st.clients.retain(|c| c.iface != iface.name);
                    st.forwards.retain(|f| f.iface != iface.name);
                    st.ifaces.remove(i);
                    if st.ifaces.is_empty() {
                        // Last interface gone: ip_forward back to original.
                        // (Original stays recorded in state, so a later
                        // recreate does not mistake 1 for the original.)
                        restore_ip_forward(st);
                    }
                    let _ = save_state(st);
                    println!("{}", green("Deleted."));
                }
            },
            "0" => return,
            _ => println!("{}", yellow("Invalid choice.")),
        }
    }
}

// ---------- client menu ----------
fn print_client_config(iface: &Iface, cl: &Client) {
    println!("\n{}", cyan(&format!("--- client config: {} (copy-paste this text) ---", cl.name)));
    print!("{}", client_config(iface, cl));
    println!("{}", cyan("--- end of config ---"));
}
fn list_clients(st: &State) {
    if st.clients.is_empty() { println!("No clients yet."); return; }
    for cl in &st.clients {
        let days_left = if cl.expire_days > 0 {
            format!("{:.1} days left", (cl.expire_days as f64 - days_used(cl)).max(0.0))
        } else { "no time limit".to_string() };
        let quota = if cl.quota_gb > 0.0 { format!(" / {}", fmt_quota_gb(cl.quota_gb)) } else { " / unlimited".to_string() };
        println!("  {} [{}] {} ip {} | used {:.1} days, {} | download {} upload {} total {}{} | {} | handshake {}",
            bold(&cl.name), cl.iface, client_status(cl), cl.ip4,
            days_used(cl), days_left, fmt_gb(cl.used_tx), fmt_gb(cl.used_rx),
            fmt_gb(cl.used_rx + cl.used_tx), quota,
            if cl.enabled { green("enabled") } else { red("disabled") }, fmt_handshake(cl));
    }
}
fn pick_client(inp: &mut Input, st: &State) -> Option<usize> {
    if st.clients.is_empty() { println!("{}", yellow("No clients yet.")); return None; }
    for (i, cl) in st.clients.iter().enumerate() {
        println!("  {} {} [{}] {}", magenta(&format!("[{}]", i + 1)), bold(&cl.name), cl.iface, client_status(cl));
    }
    let n: usize = inp.ask_num("Choose client number", "0 to cancel", 0);
    if n == 0 || n > st.clients.len() { None } else { Some(n - 1) }
}
fn create_client(inp: &mut Input, st: &mut State) {
    println!("\n{}", cyan("== Create client =="));
    let idx = match pick_iface(inp, st) { Some(i) => i, None => return };
    let iface = st.ifaces[idx].clone();
    let name = loop {
        let n = inp.ask("Client name", "letters, digits, - _ .", "");
        if !valid_client_name(&n) { println!("{}", yellow("Invalid name.")); continue; }
        if st.clients.iter().any(|c| c.iface == iface.name && c.name == n) {
            println!("{}", yellow("Name already exists on this interface.")); continue;
        }
        break n;
    };
    let ip4 = match next_client_ip4(st, &iface) {
        Some(ip) => ip,
        None => { println!("{}", red("Subnet is full.")); return; }
    };
    let expire_days: u64 = inp.ask_num("Time limit (days)", "0 = unlimited, example 30", 0);
    let quota_gb: f64 = inp.ask_num("Volume limit (GB)", "0 = unlimited, example 100", 0.0);
    let (privkey, pubkey) = gen_keypair();
    let cl = Client {
        iface: iface.name.clone(), name: name.clone(), ip4: ip4.clone(),
        ip6: client_ip6(&iface, &ip4), privkey, pubkey,
        psk: if iface.preshared { gen_psk() } else { String::new() },
        enabled: true, created: now_epoch(), expire_days, quota_gb,
        used_rx: 0, used_tx: 0, last_rx: 0, last_tx: 0, last_handshake: 0,
        disabled_reason: String::new(),
    };
    st.clients.push(cl.clone());
    let _ = write_server_config(st, &iface);
    sync_interface(st, &iface);
    let _ = save_state(st);
    println!("{} client {} created on {} with IP {}", green("OK"), bold(&name), iface.name, ip4);
    if expire_days > 0 || quota_gb > 0.0 {
        println!("  limits: {} days, {} (checker service enforces them)", expire_days, fmt_quota_gb(quota_gb));
    }
    print_client_config(&iface, &cl);
}
fn client_menu(inp: &mut Input, st: &mut State) {
    loop {
        println!("\n{}", cyan("== Clients =="));
        menu_item("1", "Create client", "keys, IP, time/volume limits, config text");
        menu_item("2", "List clients", "days used, GB used, online/offline, handshake");
        menu_item("3", "Show client config", "standard text for copy-paste");
        menu_item("4", "Enable / disable client", "disable removes peer from server");
        menu_item("5", "Delete client", "removes peer and config");
        menu_item("6", "Check limits now", "accumulate usage, disable expired/over-quota");
        menu_item("0", "Back", "");
        match inp.ask("Choice", "", "0").as_str() {
            "1" => create_client(inp, st),
            "2" => { let _ = check_limits(st); list_clients(st); }
            "3" => if let Some(i) = pick_client(inp, st) {
                let cl = st.clients[i].clone();
                if let Some(iface) = st.ifaces.iter().find(|x| x.name == cl.iface) {
                    print_client_config(&iface.clone(), &cl);
                }
            },
            "4" => if let Some(i) = pick_client(inp, st) {
                st.clients[i].enabled = !st.clients[i].enabled;
                if st.clients[i].enabled { st.clients[i].disabled_reason.clear(); }
                let iface_name = st.clients[i].iface.clone();
                println!("Client {} now {}", st.clients[i].name,
                    if st.clients[i].enabled { green("enabled") } else { red("disabled") });
                if let Some(iface) = st.ifaces.iter().find(|x| x.name == iface_name).cloned() {
                    let _ = write_server_config(st, &iface);
                    sync_interface(st, &iface);
                }
                let _ = save_state(st);
            },
            "5" => if let Some(i) = pick_client(inp, st) {
                let cl = st.clients[i].clone();
                if inp.ask_yes_no(&format!("Delete client {}?", cl.name), "cannot be undone", false) {
                    st.clients.remove(i);
                    if let Some(iface) = st.ifaces.iter().find(|x| x.name == cl.iface).cloned() {
                        let _ = write_server_config(st, &iface);
                        sync_interface(st, &iface);
                    }
                    let _ = save_state(st);
                    println!("{}", green("Deleted."));
                }
            },
            "6" => {
                let actions = check_limits(st);
                if actions.is_empty() { println!("{}", green("All clients within limits.")); }
                for a in actions { println!("  {}", yellow(&a)); }
                list_clients(st);
            }
            "0" => return,
            _ => println!("{}", yellow("Invalid choice.")),
        }
    }
}

// ---------- port forwarding menu ----------
fn forward_menu(inp: &mut Input, st: &mut State) {
    loop {
        println!("\n{}", cyan("== Port forwarding =="));
        menu_item("1", "Add forward", "server port -> client IP:port (DNAT)");
        menu_item("2", "List forwards", "");
        menu_item("3", "Delete forward", "");
        menu_item("0", "Back", "");
        match inp.ask("Choice", "", "0").as_str() {
            "1" => {
                let idx = match pick_iface(inp, st) { Some(i) => i, None => continue };
                let iface = st.ifaces[idx].clone();
                // choose client for target IP
                let clients: Vec<Client> = st.clients.iter().filter(|c| c.iface == iface.name).cloned().collect();
                if clients.is_empty() { println!("{}", yellow("No clients on this interface.")); continue; }
                for (i, cl) in clients.iter().enumerate() {
                    println!("  {} {} {}", magenta(&format!("[{}]", i + 1)), bold(&cl.name), cl.ip4);
                }
                let n: usize = inp.ask_num("Target client", "traffic is forwarded to this client", 1);
                if n == 0 || n > clients.len() { continue; }
                let ext_port: u16 = inp.ask_num("External port (server)", "port opened on this server", 8080);
                let int_port: u16 = inp.ask_num("Internal port (client)", "port on the client device", ext_port);
                let proto = inp.ask("Protocol", "tcp, udp or both", "tcp").to_lowercase();
                if !["tcp", "udp", "both"].contains(&proto.as_str()) {
                    println!("{}", yellow("Invalid protocol.")); continue;
                }
                st.forwards.push(Forward { iface: iface.name.clone(), ext_port,
                    client_ip: clients[n - 1].ip4.clone(), int_port, proto: proto.clone() });
                let _ = write_server_config(st, &iface);
                // apply live rules too
                let fwd = st.forwards.last().unwrap().clone();
                for rule in iptables_rules(&iface, std::slice::from_ref(&fwd), true) {
                    if rule.contains("DNAT") || rule.contains(&format!("--dport {}", int_port)) {
                        run_shell(&rule);
                    }
                }
                let _ = save_state(st);
                println!("{} {}:{} -> {}:{} ({})", green("Forward added:"), "server", ext_port,
                    clients[n - 1].ip4, int_port, proto);
                println!("{}", dim("Note: rules are in PostUp too, so they return after interface restart."));
            }
            "2" => {
                if st.forwards.is_empty() { println!("No forwards."); }
                for (i, f) in st.forwards.iter().enumerate() {
                    println!("  {} [{}] server:{} -> {}:{} ({})", i + 1, f.iface, f.ext_port, f.client_ip, f.int_port, f.proto);
                }
            }
            "3" => {
                if st.forwards.is_empty() { println!("No forwards."); continue; }
                for (i, f) in st.forwards.iter().enumerate() {
                    println!("  {} [{}] server:{} -> {}:{} ({})", magenta(&format!("[{}]", i + 1)), f.iface, f.ext_port, f.client_ip, f.int_port, f.proto);
                }
                let n: usize = inp.ask_num("Delete which forward", "0 to cancel", 0);
                if n == 0 || n > st.forwards.len() { continue; }
                let fwd = st.forwards.remove(n - 1);
                if let Some(iface) = st.ifaces.iter().find(|x| x.name == fwd.iface).cloned() {
                    for rule in iptables_rules(&iface, std::slice::from_ref(&fwd), false) {
                        if rule.contains("DNAT") || rule.contains(&format!("--dport {}", fwd.int_port)) {
                            run_shell(&rule);
                        }
                    }
                    let _ = write_server_config(st, &iface);
                }
                let _ = save_state(st);
                println!("{}", green("Forward deleted."));
            }
            "0" => return,
            _ => println!("{}", yellow("Invalid choice.")),
        }
    }
}

// ---------- main menu ----------
fn main_menu() {
    let mut inp = Input::new();
    let mut st = load_state();
    banner();
    if !is_root() && env::var("WGM_STATE_DIR").is_err() {
        println!("{}", yellow("Warning: not running as root. Managing WireGuard needs root (sudo)."));
    }
    loop {
        println!("\n{}", cyan("== Main menu =="));
        menu_item("1", "Interfaces", "create/list/start/stop/delete wg0, wg1...");
        menu_item("2", "Clients", "create, limits, usage, config text");
        menu_item("3", "Port forwarding", "server port to client");
        menu_item("4", "Speed tuning", "BBR + fq + 16MB buffers (mikan-style)");
        menu_item("5", "Backup / restore", "one file with configs, clients, limits, usage");
        menu_item("6", "System", "install tools, limit-checker service, status");
        menu_item("7", "Uninstall", "remove everything this script created");
        menu_item("0", "Exit", "");
        match inp.ask("Choice", "", "0").as_str() {
            "1" => interface_menu(&mut inp, &mut st),
            "2" => client_menu(&mut inp, &mut st),
            "3" => forward_menu(&mut inp, &mut st),
            "4" => {
                println!("\n{}", cyan("== Speed tuning =="));
                println!("{}", dim("Writes /etc/sysctl.d/99-wireguard-manager.conf with:"));
                println!("  net.core.default_qdisc = fq");
                println!("  net.ipv4.tcp_congestion_control = bbr");
                println!("  net.core.rmem_max = 16777216");
                println!("  net.core.wmem_max = 16777216");
                menu_item("1", "Apply tuning", "write file + sysctl -p + verify");
                menu_item("2", "Show current values", "");
                menu_item("3", "Remove tuning", "delete sysctl file + restore previous live values");
                menu_item("0", "Back", "");
                match inp.ask("Choice", "", "0").as_str() {
                    "1" => apply_tuning(&mut st),
                    "2" => show_tuning(),
                    "3" => remove_tuning(&mut st),
                    _ => {}
                }
            }
            "5" => {
                println!("\n{}", cyan("== Backup / restore =="));
                menu_item("1", "Backup", "single file, contains private keys");
                menu_item("2", "Restore", "from a backup file");
                menu_item("0", "Back", "");
                match inp.ask("Choice", "", "0").as_str() {
                    "1" => {
                        let path = inp.ask("Backup file path", "", "wireguard-manager-backup.txt");
                        do_backup(Path::new(&path));
                    }
                    "2" => {
                        let path = inp.ask("Backup file path", "", "wireguard-manager-backup.txt");
                        if do_restore(Path::new(&path)) { st = load_state(); }
                    }
                    _ => {}
                }
            }
            "6" => {
                println!("\n{}", cyan("== System =="));
                menu_item("1", "Install wireguard-tools", "apt install if missing");
                menu_item("2", "Install limit-checker service", "systemd timer, checks every minute");
                menu_item("3", "Status", "interfaces, clients, tuning");
                menu_item("0", "Back", "");
                match inp.ask("Choice", "", "0").as_str() {
                    "1" => install_tools(),
                    "2" => install_checker_service(),
                    "3" => {
                        println!("Interfaces: {}", st.ifaces.len());
                        for iface in &st.ifaces {
                            println!("  {} port {}/udp subnet {}", bold(&iface.name), iface.port, iface.subnet4);
                        }
                        println!("Clients: {}", st.clients.len());
                        list_clients(&st);
                        println!("Speed tuning applied: {}", if st.tuning_applied { "yes" } else { "no" });
                        show_tuning();
                    }
                    _ => {}
                }
            }
            "7" => {
                println!("\n{}", red("== Uninstall =="));
                println!("This removes ONLY what this script created:");
                println!("  interfaces, configs, clients, usage state, NAT/MSS/forward rules,");
                println!("  firewall rules, checker service, speed-tuning sysctl, this binary.");
                println!("Pre-existing WireGuard configs not created by this script stay untouched.");
                let confirm = inp.ask("Type DELETE to confirm", "anything else cancels", "");
                if confirm == "DELETE" {
                    let remove_tools = inp.ask_yes_no("Also remove wireguard-tools package?", "apt remove wireguard-tools", false);
                    do_uninstall(&mut st, remove_tools);
                    return;
                } else {
                    println!("Cancelled.");
                }
            }
            "0" => { println!("Bye."); return; }
            _ => println!("{}", yellow("Invalid choice.")),
        }
    }
}

fn print_help() {
    println!("wireguard-manager-rust v{} - kernel WireGuard manager", VERSION);
    println!();
    println!("Usage:");
    println!("  wireguard-manager-rust              open colorful TUI menu");
    println!("  wireguard-manager-rust --check-limits   accumulate usage, disable expired/over-quota clients");
    println!("  wireguard-manager-rust --list           list interfaces and clients with usage");
    println!("  wireguard-manager-rust --backup <file>  write single backup file (contains private keys)");
    println!("  wireguard-manager-rust --restore <file> restore from backup file");
    println!("  wireguard-manager-rust --tuning-apply   apply BBR+fq+16MB buffers sysctl");
    println!("  wireguard-manager-rust --tuning-remove  remove tuning file + restore previous live values");
    println!("  wireguard-manager-rust --mtu-check      show auto MTU suggestion");
    println!("  wireguard-manager-rust --mtu-probe      path-MTU probe (DF ping) + suggestion");
    println!("  wireguard-manager-rust --version");
    println!();
    println!("Environment:");
    println!("  WGM_DRY_RUN=1       print system commands instead of running them");
    println!("  WGM_STATE_DIR=path  state directory (default /etc/wireguard-manager)");
    println!("  WGM_USE_STDIN=1     read menu answers from stdin (scripting/tests)");
    println!("  WGM_NO_COLOR=1      disable colors");
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(|s| s.as_str()) {
        None => main_menu(),
        Some("--help") | Some("-h") => print_help(),
        Some("--version") | Some("-v") => println!("wireguard-manager-rust v{}", VERSION),
        Some("--check-limits") => {
            let mut st = load_state();
            let actions = check_limits(&mut st);
            for a in &actions { println!("{}", a); }
            if actions.is_empty() { println!("All clients within limits."); }
        }
        Some("--list") => {
            let mut st = load_state();
            let _ = check_limits(&mut st);
            for iface in &st.ifaces {
                println!("interface {} port {}/udp subnet {} server {}", iface.name, iface.port, iface.subnet4, iface.server4);
            }
            list_clients(&st);
        }
        Some("--backup") => {
            match args.get(1) {
                Some(p) => { if !do_backup(Path::new(p)) { std::process::exit(1); } }
                None => { eprintln!("Usage: --backup <file>"); std::process::exit(2); }
            }
        }
        Some("--restore") => {
            match args.get(1) {
                Some(p) => { if !do_restore(Path::new(p)) { std::process::exit(1); } }
                None => { eprintln!("Usage: --restore <file>"); std::process::exit(2); }
            }
        }
        Some("--tuning-apply") => { let mut st = load_state(); apply_tuning(&mut st); }
        Some("--tuning-remove") => { let mut st = load_state(); remove_tuning(&mut st); }
        Some("--mtu-check") => {
            let egress = default_egress();
            println!("egress interface: {}", egress);
            println!("egress MTU: {}", iface_mtu(&egress).map(|m| m.to_string()).unwrap_or_else(|| "?".into()));
            println!("suggested WireGuard MTU (egress - 80): {}", auto_mtu(&egress, false));
        }
        Some("--mtu-probe") => {
            let egress = default_egress();
            println!("egress interface: {}", egress);
            println!("suggested WireGuard MTU (egress - 80): {}", auto_mtu(&egress, false));
            println!("probed WireGuard MTU (path MTU - 80): {}", auto_mtu(&egress, true));
        }
        Some("--self-test") => {
            // RFC 7748 Alice vector
            let mut privk = [0u8; 32];
            let hex = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
            for i in 0..32 { privk[i] = u8::from_str_radix(&hex[i*2..i*2+2], 16).unwrap(); }
            let pubk = x25519::public_from_private(&privk);
            println!("x25519 public (base64): {}", b64_encode(&pubk));
            let (p, q) = gen_keypair();
            println!("generated keypair lengths: private {} public {}", p.len(), q.len());
        }
        Some(other) => {
            eprintln!("Unknown argument: {}", other);
            print_help();
            std::process::exit(2);
        }
    }
}
