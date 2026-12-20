# WireGuard Manager (Rust)

Kernel WireGuard manager for a Linux VPS, with a colorful English terminal
menu. Written in Rust with **zero external crates**. The tunnel data path is
the Linux **kernel** WireGuard module (not userspace), managed through
`wg` / `wg-quick` and systemd (`wg-quick@<interface>`).

Every parameter is selectable in the menu, with an explanation beside each
setting and a default shown — press Enter to keep the default.

## One-line install

```bash
curl -fsSL https://raw.githubusercontent.com/mhrdd47/wireguard-manager-rust/main/install.sh | sudo bash
```

The installer downloads the prebuilt binary from GitHub Releases when one is
available for your architecture (and verifies its SHA-256 checksum when a
`checksums.txt` is published with the release). If no prebuilt binary is
available, it downloads the source tarball and builds it with Cargo
(installing Rust via rustup if needed). The binary is installed to
`/usr/local/bin/wireguard-manager`.

Then run the menu:

```bash
sudo wireguard-manager
```

## Manual install

Download the binary from the
[Releases page](https://github.com/mhrdd47/wireguard-manager-rust/releases),
or build from source:

```bash
git clone https://github.com/mhrdd47/wireguard-manager-rust.git
cd wireguard-manager-rust
cargo build --release
sudo install -m 755 target/release/wireguard-manager-rust /usr/local/bin/wireguard-manager
sudo wireguard-manager
```

## Requirements

- Linux VPS with root access (Ubuntu/Debian recommended)
- Kernel 5.6 or newer (WireGuard is built into the kernel), or the
  `wireguard` kernel module available
- `wireguard-tools`, `iptables`, `iproute2` — the menu's
  **System → Install wireguard-tools** option installs them via apt if
  they are missing
- systemd (for `wg-quick@<interface>` units and the limit-checker timer)
- A UDP port open in your provider's firewall/security group for the
  WireGuard listen port (the script opens the host firewall; the provider
  panel is up to you)

## Menu overview

```
== Main menu ==
  [1] Interfaces      - create/list/start/stop/delete wg0, wg1...
  [2] Clients         - create, limits, usage, config text
  [3] Port forwarding - server port to client
  [4] Speed tuning    - BBR + fq + 16MB buffers
  [5] Backup / restore- one file with configs, clients, limits, usage
  [6] System          - install tools, limit-checker service, status
  [7] Uninstall       - remove everything this script created
  [0] Exit
```

### Interfaces

Multiple interfaces (`wg0`, `wg1`, ...), each with its own listen port,
subnet and clients. All parameters are selectable when creating one:

- Interface name
- ListenPort (UDP)
- IPv4 subnet (for example `10.8.0.0/24`)
- IPv6: the menu asks whether to enable it, and the IPv6 subnet if yes
- Public endpoint (the server IP or domain clients connect to)
- DNS servers given to clients
- MTU (auto suggestion, path-MTU probe, or manual — see below)
- PersistentKeepalive
- AllowedIPs for clients
- PresharedKey on/off (extra symmetric key per client)
- Table and SaveConfig

Start/stop/restart uses `wg-quick` and enables the interface on boot.

### Clients, limits and usage

- Create, delete, enable and disable clients. Each client gets its own
  key pair and tunnel IP.
- The client config is printed as **standard WireGuard text** for
  copy-paste into any WireGuard app. There is no QR code.
- Per-client **time limit** (days) and **volume limit** (GB), for example
  100 GB / 30 days, or unlimited.
- The client list shows, for every client: days used, days left,
  download / upload / total GB, online or offline, and the last
  handshake time.
- A systemd timer runs the limit checker every minute. Usage is
  accumulated into the state file, so it **survives interface restarts**
  (raw `wg` counters reset on restart; the accumulated total does not).
  Expired or over-quota clients are disabled automatically and removed
  from the running interface.

Example client config (placeholders only — your real config is generated
by the menu):

```ini
[Interface]
PrivateKey = <client-private-key>
Address = 10.8.0.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = <server-public-key>
Endpoint = 1.2.3.4:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
```

> The client config contains a private key. Treat it like a password:
> do not share it publicly or screenshot it.

### Port forwarding

Forward a public server port to a client's tunnel IP and port
(DNAT, TCP / UDP / both), for example server port `18080` →
client `10.8.0.2:8080`. Rules are applied live and persisted in the
interface's PostUp/PostDown, so they return after a restart.

### MSS clamping, NAT and firewall

Creating an interface also sets up:

- NAT masquerade so clients can reach the internet through the server
- `ip_forward` (the original value is recorded and restored on
  uninstall or when the last interface is deleted)
- **MSS clamping** (`TCPMSS --clamp-mss-to-pmtu`) in both directions,
  IPv4 and IPv6, to prevent fragmentation problems
- Firewall opening for the UDP listen port (ufw if active, otherwise
  an iptables rule)

### MTU

Three choices in the menu:

- **Auto**: egress interface MTU minus the 80-byte WireGuard overhead
  (a 1500-byte path gives the standard 1420)
- **Probe**: a path-MTU check with DF ping from the server
- **Manual**: type any value

The probe measures the server's path; the client's path can differ, which
is why the manual override exists.

### Speed tuning

**Speed tuning → Apply tuning** writes
`/etc/sysctl.d/99-wireguard-manager.conf` with exactly these four lines,
applies them and verifies the live values:

```
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
```

That is BBR congestion control with the `fq` qdisc, plus 16 MB UDP socket
buffers so WireGuard packets are not dropped under load. The previous
live values are recorded first; **Remove tuning** deletes the file *and*
restores those live values immediately, no reboot needed.

### Backup / restore

One backup file containing the server configs, all clients, their limits
and accumulated usage. Restore writes everything back and syncs peers
into running interfaces (`wg syncconf`), so restored clients can connect
immediately.

> The backup contains private keys in plain text (file mode `0600`).
> Keep it secret, like a password.

### Uninstall

**Uninstall** asks you to type `DELETE` to confirm, then removes **only
what this script created** (its configs carry a marker and everything is
tracked in its state):

- Interfaces (down) and their configs
- Clients and usage state
- NAT, MSS-clamping and port-forward rules
- Firewall rules it opened
- The limit-checker service and timer
- The speed-tuning sysctl file, with live values restored
- `ip_forward` restored to its original value
- The `wireguard-manager` binary itself

It asks whether to also remove the `wireguard-tools` package.
Pre-existing WireGuard configs that this script did not create are never
touched.

## Command line

```
wireguard-manager                  open the TUI menu
wireguard-manager --check-limits   accumulate usage, disable expired/over-quota clients
wireguard-manager --list           list interfaces and clients with usage
wireguard-manager --backup <file>  write single backup file (contains private keys)
wireguard-manager --restore <file> restore from backup file
wireguard-manager --tuning-apply   apply BBR+fq+16MB buffers sysctl
wireguard-manager --tuning-remove  remove tuning file + restore previous live values
wireguard-manager --mtu-check      show auto MTU suggestion
wireguard-manager --mtu-probe      path-MTU probe (DF ping) + suggestion
wireguard-manager --version
```

Environment variables: `WGM_DRY_RUN=1` prints system commands instead of
running them, `WGM_STATE_DIR=path` overrides the state directory
(default `/etc/wireguard-manager`), `WGM_USE_STDIN=1` reads menu answers
from stdin (scripting/tests), `WGM_NO_COLOR=1` disables colors.

State and config files are written with mode `0600`. Private keys are only
printed inside the client config text you ask to copy.

## Honest limits

- WireGuard itself has no expiry or quota. Limits are enforced by the
  checker timer every minute; if the timer is not installed, limits are
  only enforced when the menu list or `--check-limits` runs. A client can
  exceed its quota by up to about one minute of traffic.
- The volume quota counts download + upload together.
- Firewall/NAT/MSS rules are written with `iptables`/`ip6tables` commands
  (on modern distros these use the nftables backend). A native `nft`
  ruleset is not generated.
- The MTU probe pings from the server; the client-side path can differ,
  hence the manual MTU option.
- IPv6 client addresses are derived from the IPv4 host number.
- The backup file contains all private keys in plain text (mode `0600`).
  Treat it like a password.
- `SaveConfig = true` can let wg-quick rewrite the config on down and
  fight with menu-generated configs; the default is false.
- Speed still depends on CPU: kernel WireGuard encryption is per-peer,
  so a 1-CPU VPS tops out well below a multi-core one.

## License

See the repository for license details.
