# Build notes / honest limits

Stage 1, built locally 2026-12-20. Not published. Live-tested on a real
server 2026-12-20 (whole menu, real handshake, limits, uninstall - see
~/workspace/your_files/wireguard-manager-live-test-20261220.md). The 4 bugs
found there were fixed the same day and re-verified with dry-run/scripted
tests only (no changes applied on the build VM):
1. Restore now `wg syncconf`s peers into running interfaces.
2. Original ip_forward (v4+v6) is recorded once in global state before the
   first change and restored when the last interface is deleted or on
   uninstall; delete+recreate no longer poisons the recorded value.
3. Speed-tuning removal restores the recorded pre-tuning live sysctl
   values, not just deletes the file (also on uninstall). Old state files
   without recorded values say so and leave live values as-is.
4. MTU probe binary search now tests the full-size packet (1500 path ->
   1420, was 1419); small quotas/usages display in MB/KB instead of
   "0.00 GB".

## What is real

- Kernel WireGuard data path via `wg`/`wg-quick` + `wg-quick@<iface>` systemd
  units. Keys are generated with `wg genkey` when available, otherwise with a
  pure-Rust X25519 implementation (verified against the RFC 7748 Alice test
  vector, `cargo test`).
- NAT masquerade, MSS clamping (TCPMSS --clamp-mss-to-pmtu, v4+v6), DNAT port
  forwarding, firewall opening (ufw if active, else iptables INPUT rule with
  a comment marker), ip_forward enable + persistence file, previous
  ip_forward value remembered for uninstall.
- Usage accumulation: `--check-limits` reads `wg show <iface> transfer` and
  `latest-handshakes`, adds deltas to the state file (counter reset after
  interface restart is handled), disables expired/over-quota clients live
  (`wg set ... peer ... remove`) and in the config file.
- Speed tuning writes exactly the 4 agreed sysctl lines to its own file,
  applies with `sysctl -p` and verifies live values; warns if BBR is not in
  the kernel's available congestion control list.
- Uninstall only removes tracked/marker-carrying items; a config without our
  marker is kept, and the state directory is only removed if it becomes
  empty.

## Limits / not yet proven

- The 4 fixes above are dry-run-verified only; a short live re-test on a
  VPS is still worth doing before publishing (root, kernel >= 5.6 or
  wireguard module available).
- nftables-only systems: rules are written with iptables/ip6tables commands
  (on modern distros these are the nft backend). A native `nft` ruleset is
  not generated.
- MTU probe pings 1.1.1.1 from the server; the client-side path (e.g. Iran)
  can differ, which is why manual MTU override exists.
- Limit enforcement depends on the checker timer running every minute; if
  the timer is not installed, limits are only enforced when the menu list or
  `--check-limits` runs. A client can exceed quota by up to ~1 minute of
  traffic.
- Volume quota counts download + upload together (GiB), as shown in the list.
- Backup file contains all private keys in plain text (mode 0600). Treat it
  like a password.
- IPv6 client addresses are derived from the IPv4 host number
  (fd00:8::2 etc.); IPv6 subnet input is not fully validated.
- Port-forward live-rule application matches rules by DNAT/dport text; the
  persisted PostUp/PostDown rules are the source of truth after restart.
- `SaveConfig = true` can let wg-quick rewrite the config on down and fight
  with menu-generated configs; default is false.
