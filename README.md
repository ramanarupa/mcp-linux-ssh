# Linux SSH MCP Server

MCP (Model Context Protocol) server for managing Linux servers via SSH. Designed for use with Claude Code alongside [mcp-openwrt](https://github.com/your/mcp-openwrt).

> **Supported platform:** Ubuntu Linux 24 only. Other distributions are not tested and may not work correctly.

## Features

- **System management** — info, processes, disk usage, reboot
- **File operations** — read, write, append, delete, search, backup
- **Package management** — apt/dpkg (Ubuntu) only
- **Service control** — systemctl (list, start/stop/restart, enable/disable, logs)
- **Network diagnostics** — interfaces, routes, firewall rules, connections, DNS
- **WireGuard** — create interfaces, add/remove peers, generate keys (wg-quick style)
- **Cron jobs** — list, add, remove
- **User management** — list users, create accounts, manage SSH keys
- **Resources** — system status, logs, config files
- **Prompts** — guided workflows for WireGuard setup, security audit, hardening

## Installation

```bash
npm install
npm run build
```

## Configuration

Set environment variables:

| Variable | Default | Description |
|---|---|---|
| `LINUX_SSH_HOST` | `127.0.0.1` | Server IP or hostname |
| `LINUX_SSH_PORT` | `22` | SSH port |
| `LINUX_SSH_USERNAME` | `root` | SSH username |
| `LINUX_SSH_PASSWORD` | — | Password auth |
| `LINUX_SSH_PRIVATE_KEY_FILE` | — | Path to SSH private key file |
| `LINUX_SSH_PRIVATE_KEY` | — | SSH private key content |
| `LINUX_SSH_PASSPHRASE` | — | Passphrase for an encrypted private key |
| `LINUX_SSH_HOST_KEY_FINGERPRINT` | — | Pinned SHA256 host-key fingerprint (**required** unless `LINUX_SSH_INSECURE` is set) |
| `LINUX_SSH_INSECURE` | — | Set to `1` to connect without host-key verification (MITM risk — not recommended) |
| `LINUX_SSH_SUDO` | `auto` | How root-only commands run: `auto`, `none`, `nopasswd`, `password` (see below) |
| `LINUX_SSH_SUDO_PASSWORD` | `LINUX_SSH_PASSWORD` | Password for sudo in `password` mode |

Either `LINUX_SSH_PASSWORD` or `LINUX_SSH_PRIVATE_KEY_FILE` / `LINUX_SSH_PRIVATE_KEY` is required.

### Non-root SSH users (sudo)

With root login disabled, the server logs in as a regular user and runs root-only commands through sudo:

| `LINUX_SSH_SUDO` | Behaviour |
|---|---|
| `auto` (default) | `none` for `root`; `password` when a sudo password is known (`LINUX_SSH_SUDO_PASSWORD` or `LINUX_SSH_PASSWORD`); otherwise `nopasswd` |
| `none` | Commands run as the SSH user, unchanged |
| `nopasswd` | `sudo -n -- bash -c '<command>'` — for passwordless sudo |
| `password` | The password goes as the first line of the channel's stdin into `sudo -S -v`; the command then runs through `sudo -n` on the cached credentials. The password never appears on a command line, and the rest of stdin (file content) reaches the command |

Tools that always need root (WireGuard, services, packages, firewall, logs, reboot) use sudo by themselves. File tools and
`linux_system_execute_command` take `sudo: true`; inside a sudo command redirections (`> /etc/…`) also run as root.

The SSH connection is opened in the background at startup: the MCP server comes up even when the host is unreachable,
and every tool call retries the connection.

**Host-key verification is fail-closed.** The server refuses to start unless you pin the
remote host-key fingerprint via `LINUX_SSH_HOST_KEY_FINGERPRINT`, or explicitly opt out with
`LINUX_SSH_INSECURE=1`. Get the fingerprint with:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}' | sed 's/^SHA256://'
```

## Usage with Claude Code

Add to your `.mcp.json` or `~/.claude/settings.json`:

```json
{
  "mcpServers": {
    "vps": {
      "command": "node",
      "args": ["/path/to/mcp-linux-ssh/build/index.js"],
      "env": {
        "LINUX_SSH_HOST": "your.server.ip",
        "LINUX_SSH_PORT": "22",
        "LINUX_SSH_USERNAME": "admin",
        "LINUX_SSH_PRIVATE_KEY_FILE": "~/.ssh/id_ed25519",
        "LINUX_SSH_HOST_KEY_FINGERPRINT": "AAAA...",
        "LINUX_SSH_SUDO": "nopasswd"
      }
    }
  }
}
```

Tools will be available as `mcp__vps__linux_*` in Claude Code.

## Tools Reference

Secrets are masked in tool output by default — WireGuard `PrivateKey`/`PresharedKey` values (any letter case), `key =`
lines (wg-obfuscator configs and the like, also in grep output), private and preshared keys in `wg show … dump` /
`preshared-keys` output, and the whole content of key files read by path (`*.key`, `*.psk`, `id_ed25519`, `*_key`). File
reads, content search and `execute_command` take `reveal_secrets: true` to opt out. A bare key printed with no context
(`wg show wg0 private-key`) cannot be recognised and is not masked.

### System (5 tools)
- `linux_system_info` — OS, kernel, uptime, memory
- `linux_system_execute_command` — run a command (requires `confirm`); `sudo`, `timeout_ms` (1 s–10 min, default 60 s).
  Returns `{ success, exit_code, signal?, output, stderr }` — a non-zero exit is reported, not thrown, and stdout is kept.
  On a timeout it returns `timed_out: true` with the output so far (the remote process keeps running); output over 32 MiB
  stops the command (`truncated: true`)
- `linux_system_disk_usage` — disk usage stats
- `linux_system_list_processes` — processes sorted by memory
- `linux_system_reboot` — schedules `systemctl reboot` via `systemd-run --on-active=<delay_seconds>` as root (requires
  `confirm`), so the call returns before the connection drops

### Files (8 tools)
- `linux_file_read` — capped at `max_bytes` (default 256 KiB), or the last `tail_lines` lines; reports `size`/`truncated`
- `linux_file_write` — atomic: temp file next to the target + `mv` (old mode/owner kept, or `mode`); byte count verified
- `linux_file_append`, `linux_file_delete`, `linux_file_list_directory`, `linux_file_create_directory`
- `linux_file_search_content` — fixed-string grep, optional `file_pattern`
- `linux_file_backup` — `cp -a` to `<path>.bak-YYYYMMDD-HHMMSS` (UTC) by default; never overwrites
- every file tool takes `sudo: true`

### Packages (4 tools)
- `linux_package_list_installed`
- `linux_package_install` — `packages: [...]` in one run, `apt-get update` first (`update: false` to skip),
  `debconf_selections` to preset answers, `timeout_ms` (default 5 min). Non-interactive: `--force-confdef --force-confold`
  keep changed config files, `NEEDRESTART_MODE=l` keeps needrestart from restarting services mid-call. On a timeout the
  output so far comes back with a hint about the dpkg lock
- `linux_package_remove`, `linux_package_update`

### Services (4 tools)
- `linux_service_list` — list systemd services
- `linux_service_control` — start/stop/restart/reload/enable/disable, `enable-now`/`disable-now`, `daemon-reload`
  (no unit needed), `status` (exit code 3 = inactive is not an error), `is-active`/`is-enabled` (state + exit code)
- `linux_service_show` — show unit file
- `linux_service_logs` — journalctl as root, ISO timestamps, `since`/`until`

### Network (6 tools)
- `linux_network_list_interfaces`
- `linux_network_show_routes` — policy rules (`ip rule`) plus a routing table: `table` = main (default), all, or e.g. 214
- `linux_network_route_get` — which route a packet takes (`ip route get`) with `from`, `iif`, `oif`, `mark`
- `linux_network_firewall_rules` — `iptables-save -c` / `ip6tables-save -c` (all tables, with counters) plus the nftables
  tables iptables does not manage (`nft: all|native|none`)
- `linux_network_show_connections` — `ss -tunlp` as root (TCP and UDP, with processes)
- `linux_network_dns_config` — resolv.conf and resolvectl

### WireGuard (7 tools)
All run as root; configs are written with mode 600. Before every change the config is copied to
`/etc/wireguard/backup/<if>.conf.<UTC stamp>` (directory mode 700); the newest 10 copies per interface are kept.
- `linux_wireguard_show_interfaces` (`wg show all`), `linux_wireguard_show_config` (keys masked)
- `linux_wireguard_create_interface` — `private_key_file` (or a generated key), `addresses`, `listen_port`, `mtu`, `table`,
  `post_up`/`post_down` (arrays, one line each); started and enabled through `systemctl` (`wg-quick@<if>`). `overwrite`
  rebuilds an existing config: the current private key and all `[Peer]` blocks are kept by default (`keep_peers: false`
  drops the peers), and it refuses while a current `[Interface]` setting line (e.g. `Table = off`, each of several
  `PostUp` lines) is not given again, unless `discard_settings: true`. The interface keeps its state: started only if it
  was running, enabled at boot only if it was enabled (`start` / `enable` override). A running interface is stopped with
  its old config first; if the new one fails to start, the old one is restored and started again
- `linux_wireguard_update_interface` — change `mtu`, `listen_port`, `table`, `addresses`, `post_up`/`post_down` or `unset` a
  setting, keeping the key, the peers, comments and every other line. MTU and ListenPort are applied live (`ip link`,
  `wg syncconf`); anything else restarts `wg-quick@<if>`, with the old config restored and started again if that fails.
  Refuses a Table change that leaves a `0.0.0.0/0` peer routing into the main table
- `linux_wireguard_add_peer` — validated key/AllowedIPs/endpoint; refuses a duplicate key, an AllowedIPs prefix another peer
  already has, and `0.0.0.0/0`/`::/0` unless the interface has `Table = off` or a table number (`allow_default_route`
  overrides); `preshared_key_file` reads the PSK on the server
- `linux_wireguard_remove_peer` — removes the whole `[Peer]` block with its comments
- Peer changes reach a running interface through `wg syncconf` only — the interface is never taken down; if the sync fails,
  the previous config is restored and re-synced. A ListenPort, FwMark or PrivateKey the config leaves out (set by
  PostUp, or a random port) is taken from the running interface, so syncconf does not reset them. Since syncconf adds no
  routes, the tools then add or drop the routes of the peer's AllowedIPs the way wg-quick does at start: none with
  `Table = off`, into table N with `Table = N`, into main with `Table = auto` unless the interface's own subnet (from
  `Address`) covers the prefix — another peer's shorter prefix does not, since wg-quick adds longest prefixes first;
  removal deletes only exact, non-kernel routes on that interface. A stopped interface just gets the new config
  (`applied: false`)
- `linux_wireguard_generate_keypair` — with `key_file` the private key stays on the server (`umask 077`, `.pub` next to it)
  and only the public key is returned; returning the private key needs `reveal_private_key: true`

### Cron (3 tools)
- `linux_cron_list`, `linux_cron_add`, `linux_cron_remove`

### Users (4 tools)
- `linux_user_list`, `linux_user_add`
- `linux_user_add_ssh_key`, `linux_user_remove_ssh_key`

## Testing

```bash
npm test
```

## License

MIT
