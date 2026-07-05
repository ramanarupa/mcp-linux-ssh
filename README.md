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

Either `LINUX_SSH_PASSWORD` or `LINUX_SSH_PRIVATE_KEY_FILE` / `LINUX_SSH_PRIVATE_KEY` is required.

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
        "LINUX_SSH_USERNAME": "root",
        "LINUX_SSH_PRIVATE_KEY_FILE": "~/.ssh/id_rsa"
      }
    }
  }
}
```

Tools will be available as `mcp__vps__linux_*` in Claude Code.

## Tools Reference

### System (5 tools)
- `linux_system_info` — OS, kernel, uptime, memory
- `linux_system_execute_command` — run arbitrary commands (requires confirm)
- `linux_system_disk_usage` — disk usage stats
- `linux_system_list_processes` — processes sorted by memory
- `linux_system_reboot` — reboot server (requires confirm)

### Files (8 tools)
- `linux_file_read`, `linux_file_write`, `linux_file_append`, `linux_file_delete`
- `linux_file_list_directory`, `linux_file_create_directory`
- `linux_file_search_content`, `linux_file_backup`

### Packages (4 tools)
- `linux_package_list_installed`, `linux_package_install`, `linux_package_remove`, `linux_package_update`
- Uses apt-get/dpkg

### Services (4 tools)
- `linux_service_list` — list systemd services
- `linux_service_control` — start/stop/restart/enable/disable/status
- `linux_service_show` — show unit file
- `linux_service_logs` — show service logs via journalctl

### Network (5 tools)
- `linux_network_list_interfaces`, `linux_network_show_routes`
- `linux_network_firewall_rules` — auto-detects nftables/iptables
- `linux_network_show_connections` — listening ports and connections
- `linux_network_dns_config` — resolv.conf and resolvectl

### WireGuard (6 tools)
- `linux_wireguard_show_interfaces`, `linux_wireguard_show_config`
- `linux_wireguard_create_interface` — generates wg-quick config
- `linux_wireguard_add_peer`, `linux_wireguard_remove_peer`
- `linux_wireguard_generate_keypair`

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
