# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [1.1.1] - 2026-12-08

### Fixed

- WireGuard `add_peer` with `Table = auto` skipped the route for a prefix inside another peer's shorter prefix (a /25 under
  another peer's /24); once that peer was removed, the traffic left past the tunnel. Only the interface's own subnet route
  counts as coverage now, as at wg-quick's start.
- `wg syncconf` (used by `add_peer`, `remove_peer`, `update_interface`) gave an interface without `ListenPort` a new
  random port on every call and cleared an FwMark or private key set from PostUp. They are now taken from the running
  interface when the config leaves them out.
- `create_interface` with `overwrite` silently dropped PostUp/PostDown lines when fewer were given than the config had;
  it now compares lines (addresses one by one) and lists every line it would drop. `post_up` / `post_down` take arrays.
- `create_interface` with `overwrite` started and enabled an interface that had been stopped and disabled; it now keeps
  the previous state unless `start` / `enable` say otherwise.

## [1.1.0] - 2026-12-08

### Breaking changes

- **Host-key verification is fail-closed.** The server refuses to start unless `LINUX_SSH_HOST_KEY_FINGERPRINT` is set
  (or `LINUX_SSH_INSECURE=1` opts out). Get the fingerprint with
  `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`.
- **`linux_system_execute_command` result shape.** It now returns `{ success, exit_code, signal?, output, stderr }` and
  reports a non-zero exit instead of throwing, so stdout is no longer lost. Callers that relied on an error for a failed
  command should check `success` / `exit_code`.
- **`linux_wireguard_generate_keypair`** no longer returns a private key by default: pass `key_file` (the key stays on
  the server; only the public key is returned) or `reveal_private_key: true`.
- **Non-root SSH users get sudo automatically.** With `LINUX_SSH_SUDO=auto` (the default) a non-root user with
  `LINUX_SSH_PASSWORD` set runs root-only tools through sudo with that password. Set `LINUX_SSH_SUDO=none` to keep the
  old behaviour.
- **`linux_network_firewall_rules` result shape:** separate `iptables`, `ip6tables` and `nftables` fields.
- **`linux_file_read`** returns at most 256 KiB by default (`max_bytes`, `tail_lines` to change it) and reports `size`
  and `truncated`.
- **Secrets are masked** in tool output (WireGuard private/preshared keys, `key =` lines, key files); pass
  `reveal_secrets: true` where a tool offers it.

### Added

- sudo support for non-root SSH users: `LINUX_SSH_SUDO` (`auto`, `none`, `nopasswd`, `password`) and
  `LINUX_SSH_SUDO_PASSWORD`. The password is passed over stdin, never on a command line. File tools and
  `execute_command` take `sudo: true`.
- `execute_command`: `timeout_ms` (up to 10 min); on a timeout the output so far is returned with `timed_out: true`;
  output over 32 MiB stops the command (`truncated: true`).
- `linux_wireguard_update_interface`: change MTU, ListenPort, Table, Address or PostUp/PostDown of an existing interface,
  keeping the key, the peers and every other line. MTU and ListenPort are applied live; other changes restart the unit,
  with rollback if that fails.
- `linux_network_route_get` (`ip route get` with `from`, `iif`, `oif`, `mark`); `linux_network_show_routes` also returns
  the policy rules (`rules`) and takes `table`.
- WireGuard: `mtu` and `table` for `create_interface`; `private_key_file` / `preshared_key_file` so keys stay on the
  server; `generate_keypair` with `key_file`.
- Packages: several in one call, `debconf_selections`, `update`, `timeout_ms`.
- Services: `daemon-reload`, `enable-now`, `disable-now`, `is-active`, `is-enabled`; logs with `since` / `until` and ISO
  timestamps.
- `LINUX_SSH_PASSPHRASE` for encrypted private keys.
- The `linux://config/sshd` resource shows the effective configuration (`sshd -T`, `ssh.socket`, listening sockets).

### Changed

- WireGuard changes never take a running interface down: peers are applied with `wg syncconf`; if that fails, the previous
  config is restored and re-synced. Routes for the AllowedIPs of added or removed peers are updated the way wg-quick does
  at start.
- `create_interface` starts and enables the interface through `systemctl` (`wg-quick@<if>`), so `systemctl restart`
  works later. With `overwrite` it keeps the current private key and peers and refuses to drop `[Interface]` settings
  that are not given again.
- `add_peer` refuses a duplicate public key, AllowedIPs another peer already has, and `0.0.0.0/0` / `::/0` unless the
  interface has `Table = off` or a dedicated table.
- WireGuard config backups go to `/etc/wireguard/backup/` (mode 700); the newest 10 per interface are kept.
- `linux_system_reboot` schedules the reboot with `systemd-run`, so the call returns before the connection drops.
- `linux_file_write` writes atomically (temporary file + `mv`, mode and owner kept, size verified).
- `linux_network_firewall_rules` shows every iptables table with counters (`iptables-save -c`) plus the nftables tables
  iptables does not manage.
- Package installs are non-interactive: changed config files are kept (`--force-confold`), and needrestart does not
  restart services during the call.
- The SSH connection is opened in the background: the server starts even when the host is down, and each tool call
  reconnects.
- The default command timeout is 60 s (was 30 s).
- Dependencies: `@modelcontextprotocol/sdk` 1.32, TypeScript 7, vitest 5.

### Fixed

- `remove_peer` removed only the `[Peer]` line when a comment followed it, leaving the peer's settings attached to the
  previous peer.
- Option injection through package names, names starting with `-`, and newlines in values written into config files.
- A channel error on a command no longer crashes the server.
- `add_ssh_key` no longer duplicates a key and keeps backslashes intact.
- `LINUX_SSH_PORT` is validated; `~` in `LINUX_SSH_PRIVATE_KEY_FILE` is expanded correctly.

## [1.0.0]

- First version.

[1.1.1]: https://github.com/ramanarupa/mcp-linux-ssh/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/ramanarupa/mcp-linux-ssh/releases/tag/v1.1.0
