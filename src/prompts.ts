interface Prompt {
  name: string;
  description: string;
  arguments?: Array<{ name: string; description: string; required?: boolean }>;
  handler: (
    args: Record<string, any>
  ) => Promise<
    Array<{ role: "user" | "assistant"; content: { type: "text"; text: string } }>
  >;
}

/** Rules every prompt shares: how this server reaches root, and how to keep the MCP session alive. */
const GROUND_RULES = `Ground rules for this server:
- Tools that need root (WireGuard, services, packages, firewall, logs) use sudo by themselves. For files and shell commands pass sudo: true when the path or command needs root; inside a sudo command, redirections ('> /etc/…') also run as root.
- Every change that could cut the SSH connection (SSH port/auth, firewall, default route, WireGuard with 0.0.0.0/0) must keep the current MCP session working: check it from a second call before removing the old setting.
- Back up a file before changing it (linux_file_backup) and keep the backup.`;

export const prompts: Prompt[] = [
  {
    name: "setup-wireguard",
    description: "Step-by-step guide for setting up a WireGuard VPN server or client",
    arguments: [
      { name: "mode", description: "Server or client setup", required: true },
      { name: "interface_name", description: "WireGuard interface name (e.g., wg0)" },
      { name: "port", description: "Listen port for server mode" },
      { name: "subnet", description: "VPN subnet (e.g., 10.0.0.0/24)" },
    ],
    handler: async (args) => {
      const mode = args.mode || "server";
      const iface = args.interface_name || "wg0";
      const port = args.port || "51820";
      const subnet = args.subnet || "10.0.0.0/24";

      return [
        {
          role: "user" as const,
          content: {
            type: "text" as const,
            text: `Set up a WireGuard ${mode} on this Linux server.

Interface: ${iface}
${mode === "server" ? `Listen port: ${port}\nSubnet: ${subnet}` : ""}

${GROUND_RULES}

Steps:
1. Check if WireGuard is installed (linux_package_list_installed filter=wireguard); if not, install it in one call: linux_package_install packages=["wireguard-tools"].
2. Generate the key on the server so it never enters the conversation: linux_wireguard_generate_keypair key_file=/etc/wireguard/${iface}.key (returns only the public key).
3. Create the interface: linux_wireguard_create_interface with private_key_file=/etc/wireguard/${iface}.key${mode === "server" ? `, listen_port=${port}` : ""}.
   - If any peer will get AllowedIPs 0.0.0.0/0 (full tunnel, return traffic from the internet), set table="off" and add the routes you need in post_up. Without it wg-quick sends this server's own traffic into the tunnel and SSH/MCP is cut off.
   - Do not add a DNS line on a server: wg-quick would rewrite /etc/resolv.conf.
   - Make post_up idempotent ('ip rule del … 2>/dev/null || true; ip rule add …'), or a later restart fails with "RTNETLINK answers: File exists".
   - If the peer endpoint is a local obfuscator on 127.0.0.1, set mtu explicitly (e.g. 1420): wg-quick would derive a bogus one from the loopback route.
   - Later changes to MTU, ListenPort, Table, Address or PostUp/PostDown go through linux_wireguard_update_interface, which keeps the key and the peers.
${mode === "server" ? `4. Enable forwarding persistently: write /etc/sysctl.d/99-wireguard.conf with "net.ipv4.ip_forward = 1" (linux_file_write sudo=true), then run "sysctl --system" (sudo). Do not append to /etc/sysctl.conf with '>>' as the SSH user — the redirection would not run as root.
5. If a userspace UDP relay (e.g. an obfuscator) sits in front of WireGuard, also raise net.core.rmem_max and net.core.wmem_max to 16777216 there: with the default ~200–400 KB socket buffers it drops packets and the tunnel crawls.
6. NAT: add MASQUERADE for ${subnet} out of the WAN interface (in post_up, or in /etc/iptables/rules.v4 with netfilter-persistent). If clients' traffic goes through a second tunnel (nested WireGuard), clamp the MSS of forwarded TCP in mangle FORWARD (both directions, e.g. --set-mss 1360): --clamp-mss-to-pmtu in OUTPUT does not cover forwarded traffic, and pages connect but never load.
7. Open UDP ${port} if a firewall filters INPUT (linux_network_firewall_rules shows all tables).
8. Add each client with linux_wireguard_add_peer (keys and PSK via files: preshared_key_file).
9. Verify: linux_wireguard_show_interfaces (handshakes), linux_network_route_get destination=1.1.1.1 from=<client IP> iif=${iface}.` : `4. Add the server as a peer (linux_wireguard_add_peer), with persistent_keepalive=25 if this side is behind NAT or is the side that must keep the tunnel alive.
5. Test connectivity: ping the server's tunnel address; check the handshake with linux_wireguard_show_interfaces.`}

Show the public key at the end so it can be shared with ${mode === "server" ? "clients" : "the server"}.`,
          },
        },
      ];
    },
  },
  {
    name: "security-audit",
    description: "Perform a security audit of the Linux server",
    handler: async () => {
      return [
        {
          role: "user" as const,
          content: {
            type: "text" as const,
            text: `Perform a comprehensive security audit of this Linux server. Change nothing — report only.

${GROUND_RULES}

1. **SSH** — read the resource linux://config/sshd (effective config from sshd -T, the ssh.socket unit, listening sockets). Do not judge from /etc/ssh/sshd_config alone: drop-ins in /etc/ssh/sshd_config.d/ win (first value counts) and on Ubuntu 24.04 the port comes from ssh.socket.
   - PermitRootLogin, PasswordAuthentication, AllowUsers, the real listening port.
   - Note how this MCP server itself logs in (password or key) before recommending changes to authentication.
   - fail2ban: is it running, does the sshd jail watch the real port, and is the MCP/admin source address in ignoreip?

2. **Open ports** — linux_network_show_connections (TCP and UDP, with processes). Expected UDP listeners (WireGuard, obfuscators) are normal; anything unexpected listening on 0.0.0.0 is a finding (e.g. a resolver like dnsmasq on all interfaces = open resolver).

3. **Firewall** — linux_network_firewall_rules (all tables: filter, nat, mangle, raw, plus native nftables). Note the INPUT policy, and NAT/mangle rules that matter for tunnels.

4. **Users** — linux_user_list; sudo rights (cat /etc/sudoers.d/*, sudo=true) and who may sudo without a password.

5. **Updates and CVEs** — apt list --upgradable; for a specific CVE: "pro fix --dry-run CVE-…" (sudo) checks the installed packages against Ubuntu's tracker without changing anything. Kernel: compare uname -r with the newest installed linux-image (a reboot may be pending).

6. **Auth logs** — linux://logs/auth and linux_service_logs service=fail2ban: failed logins, bans, logins from unexpected addresses.

7. **Services** — linux_service_list state=running and state=failed.

8. **Secrets on disk** — permissions of /etc/wireguard (700, files 600), key files, obfuscator configs. Never print private keys or PSKs.

Provide a summary with severity ratings and actionable recommendations, each with the risk of applying it over this SSH session.`,
          },
        },
      ];
    },
  },
  {
    name: "troubleshoot-connectivity",
    description: "Diagnose network connectivity issues",
    arguments: [
      { name: "issue", description: "Description of the connectivity issue", required: true },
    ],
    handler: async (args) => {
      const issue = args.issue || "general connectivity problem";

      return [
        {
          role: "user" as const,
          content: {
            type: "text" as const,
            text: `Troubleshoot this network issue: ${issue}

${GROUND_RULES}

Run these diagnostic steps:

1. **Interfaces** — linux_network_list_interfaces: interfaces up, addresses present.
2. **Routing** — linux_network_show_routes (policy rules and the main table; table=all for the rest), then linux_network_route_get for the failing destination — with from/iif to simulate a client's forwarded packet, or mark for fwmark rules. Check for "unreachable" fallbacks in per-client tables.
3. **DNS** — linux_network_dns_config.
4. **WireGuard** — linux_wireguard_show_interfaces: latest handshake and transfer counters per peer. A handshake with RX growing only by keepalives (32 B / 25 s) means the other side drops our data (its AllowedIPs/firewall), not a transport problem.
5. **Connectivity tests** (linux_system_execute_command, confirm=true; bound everything with timeout):
   - ping -c 3 -W 2 8.8.8.8; ping -c 3 google.com; curl -sS -o /dev/null -w '%{http_code} %{time_connect}\\n' --max-time 10 https://google.com
   - through a specific path: curl --interface <iface> https://api.ipify.org (which exit IP is used)
   - throughput/loss: iperf3 (UDP at fixed rates shows loss under load; mtr at low rate can look clean while a congested link drops under load).
   - before trusting traceroute/mtr from this server, check mangle POSTROUTING for a TTL-rewrite rule (--ttl-set): it makes every hop look like the destination.
   - if a TCP flow stalls after a fixed ~30–130 KB while UDP and small requests pass, suspect DPI/shaping on the path rather than MTU or DNS: compare plain TCP with the same flow inside a WireGuard tunnel.
   - if a WireGuard handshake to a peer never arrives while plain UDP from another source port does, the path may black-hole that one source port: change ListenPort.
6. **Firewall** — linux_network_firewall_rules: packet counters show which rule the traffic hits.
7. **Listening services** — linux_network_show_connections.
8. **Logs** — linux_service_logs (since/until narrow the window; timestamps are in the server's time zone, usually UTC).

Identify the root cause and suggest fixes.`,
          },
        },
      ];
    },
  },
  {
    name: "harden-server",
    description: "Server hardening checklist and implementation",
    handler: async () => {
      return [
        {
          role: "user" as const,
          content: {
            type: "text" as const,
            text: `Harden this Linux server (Ubuntu 24.04). Read the current state first, then propose each change and ask before applying it.

${GROUND_RULES}

1. **SSH** (read linux://config/sshd first):
   - Put settings in a drop-in, /etc/ssh/sshd_config.d/10-local.conf, not in the main file; sshd takes the FIRST value it reads, and the Include comes first.
   - PermitRootLogin no; AllowUsers <admin user>. Make sure the admin user is in the sudo group and its sudo works first.
   - Do NOT disable PasswordAuthentication while this MCP server (or the admin) logs in with a password — that locks the session out. Switch MCP to a key first.
   - Changing the port: Ubuntu 24.04 uses socket activation, so the port comes from ssh.socket (sshd-socket-generator reads Port at daemon-reload). Do it in two steps: listen on both old and new port, run "sshd -t", "systemctl daemon-reload", "systemctl restart ssh.socket" (existing sessions survive), verify a login on the new port from outside, update LINUX_SSH_PORT of this MCP server, and only then remove the old port.
   - MaxAuthTries, LoginGraceTime.

2. **fail2ban**: install, jail sshd on the real port, e.g. maxretry 3 / findtime 1h / bantime 7d; put the MCP/admin source addresses and tunnel subnets into ignoreip so a reconnect storm cannot ban this session.

3. **Firewall** — careful, the defaults matter:
   - List listening sockets first (linux_network_show_connections), TCP and UDP. WireGuard and obfuscator ports are UDP and must stay open.
   - If INPUT is currently ACCEPT and tunnels run here, a default-deny (ufw enable) without allowing every one of those ports cuts the tunnels; "ufw allow OpenSSH" opens 22, not a custom SSH port.
   - Prefer adding explicit DROP rules for abusive networks, persisted in /etc/iptables/rules.v4 (iptables-restore --test before loading). After iptables-restore, re-run anything that adds rules in PostUp hooks (e.g. restart wg-quick@<iface>).

4. **Automatic updates**: unattended-upgrades for security updates; note when a reboot is required, and schedule it (linux_system_reboot uses systemd-run, so the call returns before the session drops).

5. **System**:
   - Disable unused services.
   - Permissions on sensitive files: /etc/wireguard 700, its files 600; key files 600.
   - sysctl hardening in /etc/sysctl.d/*.conf (not by appending to /etc/sysctl.conf); keep net.ipv4.ip_forward=1 if this server routes tunnel traffic.

6. **Monitoring**: log rotation for any remote syslog files; sysstat/atop for history.

Apply one change at a time and verify the MCP session still works after each.`,
          },
        },
      ];
    },
  },
];
