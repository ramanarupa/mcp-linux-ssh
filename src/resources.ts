import { LinuxClient } from "./linux-client.js";
import { maskSecrets } from "./utils.js";

interface Resource {
  uri: string;
  name: string;
  description: string;
  mimeType?: string;
  handler: (client: LinuxClient) => Promise<string>;
}

/** Run a read-only diagnostic script as root and return its output even if some step failed. */
async function report(client: LinuxClient, script: string): Promise<string> {
  const r = await client.executeCommandRaw(script, { sudo: true });
  return r.stdout + (r.stderr.trim() ? `\n[stderr]\n${r.stderr}` : "");
}

export const resources: Resource[] = [
  {
    uri: "linux://config/resolv",
    name: "DNS Configuration",
    description: "Contents of /etc/resolv.conf",
    mimeType: "text/plain",
    handler: async (client: LinuxClient) => {
      return await client.readFile("/etc/resolv.conf");
    },
  },
  {
    uri: "linux://config/hosts",
    name: "Hosts File",
    description: "Contents of /etc/hosts",
    mimeType: "text/plain",
    handler: async (client: LinuxClient) => {
      return await client.readFile("/etc/hosts");
    },
  },
  {
    uri: "linux://config/sshd",
    name: "SSH Server Config (effective)",
    description:
      "The configuration sshd actually uses (sshd -T: main file plus sshd_config.d drop-ins, first value wins), the ssh.socket unit " +
      "(on Ubuntu 24.04 the listening port comes from socket activation) and the sockets sshd listens on. Reading only " +
      "/etc/ssh/sshd_config is misleading: a drop-in or the socket overrides it.",
    mimeType: "text/plain",
    handler: async (client: LinuxClient) => {
      return await report(
        client,
        [
          "echo '=== sshd -T (effective configuration) ==='",
          "sshd -T 2>&1",
          "echo",
          "echo '=== ssh.socket (socket activation: ListenStream= sets the port) ==='",
          "systemctl cat ssh.socket 2>&1",
          "echo",
          "echo '=== Listening TCP sockets of sshd / systemd ==='",
          "ss -tlnp 2>&1 | grep -E 'sshd|\"systemd\"' || echo '(none found)'",
          "exit 0",
        ].join("\n")
      );
    },
  },
  {
    uri: "linux://status/system",
    name: "System Status",
    description: "System information: OS, kernel, uptime, memory, disk",
    mimeType: "text/plain",
    handler: async (client: LinuxClient) => {
      return await client.executeCommand(
        "echo '=== OS ===' && cat /etc/os-release 2>/dev/null && echo && " +
          "echo '=== Kernel ===' && uname -a && echo && " +
          "echo '=== Uptime ===' && uptime && echo && " +
          "echo '=== Memory ===' && free -h && echo && " +
          "echo '=== Disk ===' && df -h"
      );
    },
  },
  {
    uri: "linux://status/network",
    name: "Network Status",
    description: "Network interfaces, policy routing rules and the main routing table",
    mimeType: "text/plain",
    handler: async (client: LinuxClient) => {
      return await client.executeCommand(
        "echo '=== Interfaces ===' && ip addr show && echo && " +
          "echo '=== Policy rules (ip rule) ===' && ip rule show && echo && " +
          "echo '=== Routes (main) ===' && ip route show && echo && " +
          "echo '=== IPv6 Routes ===' && ip -6 route show 2>/dev/null"
      );
    },
  },
  {
    uri: "linux://logs/system",
    name: "System Logs",
    description: "Recent system journal entries (ISO timestamps with the server's UTC offset)",
    mimeType: "text/plain",
    handler: async (client: LinuxClient) => {
      return await client.executeCommand("journalctl -n 100 --no-pager -o short-iso", { sudo: true });
    },
  },
  {
    uri: "linux://logs/auth",
    name: "Authentication Logs",
    description: "Recent sshd journal entries (ISO timestamps with the server's UTC offset)",
    mimeType: "text/plain",
    handler: async (client: LinuxClient) => {
      return await client.executeCommand("journalctl -u ssh -n 50 --no-pager -o short-iso", { sudo: true });
    },
  },
  {
    uri: "linux://config/wireguard",
    name: "WireGuard Configuration",
    description: "WireGuard config files (private keys masked)",
    mimeType: "text/plain",
    handler: async (client: LinuxClient) => {
      const output = await client.executeCommand(
        'found=0; for f in /etc/wireguard/*.conf; do [ -f "$f" ] || continue; found=1; echo "=== $f ==="; cat -- "$f"; echo; done; [ $found = 1 ] || echo "No WireGuard configs found"',
        { sudo: true }
      );
      return maskSecrets(output);
    },
  },
];
