import {LinuxClient} from "./linux-client.js";

interface Resource {
  uri: string;
  name: string;
  description: string;
  mimeType?: string;
  handler: (client: LinuxClient) => Promise<string>;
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
    name: "SSH Server Config",
    description: "Contents of /etc/ssh/sshd_config",
    mimeType: "text/plain",
    handler: async (client: LinuxClient) => {
      return await client.readFile("/etc/ssh/sshd_config");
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
    description: "Network interfaces and routing table",
    mimeType: "text/plain",
    handler: async (client: LinuxClient) => {
      return await client.executeCommand(
        "echo '=== Interfaces ===' && ip addr show && echo && " +
        "echo '=== Routes ===' && ip route show && echo && " +
        "echo '=== IPv6 Routes ===' && ip -6 route show 2>/dev/null"
      );
    },
  },
  {
    uri: "linux://logs/system",
    name: "System Logs",
    description: "Recent system log entries",
    mimeType: "text/plain",
    handler: async (client: LinuxClient) => {
      return await client.executeCommand("journalctl -n 100 --no-pager");
    },
  },
  {
    uri: "linux://logs/auth",
    name: "Authentication Logs",
    description: "Recent authentication log entries",
    mimeType: "text/plain",
    handler: async (client: LinuxClient) => {
      return await client.executeCommand("journalctl -u ssh -n 50 --no-pager");
    },
  },
  {
    uri: "linux://config/wireguard",
    name: "WireGuard Configuration",
    description: "WireGuard config files (private keys masked)",
    mimeType: "text/plain",
    handler: async (client: LinuxClient) => {
      const output = await client.executeCommand(
        'for f in /etc/wireguard/*.conf; do [ -f "$f" ] && echo "=== $f ===" && cat "$f" && echo; done 2>/dev/null || echo "No WireGuard configs found"'
      );
      // Mask private keys and preshared keys
      return output.replace(/((?:PrivateKey|PresharedKey)\s*=\s*)\S+/g, "$1[MASKED]");
    },
  },
];
