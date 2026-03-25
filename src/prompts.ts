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

Steps:
1. Check if WireGuard is installed (linux_package_list_installed filter=wireguard)
2. If not, install the packages one at a time (linux_package_install package=wireguard, then linux_package_install package=wireguard-tools)
3. Generate a key pair (linux_wireguard_generate_keypair)
4. Create the interface (linux_wireguard_create_interface)
${mode === "server" ? `5. Enable IP forwarding via linux_system_execute_command (confirm=true): echo 'net.ipv4.ip_forward=1' >> /etc/sysctl.conf && sysctl -p
6. Add PostUp/PostDown iptables rules for NAT masquerade
7. Open the port in the firewall` : `5. Add the server as a peer (linux_wireguard_add_peer)
6. Test connectivity`}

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
            text: `Perform a comprehensive security audit of this Linux server. Check:

1. **SSH Configuration** — read /etc/ssh/sshd_config:
   - Is root login disabled or key-only?
   - Is password auth disabled?
   - Which port is SSH listening on?
   - Are there any weak settings?

2. **Open Ports** — use linux_network_show_connections:
   - What services are listening?
   - Any unexpected open ports?

3. **Firewall** — use linux_network_firewall_rules:
   - Is a firewall active?
   - Are rules appropriate?

4. **Users** — use linux_user_list:
   - Are there unnecessary user accounts?
   - Any accounts with shells that shouldn't have them?

5. **Updates** — check for available security updates

6. **Auth Logs** — read linux://logs/auth:
   - Any failed login attempts?
   - Any suspicious activity?

7. **Services** — use linux_service_list (state=running):
   - Any unnecessary services running?

Provide a summary with severity ratings and actionable recommendations.`,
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

Run these diagnostic steps:

1. **Interfaces** — linux_network_list_interfaces: check if interfaces are up, have IPs
2. **Routes** — linux_network_show_routes: check default gateway exists
3. **DNS** — linux_network_dns_config: check resolv.conf has valid nameservers
4. **Connectivity tests** (via linux_system_execute_command with confirm=true):
   - ping -c 3 8.8.8.8 (basic internet)
   - ping -c 3 google.com (DNS resolution)
   - curl -s -o /dev/null -w "%{http_code}" https://google.com (HTTP/TLS)
5. **Firewall** — linux_network_firewall_rules: check if traffic is being dropped
6. **Listening services** — linux_network_show_connections: check expected services are up
7. **Logs** — linux_service_logs for relevant services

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
            text: `Harden this Linux server by checking and implementing the following:

1. **SSH Hardening**:
   - Disable root password login (PermitRootLogin prohibit-password)
   - Disable password auth entirely if keys are set up
   - Change default port if on 22
   - Add MaxAuthTries, LoginGraceTime limits

2. **Firewall Setup**:
   - Enable UFW or nftables
   - Allow only necessary ports (SSH, VPN, etc.)
   - Enable connection tracking

3. **fail2ban**:
   - Install and configure for SSH
   - Set ban time and max retries

4. **Automatic Updates**:
   - Install and configure unattended-upgrades
   - Enable security updates only

5. **System Tweaks**:
   - Disable unused services
   - Set proper file permissions on sensitive files
   - Enable kernel hardening (sysctl)

6. **Monitoring**:
   - Set up log rotation
   - Consider installing a monitoring agent

Read current config first, then suggest and apply changes. Ask before making each change.`,
          },
        },
      ];
    },
  },
];
