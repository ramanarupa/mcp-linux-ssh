import { LinuxClient } from "../linux-client.js";
import { Tool } from "../types.js";

export const networkTools: Tool[] = [
  {
    name: "linux_network_list_interfaces",
    description: "List all network interfaces with their addresses",
    inputSchema: {
      type: "object",
      properties: {
        json: {
          type: "boolean",
          description: "Return output as JSON (default: false)",
        },
      },
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const command = args.json ? "ip -j addr show" : "ip addr show";
      const output = await client.executeCommand(command);

      if (args.json) {
        try {
          return { success: true, interfaces: JSON.parse(output) };
        } catch {
          return { success: true, interfaces: output };
        }
      }

      return {
        success: true,
        interfaces: output,
      };
    },
  },
  {
    name: "linux_network_show_routes",
    description: "Show routing table",
    inputSchema: {
      type: "object",
      properties: {
        family: {
          type: "string",
          enum: ["4", "6", "all"],
          description: "Address family: 4 (IPv4), 6 (IPv6), all (default: all)",
        },
      },
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { family } = args;
      let command: string;
      if (family === "4") {
        command = "ip -4 route show";
      } else if (family === "6") {
        command = "ip -6 route show";
      } else {
        command = "ip route show; echo '--- IPv6 ---'; ip -6 route show";
      }
      const output = await client.executeCommand(command);
      return {
        success: true,
        routes: output,
      };
    },
  },
  {
    name: "linux_network_firewall_rules",
    description: "Show firewall rules (auto-detects nftables or iptables)",
    inputSchema: {
      type: "object",
      properties: {},
    },
    handler: async (client: LinuxClient) => {
      // Try nftables first, fall back to iptables
      let output: string;
      let backend: string;
      try {
        output = await client.executeCommand("nft list ruleset 2>/dev/null");
        backend = "nftables";
      } catch {
        try {
          output = await client.executeCommand("iptables -L -n -v 2>/dev/null");
          backend = "iptables";
        } catch {
          output = "No firewall backend found (neither nftables nor iptables)";
          backend = "none";
        }
      }
      return {
        success: true,
        backend,
        rules: output,
      };
    },
  },
  {
    name: "linux_network_show_connections",
    description: "Show listening ports and active connections",
    inputSchema: {
      type: "object",
      properties: {
        listening_only: {
          type: "boolean",
          description: "Show only listening sockets (default: true)",
        },
      },
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const listeningOnly = args.listening_only !== false;
      const command = listeningOnly ? "ss -tunlp" : "ss -tunp";
      const output = await client.executeCommand(command);
      return {
        success: true,
        connections: output,
      };
    },
  },
  {
    name: "linux_network_dns_config",
    description: "Show DNS configuration",
    inputSchema: {
      type: "object",
      properties: {},
    },
    handler: async (client: LinuxClient) => {
      const [resolv, resolvectl] = await Promise.all([
        client.executeCommand("cat /etc/resolv.conf"),
        client.executeCommand("resolvectl status 2>/dev/null || echo 'resolvectl not available'"),
      ]);
      return {
        success: true,
        resolv_conf: resolv,
        resolvectl: resolvectl.trim(),
      };
    },
  },
];
