import { LinuxClient } from "../linux-client.js";
import { Tool } from "../types.js";
import { shellQuote, validateIp, validateName, validateFwmark, validateRouteTable } from "../utils.js";

/** Tables iptables-nft keeps in nftables; iptables-save already shows them. */
const IPTABLES_NFT_TABLES = ["filter", "nat", "mangle", "raw", "security"];

/** Run a read-only command as root; a missing tool or an error becomes a note instead of failing the whole call. */
async function section(client: LinuxClient, command: string): Promise<string> {
  const r = await client.executeCommandRaw(command, { sudo: true });
  if (r.code === 0) return r.stdout;
  return `(failed with code ${r.code}: ${(r.stderr || r.stdout).trim()})`;
}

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
    description:
      "Show routing: the policy rules (ip rule) and a routing table — main by default; table: 'all' or a policy-routing table " +
      "such as 214. Use linux_network_route_get to see which route a given packet actually takes.",
    inputSchema: {
      type: "object",
      properties: {
        family: {
          type: "string",
          enum: ["4", "6", "all"],
          description: "Address family: 4 (IPv4), 6 (IPv6), all (default: all)",
        },
        table: {
          type: "string",
          description: "Routing table: main (default), all, local, a number or a name from /etc/iproute2/rt_tables",
        },
      },
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const family = args.family ?? "all";
      if (!["4", "6", "all"].includes(String(family))) {
        throw new Error(`Invalid family: ${JSON.stringify(family)}. Must be 4, 6 or all.`);
      }
      const table = args.table === undefined ? "main" : validateRouteTable(args.table);
      const fams = family === "all" ? ["4", "6"] : [String(family)];

      const parts: string[] = [];
      const rules: string[] = [];
      for (const f of fams) {
        const label = f === "4" ? "IPv4" : "IPv6";
        parts.push(`--- ${label} routes (table ${table}) ---\n` + (await client.executeCommand(`ip -${f} route show table ${shellQuote(table)}`)));
        rules.push(`--- ${label} rules ---\n` + (await client.executeCommand(`ip -${f} rule show`)));
      }
      return {
        success: true,
        routes: parts.join("\n"),
        rules: rules.join("\n"),
      };
    },
  },
  {
    name: "linux_network_route_get",
    description:
      "Ask the kernel which route a packet takes (ip route get), policy rules included: e.g. destination 1.1.1.1 from 10.0.14.3 " +
      "iif wg_host shows whether a WireGuard client's traffic leaves through the intended tunnel and table; mark tests fwmark-based rules.",
    inputSchema: {
      type: "object",
      properties: {
        destination: {
          type: "string",
          description: "Destination address (e.g., '1.1.1.1')",
        },
        from: {
          type: "string",
          description: "Source address (needed together with iif to simulate forwarded traffic)",
        },
        iif: {
          type: "string",
          description: "Incoming interface, to simulate a packet arriving there (e.g., 'wg_host')",
        },
        oif: {
          type: "string",
          description: "Outgoing interface to force",
        },
        mark: {
          type: "string",
          description: "Firewall mark of the packet (e.g., '0x4')",
        },
      },
      required: ["destination"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      let command = `ip route get ${shellQuote(validateIp(args.destination, "destination"))}`;
      if (args.from !== undefined) command += ` from ${shellQuote(validateIp(args.from, "from"))}`;
      if (args.iif !== undefined) {
        validateName(args.iif, "iif");
        command += ` iif ${shellQuote(args.iif)}`;
      }
      if (args.oif !== undefined) {
        validateName(args.oif, "oif");
        command += ` oif ${shellQuote(args.oif)}`;
      }
      if (args.mark !== undefined) command += ` mark ${shellQuote(validateFwmark(args.mark))}`;

      const output = await client.executeCommand(command, { sudo: true });
      return {
        success: true,
        command,
        route: output.trim(),
      };
    },
  },
  {
    name: "linux_network_firewall_rules",
    description:
      "Show the firewall as root: iptables-save -c (every table — filter, nat, mangle, raw — with packet counters) and, " +
      "unless nft is 'none', the nftables tables that iptables does not manage (nft: 'all' lists the whole ruleset).",
    inputSchema: {
      type: "object",
      properties: {
        family: {
          type: "string",
          enum: ["4", "6", "all"],
          description: "iptables family: 4, 6 or all (default: all)",
        },
        nft: {
          type: "string",
          enum: ["native", "all", "none"],
          description: "nftables output: native (default — tables iptables-nft does not manage), all, or none",
        },
      },
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const family = args.family ?? "all";
      const nft = args.nft ?? "native";
      if (!["4", "6", "all"].includes(String(family))) {
        throw new Error(`Invalid family: ${JSON.stringify(family)}. Must be 4, 6 or all.`);
      }
      if (!["native", "all", "none"].includes(String(nft))) {
        throw new Error(`Invalid nft: ${JSON.stringify(nft)}. Must be native, all or none.`);
      }

      const result: Record<string, unknown> = { success: true };
      if (family !== "6") result.iptables = await section(client, "iptables-save -c");
      if (family !== "4") result.ip6tables = await section(client, "ip6tables-save -c");
      if (nft === "all") {
        result.nftables = await section(client, "nft list ruleset");
      } else if (nft === "native") {
        const skip = ["ip", "ip6"]
          .flatMap((fam) => IPTABLES_NFT_TABLES.map((t) => `"${fam} ${t}"`))
          .join("|");
        result.nftables = await section(
          client,
          [
            "command -v nft >/dev/null || { echo 'nft not installed'; exit 0; }",
            "nft list tables | while read -r _ fam name; do",
            `  case "$fam $name" in ${skip}) continue ;; esac`,
            '  nft list table "$fam" "$name"',
            "done",
          ].join("\n")
        );
      }
      return result;
    },
  },
  {
    name: "linux_network_show_connections",
    description: "Show listening ports and active connections, with the owning processes (ss, as root)",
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
      const output = await client.executeCommand(command, { sudo: true });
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
