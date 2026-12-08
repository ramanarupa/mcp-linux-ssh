import { LinuxClient, CommandIncompleteError } from "../linux-client.js";
import { Tool } from "../types.js";
import { shellQuote, validatePackageName, validateInt, validateSingleLine } from "../utils.js";

/**
 * Environment for apt runs over MCP:
 * - DEBIAN_FRONTEND=noninteractive: debconf takes defaults instead of asking;
 * - NEEDRESTART_MODE=l: needrestart only lists services to restart — it must not
 *   restart tunnels, the obfuscator or ssh in the middle of a call.
 */
const APT_ENV = "export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l";
/**
 * Keep locally modified config files: without a tty, dpkg's conffile question
 * would otherwise fail the install ("end of file on stdin at conffile prompt").
 */
const DPKG_OPTS = "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold";

const UPDATE_TIMEOUT = 180_000;
const DEFAULT_INSTALL_TIMEOUT = 300_000;
const MAX_TIMEOUT = 1_800_000;

const TIMEOUT_HINT =
  "apt may still be running on the server and hold the dpkg lock: check with `pgrep -a 'apt|dpkg'` before the next apt call. " +
  "If downloads stall, check the mirror in /etc/apt/sources.list.d/ (a slow or throttled international path is a known cause).";

function packageList(args: Record<string, any>): string[] {
  const list: unknown[] = Array.isArray(args.packages) ? args.packages : args.package !== undefined ? [args.package] : [];
  if (list.length === 0) {
    throw new Error("Give the package name(s): packages: ['iperf3', 'tcpdump'] (or package: 'iperf3')");
  }
  for (const p of list) validatePackageName(p as string);
  return list as string[];
}

function timeoutArg(value: unknown, fallback: number): number {
  return value === undefined ? fallback : validateInt(value, "timeout_ms", 10_000, MAX_TIMEOUT);
}

/** Run an apt step; a timeout comes back as the output so far plus what to check, not as a bare error. */
async function aptStep(client: LinuxClient, command: string, timeout: number, stdin?: string) {
  try {
    return { ok: true as const, output: await client.executeCommand(command, { sudo: true, timeout, stdin }) };
  } catch (error) {
    if (error instanceof CommandIncompleteError) {
      return { ok: false as const, result: { ...error.toResult(), hint: TIMEOUT_HINT } };
    }
    throw error;
  }
}

export const packageTools: Tool[] = [
  {
    name: "linux_package_list_installed",
    description: "List installed packages (apt/dpkg)",
    inputSchema: {
      type: "object",
      properties: {
        filter: {
          type: "string",
          description: "Filter packages by name (optional)",
        },
      },
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { filter } = args;

      // Run dpkg separately to avoid pipe masking dpkg errors via grep exit code
      const output = await client.executeCommand("dpkg -l");

      if (filter) {
        const lowerFilter = String(filter).toLowerCase();
        const filtered = output.split("\n").filter((line: string) => line.toLowerCase().includes(lowerFilter));
        return {
          success: true,
          packages: filtered.join("\n"),
          ...(filtered.length === 0 ? { message: "No matches found" } : {}),
        };
      }

      return {
        success: true,
        packages: output,
      };
    },
  },
  {
    name: "linux_package_install",
    description:
      "Install one or more packages with apt-get (as root), non-interactively: locally changed config files are kept, needrestart only " +
      "lists services instead of restarting them. Runs apt-get update first unless update is false. Answers to debconf questions " +
      "(e.g. iptables-persistent's autosave) can be preset with debconf_selections. On a timeout the output so far is returned and apt " +
      "may still be running.",
    inputSchema: {
      type: "object",
      properties: {
        packages: {
          type: "array",
          items: { type: "string" },
          description: "Package names to install in one apt run (e.g., ['iperf3', 'tcpdump'])",
        },
        package: {
          type: "string",
          description: "A single package name (same as packages: [name])",
        },
        update: {
          type: "boolean",
          description: "Run apt-get update first (default: true)",
        },
        debconf_selections: {
          type: "array",
          items: { type: "string" },
          description: "Lines for debconf-set-selections, e.g. ['iptables-persistent iptables-persistent/autosave_v4 boolean false']",
        },
        timeout_ms: {
          type: "number",
          description: `Timeout of the install step in ms (default ${DEFAULT_INSTALL_TIMEOUT}, max ${MAX_TIMEOUT})`,
        },
      },
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const pkgs = packageList(args);
      const timeout = timeoutArg(args.timeout_ms, DEFAULT_INSTALL_TIMEOUT);
      const selections: unknown[] = Array.isArray(args.debconf_selections) ? args.debconf_selections : [];
      for (const line of selections) {
        if (typeof line !== "string" || !line.trim()) throw new Error("debconf_selections entries must be non-empty strings");
        validateSingleLine(line, "debconf selection");
      }

      if (selections.length > 0) {
        await client.executeCommand("debconf-set-selections", { sudo: true, stdin: selections.join("\n") + "\n" });
      }

      if (args.update !== false) {
        const update = await aptStep(client, "apt-get update", UPDATE_TIMEOUT);
        if (!update.ok) return { ...update.result, step: "apt-get update" };
      }

      const install = await aptStep(
        client,
        `${APT_ENV}; apt-get install -y ${DPKG_OPTS} -- ${pkgs.map(shellQuote).join(" ")}`,
        timeout
      );
      if (!install.ok) return { ...install.result, step: "apt-get install" };

      return {
        success: true,
        message: `Installed: ${pkgs.join(", ")}`,
        output: install.output,
      };
    },
  },
  {
    name: "linux_package_remove",
    description: "Remove one or more packages with apt-get (as root, non-interactive; needrestart only lists services)",
    inputSchema: {
      type: "object",
      properties: {
        packages: {
          type: "array",
          items: { type: "string" },
          description: "Package names to remove",
        },
        package: {
          type: "string",
          description: "A single package name (same as packages: [name])",
        },
        timeout_ms: {
          type: "number",
          description: `Timeout in ms (default ${DEFAULT_INSTALL_TIMEOUT}, max ${MAX_TIMEOUT})`,
        },
      },
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const pkgs = packageList(args);
      const timeout = timeoutArg(args.timeout_ms, DEFAULT_INSTALL_TIMEOUT);

      const remove = await aptStep(
        client,
        `${APT_ENV}; apt-get remove -y ${DPKG_OPTS} -- ${pkgs.map(shellQuote).join(" ")}`,
        timeout
      );
      if (!remove.ok) return { ...remove.result, step: "apt-get remove" };

      return {
        success: true,
        message: `Removed: ${pkgs.join(", ")}`,
        output: remove.output,
      };
    },
  },
  {
    name: "linux_package_update",
    description: "Update the apt package index (apt-get update, as root)",
    inputSchema: {
      type: "object",
      properties: {
        timeout_ms: {
          type: "number",
          description: `Timeout in ms (default ${UPDATE_TIMEOUT}, max ${MAX_TIMEOUT})`,
        },
      },
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const update = await aptStep(client, "apt-get update", timeoutArg(args.timeout_ms, UPDATE_TIMEOUT));
      if (!update.ok) return update.result;

      return {
        success: true,
        message: "Package index updated",
        output: update.output,
      };
    },
  },
];
