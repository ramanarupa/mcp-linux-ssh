import { LinuxClient } from "../linux-client.js";
import { Tool } from "../types.js";
import { validateInt } from "../utils.js";

export const systemTools: Tool[] = [
  {
    name: "linux_system_info",
    description: "Get system information (OS, kernel, uptime, memory, hostname)",
    inputSchema: {
      type: "object",
      properties: {},
    },
    handler: async (client: LinuxClient) => {
      const [hostname, uname, osRelease, uptime, memory] = await Promise.all([
        client.executeCommand("hostname"),
        client.executeCommand("uname -a"),
        client.executeCommand("cat /etc/os-release"),
        client.executeCommand("uptime"),
        client.executeCommand("free -h"),
      ]);
      return {
        success: true,
        hostname: hostname.trim(),
        uname: uname.trim(),
        os: osRelease.trim(),
        uptime: uptime.trim(),
        memory: memory.trim(),
      };
    },
  },
  {
    name: "linux_system_execute_command",
    description: "Execute a shell command on the remote Linux server. WARNING: This runs arbitrary commands — use with caution. Set confirm to true to proceed.",
    inputSchema: {
      type: "object",
      properties: {
        command: {
          type: "string",
          description: "Shell command to execute",
        },
        confirm: {
          type: "boolean",
          description: "Must be set to true to confirm execution",
        },
      },
      required: ["command", "confirm"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { command, confirm } = args;

      if (!confirm) {
        return {
          success: false,
          message: "Execution not confirmed. Set confirm to true to proceed.",
        };
      }

      const output = await client.executeCommand(command);
      return {
        success: true,
        output,
      };
    },
  },
  {
    name: "linux_system_disk_usage",
    description: "Show disk usage statistics",
    inputSchema: {
      type: "object",
      properties: {},
    },
    handler: async (client: LinuxClient) => {
      const output = await client.executeCommand("df -h");
      return {
        success: true,
        disk_usage: output,
      };
    },
  },
  {
    name: "linux_system_list_processes",
    description: "List running processes sorted by memory usage",
    inputSchema: {
      type: "object",
      properties: {
        count: {
          type: "number",
          description: "Number of processes to show (default: 50)",
        },
      },
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const count = validateInt(args.count ?? 50, "count", 1, 1000);
      const output = await client.executeCommand(`ps aux --sort=-%mem | head -${count}`);
      return {
        success: true,
        processes: output,
      };
    },
  },
  {
    name: "linux_system_reboot",
    description: "Reboot the remote Linux server",
    inputSchema: {
      type: "object",
      properties: {
        confirm: {
          type: "boolean",
          description: "Must be set to true to confirm reboot",
        },
      },
      required: ["confirm"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { confirm } = args;

      if (!confirm) {
        return {
          success: false,
          message: "Reboot not confirmed. Set confirm to true to proceed.",
        };
      }

      try {
        await client.executeCommand("reboot");
      } catch (error) {
        // Reboot kills the SSH session before exit code returns — that's expected
        const msg = error instanceof Error ? error.message : String(error);
        if (!msg.includes("Not connected") && !msg.includes("Channel open") && !msg.includes("timed out")) {
          throw error;
        }
      }
      return {
        success: true,
        message: "Reboot command sent. Server will restart shortly.",
      };
    },
  },
];
