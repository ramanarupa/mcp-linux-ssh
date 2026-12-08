import { LinuxClient, CommandIncompleteError, CommandResult, DEFAULT_COMMAND_TIMEOUT } from "../linux-client.js";
import { Tool } from "../types.js";
import { validateInt, maskSecrets } from "../utils.js";

const MIN_EXEC_TIMEOUT = 1_000;
const MAX_EXEC_TIMEOUT = 600_000;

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
    description:
      "Execute a shell command on the remote Linux server and return exit_code, output (stdout) and stderr. A non-zero exit code is " +
      `reported, not thrown, so the output is never lost. Runs as the SSH user; set sudo: true to run it as root (through sudo, as ` +
      `\`bash -c\`, so redirections like '> /etc/…' happen as root too). Default timeout ${DEFAULT_COMMAND_TIMEOUT / 1000}s; raise timeout_ms ` +
      "for slow commands. If the timeout fires, the output printed until then is returned with timed_out: true and the remote process " +
      "keeps running (a slow restart or apt run is not cut in half). Output over 32 MiB stops the command (SIGTERM) and returns what came " +
      "until then with truncated: true. Bound commands that never end by themselves on the server: 'timeout 10 tcpdump …'. " +
      "WireGuard PrivateKey/PresharedKey values in the output are masked unless reveal_secrets is true. " +
      "WARNING: runs arbitrary commands — set confirm to true to proceed.",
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
        sudo: {
          type: "boolean",
          description: "Run as root through sudo (default: false)",
        },
        timeout_ms: {
          type: "number",
          description: `Command timeout in milliseconds (default ${DEFAULT_COMMAND_TIMEOUT}, min ${MIN_EXEC_TIMEOUT}, max ${MAX_EXEC_TIMEOUT})`,
        },
        reveal_secrets: {
          type: "boolean",
          description: "Do not mask PrivateKey/PresharedKey values in the output (default: false)",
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
      if (typeof command !== "string" || command.trim() === "") {
        throw new Error("command must be a non-empty string");
      }

      const timeout =
        args.timeout_ms === undefined ? undefined : validateInt(args.timeout_ms, "timeout_ms", MIN_EXEC_TIMEOUT, MAX_EXEC_TIMEOUT);
      const mask = args.reveal_secrets === true ? (t: string) => t : (t: string) => maskSecrets(t);

      let result: CommandResult;
      try {
        result = await client.executeCommandRaw(command, { timeout, sudo: args.sudo === true });
      } catch (error) {
        // Timed out or stopped at the output limit: return what it printed until then
        if (error instanceof CommandIncompleteError) return error.toResult(mask);
        throw error;
      }
      return {
        success: result.code === 0,
        exit_code: result.code,
        // Killed by a signal: exit_code is 128+N, as in a shell
        ...(result.signal ? { signal: result.signal } : {}),
        output: mask(result.stdout),
        stderr: mask(result.stderr),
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
    description:
      "Reboot the remote Linux server. Schedules the reboot a few seconds ahead with systemd-run (as root) so this call returns cleanly " +
      "before the SSH session drops; the next tool call reconnects once sshd is back (usually under a minute).",
    inputSchema: {
      type: "object",
      properties: {
        confirm: {
          type: "boolean",
          description: "Must be set to true to confirm reboot",
        },
        delay_seconds: {
          type: "number",
          description: "Seconds until the reboot (default 5, max 600)",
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

      const delay = validateInt(args.delay_seconds ?? 5, "delay_seconds", 1, 600);
      await client.executeCommand(`systemd-run --on-active=${delay} /bin/systemctl reboot`, { sudo: true });
      return {
        success: true,
        message: `Reboot scheduled in ${delay}s. The SSH session will drop; the next tool call reconnects once the server is back.`,
      };
    },
  },
];
