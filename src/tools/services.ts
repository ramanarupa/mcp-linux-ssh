import { LinuxClient } from "../linux-client.js";
import { Tool } from "../types.js";
import { validateName, validateInt, shellQuote, validateJournalTime } from "../utils.js";

/** Action → systemctl arguments. */
const SERVICE_ACTIONS: Record<string, string> = {
  start: "start",
  stop: "stop",
  restart: "restart",
  reload: "reload",
  enable: "enable",
  disable: "disable",
  "enable-now": "enable --now",
  "disable-now": "disable --now",
  status: "status --no-pager",
  "is-active": "is-active",
  "is-enabled": "is-enabled",
  "daemon-reload": "daemon-reload",
};
/** Actions whose non-zero exit code describes a state, not a failure. */
const QUERY_ACTIONS = new Set(["is-active", "is-enabled"]);
const VALID_SERVICE_STATES = ["running", "failed", "inactive", "active"] as const;

export const serviceTools: Tool[] = [
  {
    name: "linux_service_list",
    description: "List all systemd services",
    inputSchema: {
      type: "object",
      properties: {
        state: {
          type: "string",
          enum: ["running", "failed", "inactive", "active"],
          description: "Filter by service state (optional)",
        },
      },
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { state } = args;
      let command = "systemctl list-units --type=service --all --no-pager";
      if (state) {
        if (!(VALID_SERVICE_STATES as readonly string[]).includes(state)) {
          throw new Error(`Invalid state: ${JSON.stringify(state)}. Must be one of: ${VALID_SERVICE_STATES.join(", ")}`);
        }
        command += ` --state=${state}`;
      }
      const output = await client.executeCommand(command);
      return {
        success: true,
        services: output,
      };
    },
  },
  {
    name: "linux_service_control",
    description:
      "Control a systemd unit (runs as root through sudo): start, stop, restart, reload, enable, disable, enable-now, disable-now, " +
      "status, is-active, is-enabled, or daemon-reload (no unit needed — run it after editing unit files or drop-ins, e.g. an " +
      "ssh.socket override). Units may be services, sockets or timers ('ssh.socket', 'wg-quick@wg0', 'foo.timer').",
    inputSchema: {
      type: "object",
      properties: {
        service: {
          type: "string",
          description: "Unit name (e.g., 'nginx', 'ssh.socket', 'wg-quick@wg0'); not needed for daemon-reload",
        },
        action: {
          type: "string",
          enum: Object.keys(SERVICE_ACTIONS),
          description: "Action to perform",
        },
      },
      required: ["action"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { service, action } = args;

      if (typeof action !== "string" || !Object.prototype.hasOwnProperty.call(SERVICE_ACTIONS, action)) {
        throw new Error(`Invalid action: ${JSON.stringify(action)}. Must be one of: ${Object.keys(SERVICE_ACTIONS).join(", ")}`);
      }

      if (action === "daemon-reload") {
        const output = await client.executeCommand("systemctl daemon-reload", { sudo: true });
        return { success: true, message: "systemd configuration reloaded", output };
      }

      validateName(service, "service name");
      const command = `systemctl ${SERVICE_ACTIONS[action]} ${shellQuote(service)}`;

      if (action === "status" || QUERY_ACTIONS.has(action)) {
        // status: 0 = active, 1–3 = inactive/failed (still a valid answer), 4 = no such unit.
        // is-active / is-enabled: the state is printed; a non-zero code only says "not active/enabled".
        const result = await client.executeCommandRaw(command, { sudo: action === "status" });
        if (action === "status" && result.code > 3) {
          throw new Error(`systemctl status ${service} failed (code ${result.code}): ${(result.stderr || result.stdout).trim()}`);
        }
        if (action === "status") {
          return { success: true, message: `Service ${service} status`, output: result.stdout || result.stderr, exit_code: result.code };
        }
        return {
          success: true,
          service,
          state: (result.stdout.trim() || result.stderr.trim()),
          exit_code: result.code,
        };
      }

      const output = await client.executeCommand(command, { sudo: true });
      return {
        success: true,
        message: `Service ${service} ${action} executed`,
        output,
      };
    },
  },
  {
    name: "linux_service_show",
    description: "Show the systemd unit file of a unit, with its drop-ins (systemctl cat)",
    inputSchema: {
      type: "object",
      properties: {
        service: {
          type: "string",
          description: "Unit name",
        },
      },
      required: ["service"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { service } = args;
      validateName(service, "service name");
      const output = await client.executeCommand(`systemctl cat ${shellQuote(service)}`);
      return {
        success: true,
        service,
        content: output,
      };
    },
  },
  {
    name: "linux_service_logs",
    description:
      "Show recent journal entries of a systemd unit (read as root, so all entries are visible). Timestamps are ISO 8601 with the " +
      "server's UTC offset — compare carefully with devices in other time zones.",
    inputSchema: {
      type: "object",
      properties: {
        service: {
          type: "string",
          description: "Unit name",
        },
        lines: {
          type: "number",
          description: "Number of log lines to show (default: 50, max 10000)",
        },
        since: {
          type: "string",
          description: "Only entries since this time (journalctl --since), e.g. '2026-12-08 10:00', '-1h', 'today'",
        },
        until: {
          type: "string",
          description: "Only entries until this time (journalctl --until)",
        },
      },
      required: ["service"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { service } = args;
      const lines = validateInt(args.lines ?? 50, "lines", 1, 10000);
      validateName(service, "service name");
      let command = `journalctl -u ${shellQuote(service)} -n ${lines} --no-pager -o short-iso`;
      if (args.since !== undefined) command += ` --since=${shellQuote(validateJournalTime(args.since, "since"))}`;
      if (args.until !== undefined) command += ` --until=${shellQuote(validateJournalTime(args.until, "until"))}`;
      const output = await client.executeCommand(command, { sudo: true });
      return {
        success: true,
        service,
        logs: output,
      };
    },
  },
];
