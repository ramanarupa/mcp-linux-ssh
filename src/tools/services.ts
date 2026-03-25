import { LinuxClient } from "../linux-client.js";
import { Tool } from "../types.js";
import { validateName, validateInt, shellQuote } from "../utils.js";

const VALID_SERVICE_ACTIONS = ["start", "stop", "restart", "reload", "enable", "disable", "status"] as const;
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
    description: "Control a systemd service (start, stop, restart, enable, disable, status)",
    inputSchema: {
      type: "object",
      properties: {
        service: {
          type: "string",
          description: "Service name (e.g., 'nginx', 'sshd', 'wg-quick@wg0')",
        },
        action: {
          type: "string",
          enum: ["start", "stop", "restart", "reload", "enable", "disable", "status"],
          description: "Action to perform",
        },
      },
      required: ["service", "action"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { service, action } = args;

      validateName(service, "service name");
      if (!VALID_SERVICE_ACTIONS.includes(action)) {
        throw new Error(`Invalid action: ${JSON.stringify(action)}. Must be one of: ${VALID_SERVICE_ACTIONS.join(", ")}`);
      }

      if (action === "status") {
        // systemctl status exit codes: 0=active, 1-3=inactive/failed (informational), 4=not found (error)
        try {
          const output = await client.executeCommand(`systemctl ${action} ${shellQuote(service)}`);
          return { success: true, message: `Service ${service} status`, output };
        } catch (error) {
          const msg = error instanceof Error ? error.message : String(error);
          const exitMatch = msg.match(/code (\d+)/);
          if (exitMatch && parseInt(exitMatch[1]) <= 3) {
            // Extract the output from the error detail (after "code N: ")
            const detail = msg.replace(/^Command failed with code \d+:\s*/, "");
            return { success: true, message: `Service ${service} status`, output: detail };
          }
          throw error;
        }
      }

      const output = await client.executeCommand(`systemctl ${action} ${shellQuote(service)}`);
      return {
        success: true,
        message: `Service ${service} ${action} executed`,
        output,
      };
    },
  },
  {
    name: "linux_service_show",
    description: "Show the systemd unit file for a service",
    inputSchema: {
      type: "object",
      properties: {
        service: {
          type: "string",
          description: "Service name",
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
    description: "Show recent logs for a systemd service",
    inputSchema: {
      type: "object",
      properties: {
        service: {
          type: "string",
          description: "Service name",
        },
        lines: {
          type: "number",
          description: "Number of log lines to show (default: 50)",
        },
      },
      required: ["service"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { service } = args;
      const lines = validateInt(args.lines ?? 50, "lines", 1, 10000);
      validateName(service, "service name");
      const output = await client.executeCommand(`journalctl -u ${shellQuote(service)} -n ${lines} --no-pager`);
      return {
        success: true,
        service,
        logs: output,
      };
    },
  },
];
