import { LinuxClient } from "../linux-client.js";
import { Tool } from "../types.js";
import { shellQuote, validateName, validateAbsolutePath, validateSingleLine } from "../utils.js";

export const userTools: Tool[] = [
  {
    name: "linux_user_list",
    description: "List system users",
    inputSchema: {
      type: "object",
      properties: {
        system_users: {
          type: "boolean",
          description: "Include system users with UID < 1000 (default: false)",
        },
      },
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const includeSystem = args.system_users === true;
      let command: string;
      if (includeSystem) {
        command = "getent passwd | awk -F: '{printf \"%-20s UID=%-6s HOME=%-25s SHELL=%s\\n\", $1, $3, $6, $7}'";
      } else {
        command = "getent passwd | awk -F: '$3 >= 1000 || $3 == 0 {printf \"%-20s UID=%-6s HOME=%-25s SHELL=%s\\n\", $1, $3, $6, $7}'";
      }
      const output = await client.executeCommand(command);
      return {
        success: true,
        users: output,
      };
    },
  },
  {
    name: "linux_user_add",
    description: "Create a new user account (useradd, as root through sudo)",
    inputSchema: {
      type: "object",
      properties: {
        username: {
          type: "string",
          description: "Username to create",
        },
        shell: {
          type: "string",
          description: "Login shell (default: /bin/bash)",
        },
        groups: {
          type: "array",
          items: { type: "string" },
          description: "Additional groups (optional, e.g., ['sudo', 'docker'])",
        },
        home: {
          type: "string",
          description: "Home directory (optional, defaults to /home/username)",
        },
        confirm: {
          type: "boolean",
          description: "Must be set to true to confirm user creation",
        },
      },
      required: ["username", "confirm"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { username, shell = "/bin/bash", groups, home, confirm } = args;

      if (!confirm) {
        return { success: false, message: "User creation not confirmed. Set confirm to true." };
      }

      validateName(username, "username");

      let command = `useradd -m -s ${shellQuote(shell)}`;
      if (groups && groups.length > 0) {
        for (const g of groups) {
          validateName(g, "group name");
        }
        command += ` -G ${groups.join(",")}`;
      }
      if (home) {
        validateAbsolutePath(home, "home directory");
        command += ` -d ${shellQuote(home)}`;
      }
      command += ` ${shellQuote(username)}`;

      const output = await client.executeCommand(command, { sudo: true });
      return {
        success: true,
        message: `User ${username} created`,
        output,
      };
    },
  },
  {
    name: "linux_user_add_ssh_key",
    description: "Add an SSH public key to a user's authorized_keys (another user's keys are changed as root through sudo)",
    inputSchema: {
      type: "object",
      properties: {
        username: {
          type: "string",
          description: "Username (default: current user / root)",
        },
        public_key: {
          type: "string",
          description: "SSH public key string (e.g., 'ssh-ed25519 AAAA... user@host')",
        },
      },
      required: ["public_key"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { username, public_key } = args;

      // A public key is a single line; reject newlines so extra keys can't be smuggled in
      validateSingleLine(public_key, "public key");

      // Determine home directory
      let homeDir: string;
      if (username) {
        validateName(username, "username");
        homeDir = (await client.executeCommand(`getent passwd ${shellQuote(username)} | cut -d: -f6`)).trim();
        if (!homeDir || !homeDir.startsWith("/")) {
          throw new Error(`User ${username} does not exist or has no home directory`);
        }
      } else {
        homeDir = (await client.executeCommand("echo $HOME")).trim();
      }

      const sshDir = `${homeDir}/.ssh`;
      const authKeysPath = `${sshDir}/authorized_keys`;
      const authKeysQuoted = shellQuote(authKeysPath);
      const keyQuoted = shellQuote(public_key);
      // Another user's home needs root; the SSH user's own does not
      const opts = { sudo: Boolean(username) };

      // Create .ssh directory if needed
      await client.executeCommand(`mkdir -p -- ${shellQuote(sshDir)} && chmod 700 -- ${shellQuote(sshDir)}`, opts);

      // Append key with printf (echo mangles backslashes under dash), skipping if the
      // exact line already exists so repeated calls don't duplicate the key.
      await client.executeCommand(
        `touch -- ${authKeysQuoted} && { grep -qxF -- ${keyQuoted} ${authKeysQuoted} || printf '%s\\n' ${keyQuoted} >> ${authKeysQuoted}; }`,
        opts
      );

      // Fix permissions
      await client.executeCommand(`chmod 600 -- ${shellQuote(authKeysPath)}`, opts);

      // Fix ownership if adding for another user
      if (username) {
        await client.executeCommand(`chown -R -- ${shellQuote(username)}:${shellQuote(username)} ${shellQuote(sshDir)}`, opts);
      }

      return {
        success: true,
        message: `SSH key added to ${authKeysPath}`,
      };
    },
  },
  {
    name: "linux_user_remove_ssh_key",
    description: "Remove an SSH key from authorized_keys by matching a text pattern in the key line (e.g., comment like 'user@host' or a key fragment). Does NOT support fingerprint lookup.",
    inputSchema: {
      type: "object",
      properties: {
        username: {
          type: "string",
          description: "Username (default: current user / root)",
        },
        pattern: {
          type: "string",
          description: "Text to match in the key line (e.g., 'user@host' comment or base64 key fragment)",
        },
        confirm: {
          type: "boolean",
          description: "Must be set to true to confirm removal",
        },
      },
      required: ["pattern", "confirm"],
    },
    handler: async (client: LinuxClient, args: Record<string, any>) => {
      const { username, pattern, confirm } = args;

      if (!confirm) {
        return { success: false, message: "Removal not confirmed. Set confirm to true." };
      }

      if (!pattern || !pattern.trim()) {
        throw new Error("Pattern must not be empty — refusing to remove all SSH keys");
      }

      // Determine home directory
      let homeDir: string;
      if (username) {
        validateName(username, "username");
        homeDir = (await client.executeCommand(`getent passwd ${shellQuote(username)} | cut -d: -f6`)).trim();
        if (!homeDir || !homeDir.startsWith("/")) {
          throw new Error(`User ${username} does not exist or has no home directory`);
        }
      } else {
        homeDir = (await client.executeCommand("echo $HOME")).trim();
      }

      const authKeysPath = `${homeDir}/.ssh/authorized_keys`;
      const opts = { sudo: Boolean(username) };

      // Read current keys
      const currentKeys = await client.readFile(authKeysPath, opts);
      const lines = currentKeys.split("\n");
      const filteredLines = lines.filter((line) => !line.includes(pattern));
      const removedCount = lines.length - filteredLines.length;

      if (removedCount === 0) {
        return { success: false, message: `No keys matching pattern "${pattern}" found` };
      }

      // Write back (atomically; mode and owner of the old file are kept)
      await client.writeFile(authKeysPath, filteredLines.join("\n"), opts);

      return {
        success: true,
        message: `${removedCount} key(s) removed from ${authKeysPath}`,
      };
    },
  },
];
